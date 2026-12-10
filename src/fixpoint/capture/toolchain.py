"""Turns captured compiler command lines into libclang arguments.

The captured compiler (GCC or Clang, native or cross) is queried for its target triple and its system include
search list, the way clangd's ``--query-driver`` does, so libclang sees exactly the headers the real build used
(including the compiler's own stddef.h/stdarg.h and a cross toolchain's sysroot). Flags libclang cannot parse
(GCC plugins, GCC-only code generation options) are dropped; a reduced "safe" flag set is kept as a fallback.
"""

from __future__ import annotations

import functools
import os
import re
import shlex
import shutil
import subprocess

C_EXTS = (".c", ".i")
CXX_EXTS = (".cc", ".cpp", ".cxx", ".c++")
SOURCE_EXTS = C_EXTS + CXX_EXTS

# Options followed by a separate value that must be kept.
KEEP_PAIR = {"-I", "-isystem", "-include", "-imacros", "-iquote", "-idirafter", "-D", "-U", "-isysroot", "--sysroot",
             "-target", "-std", "-iprefix", "-iwithprefix", "-iwithprefixbefore", "-imultilib"}
# Options followed by a separate value that must be dropped.
DROP_PAIR = {"-o", "-MF", "-MT", "-MQ", "-Xlinker", "-Xassembler", "-Xpreprocessor", "--param", "-aux-info",
             "-L", "-l", "-T", "-u", "-z", "-arch", "-Xclang"}
KEEP_PREFIX = ("-D", "-U", "-I", "-isystem", "-include", "-imacros", "-iquote", "-idirafter", "-std=", "--std=",
               "--sysroot=", "-isysroot", "--target=", "-target=")
KEEP_EXACT = {"-nostdinc", "-ansi", "-ffreestanding", "-fno-builtin", "-fms-extensions", "-fshort-wchar",
              "-funsigned-char", "-fsigned-char", "-fgnu89-inline", "-fno-common", "-fcommon", "-m32", "-m64",
              "-mthumb", "-marm", "-mlittle-endian", "-mbig-endian", "-pthread", "-undef"}
KEEP_M_PREFIX = ("-mcpu=", "-march=", "-mfloat-abi=", "-mfpu=")
TARGET_FLAGS = ("-m32", "-m64", "-mthumb", "-marm", "--sysroot", "-isysroot", "-mcpu=", "-march=", "-mfloat-abi=",
                "-mfpu=", "-nostdinc", "--target=", "-target")


def split(command: str) -> list[str]:
    return shlex.split(command, posix=os.name != "nt")


def expand_response_files(argv: list[str], directory: str) -> list[str]:
    out: list[str] = []
    for a in argv:
        if a.startswith("@") and len(a) > 1:
            path = a[1:] if os.path.isabs(a[1:]) else os.path.join(directory, a[1:])
            try:
                with open(path, encoding="utf-8") as fh:
                    out.extend(split(fh.read()))
                continue
            except OSError:
                pass
        out.append(a)
    return out


def sources_in(argv: list[str]) -> list[str]:
    srcs, skip = [], False
    for a in argv[1:]:
        if skip:
            skip = False
            continue
        if a in DROP_PAIR or a in KEEP_PAIR or a == "-x":
            skip = True
            continue
        if not a.startswith("-") and a.lower().endswith(SOURCE_EXTS):
            srcs.append(a)
    return srcs


def is_compile(argv: list[str]) -> bool:
    """A command that compiles C sources (not preprocess-only, dependency-only or assembler)."""
    if not sources_in(argv):
        return False
    if any(a in ("-E", "-M", "-MM") for a in argv):
        return False
    xs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-x"]
    return not any(x in ("assembler", "assembler-with-cpp") for x in xs)


@functools.cache
def _run(cmd: tuple[str, ...], stdin: str = "") -> str:
    try:
        p = subprocess.run(list(cmd), input=stdin, capture_output=True, text=True, timeout=30, check=False)
        return p.stdout + "\n" + p.stderr
    except (OSError, subprocess.SubprocessError):
        return ""


@functools.cache
def query(compiler: str, target_flags: tuple[str, ...]) -> dict:
    """Target triple, system include directories and (for Clang) the resource directory of a compiler."""
    exe = shutil.which(compiler) or compiler
    triple = _run((exe, *target_flags, "-dumpmachine")).strip().splitlines()
    triple = next((t.strip() for t in triple if t.strip() and " " not in t.strip()), "")
    out = _run((exe, *target_flags, "-E", "-x", "c", "-", "-v"), "")
    dirs, inside = [], False
    starts = ("#include <...> search starts here:", '#include "..." search starts here:')
    for line in out.splitlines():
        if line.startswith(starts):
            inside = True
            continue
        if line.startswith("End of search list."):
            inside = False
            continue
        if inside:
            d = line.strip()
            d = re.sub(r"\s+\(framework directory\)$", "", d)
            if d and os.path.isdir(d):
                dirs.append(os.path.normpath(d))
    resource = ""
    if "clang" in os.path.basename(exe):
        resource = _run((exe, "-print-resource-dir")).strip().splitlines()[0:1]
        resource = resource[0].strip() if resource else ""
    return {"triple": triple, "includes": dirs, "resource": resource, "exe": exe}


def translate(argv: list[str], directory: str, info: dict | None = None) -> tuple[list[str], list[str]]:
    """Returns (args, safe_args) for libclang, without the compiler and the source file."""
    args: list[str] = []
    safe: list[str] = []
    lang = None
    i = 1
    has_nostdinc = "-nostdinc" in argv
    while i < len(argv):
        a = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if a in DROP_PAIR:
            i += 2
            continue
        if a == "-x" and nxt is not None:
            lang = nxt
            i += 2
            continue
        if a in KEEP_PAIR and nxt is not None:
            pair = ["--target=" + nxt] if a == "-target" else [a, nxt]
            args += pair
            if a in ("-I", "-isystem", "-include", "-imacros", "-iquote", "-idirafter", "-D", "-U", "-std",
                     "--sysroot", "-isysroot", "-target"):
                safe += pair
            i += 2
            continue
        if a == "-c" or (not a.startswith("-") and a.lower().endswith(SOURCE_EXTS)):
            i += 1
            continue
        if a.startswith(KEEP_PREFIX):
            args.append(a)
            safe.append(a)
        elif a in KEEP_EXACT or a.startswith(KEEP_M_PREFIX):
            args.append(a)
            if a in ("-nostdinc", "-m32", "-m64", "-mthumb") or a.startswith(("-mcpu=", "-march=")):
                safe.append(a)
        elif a.startswith("-Wp,-D") or a.startswith("-Wp,-U"):
            args.append(a[4:])
        i += 1
    if info:
        extra = []
        if info.get("triple") and not any(x.startswith("--target=") for x in args):
            extra.append("--target=" + info["triple"])
        if info.get("resource"):
            extra += ["-resource-dir", info["resource"]]
        if not has_nostdinc:
            extra.append("-nostdinc")
            for d in info.get("includes", []):
                extra += ["-isystem", d]
        args = extra + args
        safe = extra + safe
    base = ["-x", "c" if lang in (None, "c", "c-header") else lang, "-w", "-ferror-limit=0", "-D__fixpoint__=1"]
    return base + args, base + safe


def target_flags(argv: list[str]) -> tuple[str, ...]:
    out = []
    for i, a in enumerate(argv[1:], start=1):
        if a.startswith(TARGET_FLAGS):
            out.append(a)
            if a in ("--sysroot", "-isysroot", "-target") and i + 1 < len(argv):
                out.append(argv[i + 1])
    return tuple(out)
