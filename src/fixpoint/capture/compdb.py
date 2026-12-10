"""Build capture (intercepting compilers through PATH shims), compile databases and Kbuild .cmd files."""

from __future__ import annotations

import glob
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

from ..frontend.parse import CompileCommand
from . import toolchain

BASE_COMPILERS = ["cc", "gcc", "clang", "c89", "c99"]
CROSS_PATTERN = re.compile(r"^[A-Za-z0-9_.+-]+-(gcc|cc|clang)(-\d+(\.\d+)*)?$")
VERSIONED = re.compile(r"^(gcc|clang|cc)-\d+(\.\d+)*$")


def find_compilers(path: str | None = None) -> dict[str, str]:
    """Compiler names visible on PATH (native, versioned and cross) mapped to their real executables."""
    found: dict[str, str] = {}
    for d in (path or os.environ.get("PATH", "")).split(os.pathsep):
        if not d or not os.path.isdir(d):
            continue
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            if n in found:
                continue
            if n in BASE_COMPILERS or CROSS_PATTERN.match(n) or VERSIONED.match(n):
                full = os.path.join(d, n)
                if os.path.isfile(full) and os.access(full, os.X_OK):
                    found[n] = os.path.realpath(full)
    return found


def capture(command: list[str], log: str, variant: str = "") -> int:
    """Runs a build with every compiler on PATH replaced by a logging shim. Returns the build's exit code."""
    if os.name == "nt":
        raise SystemExit("fixpoint capture needs a POSIX shell; on Windows use a compile_commands.json")
    log = os.path.abspath(log)
    shims = tempfile.mkdtemp(prefix="fixpoint-shims-")
    try:
        for name, real in find_compilers().items():
            shim = os.path.join(shims, name)
            with open(shim, "w", encoding="utf-8") as fh:
                fh.write(f'#!/bin/sh\nexec "{sys.executable}" -m fixpoint.capture.wrapper "{real}" "$@"\n')
            os.chmod(shim, os.stat(shim).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        env = dict(os.environ)
        env["PATH"] = shims + os.pathsep + env.get("PATH", "")
        env["FIXPOINT_CAPTURE_LOG"] = log
        env["FIXPOINT_VARIANT"] = variant
        return subprocess.call(command, env=env)
    finally:
        shutil.rmtree(shims, ignore_errors=True)


def read_log(path: str) -> list[dict]:
    entries = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def read_compdb(path: str, variant: str = "") -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    for e in data:
        e.setdefault("variant", variant)
    return data


def kbuild_entries(build_dir: str, kernel_dir: str) -> list[dict]:
    """Compile commands recorded by Kbuild in ``.<object>.o.cmd`` files (in-tree or M= module builds)."""
    out = []
    for path in sorted(glob.glob(os.path.join(build_dir, "**", ".*.o.cmd"), recursive=True)):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        m = re.search(r"^(?:saved)?cmd_\S+\s*:=\s*(.*)$", text, re.M)
        if not m:
            continue
        command = m.group(1).split(" ; ")[0].replace("\\#", "#").replace("$$", "$")
        try:
            argv = shlex.split(command)
        except ValueError:
            continue
        if not toolchain.is_compile(argv):
            continue
        src = re.search(r"^source_\S+\s*:=\s*(\S+)", text, re.M)
        file = src.group(1) if src else ""
        # Kbuild runs the compiler from the kernel directory, except for external modules (M=) since Linux 6.13,
        # which are compiled from the module directory with relative source paths.
        directory = kernel_dir
        rel = file or next(iter(toolchain.sources_in(argv)), "")
        cmd_dir = os.path.dirname(os.path.abspath(path))
        if rel and not os.path.isabs(rel) and os.path.exists(os.path.join(cmd_dir, rel)) \
                and not os.path.exists(os.path.join(kernel_dir, rel)):
            directory = cmd_dir
        out.append({"directory": directory, "arguments": argv, "file": file, "variant": "", "kbuild": path})
    return out


def write_compdb(entries: list[dict], path: str) -> None:
    rows = []
    for e in entries:
        argv = e.get("arguments") or toolchain.split(e.get("command", ""))
        for src in toolchain.sources_in(argv) or [e.get("file", "")]:
            rows.append({"directory": e["directory"], "file": src, "arguments": argv})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)


def to_commands(entries: list[dict], roots: list[str] | None = None, query: bool = True) -> list[CompileCommand]:
    """Compile commands for the C sources under ``roots`` (all sources when no roots are given)."""
    roots = [os.path.realpath(r) for r in roots or []]
    out: list[CompileCommand] = []
    seen = set()
    for e in entries:
        directory = e.get("directory") or os.getcwd()
        argv = e.get("arguments") or toolchain.split(e.get("command", ""))
        argv = toolchain.expand_response_files(argv, directory)
        if not argv or not toolchain.is_compile(argv):
            continue
        info = toolchain.query(argv[0], toolchain.target_flags(argv)) if query else None
        args, safe = toolchain.translate(argv, directory, info)
        for src in toolchain.sources_in(argv):
            if not src.lower().endswith(toolchain.C_EXTS):
                continue
            full = os.path.realpath(os.path.join(directory, src))
            if roots and not any(full == r or full.startswith(r + os.sep) for r in roots):
                continue
            key = (full, e.get("variant", ""))
            if key in seen:
                continue
            seen.add(key)
            out.append(CompileCommand(full, directory, args, e.get("variant", ""), safe, argv))
    return out
