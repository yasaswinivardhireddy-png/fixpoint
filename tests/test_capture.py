import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from fixpoint.capture import compdb, toolchain


def test_translate_keeps_preprocessor_and_target_flags_and_drops_the_rest():
    argv = ["aarch64-linux-gnu-gcc", "-Wp,-MMD,./.x.o.d", "-nostdinc", "-I./include", "-isystem", "/k/include",
            "-D__KERNEL__", "-Wp,-DDEBUG=1", "-include", "./include/linux/kconfig.h", "-mcpu=cortex-a53",
            "-fplugin=./scripts/gcc-plugins/latent_entropy_plugin.so", "-fconserve-stack", "-mgeneral-regs-only",
            "-O2", "-std=gnu11", "-c", "-o", "x.o", "x.c"]
    args, safe = toolchain.translate(argv, "/k", {"triple": "aarch64-linux-gnu", "includes": ["/gcc/include"],
                                                  "resource": ""})
    assert args[:2] == ["-x", "c"]
    for kept in ["-nostdinc", "-I./include", "-D__KERNEL__", "-DDEBUG=1", "-mcpu=cortex-a53", "-std=gnu11",
                 "--target=aarch64-linux-gnu"]:
        assert kept in args
    assert args[args.index("-isystem") + 1] == "/k/include"
    assert args[args.index("-include") + 1] == "./include/linux/kconfig.h"
    for dropped in ["-fconserve-stack", "-mgeneral-regs-only", "-O2", "-c", "-o", "x.o", "x.c"]:
        assert dropped not in args
    assert not any("plugin" in a for a in args)
    assert "/gcc/include" not in args  # the build passed -nostdinc: its own include list is kept
    assert set(safe) <= set(args) and "-include" in safe


def test_translate_adds_the_compiler_search_list_and_rewrites_target():
    args, _ = toolchain.translate(["clang", "-target", "armv7m-none-eabi", "-mthumb", "-c", "a.c"], ".",
                                  {"triple": "x86_64-linux-gnu", "includes": ["/sys/a", "/sys/b"],
                                   "resource": "/res"})
    assert "--target=armv7m-none-eabi" in args and "--target=x86_64-linux-gnu" not in args
    assert args[args.index("-resource-dir") + 1] == "/res"
    assert "-nostdinc" in args
    assert [args[i + 1] for i, a in enumerate(args) if a == "-isystem"] == ["/sys/a", "/sys/b"]
    assert "-mthumb" in args


def test_target_flags_and_sources():
    argv = ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "--sysroot", "/sys", "-Iinc", "-c", "a.c", "b.S",
            "-o", "a.o"]
    assert toolchain.target_flags(argv) == ("-mcpu=cortex-m4", "-mthumb", "--sysroot", "/sys")
    assert toolchain.sources_in(argv) == ["a.c"]
    assert toolchain.is_compile(["gcc", "-c", "a.c"])
    assert not toolchain.is_compile(["gcc", "-E", "a.c"])
    assert not toolchain.is_compile(["gcc", "-x", "assembler-with-cpp", "-c", "a.c"])
    assert not toolchain.is_compile(["gcc", "-o", "prog", "a.o"])


def test_response_files(tmp_path):
    (tmp_path / "flags.rsp").write_text("-DA=1 -Iinc\n")
    assert toolchain.expand_response_files(["gcc", "@flags.rsp", "a.c"], str(tmp_path)) == \
        ["gcc", "-DA=1", "-Iinc", "a.c"]
    assert toolchain.expand_response_files(["gcc", "@missing.rsp"], str(tmp_path)) == ["gcc", "@missing.rsp"]


def test_to_commands_filters_roots_and_dedupes(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "vendor").mkdir()
    entries = [
        {"directory": str(tmp_path), "arguments": ["gcc", "-Iinc", "-c", "src/a.c", "-o", "a.o"], "variant": "min"},
        {"directory": str(tmp_path), "arguments": ["gcc", "-Iinc", "-c", "src/a.c", "-o", "a2.o"], "variant": "min"},
        {"directory": str(tmp_path), "command": "gcc -c vendor/b.c", "variant": "min"},
        {"directory": str(tmp_path), "arguments": ["gcc", "-M", "src/a.c"]},
    ]
    cmds = compdb.to_commands(entries, [str(tmp_path / "src")], query=False)
    assert len(cmds) == 1
    c = cmds[0]
    assert c.file == os.path.realpath(tmp_path / "src" / "a.c")
    assert c.variant == "min" and "-Iinc" in c.args and c.original[0] == "gcc"


def test_compile_database_round_trip(tmp_path):
    log = tmp_path / "capture.jsonl"
    log.write_text(json.dumps({"directory": "/b", "arguments": ["cc", "-c", "x.c", "y.c"], "variant": "v"}) + "\n" +
                   json.dumps({"directory": "/b", "command": "cc -c z.c", "variant": "v"}) + "\n")
    out = tmp_path / "compile_commands.json"
    compdb.write_compdb(compdb.read_log(str(log)), str(out))
    rows = json.loads(out.read_text())
    assert [r["file"] for r in rows] == ["x.c", "y.c", "z.c"]
    assert compdb.read_compdb(str(out), "full")[0]["variant"] == "full"


def test_kbuild_cmd_files(tmp_path):
    mod = tmp_path / "m"
    mod.mkdir()
    (mod / ".demo.o.cmd").write_text(
        "savedcmd_/m/demo.o := gcc -Wp,-MMD,/m/.demo.o.d -nostdinc -I./include -D__KERNEL__ "
        "-DKBUILD_MODFILE='\"/m/demo\"' -DKBUILD_BASENAME='\"demo\"' -DKBUILD_MODNAME='\"demo\"' -c -o /m/demo.o "
        "/m/demo.c   ; ./tools/objtool/objtool --hacks=jump_label /m/demo.o\n\n"
        "source_/m/demo.o := /m/demo.c\n\ndeps_/m/demo.o := \\\n  include/linux/compiler-version.h \\\n")
    (mod / ".old.o.cmd").write_text("cmd_/m/old.o := gcc -nostdinc -DX=\\#1 -c -o /m/old.o /m/old.c\n")
    (mod / ".demo.mod.o.cmd").write_text("savedcmd_/m/demo.mod.o := gcc -c -o /m/demo.mod.o /m/demo.mod.c\n")
    (mod / ".demo.ko.cmd").write_text("savedcmd_/m/demo.ko := ld -r -o /m/demo.ko /m/demo.o\n")
    entries = compdb.kbuild_entries(str(tmp_path), "/kernel")
    by_file = {e["file"] or e["arguments"][-1]: e for e in entries}
    assert set(by_file) == {"/m/demo.c", "/m/old.c", "/m/demo.mod.c"}
    demo = by_file["/m/demo.c"]
    assert demo["directory"] == "/kernel"
    assert "-DKBUILD_MODNAME=\"demo\"" in demo["arguments"] and "objtool" not in " ".join(demo["arguments"])
    assert "-DX=#1" in by_file["/m/old.c"]["arguments"]


def test_kbuild_external_module_compiled_from_its_directory(tmp_path):
    # Linux 6.13+ compiles M= modules from the module directory with relative sources and absolute includes.
    mod = tmp_path / "mod"
    mod.mkdir()
    (mod / "demo.c").write_text("int x;\n")
    (mod / ".demo.o.cmd").write_text(
        "savedcmd_demo.o := gcc -Wp,-MMD,./.demo.o.d -nostdinc -I/usr/src/linux/include -D__KERNEL__ "
        "-c -o demo.o demo.c\n\nsource_demo.o := demo.c\n")
    entries = compdb.kbuild_entries(str(mod), str(tmp_path / "kernel"))
    assert [(e["file"], e["directory"]) for e in entries] == [("demo.c", str(mod))]


def test_find_compilers(tmp_path):
    names = ["gcc", "aarch64-linux-gnu-gcc", "x86_64-linux-gnu-gcc-13", "clang-18", "arm-none-eabi-gcc", "gcc-ar",
             "make", "cc"]
    for n in names:
        p = tmp_path / n
        p.write_text("#!/bin/sh\n")
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    found = compdb.find_compilers(str(tmp_path))
    assert set(found) == {"gcc", "aarch64-linux-gnu-gcc", "x86_64-linux-gnu-gcc-13", "clang-18", "arm-none-eabi-gcc",
                          "cc"}


@pytest.mark.skipif(os.name == "nt" or not shutil.which("cc"), reason="needs a POSIX shell and a C compiler")
def test_capture_records_compiler_invocations(tmp_path):
    (tmp_path / "a.c").write_text("int f(int x) { return x + 1; }\n")
    log = tmp_path / "capture.jsonl"
    rc = subprocess.run([sys.executable, "-m", "fixpoint.cli", "capture", "-o", str(log), "--variant", "v1", "--",
                         "sh", "-c", "cc -O1 -c a.c -o a.o"], cwd=tmp_path, check=False).returncode
    assert rc == 0 and (tmp_path / "a.o").exists()
    rows = compdb.read_log(str(log))
    assert len(rows) == 1 and rows[0]["variant"] == "v1" and rows[0]["arguments"][1:] == ["-O1", "-c", "a.c", "-o",
                                                                                          "a.o"]
    cmds = compdb.to_commands(rows)
    assert cmds[0].file == os.path.realpath(tmp_path / "a.c") and any(a.startswith("--target=") for a in cmds[0].args)
