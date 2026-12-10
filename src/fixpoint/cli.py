"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys

from . import __version__


def _commands(args) -> list:
    from .capture import compdb
    from .frontend.parse import CompileCommand

    roots = [os.path.abspath(r) for r in (args.only or [])] or None
    entries: list = []
    if args.compdb:
        entries += compdb.read_compdb(args.compdb, args.variant or "")
    if args.capture_log:
        entries += compdb.read_log(args.capture_log)
    if args.kbuild:
        kdir = args.kernel_dir or f"/lib/modules/{os.uname().release}/build"
        entries += compdb.kbuild_entries(args.kbuild, os.path.realpath(kdir))
    commands = compdb.to_commands(entries, roots, query=not args.no_query) if entries else []
    flags = shlex.split(args.cflags or "", posix=os.name != "nt")
    for path in args.files:
        full = os.path.abspath(path)
        base = ["-x", "c", "-w", "-ferror-limit=0", "-D__fixpoint__=1"]
        commands.append(CompileCommand(full, os.getcwd(), base + flags, args.variant or "",
                                       base + [f for f in flags if f.startswith(("-I", "-D", "-isystem", "-U",
                                                                                 "--target", "-nostdinc"))]))
    return commands


def cmd_scan(args) -> int:
    from . import report
    from .engine import health_summary, load_config, scan
    from .store import Store

    config = load_config(args.root)
    if args.no_refute:
        config.refute = False
    commands = _commands(args)
    if not commands:
        print("fixpoint: nothing to analyze (give C files, --compdb, --capture-log or --kbuild)", file=sys.stderr)
        return 2
    result = scan(commands, config)
    health = health_summary(result.health)
    findings, refuted = result.findings, result.refuted
    if args.baseline and os.path.exists(args.baseline):
        with open(args.baseline, encoding="utf-8") as fh:
            known = {f["fingerprint"] for f in json.load(fh).get("findings", [])}
        new = [f for f in findings if f.fingerprint not in known]
        print(f"baseline: {len(findings) - len(new)} known, {len(new)} new")
        findings = new
    if args.sarif:
        _write(args.sarif, json.dumps(report.sarif(findings, config.root, refuted, health), indent=1))
    if args.json:
        _write(args.json, json.dumps(report.to_json(findings, refuted, health, result.stats), indent=1))
    if args.md:
        _write(args.md, report.markdown(findings, refuted, health, config.root))
    if args.db:
        Store(args.db).save_scan(result, config.root, health)
    if not args.quiet:
        for f in findings:
            rel = os.path.relpath(f.file, config.root) if f.file else "?"
            print(f"{rel}:{f.line}:{f.col}: {f.rule} CWE-{f.effective_cwe} [{f.feasibility or '-'}] {f.message}")
        s = result.stats
        print(f"fixpoint: {len(findings)} findings, {len(refuted)} refuted; {health['parsed_clean']}/"
              f"{health['translation_units']} TUs clean; {s.get('functions', 0)} functions in "
              f"{s.get('total_s', 0):.2f}s")
    if args.fail_on == "never":
        return 0
    levels = {"error": {"error"}, "warning": {"error", "warning"}}[args.fail_on]
    from .findings import RULES

    return 1 if any(RULES[f.rule].severity in levels for f in findings) else 0


def cmd_capture(args) -> int:
    from .capture import compdb

    if not args.build:
        print("usage: fixpoint capture -o capture.jsonl -- <build command>", file=sys.stderr)
        return 2
    build = args.build[1:] if args.build[0] == "--" else args.build
    rc = compdb.capture(build, args.output, args.variant or "")
    if args.compdb:
        compdb.write_compdb(compdb.read_log(args.output), args.compdb)
    return rc


def cmd_health(args) -> int:
    from .engine import health_summary, load_config
    from .frontend.parse import parse_program

    config = load_config(args.root)
    commands = _commands(args)
    by_variant: dict = {}
    for c in commands:
        by_variant.setdefault(c.variant, []).append(c)
    health = []
    for variant, cmds in by_variant.items():
        health += parse_program(cmds, config.roots, variant).health
    summary = health_summary(health)
    print(json.dumps(summary, indent=1))
    return 0 if summary["failed"] == 0 else 1


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _inputs(p: argparse.ArgumentParser) -> None:
    p.add_argument("files", nargs="*", help="C files (analyzed with --cflags)")
    p.add_argument("-p", "--compdb", help="compile_commands.json")
    p.add_argument("--capture-log", help="log written by 'fixpoint capture'")
    p.add_argument("--kbuild", help="Kbuild output directory containing .*.o.cmd files")
    p.add_argument("--kernel-dir", help="kernel build directory the .cmd files are relative to")
    p.add_argument("--cflags", help="flags for files given on the command line")
    p.add_argument("--only", action="append", help="analyze only sources under this directory (repeatable)")
    p.add_argument("--variant", help="variant name for a compile database without one")
    p.add_argument("--root", default=".", help="project root (config, relative paths, fingerprints)")
    p.add_argument("--no-query", action="store_true", help="do not query compilers for include paths")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fixpoint", description="Agentic static analysis for C")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="analyze C sources")
    _inputs(p)
    p.add_argument("--sarif")
    p.add_argument("--json")
    p.add_argument("--md")
    p.add_argument("--db", help="SQLite database for agents and the MCP server")
    p.add_argument("--baseline", help="JSON report of an earlier scan; only new findings are reported")
    p.add_argument("--no-refute", action="store_true", help="skip Z3 path-feasibility checks")
    p.add_argument("--fail-on", choices=["error", "warning", "never"], default="never")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("capture", help="run a build and record compiler invocations")
    p.add_argument("-o", "--output", default="fixpoint-capture.jsonl")
    p.add_argument("--variant", help="name of this build variant (e.g. a defconfig)")
    p.add_argument("--compdb", help="also write a compile_commands.json")
    p.add_argument("build", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("health", help="parse only and report scan health")
    _inputs(p)
    p.set_defaults(func=cmd_health)

    from .agent.cli import register as register_agent

    register_agent(sub)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
