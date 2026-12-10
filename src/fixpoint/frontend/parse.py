"""Parses compile commands with libclang and lowers every translation unit into one Program per build variant."""

from __future__ import annotations

import contextlib
import os
import time
from dataclasses import dataclass, field

from clang import cindex as ci

from ..ir import Program, Return, TUHealth
from . import clangx
from .lower import KEEP_GOING, Lowerer


@dataclass
class CompileCommand:
    file: str
    directory: str
    args: list  # libclang arguments: no compiler, no source file, no -c/-o
    variant: str = ""
    safe_args: list | None = None  # reduced flag set used when the full set cannot be parsed
    original: list = field(default_factory=list)  # the captured compiler command line
    output: str = ""


@contextlib.contextmanager
def chdir(path: str):
    prev = os.getcwd()
    try:
        if path and os.path.isdir(path):
            os.chdir(path)
        yield
    finally:
        os.chdir(prev)


def _fmt(d: ci.Diagnostic) -> str:
    loc = d.location
    where = f"{os.path.basename(loc.file.name)}:{loc.line}" if loc.file else "?"
    return f"{where}: {d.spelling}"


def parse_program(commands: list[CompileCommand], roots: list[str] | None = None, variant: str = "") -> Program:
    program = Program(variant=variant)
    program.new_init()
    idx = clangx.index()
    for cmd in commands:
        health = TUHealth(file=os.path.abspath(os.path.join(cmd.directory, cmd.file)), variant=variant)
        start = time.perf_counter()
        tu = None
        attempts = [cmd.args] + ([cmd.safe_args] if cmd.safe_args else [])
        with chdir(cmd.directory):
            for n, args in enumerate(attempts):
                try:
                    tu = idx.parse(health.file, args=args, options=KEEP_GOING)
                    health.fallback = n > 0
                    break
                except ci.TranslationUnitLoadError:
                    continue
            if tu is None:
                health.parsed = False
                health.errors = ["libclang could not create a translation unit"]
                health.error_count = 1
                program.health.append(health)
                continue
            errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
            health.error_count = len(errors)
            health.errors = [_fmt(d) for d in errors[:5]]
            before = set(program.functions)
            Lowerer(program, tu, health.file, roots).run()
        new = [program.functions[n] for n in program.functions if n not in before]
        health.functions = len(new)
        health.havocs = sum(f.havocs for f in new)
        health.seconds = time.perf_counter() - start
        program.health.append(health)
    last = program.init.blocks[-1]
    if last.term is None:
        last.term = Return(("", 0, 0), None)
    program.init.compute_preds()
    return program
