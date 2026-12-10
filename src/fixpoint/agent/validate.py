"""Validation of a proposed patch in a sandbox copy of the repository.

A patch is accepted only if it applies cleanly, the project builds, its functional tests pass, the finding's proof
of concept (when there is one) no longer fails under the sanitizers, and a rescan shows the finding gone with no new
findings anywhere.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field

from ..engine import ScanConfig, scan
from ..frontend.parse import CompileCommand
from .patching import PatchError, apply_patch, write_files

IGNORE = shutil.ignore_patterns(".git", "build", "*.o", "*.ko", "*.mod*", ".*.cmd", "__pycache__", ".venv",
                                "fixpoint*.db", "*.jsonl")


@dataclass
class Validation:
    ok: bool
    stages: dict = field(default_factory=dict)  # stage -> "pass" | "fail" | "skipped"
    log: str = ""
    new_findings: list = field(default_factory=list)
    seconds: float = 0.0


class Validator:
    def __init__(self, root: str, commands: list[CompileCommand], config: ScanConfig, baseline: set,
                 build: str | None = None, test: str | None = None, poc: str | None = None, timeout: int = 600):
        self.root = os.path.abspath(root)
        self.commands = commands
        self.config = config
        self.baseline = baseline  # fingerprints of the findings before any fix
        self.build, self.test, self.poc = build, test, poc
        self.timeout = timeout

    def _run(self, cmd: str, cwd: str) -> tuple[bool, str]:
        try:
            p = subprocess.run(cmd, cwd=cwd, shell=True, capture_output=True, text=True,  # noqa: S602
                               timeout=self.timeout, check=False)
            return p.returncode == 0, (p.stdout + p.stderr)[-3000:]
        except subprocess.TimeoutExpired:
            return False, f"timed out after {self.timeout}s"

    def rebase(self, sandbox: str) -> list[CompileCommand]:
        def fix(s: str) -> str:
            return s.replace(self.root, sandbox) if isinstance(s, str) else s

        return [CompileCommand(fix(c.file), fix(c.directory), [fix(a) for a in c.args], c.variant,
                               [fix(a) for a in c.safe_args] if c.safe_args else None) for c in self.commands]

    def run(self, finding: dict, diff: str, poc_id: str | None = None) -> Validation:
        start = time.perf_counter()
        v = Validation(ok=False)
        with tempfile.TemporaryDirectory(prefix="fixpoint-validate-") as tmp:
            sandbox = os.path.join(tmp, "repo")
            shutil.copytree(self.root, sandbox, ignore=IGNORE)
            try:
                write_files(sandbox, apply_patch(sandbox, diff))
                v.stages["apply"] = "pass"
            except PatchError as exc:
                v.stages["apply"] = "fail"
                v.log = str(exc)
                return v
            for stage, cmd in (("build", self.build), ("test", self.test),
                               ("poc", self.poc.format(poc=poc_id) if self.poc and poc_id else None)):
                if not cmd:
                    v.stages[stage] = "skipped"
                    continue
                ok, out = self._run(cmd, sandbox)
                v.stages[stage] = "pass" if ok else "fail"
                if not ok:
                    v.log = f"{stage} failed:\n{out}"
                    v.seconds = time.perf_counter() - start
                    return v
            cfg = ScanConfig(root=sandbox, roots=[r.replace(self.root, sandbox) for r in self.config.roots],
                             entries=self.config.entries, refute=self.config.refute, exclude=self.config.exclude)
            result = scan(self.rebase(sandbox), cfg)
            after = {f.fingerprint for f in result.findings}
            still = finding["fingerprint"] in after or any(
                f.rule == finding["rule"] and f.function == finding["function"] for f in result.findings)
            v.new_findings = [f.to_dict() for f in result.findings if f.fingerprint not in self.baseline and not (
                f.rule == finding["rule"] and f.function == finding["function"])]
            v.stages["rescan"] = "fail" if still or v.new_findings else "pass"
            if still:
                v.log = "the finding is still reported after the patch"
            elif v.new_findings:
                v.log = "the patch introduces new findings: " + "; ".join(
                    f"{x['rule']} at line {x['line']}" for x in v.new_findings[:3])
            v.ok = v.stages["rescan"] == "pass"
        v.seconds = time.perf_counter() - start
        return v
