"""Model Context Protocol server (stdio, JSON-RPC 2.0) exposing Fixpoint to MCP clients.

Tools: list_findings, get_evidence, propose_fix, validate_patch, scan, scan_health. Read-only except validate_patch,
which only writes inside a temporary sandbox copy of the repository.
"""

from __future__ import annotations

import json
import sys

from .. import __version__
from . import fixers, guardrails
from .context import Repo, evidence

PROTOCOL = "2025-06-18"

TOOL_SPECS = [
    {"name": "list_findings", "description": "List open findings (rule, CWE, file, line, function, fingerprint).",
     "inputSchema": {"type": "object", "properties": {
         "status": {"type": "string", "enum": ["open", "refuted", "fixed"]},
         "rule": {"type": "string", "description": "e.g. FPX001"}}}},
    {"name": "get_evidence", "description": "Evidence for one finding: trace, Z3 witness and the code around it.",
     "inputSchema": {"type": "object", "properties": {"fingerprint": {"type": "string"}},
                     "required": ["fingerprint"]}},
    {"name": "propose_fix", "description": "A deterministic fix template for the finding, as a unified diff.",
     "inputSchema": {"type": "object", "properties": {"fingerprint": {"type": "string"}},
                     "required": ["fingerprint"]}},
    {"name": "validate_patch", "description": "Check a unified diff against the guardrails, then build, test, run "
                                              "the proof of concept and rescan in a sandbox copy.",
     "inputSchema": {"type": "object", "properties": {"fingerprint": {"type": "string"}, "diff": {"type": "string"}},
                     "required": ["fingerprint", "diff"]}},
    {"name": "scan", "description": "Re-run the analysis and update the findings database.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "scan_health", "description": "Parse health of the last scan (translation units, errors).",
     "inputSchema": {"type": "object", "properties": {}}},
]


class Server:
    def __init__(self, store, root: str, rescan=None, validator=None, poc_lookup=None):
        self.store = store
        self.root = root
        self.repo = Repo(root)
        self.rescan = rescan  # callable -> (summary dict, health dict)
        self.validator = validator
        self.poc_lookup = poc_lookup or (lambda f: None)
        self.health: dict = {}

    def call(self, name: str, args: dict) -> object:
        if name == "list_findings":
            rows = self.store.findings(args.get("status", "open"))
            if args.get("rule"):
                rows = [r for r in rows if r["rule"] == args["rule"]]
            return [{k: r.get(k) for k in ("fingerprint", "rule", "rule_name", "cwe", "file", "line", "function",
                                            "message", "feasibility")} for r in rows]
        if name in ("get_evidence", "propose_fix", "validate_patch"):
            f = self.store.finding(str(args.get("fingerprint", "")))
            if f is None:
                raise ValueError("unknown fingerprint")
            if name == "get_evidence":
                text, _lines, injected = evidence(f, self.repo)
                return {"evidence": text, "possible_prompt_injection": injected}
            if name == "propose_fix":
                p = fixers.propose(f, self.root)
                return {"diff": p.diff, "strategy": p.strategy} if p else {"diff": None,
                                                                           "note": "no template for this finding"}
            diff = str(args.get("diff", ""))
            violations = guardrails.check_patch(diff, f, self.root)
            if violations:
                return {"accepted": False, "violations": violations}
            if self.validator is None:
                return {"accepted": False, "note": "no validator configured"}
            v = self.validator.run(f, diff, self.poc_lookup(f))
            return {"accepted": v.ok, "stages": v.stages, "log": v.log[-2000:]}
        if name == "scan":
            if self.rescan is None:
                raise ValueError("scan is not configured")
            summary, self.health = self.rescan()
            return summary
        if name == "scan_health":
            return self.health or {"note": "no scan in this session"}
        raise ValueError(f"unknown tool {name}")

    def handle(self, msg: dict) -> dict | None:
        mid, method = msg.get("id"), msg.get("method", "")
        if mid is None:
            return None  # notification
        try:
            if method == "initialize":
                version = (msg.get("params") or {}).get("protocolVersion") or PROTOCOL
                result = {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "fixpoint", "version": __version__}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_SPECS}
            elif method == "tools/call":
                params = msg.get("params") or {}
                try:
                    value = self.call(params.get("name", ""), params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": json.dumps(value, indent=1, default=str)}],
                              "isError": False}
                except Exception as exc:  # noqa: BLE001 - tool errors are reported to the client
                    result = {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method {method}"}}
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(exc)}}

    def serve(self, stdin=None, stdout=None) -> None:
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            else:
                out = self.handle(msg)
            if out is not None:
                stdout.write(json.dumps(out) + "\n")
                stdout.flush()
