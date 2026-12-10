import io
import json
import subprocess
import sys

from conftest import BASE_ARGS
from test_workflow import project

from fixpoint.agent.mcp_server import TOOL_SPECS, Server


def serve(server, *messages):
    out = io.StringIO()
    lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
    server.serve(io.StringIO("\n".join(lines) + "\n"), out)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def call(server, name, **arguments):
    [resp] = serve(server, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name, "arguments": arguments}})
    result = resp["result"]
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


def test_protocol(tmp_path):
    repo, store, _findings, validator = project(tmp_path)
    server = Server(store, str(repo), validator=validator)
    responses = serve(server,
                      {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                      {"jsonrpc": "2.0", "method": "notifications/initialized"},
                      {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                      {"jsonrpc": "2.0", "id": 3, "method": "ping"},
                      "{not json",
                      {"jsonrpc": "2.0", "id": 4, "method": "resources/list"})
    assert [r.get("id") for r in responses] == [1, 2, 3, None, 4]
    init = responses[0]["result"]
    assert init["protocolVersion"] == "2025-03-26" and init["serverInfo"]["name"] == "fixpoint"
    assert [t["name"] for t in responses[1]["result"]["tools"]] == [t["name"] for t in TOOL_SPECS]
    assert responses[3]["error"]["code"] == -32700 and responses[4]["error"]["code"] == -32601


def test_tools(tmp_path):
    repo, store, findings, validator = project(tmp_path)
    server = Server(store, str(repo), validator=validator)
    err, rows = call(server, "list_findings")
    assert not err and [r["rule"] for r in rows] == ["FPX001"]
    fp = rows[0]["fingerprint"]
    assert call(server, "list_findings", rule="FPX010")[1] == []

    err, ev = call(server, "get_evidence", fingerprint=fp)
    assert not err and "Z3 witness" in ev["evidence"] and "<<<CODE-" in ev["evidence"]
    assert ev["possible_prompt_injection"] == []

    err, fix = call(server, "propose_fix", fingerprint=fp)
    assert not err and fix["strategy"] == "bounds-check" and "sizeof(out)" in fix["diff"]

    bad = fix["diff"].replace("+    if (p.len > sizeof(out))", "+    system(\"id\"); if (p.len > sizeof(out))")
    err, res = call(server, "validate_patch", fingerprint=fp, diff=bad)
    assert not err and res["accepted"] is False and any("dangerous call" in v for v in res["violations"])

    err, res = call(server, "validate_patch", fingerprint=fp, diff=fix["diff"])
    assert not err and res["accepted"] is True and res["stages"]["rescan"] == "pass"

    err, text = call(server, "get_evidence", fingerprint="nope")
    assert err and "unknown fingerprint" in text
    err, text = call(server, "scan")
    assert err and "not configured" in text
    assert call(server, "drop_tables")[0]


def test_stdio_entry_point(tmp_path):
    repo, _store, _findings, _validator = project(tmp_path)
    cmd = [sys.executable, "-m", "fixpoint.cli", "mcp", "--root", str(repo), "--db", str(tmp_path / "mcp.db"),
           "--cflags", " ".join(BASE_ARGS), str(repo / "t.c")]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=repo) as proc:
        def rpc(i, method, params=None):
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        assert rpc(1, "initialize")["result"]["serverInfo"]["name"] == "fixpoint"
        listed = json.loads(rpc(2, "tools/call", {"name": "list_findings", "arguments": {}})["result"]["content"][0]
                            ["text"])
        assert [r["rule"] for r in listed] == ["FPX001"]
        health = json.loads(rpc(3, "tools/call", {"name": "scan_health"})["result"]["content"][0]["text"])
        assert health["parsed_clean"] == 1
        rescan = json.loads(rpc(4, "tools/call", {"name": "scan"})["result"]["content"][0]["text"])
        assert rescan == {"open": 1, "refuted": 0}
        proc.stdin.close()
        assert proc.wait(timeout=60) == 0
