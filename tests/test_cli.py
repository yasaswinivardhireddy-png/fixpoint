import json

from conftest import BASE_ARGS, PRELUDE

from fixpoint.cli import main

CODE = PRELUDE + """
struct pkt { unsigned short len; char data[256]; };
int handle(int fd) {
    struct pkt p; char out[64];
    if (recv(fd, &p, sizeof(p), 0) <= 0) return -1;
    if (p.len > 128) return -1;
    memcpy(out, p.data, p.len);
    return out[0];
}
"""


def test_scan_outputs_baseline_and_exit_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.c").write_text(CODE)
    flags = " ".join(BASE_ARGS)
    rc = main(["scan", "--cflags", flags, "--sarif", "out/r.sarif", "--json", "out/r.json", "--md", "out/r.md",
               "--db", "fp.db", "--fail-on", "error", "t.c"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "t.c:" in out and "FPX001 CWE-121 [sat]" in out and "1 findings" in out
    assert json.loads((tmp_path / "out" / "r.sarif").read_text())["runs"][0]["results"][0]["ruleId"] == "FPX001"
    assert (tmp_path / "out" / "r.md").read_text().startswith("# Fixpoint report")
    assert main(["scan", "--cflags", flags, "--baseline", "out/r.json", "--fail-on", "error", "t.c"]) == 0
    assert "baseline: 1 known, 0 new" in capsys.readouterr().out
    assert main(["scan", "--cflags", flags, "--no-refute", "-q", "t.c"]) == 0
    assert main(["scan"]) == 2


def test_health_and_expected_scoring(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.c").write_text(CODE)
    flags = " ".join(BASE_ARGS)
    assert main(["health", "--cflags", flags, "t.c"]) == 0
    assert json.loads(capsys.readouterr().out)["parsed_clean"] == 1
    main(["scan", "--cflags", flags, "--json", "r.json", "-q", "t.c"])
    expected = {"bugs": [{"id": "X1", "file": "t.c", "function": "handle", "rules": ["FPX001"]}], "traps": []}
    (tmp_path / "expected.json").write_text(json.dumps(expected))
    capsys.readouterr()
    assert main(["eval", "expected", "--expected", "expected.json", "--result", "r.json", "--strict"]) == 0
    score = json.loads(capsys.readouterr().out)
    assert score["recall"] == 1.0 and score["precision"] == 1.0
    expected["bugs"][0]["rules"] = ["FPX005"]
    (tmp_path / "expected.json").write_text(json.dumps(expected))
    assert main(["eval", "expected", "--expected", "expected.json", "--result", "r.json", "--strict"]) == 1
