import json

from conftest import scan_code

from fixpoint import report
from fixpoint.engine import health_summary
from fixpoint.findings import RULES
from fixpoint.store import Store

CODE = """
struct pkt { unsigned short len; char data[256]; };
int handle(int fd) {
    struct pkt p; char out[64];
    if (recv(fd, &p, sizeof(p), 0) <= 0) return -1;
    if (p.len > 128) return -1;
    memcpy(out, p.data, p.len);
    return out[0];
}
void corr(int flag) {
    char *p = NULL;
    if (flag) { p = malloc(16); if (!p) return; }
    if (flag) p[0] = 1;
    free(p);
}
"""


def test_sarif(tmp_path):
    r = scan_code(tmp_path, CODE)
    health = health_summary(r.health)
    doc = report.sarif(r.findings, str(tmp_path), r.refuted, health)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    ids = [x["id"] for x in rules]
    assert ids == sorted(ids) and "FPX001" in ids
    for x in rules:
        assert f"external/cwe/cwe-{RULES[x['id']].cwe}" in x["properties"]["tags"]
        assert float(x["properties"]["security-severity"]) > 0
    open_results = [x for x in run["results"] if "suppressions" not in x]
    suppressed = [x for x in run["results"] if "suppressions" in x]
    assert len(open_results) == len(r.findings) and len(suppressed) == len(r.refuted) >= 1
    res = next(x for x in open_results if x["ruleId"] == "FPX001")
    assert ids[res["ruleIndex"]] == "FPX001"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "t.c" and loc["region"]["startLine"] > 0
    assert res["partialFingerprints"]["fixpoint/v1"] == next(f for f in r.findings if f.rule == "FPX001").fingerprint
    assert res["properties"]["feasibility"] == "sat" and res["properties"]["witness"]
    flow = res["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(flow) >= 2 and all(step["location"]["message"]["text"] for step in flow)
    json.dumps(doc)


def test_json_and_markdown(tmp_path):
    r = scan_code(tmp_path, CODE)
    health = health_summary(r.health)
    data = report.to_json(r.findings, r.refuted, health, r.stats)
    assert {f["rule"] for f in data["findings"]} == {f.rule for f in r.findings}
    assert data["health"]["clean_ratio"] == 1.0
    md = report.markdown(r.findings, r.refuted, health, str(tmp_path))
    assert md.startswith("# Fixpoint report") and "tainted-length-copy" in md and "`t.c`" in md


def test_store_tracks_findings_across_runs(tmp_path):
    r = scan_code(tmp_path, CODE)
    store = Store(str(tmp_path / "fp.db"))
    store.save_scan(r, str(tmp_path), {})
    open_ = store.findings("open")
    assert {f["rule"] for f in open_} == {f.rule for f in r.findings}
    assert len(store.findings("refuted")) == len(r.refuted)
    fp = open_[0]["fingerprint"]
    assert store.finding(fp)["store_status"] == "open"

    fixed = scan_code(tmp_path, CODE.replace("if (p.len > 128)", "if (p.len > sizeof(out))"))
    store.save_scan(fixed, str(tmp_path), {})
    gone = {f.fingerprint for f in r.findings} - {f.fingerprint for f in fixed.findings}
    assert gone and all(store.finding(g)["store_status"] == "fixed" for g in gone)

    store.save_scan(r, str(tmp_path), {})
    assert all(store.finding(g)["store_status"] == "open" for g in gone)  # regressions reopen

    assert store.state(fp) == ("new", {})
    store.set_state(fp, "triaged", {"triage": {"verdict": "true_positive"}})
    assert store.state(fp) == ("triaged", {"triage": {"verdict": "true_positive"}})
    store.add_patch(fp, "template", "diff", "validated")
    assert [p["status"] for p in store.patches(fp)] == ["validated"]
    store.close()
