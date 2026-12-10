"""SQLite store: scans, findings across runs, and the agents' per-finding workflow state."""

from __future__ import annotations

import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, started REAL, root TEXT, kind TEXT, stats TEXT, health TEXT);
CREATE TABLE IF NOT EXISTS findings (
  fingerprint TEXT PRIMARY KEY, rule TEXT, cwe INTEGER, file TEXT, line INTEGER, function TEXT, message TEXT,
  status TEXT, data TEXT, first_run INTEGER, last_run INTEGER);
CREATE TABLE IF NOT EXISTS workflow (fingerprint TEXT PRIMARY KEY, state TEXT, updated REAL, data TEXT);
CREATE TABLE IF NOT EXISTS verdicts (id INTEGER PRIMARY KEY, fingerprint TEXT, stage TEXT, verdict TEXT,
  confidence REAL, data TEXT, model TEXT, created REAL);
CREATE TABLE IF NOT EXISTS patches (id INTEGER PRIMARY KEY, fingerprint TEXT, origin TEXT, diff TEXT, status TEXT,
  feedback TEXT, created REAL);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def save_scan(self, result, root: str, health: dict, kind: str = "scan") -> int:
        cur = self.db.execute("INSERT INTO runs(started, root, kind, stats, health) VALUES (?,?,?,?,?)",
                              (time.time(), root, kind, json.dumps(result.stats, default=str), json.dumps(health)))
        run = cur.lastrowid
        seen = set()
        for f in result.findings + result.refuted:
            seen.add(f.fingerprint)
            status = "refuted" if f.status == "refuted" else "open"
            self.db.execute(
                "INSERT INTO findings(fingerprint, rule, cwe, file, line, function, message, status, data, first_run,"
                " last_run) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(fingerprint) DO UPDATE SET line=excluded.line,"
                " message=excluded.message, status=CASE WHEN findings.status='fixed' THEN excluded.status ELSE"
                " CASE WHEN excluded.status='refuted' THEN 'refuted' ELSE findings.status END END,"
                " data=excluded.data, last_run=excluded.last_run",
                (f.fingerprint, f.rule, f.effective_cwe, f.file, f.line, f.function, f.message, status,
                 json.dumps(f.to_dict(), default=str), run, run))
        for row in self.db.execute("SELECT fingerprint FROM findings WHERE status='open'").fetchall():
            if row["fingerprint"] not in seen:
                self.db.execute("UPDATE findings SET status='fixed' WHERE fingerprint=?", (row["fingerprint"],))
        self.db.commit()
        return run

    def findings(self, status: str | None = "open") -> list[dict]:
        q = "SELECT data, status FROM findings" + (" WHERE status=?" if status else "") + " ORDER BY file, line"
        rows = self.db.execute(q, (status,) if status else ()).fetchall()
        out = []
        for r in rows:
            d = json.loads(r["data"])
            d["store_status"] = r["status"]
            out.append(d)
        return out

    def finding(self, fingerprint: str) -> dict | None:
        r = self.db.execute("SELECT data, status FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone()
        if r is None:
            return None
        d = json.loads(r["data"])
        d["store_status"] = r["status"]
        return d

    def set_status(self, fingerprint: str, status: str) -> None:
        self.db.execute("UPDATE findings SET status=? WHERE fingerprint=?", (status, fingerprint))
        self.db.commit()

    def state(self, fingerprint: str) -> tuple[str, dict]:
        r = self.db.execute("SELECT state, data FROM workflow WHERE fingerprint=?", (fingerprint,)).fetchone()
        return (r["state"], json.loads(r["data"])) if r else ("new", {})

    def set_state(self, fingerprint: str, state: str, data: dict) -> None:
        self.db.execute("INSERT INTO workflow(fingerprint, state, updated, data) VALUES (?,?,?,?) ON CONFLICT"
                        "(fingerprint) DO UPDATE SET state=excluded.state, updated=excluded.updated,"
                        " data=excluded.data", (fingerprint, state, time.time(), json.dumps(data, default=str)))
        self.db.commit()

    def add_verdict(self, fingerprint: str, stage: str, verdict: str, confidence: float, data: dict,
                    model: str) -> None:
        self.db.execute("INSERT INTO verdicts(fingerprint, stage, verdict, confidence, data, model, created)"
                        " VALUES (?,?,?,?,?,?,?)", (fingerprint, stage, verdict, confidence,
                                                     json.dumps(data, default=str), model, time.time()))
        self.db.commit()

    def add_patch(self, fingerprint: str, origin: str, diff: str, status: str, feedback: str = "") -> int:
        cur = self.db.execute("INSERT INTO patches(fingerprint, origin, diff, status, feedback, created)"
                              " VALUES (?,?,?,?,?,?)", (fingerprint, origin, diff, status, feedback, time.time()))
        self.db.commit()
        return cur.lastrowid

    def patches(self, fingerprint: str | None = None) -> list[dict]:
        q = "SELECT * FROM patches" + (" WHERE fingerprint=?" if fingerprint else "") + " ORDER BY id"
        return [dict(r) for r in self.db.execute(q, (fingerprint,) if fingerprint else ()).fetchall()]
