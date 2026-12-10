"""OpenTelemetry-style spans (JSON lines) and Prometheus text-format metrics for agent runs."""

from __future__ import annotations

import contextlib
import json
import os
import time
import uuid
from collections import defaultdict


class Telemetry:
    def __init__(self, run_id: str | None = None):
        self.run_id = run_id or uuid.uuid4().hex
        self.spans: list[dict] = []
        self.counters: dict = defaultdict(float)
        self.histograms: dict = defaultdict(list)
        self._stack: list[str] = []

    @contextlib.contextmanager
    def span(self, name: str, **attributes):
        span_id = uuid.uuid4().hex[:16]
        record = {"trace_id": self.run_id, "span_id": span_id,
                  "parent_span_id": self._stack[-1] if self._stack else None, "name": name,
                  "start_time_unix_nano": time.time_ns(), "attributes": dict(attributes), "status": "OK"}
        self._stack.append(span_id)
        start = time.perf_counter()
        try:
            yield record["attributes"]
        except Exception as exc:
            record["status"] = "ERROR"
            record["attributes"]["exception"] = repr(exc)
            raise
        finally:
            self._stack.pop()
            record["end_time_unix_nano"] = time.time_ns()
            self.spans.append(record)
            self.histograms[name].append(time.perf_counter() - start)

    def inc(self, name: str, value: float = 1, **labels) -> None:
        key = name + ("{" + ",".join(f'{k}="{v}"' for k, v in sorted(labels.items())) + "}" if labels else "")
        self.counters[key] += value

    def observe(self, name: str, value: float) -> None:
        self.histograms[name].append(value)

    def summary(self) -> dict:
        def pct(values, p):
            if not values:
                return 0.0
            s = sorted(values)
            return round(s[min(len(s) - 1, int(round(p * (len(s) - 1))))], 3)

        return {"run_id": self.run_id,
                "counters": {k: round(v, 3) for k, v in sorted(self.counters.items())},
                "latency_seconds": {k: {"count": len(v), "p50": pct(v, 0.5), "p95": pct(v, 0.95)}
                                    for k, v in sorted(self.histograms.items())}}

    def prometheus(self) -> str:
        lines = []
        for key, value in sorted(self.counters.items()):
            lines.append(f"fixpoint_{key} {value:g}")
        for name, values in sorted(self.histograms.items()):
            metric = "fixpoint_" + name.replace(".", "_").replace("-", "_") + "_seconds"
            lines.append(f"{metric}_count {len(values)}")
            lines.append(f"{metric}_sum {sum(values):.6f}")
        return "\n".join(lines) + "\n"

    def export(self, directory: str) -> None:
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "trace.jsonl"), "w", encoding="utf-8") as fh:
            for s in self.spans:
                fh.write(json.dumps(s, default=str) + "\n")
        with open(os.path.join(directory, "metrics.prom"), "w", encoding="utf-8") as fh:
            fh.write(self.prometheus())
        with open(os.path.join(directory, "telemetry.json"), "w", encoding="utf-8") as fh:
            json.dump(self.summary(), fh, indent=1)
