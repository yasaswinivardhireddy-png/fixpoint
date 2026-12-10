from pathlib import Path

import pytest

from fixpoint.engine import load_config, scan
from fixpoint.eval import expected as exp
from fixpoint.frontend.parse import CompileCommand

NETFW = Path(__file__).resolve().parent.parent / "examples" / "netfw"
COMMON = ["frame.c", "config.c", "tlv.c", "telemetry.c", "log.c", "session.c"]
VARIANTS = {
    "minimal": (COMMON + ["ota_stub.c"], "#define CONFIG_MAX_SESSIONS 4\n"),
    "full": (COMMON + ["ota.c"], "#define CONFIG_OTA 1\n#define CONFIG_LOG_REMOTE 1\n#define CONFIG_MAX_SESSIONS 4\n"),
}


def commands(tmp_path, system_cflags, variant):
    srcs, autoconf = VARIANTS[variant]
    header = tmp_path / f"autoconf-{variant}.h"
    header.write_text(autoconf)
    args = ["-x", "c", "-w", *system_cflags, "-I", str(NETFW / "include"), "-include", str(header)]
    return [CompileCommand(str(NETFW / "src" / s), str(NETFW), args, variant) for s in srcs]


@pytest.mark.parametrize("variant", ["minimal", "full"])
def test_netfw_matches_ground_truth(tmp_path, system_cflags, variant):
    result = scan(commands(tmp_path, system_cflags, variant), load_config(str(NETFW)))
    assert all(h.parsed and h.error_count == 0 for h in result.health), [h.errors for h in result.health]
    score = exp.score(exp.load(str(NETFW / "expected.json")), [f.to_dict() for f in result.findings],
                      [f.to_dict() for f in result.refuted], variant)
    assert score["missed"] == [] and score["false_positives"] == [], score
    assert not any(t["reported"] for t in score["traps"])
    assert score["bugs"] == (6 if variant == "minimal" else 10)


def test_variants_are_merged(tmp_path, system_cflags):
    cmds = commands(tmp_path, system_cflags, "minimal") + commands(tmp_path, system_cflags, "full")
    result = scan(cmds, load_config(str(NETFW)))
    by_rule = {f.rule: sorted(f.variants) for f in result.findings}
    assert by_rule["FPX001"] == ["full", "minimal"]
    assert by_rule["FPX008"] == ["full"] and by_rule["FPX006"] == ["full"]
