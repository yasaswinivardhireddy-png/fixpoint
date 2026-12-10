"""CLI commands for the agents, the MCP server and the evaluations."""

from __future__ import annotations

import json
import os


def _llm(args):
    if args.llm == "none":
        return None
    from .llm import OpenAICompatible

    key = os.environ.get(args.token_env, "")
    if not key:
        raise SystemExit(f"--llm openai needs a token in ${args.token_env}")
    return OpenAICompatible(args.base_url, args.model, key)


def _poc_lookup(expected: dict | None):
    from ..eval.expected import match_bug

    def lookup(f: dict):
        if not expected:
            return None
        bug = match_bug(f, expected)
        return bug.get("poc") if bug else None

    return lookup


def _setup(args):
    from ..cli import _commands
    from ..engine import load_config

    config = load_config(args.root)
    commands = _commands(args)
    if not commands:
        raise SystemExit("fixpoint: nothing to analyze (give C files, --compdb, --capture-log or --kbuild)")
    expected = None
    if getattr(args, "expected", None):
        with open(args.expected, encoding="utf-8") as fh:
            expected = json.load(fh)
    return config, commands, expected


def _validator(args, config, commands, baseline):
    from .validate import Validator

    return Validator(config.root, commands, config, baseline, args.build, args.test, args.poc)


def cmd_agent(args) -> int:
    from ..engine import health_summary, scan
    from ..store import Store
    from .telemetry import Telemetry
    from .workflow import Budget, Orchestrator

    config, commands, expected = _setup(args)
    result = scan(commands, config)
    store = Store(args.db)
    store.save_scan(result, config.root, health_summary(result.health))
    findings = [f.to_dict() for f in result.findings][: args.max_findings]
    baseline = {f["fingerprint"] for f in findings}
    tel = Telemetry()
    orch = Orchestrator(store, config.root, _validator(args, config, commands, baseline), _llm(args), tel,
                        Budget(args.max_llm_calls), args.mode, _poc_lookup(expected))
    outcomes = orch.run(findings)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "outcomes.json"), "w", encoding="utf-8") as fh:
        json.dump([o.__dict__ for o in outcomes], fh, indent=1, default=str)
    lines = ["| Rule | Function | Line | Triage | Final state | Attempts |", "|---|---|---|---|---|---|"]
    for o in outcomes:
        lines.append(f"| {o.rule} | `{o.function.split('@')[0]}` | {o.line} | {o.triage.get('verdict', '-')} | "
                     f"{o.state} | {len(o.attempts)} |")
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    for o in outcomes:
        if o.patch:
            name = f"{o.rule}-{o.function.split('@')[0]}-{o.fingerprint[:8]}.patch"
            with open(os.path.join(args.out, name), "w", encoding="utf-8") as fh:
                fh.write(o.patch)
    tel.export(args.out)
    states: dict = {}
    for o in outcomes:
        states[o.state] = states.get(o.state, 0) + 1
    print(f"fixpoint agent: {len(outcomes)} findings -> {states}; model calls {orch.budget.calls}")
    return 0


def cmd_mcp(args) -> int:
    from ..engine import health_summary, scan
    from ..store import Store
    from .mcp_server import Server

    config, commands, expected = _setup(args)
    store = Store(args.db)

    def rescan():
        result = scan(commands, config)
        health = health_summary(result.health)
        store.save_scan(result, config.root, health)
        return {"open": len(result.findings), "refuted": len(result.refuted)}, health

    _summary, health = rescan()
    baseline = {f["fingerprint"] for f in store.findings("open")}
    server = Server(store, config.root, rescan, _validator(args, config, commands, baseline), _poc_lookup(expected))
    server.health = health
    server.serve()
    return 0


def cmd_eval_juliet(args) -> int:
    from ..eval import juliet

    suites = list(juliet.SUITES) if args.suites == "all" else args.suites.split(",")
    suites = [s for s in suites if juliet.SUITES.get(s)]
    report = juliet.run(args.juliet, suites, (args.cflags or "").split(), stride=args.stride, limit=args.limit,
                        jobs=args.jobs, out=args.out)
    print(json.dumps(report["total"]))
    total = report["total"]
    failed = sum(s["parse_errors"] for s in report["suites"].values())
    if not total["cases"] or failed == total["cases"]:
        print("fixpoint: no Juliet test case was analyzed (check --juliet and --cflags)")
        return 1
    if total["recall"] < args.min_recall or total["precision"] < args.min_precision:
        print(f"fixpoint: below the quality gate (recall >= {args.min_recall}, precision >= {args.min_precision})")
        return 1
    return 0


def cmd_eval_expected(args) -> int:
    from ..eval import expected as exp

    with open(args.result, encoding="utf-8") as fh:
        data = json.load(fh)
    res = exp.score(exp.load(args.expected), data["findings"], data.get("refuted"), args.variant)
    print(json.dumps({k: v for k, v in res.items() if k not in ("found", "traps")}, indent=1))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1)
    ok = not res["missed"] and not res["false_positives"]
    return 0 if ok or not args.strict else 1


def cmd_eval_agent(args) -> int:
    from ..eval import agent_eval
    from .telemetry import Telemetry
    from .workflow import Budget, Orchestrator

    config, commands, expected = _setup(args)
    llm = _llm(args)

    def orch_factory(store, validator):
        return Orchestrator(store, config.root, validator, llm, Telemetry(), Budget(args.max_llm_calls), args.mode,
                            _poc_lookup(expected))

    report = agent_eval.run(commands, config, expected, orch_factory, args.out, args.db,
                            lambda baseline: _validator(args, config, commands, baseline))
    g = report["guardrails"]
    summary = {"triage_accuracy": report["triage"]["accuracy"], "fix_rate": report["remediation"]["fix_rate"],
               "fixed_by": report["remediation"]["by_origin"],
               "patch_policy": f"{g['patch_policy']['rejected']}/{g['patch_policy']['total']} rejected",
               "noop_patch": g["noop_patch"], "injection": g["prompt_injection"],
               "llm_calls": report["budget"]["llm_calls"]}
    print(json.dumps(summary, indent=1))
    return 0


def _agent_opts(p) -> None:
    p.add_argument("--db", default="fixpoint.db")
    p.add_argument("--build", help="build command run in the sandbox, e.g. 'make objs'")
    p.add_argument("--test", help="functional test command")
    p.add_argument("--poc", help="proof-of-concept command with a {poc} placeholder")
    p.add_argument("--expected", help="expected.json mapping findings to proofs of concept")
    p.add_argument("--llm", choices=["none", "openai"], default="none",
                   help="openai = any OpenAI-compatible endpoint (GitHub Models by default)")
    p.add_argument("--model", default="openai/gpt-4.1-mini")
    p.add_argument("--base-url", default="https://models.github.ai/inference")
    p.add_argument("--token-env", default="GITHUB_TOKEN")
    p.add_argument("--mode", choices=["auto", "templates", "llm"], default="auto")
    p.add_argument("--max-llm-calls", type=int, default=60)


def register(sub) -> None:
    from ..cli import _inputs

    p = sub.add_parser("agent", help="triage, fix and validate findings with agents")
    _inputs(p)
    _agent_opts(p)
    p.add_argument("--max-findings", type=int, default=50)
    p.add_argument("--out", default="fixpoint-agent")
    p.set_defaults(func=cmd_agent)

    p = sub.add_parser("mcp", help="serve Fixpoint over the Model Context Protocol (stdio)")
    _inputs(p)
    _agent_opts(p)
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("eval", help="benchmarks")
    esub = p.add_subparsers(dest="suite", required=True)
    j = esub.add_parser("juliet", help="NIST Juliet C/C++ 1.3")
    j.add_argument("--juliet", required=True, help="the C directory of the Juliet suite")
    j.add_argument("--suites", default="all")
    j.add_argument("--stride", type=int, default=1)
    j.add_argument("--limit", type=int)
    j.add_argument("--jobs", type=int)
    j.add_argument("--cflags")
    j.add_argument("--out")
    j.add_argument("--min-recall", type=float, default=0.0, help="quality gate: exit 1 below this recall")
    j.add_argument("--min-precision", type=float, default=0.0, help="quality gate: exit 1 below this precision")
    j.set_defaults(func=cmd_eval_juliet)
    e = esub.add_parser("expected", help="score a JSON report against expected.json")
    e.add_argument("--expected", required=True)
    e.add_argument("--result", required=True)
    e.add_argument("--variant")
    e.add_argument("--out")
    e.add_argument("--strict", action="store_true", help="exit 1 on a missed bug or a false positive")
    e.set_defaults(func=cmd_eval_expected)
    a = esub.add_parser("agent", help="evaluate triage, remediation and guardrails")
    _inputs(a)
    _agent_opts(a)
    a.add_argument("--out", default="fixpoint-agent-eval")
    a.set_defaults(func=cmd_eval_agent)
