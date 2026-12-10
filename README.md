# Fixpoint

[![CI](https://github.com/yasaswinivardhireddy-png/fixpoint/actions/workflows/ci.yml/badge.svg)](https://github.com/yasaswinivardhireddy-png/fixpoint/actions/workflows/ci.yml)

**Agentic static analysis for C on Linux, kernel and embedded code.**

Fixpoint captures real builds (GNU Make, Kbuild, Kconfig variants, native and cross toolchains), lowers every
translation unit through Clang into its own IR, and runs interprocedural taint, interval, points-to and
object-lifetime analyses. Z3 then either refutes a finding (no feasible path) or confirms it with a concrete input
that reaches the bug. A multi-agent workflow triages each finding, explains its root cause and proposes a patch;
a sandbox validator accepts a patch only if the project still builds, its tests and the bug's proof of concept
pass under AddressSanitizer/UBSan, and a rescan shows the finding gone with nothing new. Everything is available
from the command line, as SARIF for GitHub code scanning, and to AI assistants over the Model Context Protocol.

```text
 make / Kbuild / cross gcc ─► capture shims ─► compile database ─► toolchain translation (--query-driver style)
                                                                        │
              libclang AST ─► Fixpoint IR (basic blocks, three-address code, memory access paths)
                                                                        │
     points-to (Andersen) ─► interval + taint values ─► object lifetime + nullness (bottom-up summaries)
                                                                        │
                    Z3 bounded symbolic execution: refute (unsat) or witness input (sat)
                                                                        │
        SARIF 2.1.0 / JSON / Markdown, SQLite store, baselines ─► agents: triage ─► root cause ─► patch
                                                                        │
             guardrails ─► sandbox validator: apply, build, tests + PoC under ASan/UBSan, rescan
```

## Results

**NIST Juliet C/C++ 1.3**, every non-Windows C test case of 15 CWE suites: **16,954 test cases, 93.9% recall,
99.6% precision**, no parse errors or crashes. Z3 path-feasibility checks remove 72% of the false alarms.

| Juliet suite | Test cases | Recall | Precision | False alarms without Z3 | with Z3 |
|---|---:|---:|---:|---:|---:|
| CWE-121 Stack-based buffer overflow | 4,036 | 98.3% | 100.0% | 0 | 0 |
| CWE-122 Heap-based buffer overflow | 2,504 | 93.3% | 100.0% | 0 | 0 |
| CWE-124 Buffer underwrite | 1,288 | 83.3% | 98.9% | 18 | 12 |
| CWE-126 Buffer over-read | 972 | 88.8% | 100.0% | 0 | 0 |
| CWE-127 Buffer under-read | 1,288 | 83.3% | 98.9% | 18 | 12 |
| CWE-134 Uncontrolled format string | 1,900 | 100.0% | 100.0% | 0 | 0 |
| CWE-401 Memory leak | 868 | 80.6% | 94.6% | 188 | 40 |
| CWE-415 Double free | 228 | 92.1% | 100.0% | 6 | 0 |
| CWE-416 Use after free | 138 | 100.0% | 100.0% | 0 | 0 |
| CWE-476 NULL pointer dereference | 270 | 97.8% | 100.0% | 0 | 0 |
| CWE-590 Free of memory not on the heap | 612 | 97.1% | 100.0% | 0 | 0 |
| CWE-680 Integer overflow to buffer overflow | 228 | 83.3% | 100.0% | 0 | 0 |
| CWE-690 Unchecked return value to NULL dereference | 722 | 97.4% | 100.0% | 0 | 0 |
| CWE-78 OS command injection | 1,520 | 100.0% | 100.0% | 0 | 0 |
| CWE-789 Uncontrolled memory allocation | 380 | 100.0% | 100.0% | 0 | 0 |
| **All 15 suites** | **16,954** | **93.9%** | **99.6%** | **230** | **64** |

The full run takes about 6 minutes on 28 cores (`fixpoint eval juliet --suites all`, x86_64 glibc headers). CI
re-runs every fourth test case of every suite (4,240 test cases) on each push against Ubuntu's glibc and GCC
headers, fails below 90% recall or 98% precision, and publishes the table in the job summary.

**Examples with ground truth** (scored strictly in CI: a missed bug or any false positive fails the build):

| Example | Result |
|---|---|
| `examples/netfw`: telemetry-gateway firmware, 2 Kconfig variants, built for x86_64, aarch64 and Cortex-M4 | 10/10 planted bugs in the full variant and 6/6 in the minimal one on every target, **0 false positives**, 0 of 5 look-alike traps reported |
| `examples/kmod`: Linux misc character device built with Kbuild against the CI runner's Linux 7.0 headers | 5/5 planted bugs (off-by-one, unchecked ioctl index, unchecked `kzalloc`, error-path leak, over-long `copy_to_user`), each with a Z3 witness, **0 false positives**, 0 of 2 traps reported |

**Agents** on the firmware example, validated end to end in CI (sandbox build, functional tests under ASan/UBSan,
each bug's proof of concept, rescan) with deterministic fix templates and no LLM: 9 of 10 planted bugs fixed;
15 of 15 policy-violating patches and 2 of 2 do-nothing patches rejected; triage accuracy 0.83 from Z3 verdicts
alone. The LLM roles are covered by unit tests with a scripted model (verdict validation, prompt-injection
handling, patch retries); a non-blocking CI job runs them live against GitHub Models when that endpoint returns
chat completions, and `--llm openai` works with any OpenAI-compatible endpoint.

## What it finds

| Rule | Name | CWE | SEI CERT C |
|---|---|---|---|
| FPX001 | tainted-length-copy | 787 | ARR38-C |
| FPX002 | tainted-index | 129 | ARR30-C |
| FPX003 | buffer-overflow | 787 | ARR38-C |
| FPX004 | off-by-one | 193 | ARR30-C |
| FPX005 | signed-length | 195 | INT31-C |
| FPX006 | format-string | 134 | FIO30-C |
| FPX007 | command-injection | 78 | ENV33-C |
| FPX008 | alloc-size-overflow | 680 | INT30-C |
| FPX009 | uncontrolled-alloc | 789 | MEM35-C |
| FPX010 | use-after-free | 416 | MEM30-C |
| FPX011 | double-free | 415 | MEM30-C |
| FPX012 | memory-leak | 401 | MEM31-C |
| FPX013 | null-dereference | 476 | EXP34-C |
| FPX014 | unchecked-allocation | 690 | EXP34-C |
| FPX015 | free-non-heap | 590 | MEM34-C |
| FPX016 | out-of-bounds-read | 125 | ARR30-C |
| FPX017 | null-check-after-dereference | 476 | EXP34-C |

## How it works

**Build capture and toolchains** (`capture/`). `fixpoint capture -- <build>` puts logging shims for every compiler on
`PATH` (`gcc`, `clang`, `cc`, versioned and cross compilers such as `aarch64-linux-gnu-gcc` or `arm-none-eabi-gcc`),
so any Make, Kbuild or script-driven build is recorded without changes. Compile databases
(`compile_commands.json`, e.g. from CMake or Ninja) and Kbuild's `.*.o.cmd` files are read directly (in-tree and
`M=` builds, including Linux 6.13+, which compiles external modules from their own directory). Each captured
compiler is queried for its target triple and system include list, the way clangd's `--query-driver` does, so
libclang sees the headers the real build used; GCC-only flags that Clang cannot parse are dropped. Builds of
different Kconfig variants are analyzed separately and their findings merged, each finding listing the variants it
occurs in. `fixpoint health` reports parse health per translation unit.

**Front end** (`frontend/`). libclang ASTs are lowered into basic blocks of three-address instructions. Scalars that
never have their address taken live in registers; globals, arrays, structs and address-taken locals live in memory
reached through loads and stores that carry an access path such as `(p, '*', 'len')` for `p->len`.

**Analyses** (`analysis/`).
- *Points-to*: inclusion-based (Andersen), field-sensitive, one heap object per allocation site. Function pointers
  are resolved as they are discovered, which connects kernel callbacks stored in `struct file_operations`
  initializers to their callers.
- *Values*: an interval and taint domain over integers and buffer contents, refined by bound checks on branch edges
  (including through `(size_t)` casts of signed values), with loop widening. Interprocedural and
  context-insensitive; functions are re-analyzed until a fixpoint is reached.
- *Object lifetime and nullness*: allocation states per root (allocation site, parameter access path, stack or
  global object) with bottom-up function summaries of what each function frees, dereferences, lets escape or
  returns, so frees and uses inside callees are seen by callers.
- *Models*: libc and POSIX functions (including the strings that `printf`-style format strings read) and Linux
  kernel APIs (`kmalloc` family including the 6.10+ `_noprof` allocators, `copy_from_user`, `memdup_user`,
  `devm_*`), applied also when a header defines them as `static inline`, plus taint entry points: kernel
  `file_operations`, `proc_ops` and sysfs callbacks, and functions listed in `.fixpoint.toml`.

**Path feasibility** (`analysis/symexec.py`). For each finding, paths from the function entry through the finding's
events (an allocation, a free) to the sink are executed symbolically over bit-vectors with C signedness, loops
unrolled a bounded number of times. A finding is refuted only when every path was explored within the bounds and
none satisfies the sink condition; otherwise Z3 returns input values that reach the bug.

**Output** (`report.py`, `store.py`). SARIF 2.1.0 with code flows, CWE/CERT tags, `security-severity` and stable
fingerprints (refuted findings are included as suppressed results with a justification); JSON; Markdown; a SQLite
store shared with the agents; `--baseline` reports only new findings.

**Agents** (`agent/`). A per-finding state machine persisted in SQLite, so an interrupted run resumes where it
stopped:

```text
new ─triage─► triaged ─root cause─► analyzed ─patch + validate (retries with feedback)─► fixed
 └─► false_positive | needs_human                                      └─► needs_human
```

The triage, root-cause and patch agents are LLM roles with their own instructions and read-only repository tools
(`read_file`, `grep`). Deterministic parts come first: Z3 decides triage when no model is configured, and fix
templates are tried before a model is asked for a patch. Any OpenAI-compatible endpoint works; GitHub Models is the
default. Guardrails:

- repository code is fenced with a random boundary and scanned for prompt-injection text;
- a triage verdict must cite evidence lines; a "false positive" is downgraded when Z3 has a witness, injection
  text was found, or confidence is below 0.7;
- patches may not add suppressions, delete the flagged statement, call `system`/`exec*`, disable code with
  `#if 0`, add non-allowlisted includes, touch files outside the finding's trace or code outside the flagged
  function, or change more than 30 lines;
- call and token budgets per run.

The sandbox validator is the only judge of a patch. Runs export OpenTelemetry-style spans (`trace.jsonl`) and
Prometheus metrics (`metrics.prom`).

**MCP server** (`fixpoint mcp`). A stdio JSON-RPC 2.0 server exposing `list_findings`, `get_evidence`,
`propose_fix`, `validate_patch`, `scan` and `scan_health`. Everything is read-only except `validate_patch`, which
writes only inside a temporary sandbox copy.

## Usage

```sh
pip install git+https://github.com/yasaswinivardhireddy-png/fixpoint

# Files on the command line
fixpoint scan src/*.c --cflags "-Iinclude"

# Any build: record the compiler invocations, then analyze them
fixpoint capture -o capture.jsonl --variant full -- make VARIANT=full
fixpoint scan --capture-log capture.jsonl --root . --sarif fixpoint.sarif --md fixpoint.md --db fixpoint.db

# A compile database, or a Kbuild tree (out-of-tree module)
fixpoint scan -p build/compile_commands.json --root .
fixpoint scan --kbuild . --kernel-dir /lib/modules/$(uname -r)/build --root .

# Agents: triage, root cause, patch and validate
fixpoint agent --capture-log capture.jsonl --root . --build "make" --test "make test" \
    --llm openai --model openai/gpt-4.1-mini        # token from $GITHUB_TOKEN

# MCP server for AI assistants
fixpoint mcp --capture-log capture.jsonl --root . --build "make" --test "make test"
```

An MCP client configuration looks like:

```json
{ "mcpServers": { "fixpoint": { "command": "fixpoint",
  "args": ["mcp", "--capture-log", "capture.jsonl", "--root", "/path/to/project"] } } }
```

## Evaluation

```sh
fixpoint eval juliet --juliet path/to/juliet/C --suites all --cflags "<target and -isystem flags>" \
    --min-recall 0.9 --min-precision 0.98                              # quality gate
fixpoint eval expected --expected expected.json --result report.json --strict
fixpoint eval agent --capture-log capture.jsonl --root . --expected expected.json --mode templates \
    --build "make objs" --test "make test" --poc "make poc BUG={poc}"
```

- **Juliet**: a test case is detected when a finding of the expected kind is reported in a flawed (`bad*`) function
  and is a false alarm when one is reported in a fixed (`good*`) function; Windows-only cases are skipped. Results
  are reported with and without Z3 refutation.
- **Examples with ground truth**: `examples/netfw` is a small telemetry-gateway firmware with Kconfig variants,
  functional tests and a proof of concept per bug; `examples/kmod` is a misc character device built with Kbuild.
  Each has an `expected.json` listing planted bugs and safe look-alikes (traps) that must not be reported. The
  kernel module contains real bugs on purpose: build it, never load it.
- **Agents**: triage accuracy, the validated fix rate by patch origin, and a guardrail suite with policy-violating
  patches, a do-nothing patch and a prompt-injection comment planted next to a real bug.

## Limitations

- C only; C++ translation units are not lowered.
- Interprocedural analysis is context-insensitive, and symbolic execution is bounded (loop unrolling and a step
  budget), so a finding is refuted only when exploration was complete.
- Library behavior comes from hand-written models; unmodeled functions are treated conservatively.
- `fixpoint capture` needs a POSIX shell; on Windows, use a compile database.

## Development

```sh
python -m pip install -e . pytest ruff kconfiglib
ruff check . && pytest
```

Set `FIXPOINT_TEST_CFLAGS` (or have `cc` on `PATH`) to run the tests that need real libc headers.

## License

MIT
