# Agent Engineering Toolkit

**A local-first engineering guardrail for AI coding agents.**

Agent Engineering Toolkit (AET) keeps coding work anchored to an explicit task contract, records evidence behind consequential claims, runs commands with captured results, and inspects real web pages in a browser. It integrates through documented host hooks where available and exposes a small MCP server for other clients.

AET is intentionally not a universal agent sandbox. It can deny operations only at lifecycle hooks the host actually invokes. Shell command text is not a complete model of filesystem or process side effects, and evidence provenance does not prove semantic truth.

## What is implemented

- **Task contract:** objective, requirements, acceptance criteria, required/allowed/prohibited paths, dependencies, and completion conditions.
- **Scope policy:** REQUIRED, SUPPORTING, OPTIONAL, DISTRACTION, and BLOCKED classifications. Read-only investigation outside the allowlist remains possible. Strict mode denies out-of-scope structured writes.
- **Durable local state:** SQLite with versioned schema plus readable JSON/JSONL exports under .aet/.
- **Evidence and claims:** OBSERVED, TESTED, DOCUMENTED, INFERRED, HYPOTHESIS, UNKNOWN, and CONTRADICTED classifications. Report checks require provenance appropriate to the class.
- **Recorded test runner:** executes an explicit argument vector without a shell, records actual exit code, timeout, environment, duration, bounded/redacted output, and full-stream digests.
- **Property-based checks:** Hypothesis-backed generated invariants run in CI.
- **Mutation testing:** bounded AST operator mutations run in isolated project copies; patches, test-run evidence, and surviving mutants are recorded locally.
- **Coverage-guided fuzzing:** optional Atheris runner stores bounded campaign artifacts and reports locally.
- **Differential testing:** compares two commands against identical corpus inputs and preserves reproducible mismatch artifacts.
- **Deterministic schedule exploration:** enumerates bounded interleavings of cooperative tasks at explicit operation boundaries and checks invariants and postconditions.
- **Static security checks:** read-only Python AST heuristics detect risky dynamic execution, shell use, unsafe deserialization/YAML, disabled TLS verification, weak hashes, race-prone temp paths, dynamic SQL, and likely hard-coded credentials. Matched credential values are never copied into findings.
- **Browser QA:** optional Playwright inspection at multiple viewports, screenshots, document overflow, accessible names, form labels, image alt/load checks, console exceptions, failed requests, and HTTP errors.
- **Read-only dashboard:** a self-hosted loopback web panel derived from recorded project state.
- **Agent connectivity:** Codex, Claude Code, and Antigravity pre-tool hook templates, plus a small stdio MCP server.

## Quick start

Requires Python 3.11 or newer.

~~~sh
python -m pip install .
aet --version
~~~

Initialize a contract in the repository being worked on. Be deliberate about the path allowlist:

~~~sh
aet init \
  --objective "Fix search filtering without changing unrelated pages" \
  --requirement "Preserve the selected sort order" \
  --acceptance "Filtering and clearing filters both work" \
  --required-path src/search/filter.py \
  --allow src/search \
  --allow tests/search
~~~

Inspect the persisted contract and current state:

~~~sh
aet status
aet context
~~~

Evaluate an operation:

~~~sh
aet policy evaluate --operation edit --target src/search/filter.py
aet policy evaluate --operation edit --target src/account/profile.py
~~~

Run and record a real command:

~~~sh
aet test run --timeout 180 -- python -m unittest discover -s tests -v
~~~

Record external documentation evidence and a claim:

~~~sh
aet evidence add --kind url \
  --detail "Official reference describing the hook response schema" \
  --source-url https://docs.example.test/hooks \
  --publisher "Example Documentation"

aet claim add --text "The hook response uses the documented schema" \
  --classification DOCUMENTED --evidence YOUR_EVIDENCE_ID
~~~

Generate a verification report:

~~~sh
aet report --strict
~~~

The report returns a non-zero exit status when a recorded claim is not eligible for verified reporting. It does not certify that the claim is semantically true.

## Mutation testing

AET can apply bounded AST operator mutations to selected Python files. It runs the supplied test command once against an unchanged snapshot first; if the baseline fails or times out, no mutation score is produced.

~~~sh
aet mutation run --source src/calculator.py \
  --test-command "python -m unittest discover -s tests -v" \
  --max-mutants 30 --timeout 60 --max-duration 600
~~~

Mutation patches and the run report are saved under `.aet/mutation-runs/`. A non-zero test exit marks a mutant KILLED; a zero exit marks it SURVIVED; timeouts are reported separately and excluded from the score. Surviving mutants can be equivalent or outside tested behavior, so they are untriaged. Use `--strict` to return a non-zero status when survivors, timed-out mutants, or unexecuted mutants remain because the time budget expired. The runner is limited to Python AST operators and small repositories; the overall wall-clock budget stops additional mutants when exhausted. Tests execute in disposable copies but can still contact external services.

## Deeper testing

Install the development extra to run AET's Hypothesis property tests:

~~~sh
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -v
~~~

Install Atheris and fuzz a repository-local target with a hard time/input budget:

~~~sh
python -m pip install -e ".[fuzz]"
aet fuzz run --target examples/fuzz_json_target.py --duration 30 --max-input-len 4096
~~~

Compare two implementations on the same line-oriented corpus:

~~~sh
aet differential compare --inputs tests/corpus.txt \
  --left-command "python reference.py" \
  --right-command "python candidate.py" \
  --max-cases 200 --timeout 5
~~~

Differential mismatches and artifacts are saved under `.aet/differential/`; they remain untriaged until reproduced and minimized. Agreement is not proof of correctness. See [docs/TESTING.md](docs/TESTING.md).

## Deterministic schedule exploration

A scenario is a Python file that defines `build_scenario()` and returns a fresh `ScheduleScenario`. Each task is a fixed list of synchronous operations; AET enumerates every task-order interleaving up to the configured schedule and operation limits.

~~~sh
aet schedule explore --scenario examples/schedule_race_target.py \
  --max-schedules 1000 --max-steps 200
~~~

The example deliberately models a lost update. Two workers read the same counter value before writing it back, so some interleavings violate the postcondition. The command exits non-zero when a condition fails or the exploration is truncated. Failing traces and the run report are stored under `.aet/schedule-runs/`.

This explores only the boundaries represented by the scenario's operation callables. It does not instrument Python bytecode, control OS threads or processes, or reproduce the operating system's scheduler. Each schedule is rebuilt by calling `build_scenario()`; scenario authors must avoid external side effects and return fresh state. Scenario files execute as local Python code with the current user's permissions. AET is not a sandbox.

## Static security scan

Run the focused Python source checks against the whole repository or selected directories:

~~~sh
aet security scan --path src --path tests --strict
~~~

The scanner records potential findings and source locations under `.aet/`, together with a JSON report and SHA-256 manifest of scanned files. Strict mode exits non-zero when potential findings exist. Review every result; the rules are heuristics and do not establish exploitability.

Python files are checked with AST rules. Selected text source/configuration files are also scanned line-by-line for credential-like assignments and recognized token formats. Supported text inputs include .env variants, JSON, YAML, TOML, INI/config, shell, JavaScript/TypeScript, and selected systems-language files. Matched values are never included in findings or reports. This remains heuristic: unsupported formats, dependencies, deployment settings, runtime behavior, and general data flow are not inspected. A clean result is not a security certification. See [docs/SECURITY.md](docs/SECURITY.md).

To establish a reviewed baseline and make later strict scans fail only on new findings:

~~~sh
aet security scan --path src --write-baseline security-baseline.json
aet security scan --path src --baseline security-baseline.json --strict
~~~

Commit the baseline with the code. Its fingerprints use the rule, relative path, line, and column; moving a finding can make it appear new. An incomplete scan never writes a baseline.

## Browser inspection

Install the optional browser dependency and Chromium:

~~~sh
python -m pip install ".[browser]"
playwright install chromium
~~~

Start the application in a test environment, then inspect its reachable local URL:

~~~sh
aet visual inspect --url http://127.0.0.1:3000 \
  --viewport 390x844 --viewport 768x1024 --viewport 1440x900
~~~

AET captures screenshots and a machine-readable report under .aet/visual-runs/. It does not click controls or submit forms because those actions may change application data. The visual analyzer reports basic WCAG AA text-contrast thresholds alongside DOM and network findings. It is not a complete axe-core, keyboard, screen-reader, or human visual review. Source-file localization is reported unavailable unless the app supplies source maps or instrumentation.

## Dashboard

~~~sh
aet dashboard
~~~

Open the loopback URL printed by the command. The dashboard is read-only and binds only to loopback addresses.

## Integrations

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for the host-specific setup and capability boundaries. Configuration templates:

- [Codex](adapters/codex/hooks.json)
- [Claude Code](adapters/claude/settings.json)
- [Antigravity](adapters/antigravity/hooks.json)

The local MCP server can be started with:

~~~sh
aet --root /absolute/path/to/repository mcp
~~~

It exposes task, policy, evidence, and recorded test information. It does not execute arbitrary commands.

## Local state and privacy

Project state and browser screenshots are written to .aet/, which is ignored by the supplied .gitignore template. AET does not send them anywhere. Review these artifacts before sharing them; command output redaction is best-effort. See [docs/SECURITY.md](docs/SECURITY.md).

## Development

~~~sh
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -v
ruff check src tests
~~~

CI runs Ruff, the unittest suite, and a package wheel build on Python 3.11–3.13.

## Current release limitations

This is an initial usable core, not a universal agent sandbox. It includes Hypothesis property checks, optional Atheris fuzzing, bounded differential comparison, isolated AST mutation testing, and deterministic cooperative schedule exploration. It does not yet implement automatic metamorphic-relation generation, instrumented exploration of arbitrary OS-thread/process schedules, full taint-aware or dependency-aware SAST, or agent-specific visual interaction replay. Its policy does not replace OS sandboxing and cannot reason about every shell side effect. Adapter hooks must be installed and tested in each host version. See the security and integration notes before enabling hooks on important repositories.
