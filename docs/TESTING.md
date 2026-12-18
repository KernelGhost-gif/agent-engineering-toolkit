# Testing and counterexample workflows

AET runs only explicit, bounded tests. It does not infer a test command and execute it without review.

## Capability profile

    aet test profile

The profile reports project manifests, common executables, and optional Python modules. Detection is not a scan or test result.

## Property-based tests

Install the development extra:

    python -m pip install -e ".[dev]"

Hypothesis is used by AET's own generated policy invariants. It generates paths and contracts and shrinks failing examples. Teams should add project-specific invariants to their own test suite; AET cannot infer a correct oracle for arbitrary application code.

Run the suite:

    aet test run -- python -m unittest discover -s tests -v

## Coverage-guided fuzzing

Install Atheris:

    python -m pip install -e ".[fuzz]"

An example JSON round-trip target is provided at examples/fuzz_json_target.py.

    aet fuzz run --target examples/fuzz_json_target.py --duration 30 --max-input-len 4096

The target must be an existing Python file within the repository. AET bounds the campaign to 1–3600 seconds and limits input length to 64 bytes–1 MiB. A seed corpus, artifacts, and run report are stored beneath .aet/fuzz/. A zero exit means only that the selected target reported no crash during this bounded campaign; it is not proof of correctness or exhaustive coverage. Every generated artifact is UNTRIAGED until independently reproduced and minimized.

## Differential testing

    aet differential compare --inputs tests/parser-corpus.txt \
      --left-command "python reference_parser.py" \
      --right-command "python optimized_parser.py" \
      --max-cases 250 --timeout 5

The corpus is a line-oriented binary input file inside the repository and at most 50 MiB. Every line (up to 1 MiB) is passed byte-for-byte to both commands on stdin. Commands are parsed into argument vectors and launched with shell=False. The case limit is 1–10,000 and each process timeout is 1–60 seconds.

By default, AET compares exit codes and complete stdout using SHA-256 digests and byte counts while retaining bounded output excerpts. Add --compare-stderr to include stderr. The full-stream digest avoids false matches when only the retained output tails are identical.

Mismatching inputs and bounded command output are saved under .aet/differential/. At most 100 counterexample artifacts are retained per run; the report still records the total mismatch count. Mismatches are UNTRIAGED, not automatically confirmed defects. Any non-zero child exit marks the aggregate differential run FAIL, even when both programs fail identically. Differential agreement does not prove correctness. Choose an independent reference implementation and meaningful corpus, then reproduce and minimize mismatches before assigning a root cause.

## Static security checks

    aet security scan --path src --path tests --strict

The scanner applies ten focused AST rules to Python files and a line-oriented credential heuristic (AET011) to selected text source/configuration files, including .env variants, JSON/YAML/TOML/INI, shell, JavaScript/TypeScript, and selected systems-language files. Matched credential values are omitted from findings and reports. Findings are potential issues and remain unconfirmed until reviewed. The report records scanned-file digests and completeness information under .aet/security-runs/. A Python syntax error, invalid UTF-8 file, or skipped oversized file makes the run incomplete. This is a bounded heuristic check, not a substitute for full SAST, dependency auditing, or dedicated repository-wide secret scanning.

To make strict scans fail only for findings introduced after an accepted snapshot, first create and commit a baseline, then pass it on later runs:

    aet security scan --path src --write-baseline security-baseline.json
    aet security scan --path src --baseline security-baseline.json --strict

The versioned baseline stores SHA-256 finding fingerprints only. Fingerprints include rule, relative file path, line, and column; relocated findings may be treated as new. A baseline is never written from an incomplete scan. Review baseline updates rather than automatically accepting findings.

## Deterministic cooperative schedule exploration

A scenario file must define `build_scenario()` and return a `ScheduleScenario`:

- `tasks` maps each task name to a list of synchronous zero-argument operation callables.
- `invariant`, when supplied, must return a boolean and is checked before execution and after every operation.
- `postcondition`, when supplied, must return a boolean and is checked after the entire schedule completes.

Run the bounded explorer:

    aet schedule explore --scenario examples/schedule_race_target.py \
      --max-schedules 1000 --max-steps 200

AET enumerates task-order interleavings while preserving the order of operations within each task. Every schedule is replayed from a fresh scenario factory result. The default cap is 1,000 schedules; the CLI accepts 1–10,000 schedules and 1–200 operations. Failure traces are stored under .aet/schedule-runs/, and each failed schedule is recorded as an untriaged finding. A truncated exploration exits non-zero and is not recorded as a successful test.

This is cooperative model checking at user-declared synchronous operation boundaries, not instrumentation of arbitrary Python threads, native locks, processes, or the operating-system scheduler. A callback can block the CLI because operations are not preempted. Scenario files execute as Python code with the current user's permissions; they must use fresh in-memory state and avoid external side effects. AET is not a sandbox.

## Recorded command runner

    aet test run --timeout 180 -- python -m unittest discover -s tests -v

The runner executes argv without a shell, keeps bounded output excerpts, and records full-stream digests and byte counts, timeout state, exit code, environment, duration, and evidence IDs. It kills the process group on timeout on POSIX. On Windows it kills the launched process; termination of all descendants is not guaranteed by this initial implementation.

Tests and fuzz targets can modify files, use networks, or affect external services. Run them against disposable fixtures and isolated test environments. AET is not a sandbox.


## Mutation testing

AET supports a bounded first-order Python AST mutation model:

    aet mutation run --source src/calculator.py \
      --test-command "python -m unittest discover -s tests -v" \
      --max-mutants 30 --timeout 60 --max-duration 600

The baseline suite must pass before any mutant is executed. AET creates an isolated project snapshot and a fresh copy for each mutant, then applies one supported operator substitution (arithmetic, comparison, or boolean operators). Each run is recorded as test evidence. Unified patches, run IDs, test excerpts, and summary JSON are saved under .aet/mutation-runs/.

- KILLED: the configured test process exited non-zero.
- SURVIVED: the configured test process exited zero; this may indicate a test gap or an equivalent mutation.
- TIMED_OUT: the configured test process exceeded its limit; it is not counted as killed or survived.

The mutation score is killed / (killed + survived) for completed mutants only. Timed-out mutants are excluded from the denominator and remain visible in the report. The overall --max-duration wall-clock budget bounds the campaign; unstarted mutants are counted separately. Use --strict to make the CLI exit non-zero when any mutant survives, times out, or remains unexecuted because the budget expired.

This is not a full mutation-testing framework. The first version mutates a limited set of Python AST operators, uses ast.unparse (so comments/formatting in mutated copies are not preserved), and does not detect equivalent mutants. A non-zero test result is treated as killed even if the failure was caused by import/setup errors, so inspect the recorded output. The pristine snapshot is separate from the baseline test workspace, temporary workspaces are removed after use, and the snapshot is deleted after the campaign. Common version-control, virtual-environment, cache, build, and AET directories are excluded; the project is limited to 50 MiB/20,000 copied files. Test commands can still make network or external-service calls; use isolated fixtures and test credentials.
