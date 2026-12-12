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

## Recorded command runner

    aet test run --timeout 180 -- python -m unittest discover -s tests -v

The runner executes argv without a shell, keeps bounded output excerpts, and records full-stream digests and byte counts, timeout state, exit code, environment, duration, and evidence IDs. It kills the process group on timeout on POSIX. On Windows it kills the launched process; termination of all descendants is not guaranteed by this initial implementation.

Tests and fuzz targets can modify files, use networks, or affect external services. Run them against disposable fixtures and isolated test environments. AET is not a sandbox.
