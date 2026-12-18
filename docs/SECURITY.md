# Security and trust boundaries

## Local data

AET is local-first. The core has no telemetry client and does not upload repository data, prompts, screenshots, evidence, or test output. State is stored under .aet/ in the selected project and .aet/ is ignored by the supplied .gitignore template. Treat that folder as potentially sensitive: it can contain command output, paths, URLs, and screenshots.

Evidence output is redacted for common token/password/secret assignment patterns. This is best-effort text redaction, not a secrets scanner. Review exports before sharing them.

The dashboard binds to loopback only and is read-only. It does not provide authentication because it is not designed for remote exposure. Do not reverse-proxy or expose it to a network without adding an authentication and transport layer.

## Enforcement boundaries

- AET can enforce rules only at configured hook points that the host actually invokes.
- Structured file tools with identifiable paths can be checked against required, allowed, and prohibited paths.
- Read-only investigation outside the allowlist remains possible and is classified OPTIONAL.
- Shell commands are not a security sandbox. AET blocks several destructive command patterns, but it cannot reliably infer every filesystem, network, process, or environment side effect from arbitrary shell text.
- Tool aliases, indirect writes, scripts, subprocesses, remote agents, hosted tools, and host-specific bypasses can evade hook checks.
- The MCP interface can be advisory if the host or agent does not call it before an operation.
- Antigravity documents that non-zero hook exits are ignored. AET emits a structured denial with exit code zero on handler errors, but a missing executable, timeout, or host-level hook failure is outside that protection.
- A hook is not a replacement for OS permissions, a container, a filesystem sandbox, code review, backups, or host approval settings.

## Execution safety

aet test run executes the exact argument vector supplied after --, with shell=False, in the selected repository root. It applies a timeout and records the exit code. The command itself can still modify files, contact networks, or change external services. Run tests in a disposable or sandboxed environment when side effects are possible. The differential runner launches two supplied executables with identical corpus lines on stdin; each can still have arbitrary side effects. The Atheris runner executes a repository-local Python target and may write crash artifacts. The mutation runner creates disposable project copies and runs the supplied test command inside them; tests can still contact networks or external services. Use trusted harnesses and isolated data.

The visual inspector launches a real browser against the explicitly supplied URL. Localhost and HTTPS are accepted. The browser may load network resources from the page. Use a test environment and test accounts; do not point it at production workflows or pages that trigger side effects. The inspector does not click buttons or submit forms.

## Static source and configuration security scan

Run:

    aet security scan --path src --strict

The scanner is read-only. Python source is parsed with the standard-library AST. It checks direct dynamic code execution (AET001), subprocess shell mode (AET002), shell command APIs (AET003), pickle/dill/shelve and selected object loaders (AET004), unsafe YAML loading (AET005), explicitly disabled TLS verification (AET006), tempfile.mktemp (AET007), MD5/SHA-1 use (AET008), obviously formatted or concatenated SQL passed to execute/executemany (AET009), and likely hard-coded credentials in Python literals or recognizable AWS access-key identifiers, GitHub tokens, Google API keys, Slack tokens, and PEM private-key headers (AET010). Direct import aliases are resolved for the API checks.

Selected non-Python text source/configuration files receive line-oriented credential checks (AET011). Supported inputs include .env variants, JSON, YAML, TOML, INI/config, properties, shell, JavaScript/TypeScript, Go, Rust, Java/Kotlin, Ruby, PHP, Terraform/HCL, and Dockerfiles. The text heuristic checks credential-like assignment names and selected recognizable token formats; it skips lines that begin with common comment markers. It does not parse the full grammar of each language or configuration format.

A reviewed finding baseline can be created and enforced:

    aet security scan --path src --write-baseline security-baseline.json
    aet security scan --path src --baseline security-baseline.json --strict

The baseline is versioned JSON containing only SHA-256 fingerprints, the rule-set identifiers, and a schema version. A fingerprint is derived from the rule ID, repository-relative file path, line, and column; no matched credential values or source-line text are stored. The comparison mode returns all findings but makes strict mode fail only for new fingerprints. Moving a finding to a different line or column can therefore make it appear new. Baseline paths must be regular JSON files within the repository; malformed, unsupported, oversized, or out-of-tree baselines are rejected. A baseline can be created or replaced only after a complete scan. Review and commit baseline changes as part of code review.

Reports and untriaged findings are written beneath .aet/security-runs/ and the existing findings ledger. The report includes scanned-file SHA-256 digests, parse errors, skipped files, and an explicit completeness state. Syntax errors and size-limit skips make a scan incomplete; an incomplete scan is not a clean scan. Findings do not include source-line contents or matched literal values.

These rules are heuristics, not proof of exploitability. The text scanner can produce false positives and false negatives, does not decode arbitrary encodings, and does not recognize every credential format. It skips unsupported extensions and does not inspect binary files, documents, dependencies, native code, deployment platforms, or runtime behavior. Neither AET010 nor AET011 performs general data-flow analysis or verifies that a value is live. This is not a complete repository-wide secret scanner. Expect false positives and false negatives. Review findings manually and use dedicated SAST, dependency, and secret-scanning tools for broader coverage.

## Claims and reports

Evidence IDs establish a local provenance link, not semantic truth. A person or agent can record an inaccurate observation. The report gate checks required evidence types and successful recorded exit codes, but it does not prove a source passage is authoritative or that a test exercises the claimed behavior. TESTED claims require a matching AET test evidence record and command-run record, including the same run ID, command, exit code, timeout state, and a successful zero exit. DOCUMENTED claims require a source URL and publisher. Claims marked INFERRED, HYPOTHESIS, UNKNOWN, or CONTRADICTED are never eligible for verified reporting.

## Threat model limitations

This initial release does not implement OS-level process isolation, resource quotas for arbitrary child processes, credential vaulting, a full shell AST/effect analyzer, semantic natural-language claim extraction, multi-agent consensus, complete mutation-operator coverage, complete fuzz exploration, race exploration, a full taint-aware, dependency-aware security scanner, or full accessibility conformance. Treat these as explicit gaps, not hidden capabilities.
