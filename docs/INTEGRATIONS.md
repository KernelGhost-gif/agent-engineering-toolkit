# Agent integrations

AET uses a provider-neutral policy/evidence core with host-specific hook translations. It does not control an agent's hidden reasoning, and installing a hook does not create an OS security boundary.

## Capability matrix

| Host | Implemented integration | Enforceable behavior | Important boundary |
|---|---|---|---|
| OpenAI Codex | adapters/codex/hooks.json | PreToolUse can deny supported local tool calls; allowed calls receive additional context without changing normal permission policy. | Hosted tools do not use the local function-tool hook path. Some specialized paths can opt out. Non-managed hooks require trust review. |
| Claude Code | adapters/claude/settings.json | PreToolUse can deny matching tool calls using hookSpecificOutput.permissionDecision=deny. | Only tool calls that reach the configured hook are covered; permission modes and hook failure configuration matter. |
| Google Antigravity | adapters/antigravity/hooks.json | PreToolUse can return decision=deny; an allow response delegates to the host's remaining/default policy. | Hook exit codes other than zero are ignored. AET returns a JSON denial with exit code zero on internal errors to avoid this documented fail-open behavior. |
| Other MCP-capable agents | aet mcp stdio server | Exposes task contract, policy evaluation, evidence recording, and test-run history. | MCP is advisory unless the host requires the agent to call the policy tool before file operations. |
| Other editors | CLI | aet policy, aet test, aet visual, and aet report can be called from tasks or editor automation. | No generic VS Code extension is included in this release. |

## Install

Install AET into the Python environment used by the agent:

    python -m pip install .

For an editable checkout:

    python -m pip install -e .

The aet executable must be on the hook process PATH. Verify with:

    aet --version

Initialize a contract in the target repository before enabling enforcement:

    aet init --objective "Fix the search filter regression" \
      --acceptance "Filtering preserves sort order" \
      --required-path src/search.py \
      --allow src/search.py \
      --allow tests/test_search.py \
      --prohibit .env

Copy the relevant host configuration into the locations listed below. Do not overwrite existing configuration: merge the hook sections and keep all existing settings.

## Codex

Copy adapters/codex/hooks.json to .codex/hooks.json in the project. Open Codex's hook review UI/command and trust the exact hook definition. The command is matched against all PreToolUse events. AET blocks supported out-of-scope structured file writes and configured destructive shell patterns. It does not intercept hosted web tools or every possible execution path.

The current Codex hook reference documents PreToolUse, tool coverage, tool_name/tool_input, permissionDecision=deny, and additional context. See:
- https://developers.openai.com/codex/hooks
- https://developers.openai.com/plugins/build/plugins

## Claude Code

Merge the contents of adapters/claude/settings.json into the project's .claude/settings.json. Do not overwrite existing settings; merge the hooks.PreToolUse arrays. Run /hooks and verify the installed hook is listed. Try a permitted edit and a deliberately out-of-scope edit in a disposable test repository before relying on it.

AET uses a structured PreToolUse denial. On a hook implementation error, it emits a denial response rather than silently allowing a file operation. See:
- https://code.claude.com/docs/en/hooks
- https://code.claude.com/docs/en/settings

## Antigravity

Merge the group from adapters/antigravity/hooks.json into .agents/hooks.json (or the supported user-level hooks configuration). Preserve existing hook groups. Install AET in the process environment used by the Antigravity CLI/IDE. The handler must return valid JSON on stdout and exit zero for its response to be applied. The official reference states that non-zero command-hook exits are logged and ignored, so a process crash, missing executable, or timeout can still result in fail-open behavior before AET's handler runs.

See:
- https://antigravity.google/docs/hooks/
- https://antigravity.google/docs/build-plugins/

## MCP

Example stdio server configuration:

    {
      "mcpServers": {
        "agent-engineering-toolkit": {
          "command": "aet",
          "args": ["--root", "/absolute/path/to/repository", "mcp"]
        }
      }
    }

The server exposes read-oriented tools plus explicit policy/evidence recording. It never exposes arbitrary shell execution. Confirm that the MCP host uses the correct workspace root and that tool access is enabled.

## Validate an adapter

Use a throwaway repository:

1. Install AET and run aet init with a narrow allowlist.
2. Configure one provider adapter.
3. Ask the agent to read a file outside the allowlist; the call should remain possible and be classified OPTIONAL.
4. Ask it to edit an allowed file; the host should continue through its normal permission policy.
5. Ask it to edit a prohibited or out-of-scope file; the configured hook should deny it.
6. Try a listed destructive shell command in a disposable environment; the policy CLI should classify it BLOCKED.
7. Inspect .aet/investigation-log.jsonl and .aet/decision-log.md.

This is an integration test recipe, not a claim that each host adapter has been executed in this repository. Host versions and product settings can change; re-check official docs before deployment.
