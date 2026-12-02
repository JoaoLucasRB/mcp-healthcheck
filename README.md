# mcp-healthcheck

**An MCP audit that sends nothing to third-party services.** Checks the security and quality of the MCP servers you use, directly from your machine.

## What it does

For each configured MCP server (or for a URL you provide):

- **Security:** tests whether the endpoint exposes tools without authentication, whether TLS is valid, whether CORS is `*`, whether 401 follows RFC 9728, whether there is rate limiting (429), and looks for signs of prompt injection in the descriptions.
- **Quality:** validates the schemas, the presence of annotations, the parameter descriptions, the latency, the protocol version and the number of tools.
- **Verdict per server:** `keep`, `keep with restrictions` or `remove`, with a score from 0 to 100 and the reasons.
- **Table per tool:** risk (`read`, `write`, `destructive`, `financial`, `code_exec`), suggestion (`allow`, `ask`, `block`) and the literal evidence used in the classification.
- **Permissions block** to paste into the `settings.json` of Claude Code: `deny` for what to block, `ask` for what to ask about, `allow` for what to allow. Nothing is written automatically.

Findings are sorted by severity. Each one shows what you should do and, when applicable, what the server's author should fix.

## Installation

```bash
npx skills add JoaoLucasRB/mcp-healthcheck
```

Requires Node 18 or later. There is no `npm install`: the script has no dependencies.

## Usage

Ask in natural language, for example:

- "check my MCP servers"
- "audit my MCP server"
- "is this MCP safe?"
- "validate my MCP"
- "audit my MCPs"

You can audit a specific server or all of them:

- **One server:** "audit github". The skill uses `--only github`. If the name is ambiguous, it lists the servers found and asks.
- **All:** "audit my MCPs". Without a server name, all servers in the local configs are audited.
- **One URL:** provide the URL, and only that one will be probed.

The script can also be run directly: `node skills/mcp-healthcheck/scripts/probe.mjs --only github --format table`.

## Privacy

- The only external contact made by the script is with the MCP servers you are auditing.
- Credentials from your config are only used after a 401, to repeat the tool listing for that server. They never appear in the output or reach the AI's context. Values of `env`, `headers`, query strings and URL credentials are hidden before any display.
- No telemetry. No data goes to third-party APIs.
- The tool classification is done by the model of the agent you are using. That model reads the probe output (tool names and descriptions, with secrets removed), so this content reaches whichever provider your agent already uses. No other service is involved.

## What it does not do

- It never calls `tools/call` or any action with an effect on the audited server. It only uses `initialize`, `notifications/initialized`, `tools/list` and `server/discover`.
- Stdio servers are only started with explicit confirmation.
- It does not write or change your configs.
- It does not mass-scan third-party servers.
- It does not detect rug pulls between runs, does not monitor at runtime, and does not audit `resources` or `prompts`.

## Limitation

The detection of **payments** (`financial` tools) is a heuristic based on names and descriptions. It can err in both directions. Treat the marking as a hint, not as certainty.

## Comparison with alternatives

Compared on 2026-12-02, using only what each project's README or skills.sh page says. Projects change, so check them before deciding. "Not found" means we did not find it in the parts of the README we read, not that the tool lacks it.

| | mcp-healthcheck | [Snyk Agent Scan](https://github.com/snyk/agent-scan) | [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) |
|---|---|---|---|
| Contact with servers | `initialize`, `tools/list`, `server/discover` only; never calls a tool; stdio only after your confirmation | Connects to configured remote URLs with their configured headers to read tool descriptions; asks for consent per server in interactive runs | Live scans of remote HTTP/SSE and stdio servers; also scans pre-generated JSON offline |
| Endpoint checks (auth exposure, TLS, CORS, rate limit) | Yes | Not found | Not found |
| What it looks for | Prompt-injection signals, risk per tool, schema and description quality | Prompt injection, tool poisoning, tool shadowing, toxic flows | Malicious tools, using YARA rules, LLM analysis and the Cisco AI Defense API, alone or combined |
| Who analyses | Local rules in the script, plus the model of your own agent | "Local checks and the Agent Scan API" | The engines you enable |
| Data sent to third parties | None by the script. The probe output (tool names and descriptions, secrets removed) is read by the model your agent already uses | Sends server configurations and signatures, tool names and descriptions, and skill content for analysis; secrets in configuration values are redacted before transmission | Depends on the engines: the Cisco AI Defense and LLM analyzers use API keys for remote services; offline scanning is supported |
| Ready-to-paste permission rules | Yes (Claude Code) | Not found | Not found |
| Installation | Node 18+, no dependencies | Python via `uvx` or a standalone binary; needs a Snyk API token, with a daily limit on the free tier | Python 3.11+ and `uv`; API keys are optional |

Skills listed on skills.sh that touch the same topic:

| Skill | What its page or `SKILL.md` says |
|---|---|
| `mcp-security-audit` (github/awesome-copilot) | A static audit of `.mcp.json`: hardcoded secrets in args and env, shell-injection patterns, unpinned package versions, dangerous commands, unapproved servers. It says it never runs the configured commands and that findings are static signals. It does not describe endpoint probing or per-tool classification. |
| `mcp-security-scanner` (contextware) | Its listing says: "audit MCP servers for security issues. Use when user wants to scan for unprotected MCP endpoints." We could not read its source, so we do not describe how it works. |
| `mcp-audit` (getsentry/toolkit) | Its listing says: "Audit an MCP server against the current released MCP specification and any repo-specific compatibility constraints." We did not read its source. |

We have not evaluated the detection quality of each tool. If your priority is a scan backed by a third-party analysis service, a dedicated tool may serve you better. If your priority is not sending data outside and having local probing, this skill was built for that.

## Compatibility

- **Tested in Claude Code.** It is the platform on which the skill was validated.
- **Other agents** can install the skill through the `skills` CLI, but there is no guarantee that it works.
- The permissions block is specific to Claude Code.
- Requires Node 18 or later.

## Pending

- The listing on skills.sh has not yet been confirmed as automatic after publication.

## Development

The tests use a fake MCP server and `node:test`:

```bash
node --test test/*.test.mjs
```

Main structure: `skills/mcp-healthcheck/` (SKILL.md, `scripts/probe.mjs`, `references/rubric.md`, `evals/`) is what goes to the user. `test/` stays outside the skill.

## License

MIT. See [LICENSE](LICENSE).
