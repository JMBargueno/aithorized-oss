<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/hook</h1>

<p align="center">
  Claude Code <code>PreToolUse</code> and generic tool-call hook for <a href="https://aithorized.dev">aithorized</a>.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/hook"><img src="https://img.shields.io/npm/v/@aithorized/hook?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev/integrations/claude-code"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/hook` provides the `aithorized-hook` binary. Before a tool executes, the agent host passes the tool call to `aithorized-hook` over stdin. The hook evaluates your signed policy, waits for a hardware-signed human approval on a phone when required, and returns `allow` or `deny`. It never executes the tool itself and **fails closed** on every error path. Requires **Node.js >= 20** (and Claude Code >= 2.1.295 for `claude-code` mode).

For a root-owned system installation and `aithorized doctor`, install [`@aithorized/cli`](https://www.npmjs.com/package/@aithorized/cli).

## System install (Linux and macOS — recommended)

For a real security boundary, install the hook where the agent's OS user cannot modify it. Save the agent's environment block from the dashboard to `./agent.env`, then run in your own terminal:

```bash
npm install -g @aithorized/cli
sudo aithorized install --system --user "$USER" --env-file ./agent.env
rm ./agent.env
```

This copies the bundled hook, writes a root-owned config file, and registers the hook in Claude Code's managed settings. Verify as the agent user:

```bash
aithorized doctor --online
```

To remove: `sudo aithorized uninstall --system`. (Windows does not have a root-owned system install yet.)

## Project install (trying it out)

```bash
npm install -D @aithorized/hook
```

Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "npx --no-install aithorized-hook claude-code --timeout 600",
            "timeout": 600,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

> [!WARNING]
> **A project install is not a security boundary.** In a project install, the hook and `.claude/settings.json` live in files the agent user can edit. Use it only to try aithorized out.

## CLI reference

```bash
aithorized-hook <framework> [--timeout <seconds>] [--config <path>]
```

- **`<framework>`**: `claude-code` (default) or `generic` (used by integrations such as Hermes Agent).
- **`--timeout <seconds>`**: Host hook timeout (`2` to `86400`, default `60`). The hook reserves a safety margin (up to `10s`) so it can return a fail-closed `deny` before the host kills the process.
- **`--config <path>`**: Path to a root-owned JSON config file written by `aithorized install --system`. When set, trust-deciding settings are never read from environment variables.

## Environment variables (when `--config` is not used)

| Variable | Required | Description |
|---|---|---|
| `AITHORIZED_AGENT_KEY` | Yes | Agent API key (`ak_live_...`). |
| `AITHORIZED_AGENT_ID` | Yes | Agent identifier (`agt_...`). |
| `AITHORIZED_TENANT_ID` | Yes | Workspace identifier (`ten_...`). |
| `AITHORIZED_POLICY_KEY` | Yes in practice | Pinned Ed25519 policy key JSON. |
| `AITHORIZED_BASE_URL` | No | Defaults to `https://api.aithorized.dev/v1`. |
| `AITHORIZED_ENVIRONMENT` | No | Environment tag (e.g. `prod`). |
| `AITHORIZED_SESSION_ID` | No | Session identifier. |
| `AITHORIZED_TOOLS_JSON` | No | Per-tool options JSON. |

## What Claude Code gets back

| Outcome | Hook answer |
|---|---|
| Allowed by policy, or approved | `permissionDecision: "allow"` |
| Approved with edits | `allow` with `updatedInput` (Claude Code runs the edited input). |
| Rejected by human | `deny` with the reviewer's feedback, which Claude reads. |
| Expired, killed, denied by policy, failed verification, or API unreachable | `deny` with a fixed reason. |
| Hook process failure | Exit code `2` (Claude Code blocks the call). |

## Links

- Full Claude Code guide: <https://docs.aithorized.dev/integrations/claude-code>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/hook>

## License

MIT
