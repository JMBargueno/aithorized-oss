# @aithorized/hook

A Claude Code `PreToolUse` hook for [aithorized](https://aithorized.dev). Before a tool runs, Claude Code hands the call to the hook. The hook checks your policy, waits for a signed approval on a phone when a rule says so, and answers `allow` or `deny`. It never runs the tool itself. Node 20 or later; Claude Code 2.1.295 or later.

The package provides the `aithorized-hook` command. For a root-owned system install and `aithorized doctor`, install [`@aithorized/cli`](../cli).

## System install (Linux and macOS)

For real protection, install the hook where the user the agent runs as cannot change it. Save the agent's environment to a file, then, in your own terminal (not through the agent):

```bash
npm install -g @aithorized/cli
sudo aithorized install --system --user "$USER" --env-file ./agent.env
rm ./agent.env
```

This copies the bundled hook, writes the agent config and adds the hook to Claude Code's managed settings, all owned by root. Then, as the agent's user:

```bash
aithorized doctor          # --online also checks the API
```

To remove it: `sudo aithorized uninstall --system`. On Windows there is no system install yet.

## Project install (trying it out)

```bash
npm install -D @aithorized/hook
```

Then add it to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|mcp__.*",
        "hooks": [{ "type": "command", "command": "npx --no-install aithorized-hook claude-code --timeout 600", "timeout": 600, "onFailure": "block" }]
      }
    ]
  }
}
```

The hook reads `AITHORIZED_AGENT_KEY`, `AITHORIZED_AGENT_ID`, `AITHORIZED_TENANT_ID` and `AITHORIZED_POLICY_KEY` from the environment Claude Code starts in.

**A project install is not a security boundary.** The hook then lives in files the agent's user can write, so an agent that turns hostile can still change it. Use it to try aithorized out.

## What Claude Code gets back

| Outcome | Hook answer |
|---|---|
| Allowed by policy, or approved | `permissionDecision: "allow"` |
| Approved with edits | `allow` with `updatedInput`: Claude Code runs the edited input. |
| Rejected | `deny`, with the reviewer's feedback, which Claude reads. |
| Anything else (expired, killed, denied by policy, failed verification, phone or API unreachable) | `deny` with a fixed reason. |
| The hook itself fails | Exit code 2: Claude Code blocks the call. |

The hook fails closed: no path through it lets a covered call run without a verified decision.

Full guide, with the settings that stop the agent from editing the hook away: <https://docs.aithorized.dev/integrations/claude-code>.

MIT.
