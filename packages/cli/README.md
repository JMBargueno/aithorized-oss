# @aithorized/cli

Admin CLI for [aithorized](https://aithorized.dev): installs the `@aithorized/hook` guardrail (Claude Code system install or Hermes Agent plugin), verifies installations, updates `@aithorized/*` packages, and uninstalls system hooks.

```sh
npm install -g @aithorized/cli
sudo aithorized install --system --user "$USER" --env-file ./agent.env
aithorized doctor
```

## Commands

- `aithorized install --system --user <name> (--env-file <path> | --config-path <absolute path>) [--timeout 600] [--profile balanced|strict] [--managed-hooks-only] [--node <absolute path>] [--hook-dir <path>] [--dry-run]`
- `aithorized install --hermes [--env-file <path>] [--systemd] [--hermes-dir <path>] [--timeout 600] [--dry-run]`
- `aithorized doctor [--hermes] [--online] [--json]`
- `aithorized update [--check] [--hermes-dir <path>] [--dry-run] [--json]`
- `aithorized uninstall --system`
- `aithorized help` / `aithorized --version`
