<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/cli</h1>

<p align="center">
  Admin CLI for <a href="https://aithorized.dev">aithorized</a>: install guardrails, verify setups, test policies, and manage updates.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/cli"><img src="https://img.shields.io/npm/v/@aithorized/cli?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/cli` provides the `aithorized` command-line tool for installing root-owned Claude Code hooks or Hermes Agent plugins, verifying permissions and API connectivity, testing policies locally, applying policy packs, and updating `@aithorized/*` packages. Requires **Node.js >= 20**.

## Install

```bash
npm install -g @aithorized/cli
```

## Quickstart

```bash
# 1. Save the agent env block from https://app.aithorized.dev to ./agent.env
# 2. Install the root-owned Claude Code hook (Linux / macOS)
sudo aithorized install --system --user "$USER" --env-file ./agent.env
rm ./agent.env

# 3. Verify permissions and API connectivity as the agent user
aithorized doctor --online
```

## Commands

### `aithorized install --system`

Installs the bundled `@aithorized/hook`, writes a root-owned agent config file, and configures Claude Code's managed settings (Linux/macOS, requires `sudo`).

```bash
sudo aithorized install --system --user <name> (--env-file <path> | --config-path <absolute path>) \
  [--timeout 600] [--profile balanced|strict] [--managed-hooks-only] \
  [--node <absolute path>] [--hook-dir <path>] [--dry-run]
```

- `--user <name>`: OS user the agent runs as (defaults to `$SUDO_USER`).
- `--env-file <path>` / `--config-path <absolute path>`: Either import credentials from a temporary `.env` file or point to an externally managed config file (e.g. a Docker secret).
- `--profile balanced|strict`: Hook matcher profile (default: `balanced`).
- `--managed-hooks-only`: Enforce managed-only hooks in Claude Code settings.
- `--timeout <seconds>`: Host timeout in seconds (`30` to `3600`, default `600`).
- `--dry-run`: Print what would be written without modifying the system.

### `aithorized install --hermes`

Installs the Hermes Agent Python plugin, timeout config, and optional `systemd` drop-ins.

```bash
aithorized install --hermes [--env-file <path>] [--systemd] [--hermes-dir <path>] [--timeout 600] [--dry-run]
```

### `aithorized doctor`

Verifies installation files, ownership/permissions, binary resolution, and (with `--online`) API reachability.

```bash
aithorized doctor [--hermes] [--online] [--json]
```

### `aithorized update`

Checks installed `@aithorized/*` npm packages and updates outdated ones.

```bash
aithorized update [--check] [--hermes-dir <path>] [--dry-run] [--json]
```

### `aithorized policy test`

Evaluates a local policy YAML/JSON file against a simulated tool call without contacting the API.

```bash
aithorized policy test --tool <name> [--args <json> | --command <cmd>] [--policy <path>] [--env <env>] [--agent <id>] [--json]
```

### `aithorized packs`

Lists built-in policy packs or applies one to a local policy file.

```bash
aithorized packs list [--json]
aithorized packs apply --pack <id> --policy <path> [--mode observe|enforce] [--dry-run] [--json]
```

### `aithorized uninstall --system`

Removes a root-owned system installation (requires `sudo`).

```bash
sudo aithorized uninstall --system
```

### Help & version

```bash
aithorized help
aithorized --version
```

## Links

- Documentation: <https://docs.aithorized.dev>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/cli>

## License

MIT
