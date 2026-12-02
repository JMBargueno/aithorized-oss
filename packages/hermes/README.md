<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">aithorized for Hermes Agent</h1>

<p align="center">
  Python <code>pre_tool_call</code> plugin for <a href="https://aithorized.dev">aithorized</a> on Hermes Agent.
</p>

<p align="center">
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev/integrations/hermes"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

The Hermes Agent plugin (`aithorized/`: `plugin.yaml` + `__init__.py`) registers a `pre_tool_call` hook. For each tool call, it invokes `aithorized-hook generic` from [`@aithorized/hook`](https://www.npmjs.com/package/@aithorized/hook), which handles policy evaluation, approval waiting, and cryptographic decision verification. Anything other than a well-formed allow/approved decision **blocks the call** (fail-closed).

## Prerequisites

- **Python 3** (Hermes Agent runtime)
- **Node.js >= 20** with [`@aithorized/hook`](https://www.npmjs.com/package/@aithorized/hook) and [`@aithorized/cli`](https://www.npmjs.com/package/@aithorized/cli) installed globally

## Install

```bash
# 1. Install the hook and admin CLI
npm install -g @aithorized/hook @aithorized/cli

# 2. Save the agent env block from https://app.aithorized.dev to ./agent.env
# 3. Install the Hermes plugin and timeout config (add --systemd for hermes-serve / hermes-gateway)
aithorized install --hermes --env-file ./agent.env
rm ./agent.env

# 4. Enable the plugin in Hermes and verify
hermes plugins enable aithorized
aithorized doctor --hermes --online
```

### Required environment variables (`plugin.yaml`)

- `AITHORIZED_AGENT_KEY`
- `AITHORIZED_AGENT_ID`
- `AITHORIZED_TENANT_ID`
- `AITHORIZED_POLICY_KEY`

## How it works

1. Hermes invokes `pre_tool_call` before executing a tool.
2. `__init__.py` serializes the tool name and arguments and spawns `aithorized-hook generic`.
3. `aithorized-hook` evaluates the signed policy locally, requests human approval on your phone if required, verifies the ECDSA P-256 decision bundle, and returns the decision (including any edited arguments).
4. If `aithorized-hook` is missing, times out, returns invalid JSON, or denies the call, the plugin blocks execution.

## Tests

```bash
npm test
# or via pnpm from the workspace root:
pnpm --filter @aithorized/hermes test
```

(`scripts/test.mjs` runs `python -m unittest` using `python3`, `python`, or `uv run`.)

## Links

- Full Hermes guide: <https://docs.aithorized.dev/integrations/hermes>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/hermes>

## License

MIT
