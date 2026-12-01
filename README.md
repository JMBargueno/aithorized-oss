# aithorized: the open-source interception layer

aithorized puts a human signature in front of the risky tool calls an AI agent makes. A call that your policy marks as sensitive waits until a person approves it on their phone. The approval is signed with a hardware-backed key and bound to the exact payload, and the agent verifies it before running anything. A timeout, a network failure or a bad signature means the call does not run.

This repository holds the part that runs next to your agent, under the MIT license. It sits in your execution path, so you can read every line of it.

| Package | What |
|---|---|
| [`@aithorized/core`](packages/core) | Crypto core and policy engine: RFC 8785 canonical JSON, payload hashing, signature and decision-bundle verification, policy evaluation, and the test vectors other implementations check against |
| [`@aithorized/sdk`](packages/sdk) | TypeScript SDK: `withApproval` and `guard` around any function |
| [`@aithorized/mcp-proxy`](packages/mcp-proxy) | A proxy in front of any MCP server that guards `tools/call` |
| [`@aithorized/hook`](packages/hook) | Claude Code `PreToolUse` hook |
| [`@aithorized/cli`](packages/cli) | Admin CLI (`aithorized install --system`, `doctor`, `uninstall`) |
| [`@aithorized/openclaw`](packages/openclaw) | OpenClaw plugin |
| [`packages/hermes`](packages/hermes) | Hermes Agent plugin (Python) |

The six `@aithorized/*` packages are on npm under the [`@aithorized`](https://www.npmjs.com/org/aithorized) scope. From 0.1.1 on, each version is published by the `release` workflow of this repository and carries a provenance statement; `npm audit signatures` checks it for what you installed.

The approval service, the dashboard and the phone app are separate, commercial products. Docs: <https://docs.aithorized.dev>.

## Development

Node 20 or later and pnpm 12.

```bash
pnpm install
pnpm typecheck && pnpm lint && pnpm test
```

## Where the code comes from

This repository is a mirror. The packages are developed in aithorized's main repository and copied here on every change, so the history here is one commit per sync. Issues and pull requests are welcome here: see [CONTRIBUTING.md](CONTRIBUTING.md) for how a pull request lands.

## Security

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a vulnerability.
