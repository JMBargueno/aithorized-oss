<p align="center">
  <a href="https://aithorized.dev">
    <img src="assets/aithorized-mark.svg" alt="aithorized" width="72" />
  </a>
</p>

<h1 align="center">aithorized (open-source interception layer)</h1>

<p align="center">
  Out-of-band, hardware-signed human-in-the-loop (HITL) authorization for autonomous AI agents.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://www.npmjs.com/org/aithorized"><img src="https://img.shields.io/badge/npm-%40aithorized-10B981" alt="npm @aithorized" /></a>
  <a href="https://docs.aithorized.dev"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

**aithorized** puts a cryptographic human signature in front of the risky tool calls an AI agent makes. A call that your policy marks as sensitive waits until a person approves it on their phone. The approval is signed with a hardware-backed ECDSA P-256 key and bound to the exact canonical payload, and the agent verifies it locally before running anything.

The interception layer is **fail-closed**: a timeout, a network failure, a policy verification error, or a bad signature always means the call does not run.

```mermaid
flowchart LR
  A["Agent / MCP / Hook"] --> B["Policy Engine (@aithorized/core)"]
  B -->|allow| E["Execute tool"]
  B -->|deny| X["Block (fail-closed)"]
  B -->|require_approval| C["Approval API (aithorized)"]
  C --> D["Phone App (ECDSA P-256 sign)"]
  D -->|signed decision bundle| F["Verify locally (@aithorized/core)"]
  F -->|valid + approved| E
  F -->|rejected / expired / invalid| X
```

This repository holds the part that runs next to your agent under the **MIT license**. It sits directly in your execution path so you can audit every line of it.

## Packages

| Package | Description | Runtime | Registry |
|---|---|---|---|
| [`@aithorized/core`](packages/core) | Crypto core and policy engine: RFC 8785 (JCS) canonical JSON, SHA-256 payload hashing, ECDSA P-256 / Ed25519 verification, policy evaluation, packs, and test vectors | Node >= 20 | [npm](https://www.npmjs.com/package/@aithorized/core) |
| [`@aithorized/sdk`](packages/sdk) | TypeScript SDK: `withApproval` and `guard` wrappers with fail-closed lifecycle, live policy updates, and Shadow Mode | Node >= 20 | [npm](https://www.npmjs.com/package/@aithorized/sdk) |
| [`@aithorized/mcp-proxy`](packages/mcp-proxy) | Stdio & broker MCP proxy that guards `tools/call` on any MCP server with credential isolation | Node >= 20 | [npm](https://www.npmjs.com/package/@aithorized/mcp-proxy) |
| [`@aithorized/hook`](packages/hook) | Claude Code `PreToolUse` and `generic` hook (`aithorized-hook`) | Node >= 20 | [npm](https://www.npmjs.com/package/@aithorized/hook) |
| [`@aithorized/cli`](packages/cli) | Admin CLI (`install --system`, `install --hermes`, `doctor`, `update`, `policy test`, `packs`, `uninstall`) | Node >= 20 | [npm](https://www.npmjs.com/package/@aithorized/cli) |
| [`@aithorized/openclaw`](packages/openclaw) | OpenClaw plugin (`before_tool_call` policy hook) | Node >= 24.16 | [npm](https://www.npmjs.com/package/@aithorized/openclaw) |
| [`packages/hermes`](packages/hermes) | Hermes Agent plugin (`pre_tool_call` Python hook delegating to `aithorized-hook generic`) | Python 3 | Source |

The six `@aithorized/*` packages are published on npm under [`@aithorized`](https://www.npmjs.com/org/aithorized) by the `release` workflow of this repository with npm provenance statements (`npm audit signatures`).

The approval service, web dashboard, and mobile approver app are separate products. Full documentation: <https://docs.aithorized.dev>.

## Development

Requires **Node.js >= 20** and **pnpm**.

```bash
pnpm install
pnpm typecheck && pnpm lint && pnpm test
```

To regenerate or verify the cross-language test vectors in `packages/core/test-vectors`:

```bash
pnpm vectors
```

## Where the code comes from

This repository is a mirror. The packages are developed in aithorized's main repository and synced here on every change to `main` that touches them, so history here is one commit per sync. Issues and pull requests are welcome here — see [CONTRIBUTING.md](CONTRIBUTING.md) for how a pull request lands.

## Security

See [SECURITY.md](SECURITY.md). Please **do not** open a public issue for a security vulnerability.
