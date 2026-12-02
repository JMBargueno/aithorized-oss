<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/openclaw</h1>

<p align="center">
  OpenClaw plugin for <a href="https://aithorized.dev">aithorized</a>: fail-closed <code>before_tool_call</code> policy &amp; approval hook.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/openclaw"><img src="https://img.shields.io/npm/v/@aithorized/openclaw?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev/integrations/openclaw"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/openclaw` registers a `before_tool_call` hook in OpenClaw. Every tool call is checked against your signed policy and, when a rule requires it, waits for a hardware-signed human approval on your phone. It **fails closed** when unconfigured, on timeout, or on any verification error. Requires **Node.js >= 24.16.0** (matching OpenClaw).

## Install

```bash
npm install @aithorized/openclaw
```

## Configuration

Add the plugin entry in your OpenClaw configuration and **raise the hook timeout** (`before_tool_call: 600000`) so OpenClaw does not abort the call while waiting for a human decision:

```json
{
  "plugins": {
    "entries": {
      "aithorized": {
        "enabled": true,
        "config": {
          "agentKey": "env:AITHORIZED_AGENT_KEY",
          "agentId": "agt_...",
          "tenantId": "ten_...",
          "policyKey": "{\"keyId\":\"policy-v1\",\"publicKeyJwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"...\"}}",
          "environment": "prod",
          "decisionBudgetMs": 590000
        },
        "hooks": {
          "timeouts": {
            "before_tool_call": 600000
          }
        }
      }
    }
  }
}
```

### Configuration fields (`openclaw.plugin.json`)

| Field | Description |
|---|---|
| `configFile` | Optional path to a JSON config file (the hook's `--config` format). When set, `AITHORIZED_*` environment variables are ignored. |
| `agentKey` | `AITHORIZED_AGENT_KEY` (prefer a secret reference such as `"env:AITHORIZED_AGENT_KEY"`). |
| `agentId` | `AITHORIZED_AGENT_ID` (`agt_...`). |
| `tenantId` | `AITHORIZED_TENANT_ID` (`ten_...`). |
| `policyKey` | `AITHORIZED_POLICY_KEY` (pinned Ed25519 policy key JSON from the dashboard). |
| `baseUrl` | API base URL. Defaults to `https://api.aithorized.dev/v1`. |
| `environment` | Environment tag (e.g. `prod`), shown on mobile and usable in policies. |
| `sessionId` | Optional session identifier. |
| `decisionBudgetMs` | Max wait in ms (`1000` to `590000`, default `590000`). |

If plugin config fields are omitted, the plugin falls back to `AITHORIZED_*` environment variables and fails closed if credentials are missing.

## Fail-closed behavior

| Outcome | Result |
|---|---|
| Allowed by policy, or approved | Tool executes normally. |
| Approved with edits | Tool executes with the human-edited parameters. |
| Rejected, expired, killed, denied by policy, unconfigured, or verification failed | Tool call is blocked before execution. |

## Development

```bash
pnpm --filter @aithorized/openclaw build   # bundles into dist/index.js (openclaw/* external)
pnpm --filter @aithorized/openclaw test
```

## Links

- Full OpenClaw guide: <https://docs.aithorized.dev/integrations/openclaw>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/openclaw>

## License

MIT
