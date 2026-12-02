<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/mcp-proxy</h1>

<p align="center">
  Fail-closed MCP proxy for <a href="https://aithorized.dev">aithorized</a> with credential isolation.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/mcp-proxy"><img src="https://img.shields.io/npm/v/@aithorized/mcp-proxy?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev/integrations/mcp-proxy"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/mcp-proxy` sits between your MCP client (Claude Desktop, Claude Code, Cursor, or your own agent) and any stdio MCP server. It spawns the upstream server as a child process and re-exposes its tools unchanged. Every `tools/call` is evaluated against your signed policy first and waits for a hardware-signed approval on a phone whenever a rule requires it. Requires **Node.js >= 20**.

**Credential isolation**: the downstream MCP server's own secrets (database URLs, Stripe keys, API tokens) live in the proxy's child environment. The LLM never sees them, and no tool call reaches the upstream server without a verified decision.

## Install

```bash
npm install -g @aithorized/mcp-proxy
# or local to a project (no global permissions needed):
npm install -D @aithorized/mcp-proxy
```

## CLI usage

```bash
aithorized-mcp-proxy --upstream <command> [args...]
```

Everything after `--upstream` is the command and arguments that start the real MCP server.

### Environment variables

| Variable | Required | Description |
|---|---|---|
| `AITHORIZED_AGENT_KEY` | Yes | The agent's API key (`ak_live_...`). |
| `AITHORIZED_AGENT_ID` | Yes | The agent's ID (`agt_...`). |
| `AITHORIZED_TENANT_ID` | Yes | Your workspace ID (`ten_...`). |
| `AITHORIZED_POLICY_KEY` | Yes in practice | Pinned Ed25519 policy key JSON from the dashboard. Without it, every call requires a CRITICAL approval. |
| `AITHORIZED_BASE_URL` | No | API base URL. Defaults to `https://api.aithorized.dev/v1`. |
| `AITHORIZED_ENVIRONMENT` | No | Environment tag (e.g. `prod`) shown on the phone and usable in policies. |
| `AITHORIZED_SESSION_ID` | No | Groups requests belonging to one agent run. |
| `AITHORIZED_TOOLS_JSON` | No | JSON map of per-tool options (such as `editableFields`). |

## Examples

### Claude Desktop / Cursor (`mcpServers`)

```json
{
  "mcpServers": {
    "orders-db": {
      "command": "aithorized-mcp-proxy",
      "args": [
        "--upstream",
        "npx",
        "-y",
        "@modelcontextprotocol/server-postgres",
        "postgres://readwrite@db/orders"
      ],
      "env": {
        "AITHORIZED_AGENT_KEY": "ak_live_...",
        "AITHORIZED_AGENT_ID": "agt_...",
        "AITHORIZED_TENANT_ID": "ten_...",
        "AITHORIZED_POLICY_KEY": "{\"keyId\":\"policy-v1\",\"publicKeyJwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"...\"}}",
        "AITHORIZED_ENVIRONMENT": "prod"
      }
    }
  }
}
```

### Per-tool options (`AITHORIZED_TOOLS_JSON`)

```json
{
  "query": {
    "editableFields": [
      { "path": "sql", "type": "string", "label": "SQL query" }
    ]
  }
}
```

## What the model sees

The proxy answers `tools/call` as a standard MCP tool result so the agent keeps running and can react:

| Outcome | MCP result |
|---|---|
| Approved | The upstream tool's real result. |
| Approved with edits | A first text content block explaining what the human edited, followed by the upstream tool's result. |
| Rejected | `isError: true`, including the reviewer's feedback. |
| Expired, killed, frozen, suspended, denied by policy, or failed verification | `isError: true` with a fixed denial message. The upstream tool **did not run**. |

## Programmatic API

`@aithorized/mcp-proxy` also exports `McpProxy`, `StdioChildChannel`, `LndjsonDecoder`, `encodeMessage`, `startBroker`, `parseBrokerConfig`, and `socketPath` for embedding the proxy or local socket broker in custom Node.js hosts.

## Links

- Full guide: <https://docs.aithorized.dev/integrations/mcp-proxy>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/mcp-proxy>

## License

MIT
