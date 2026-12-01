# @aithorized/mcp-proxy

An MCP proxy for [aithorized](https://aithorized.dev). It sits between your MCP client (Claude Desktop, Claude Code, Cursor, your own agent) and an MCP server that speaks stdio. It starts the server as a child process and re-exposes its tools unchanged. Every `tools/call` is checked against your policy first, and waits for a signed approval on a phone when a rule says so. Node 20 or later.

The server's own credentials (a database URL, an API token) stay in the proxy's environment for the child process. The model never sees them.

```bash
npm install -g @aithorized/mcp-proxy
npm install -D @aithorized/mcp-proxy   # no global permissions needed
```

## Run

```bash
aithorized-mcp-proxy --upstream <command> [args...]
```

Everything after `--upstream` is the command that starts the real MCP server. The proxy reads its settings from the environment:

| Variable | Required | |
|---|---|---|
| `AITHORIZED_AGENT_KEY` | yes | The agent's API key. |
| `AITHORIZED_AGENT_ID` | yes | The agent's id (`agt_…`). |
| `AITHORIZED_TENANT_ID` | yes | Your workspace id (`ten_…`). |
| `AITHORIZED_POLICY_KEY` | yes in practice | The pinned policy key, as the dashboard shows it. Without it every call needs a CRITICAL approval. |
| `AITHORIZED_BASE_URL` | no | Defaults to `https://api.aithorized.dev/v1`. |
| `AITHORIZED_ENVIRONMENT` | no | A tag such as `prod`, shown on the phone and usable in policies. |
| `AITHORIZED_SESSION_ID` | no | Groups requests of one run. |
| `AITHORIZED_TOOLS_JSON` | no | Per-tool options, such as the fields an approver may edit. |

## Example: a Postgres MCP server in Claude Desktop

```json
{
  "mcpServers": {
    "orders-db": {
      "command": "aithorized-mcp-proxy",
      "args": ["--upstream", "npx", "-y", "@modelcontextprotocol/server-postgres", "postgres://readwrite@db/orders"],
      "env": {
        "AITHORIZED_AGENT_KEY": "ak_live_…",
        "AITHORIZED_AGENT_ID": "agt_…",
        "AITHORIZED_TENANT_ID": "ten_…",
        "AITHORIZED_POLICY_KEY": "{\"keyId\":\"policy-v1\",\"publicKeyJwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"…\"}}"
      }
    }
  }
}
```

## What the model sees

The proxy answers `tools/call` as a tool result, so the agent keeps running and can react:

| Outcome | Result |
|---|---|
| Approved | The real tool's result. |
| Approved with edits | A first text block naming what the human changed, then the real result. |
| Rejected | `isError: true`, with the reviewer's feedback. |
| Expired, killed, frozen, suspended, denied by policy, failed verification | `isError: true` with a fixed message. The tool did not run. |

Full guide: <https://docs.aithorized.dev/integrations/mcp-proxy>.

MIT.
