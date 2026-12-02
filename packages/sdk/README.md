<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/sdk</h1>

<p align="center">
  TypeScript SDK for <a href="https://aithorized.dev">aithorized</a>: wrap any tool or function with fail-closed human approval.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/sdk"><img src="https://img.shields.io/npm/v/@aithorized/sdk?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev/sdk"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/sdk` wraps `@aithorized/core` to put the complete approval lifecycle around any TypeScript/JavaScript function: local policy evaluation, approval request, waiting over SSE/polling, local cryptographic verification of the signed decision bundle, and execution reporting. Requires **Node.js >= 20**.

## Install

```bash
npm install @aithorized/sdk
```

## Quickstart

### Wrapping a function with `withApproval`

```ts
import { Aithorized } from '@aithorized/sdk';

const az = new Aithorized({
  agentKey: process.env.AITHORIZED_AGENT_KEY!,
  agentId: process.env.AITHORIZED_AGENT_ID!,
  tenantId: process.env.AITHORIZED_TENANT_ID!,
  pinnedPolicyKey: JSON.parse(process.env.AITHORIZED_POLICY_KEY!),
  environment: 'prod'
});

const refund = az.withApproval(
  {
    action: 'stripe.refund',
    editableFields: [{ path: 'amount', type: 'number', label: 'Amount (cents)' }]
  },
  (args: { charge: string; amount: number }) => stripe.refunds.create(args)
);

// Runs only after policy allow or a verified human signature.
// Receives the original args or the approver's edited args.
await refund({ charge: 'ch_1', amount: 45000 });
```

### Guarding a call manually with `guard`

Use `az.guard(action, args, options)` when you execute the tool yourself and want the verified decision back:

```ts
const decision = await az.guard(
  'db.migrate',
  { sql: 'ALTER TABLE users ADD COLUMN role TEXT;' },
  {
    reason: 'Requested by user to support RBAC',
    dryRun: async (args) => ({ summary: `Will run: ${args.sql}` })
  }
);

// decision.args contains the final approved (or edited) arguments
await runMigration(decision.args);
```

### Loading config from environment or a root-owned file

```ts
import { Aithorized, aithorizedConfigFromEnv, readAgentConfigFile } from '@aithorized/sdk';

// From AITHORIZED_* environment variables:
const azFromEnv = new Aithorized(aithorizedConfigFromEnv(process.env));

// Or from a root-owned JSON config file (e.g. written by `aithorized install --system`):
const fileConfig = readAgentConfigFile('/etc/aithorized/agent.json');
```

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `AITHORIZED_AGENT_KEY` | Yes | Agent API key (`ak_live_...`). |
| `AITHORIZED_AGENT_ID` | Yes | Agent identifier (`agt_...`). |
| `AITHORIZED_TENANT_ID` | Yes | Workspace identifier (`ten_...`). |
| `AITHORIZED_POLICY_KEY` | Yes in practice | Pinned Ed25519 policy key JSON from the dashboard. |
| `AITHORIZED_BASE_URL` | No | API base URL (defaults to `https://api.aithorized.dev/v1`). |
| `AITHORIZED_ENVIRONMENT` | No | Environment tag (e.g. `prod`, `staging`) used in policies and shown on mobile. |
| `AITHORIZED_SESSION_ID` | No | Groups requests belonging to a single agent run. |

## Error handling (fail-closed)

Every refusal throws a subclass of `AithorizedError`, meaning **the guarded action did not run**:

| Error class | Meaning |
|---|---|
| `AithorizedRejectedError` | Human explicitly rejected the request (includes reviewer feedback). |
| `AithorizedExpiredError` | Approval request timed out before a decision arrived. |
| `AithorizedDeniedError` | Blocked locally by policy (`effect: deny`). |
| `AithorizedKillSwitchError` | Global or agent kill switch is active. |
| `AithorizedSuspendedError` | Agent or workspace is suspended. |
| `AithorizedCircuitBrokenError` | Circuit breaker tripped due to repeated failures. |
| `AithorizedVerificationError` | Decision or policy bundle failed cryptographic verification. |
| `AithorizedWaitTooLongError` | Local `maxWaitMs` deadline elapsed. |
| `AithorizedHttpError` | Non-retryable API error. |

## Features included

- **Live policy updates**: `PolicySource` refreshes signed policy bundles in the background (`livePolicyUpdates`).
- **Shadow Mode observations**: `ObservationQueue` batches non-blocking policy observations when rules are in observe mode.
- **Re-exported core primitives**: `payloadHash`, `jcs`, `redactForPreview`, `evaluatePolicy`, `mergePolicies`, `verifyDecisionBundle`, and `verifyBundle` are re-exported for convenience.

## Links

- Full SDK guide: <https://docs.aithorized.dev/sdk>
- Error reference: <https://docs.aithorized.dev/sdk/errors>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/sdk>

## License

MIT
