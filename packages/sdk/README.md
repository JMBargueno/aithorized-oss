# @aithorized/sdk

The TypeScript SDK for [aithorized](https://aithorized.dev). It puts the approval lifecycle around any function: local policy, the request, the wait, the verification of the signed decision, and the execution report. Node 20 or later.

```bash
npm install @aithorized/sdk
```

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
  { action: 'stripe.refund' },
  (args: { charge: string; amount: number }) => stripe.refunds.create(args)
);

await refund({ charge: 'ch_1', amount: 45000 });
```

- The function receives the **final** arguments: the original ones, or the ones the approver edited.
- It throws, and the function never runs, on a rejection, a timeout, a failed verification or any other refusal.
- `az.guard(action, args, options)` runs the same check without calling anything, for when you call the tool yourself.

Every error extends `AithorizedError` and means the guarded action **did not run**.

Full guide: <https://docs.aithorized.dev/sdk>.

MIT.
