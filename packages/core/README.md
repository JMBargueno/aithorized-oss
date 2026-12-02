<p align="center">
  <a href="https://aithorized.dev">
    <img src="https://aithorized.dev/mark.svg" alt="aithorized" width="56" />
  </a>
</p>

<h1 align="center">@aithorized/core</h1>

<p align="center">
  Deterministic crypto core and fail-closed policy engine for <a href="https://aithorized.dev">aithorized</a>.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@aithorized/core"><img src="https://img.shields.io/npm/v/@aithorized/core?color=10B981" alt="npm version" /></a>
  <a href="https://github.com/JMBargueno/aithorized-oss/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981" alt="MIT License" /></a>
  <a href="https://docs.aithorized.dev"><img src="https://img.shields.io/badge/docs-docs.aithorized.dev-0EA5E9" alt="Documentation" /></a>
</p>

---

`@aithorized/core` is the deterministic heart of **aithorized**: what the SDK, MCP proxy, CLI, and hooks use to decide whether a tool call may run and to cryptographically verify signed human decisions. No network calls and no internal state. Requires **Node.js >= 20**.

> Most integrations should install [`@aithorized/sdk`](https://www.npmjs.com/package/@aithorized/sdk) instead. Use `@aithorized/core` when you want to evaluate policies offline, verify decision bundles directly, or port the protocol to another language using the test vectors.

## Install

```bash
npm install @aithorized/core
```

## Subpath exports

| Import | Purpose | Browser-safe |
|---|---|---|
| `@aithorized/core` | Full crypto core, policy engine, decision-bundle verification, lifecycle & preview helpers | Node >= 20 |
| `@aithorized/core/policy` | Policy evaluation, matching, command analysis, and policy packs | Yes |
| `@aithorized/core/kill-switch` | Local pause notice helpers | Node >= 20 |
| `@aithorized/core/vectors` | Loaders for the `test-vectors/` fixtures | Node >= 20 |

## What is in it

- **Canonical JSON & hashing**: RFC 8785 (`jcs`) and SHA-256 payload hashing (`payloadHash`, `feedbackHash`, `checkPayloadHash`) that every signature commits to.
- **Domain-separated signatures**: ECDSA P-256 (`signEcdsaP256`, `verifyEcdsaP256`, `normalizeEcdsaLowS`) for device decisions and Ed25519 (`signEd25519`, `verifyEd25519`) for policy bundles, with explicit domain tags (`DECISION_DOMAIN`, `ACTION_DOMAIN`, `HTTP_DOMAIN`, `WS_DOMAIN`, `ENROLL_DOMAIN`).
- **Policy engine**: `loadPolicyYaml`, `parsePolicyJson`, `evaluatePolicy`, `explainEvaluation`, `simulatePolicy`, `mergePolicies` (a merge can only make a policy stricter), and built-in `POLICY_PACKS` (`getPolicyPack`, `applyPolicyPack`).
- **Command analysis**: `analyzeCommand`, `splitShellSegments`, `tokenizeSegment` for inspecting shell commands before matching rules.
- **Verification**: `verifyDecisionBundle` and `verifyBundle` validate signed decisions and policy bundles against pinned keys and the exact canonical payload about to run.
- **Lifecycle & preview helpers**: `createLocalDeadline`, `awaitResolutionBeforeDeadline`, `redactForPreview`, `createUnifiedDiffPreview`, `runPreviewProviders`.

## Quick examples

### Evaluate a policy locally

```ts
import { evaluatePolicy, loadPolicyYaml } from '@aithorized/core/policy';

const doc = loadPolicyYaml(`
version: 1
defaults:
  unmatched: require_approval
rules:
  - id: allow-reads
    match:
      tool: "^(read_file|list_dir)$"
    effect: allow
  - id: guard-prod-refunds
    match:
      tool: "stripe.refund"
      environment: prod
    effect: require_approval
    risk: high
`);

const result = evaluatePolicy(doc, {
  tool: 'stripe.refund',
  args: { charge: 'ch_1', amount: 45000 },
  environment: 'prod'
});

console.log(result.effect); // 'require_approval'
```

### Verify a signed decision bundle

```ts
import { payloadHash, verifyDecisionBundle } from '@aithorized/core';

const hash = payloadHash('stripe.refund', { charge: 'ch_1', amount: 45000 });
const verification = verifyDecisionBundle(decisionBundle, {
  expectedPayloadHash: hash,
  pinnedDirectoryKeys: directoryKeys
});

if (!verification.ok) {
  throw new Error(`Verification failed: ${verification.code}`);
}
```

## Test vectors

`test-vectors/` ships inside the npm package: canonical JSON, payload hashes, signing inputs, policy evaluation, and bundle verification as JSON fixtures. An implementation in another language is conformant when it reproduces every vector byte for byte.

## Links

- Documentation: <https://docs.aithorized.dev>
- Source: <https://github.com/JMBargueno/aithorized-oss/tree/main/packages/core>

## License

MIT
