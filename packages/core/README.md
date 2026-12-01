# @aithorized/core

The deterministic core of [aithorized](https://aithorized.dev): what the SDK, the MCP proxy and the hooks use to decide whether a tool call may run. No network and no state. Node 20 or later.

```bash
npm install @aithorized/core
```

Most integrations want [`@aithorized/sdk`](https://www.npmjs.com/package/@aithorized/sdk) instead. Use this package to verify decisions yourself, or to port the protocol to another language.

## What is in it

- **Canonical JSON and hashing**: RFC 8785 (JCS) and the SHA-256 payload hash every signature commits to.
- **Signatures**: ECDSA P-256 for device decisions and Ed25519 for policy bundles, with domain-separated signing inputs.
- **Policy**: loading, matching, evaluation, and a merge that can only make a policy stricter.
- **Verification**: `verifyDecisionBundle` checks a signed decision against the payload that is about to run.
- **Lifecycle helpers**: the local deadline and the redaction of previews.

| Import | |
|---|---|
| `@aithorized/core` | Everything above |
| `@aithorized/core/policy` | Policy evaluation only, safe for browsers |
| `@aithorized/core/kill-switch` | Local pause helpers |
| `@aithorized/core/vectors` | Loaders for the test vectors |

## Test vectors

`test-vectors/` ships with the package: canonical JSON, payload hashes, signing inputs, policy evaluation and bundle verification, as JSON. An implementation in another language is correct when it reproduces them byte for byte.

MIT.
