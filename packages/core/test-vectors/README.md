# Shared test vectors (`aithorized/test-vector/v1`)

Cross-language gate for **checklist C-03** (docs/05-threat-model.md): the
TypeScript SDK, the NestJS backend and the mobile app MUST each run these
files in their CI and assert **byte-identical** results.

| File | Contract |
|---|---|
| `jcs.json` | RFC 8785 canonicalization: `input` (parsed JSON value) -> `expected` (canonical string). Includes the official RFC sort sample, the primitives sample and the Appendix B number table. |
| `payload-hash.json` | `payloadHash(payload) == "sha256:" + base64url(SHA-256(UTF8(JCS(payload))))` (docs/03 section 1.5). `key-order-invariance` must hash identically to `stripe-refund`. |
| `signing.json` | ECDSA P-256, base64url(DER), domain-separated signing inputs (`AITHORIZED-DECISION-V1`, `-ACTION-`, `-HTTP-`, `-WS-`, `-ENROLL-`, docs/03 sections 1.3-1.4). `negatives` pin the rejection behaviour: high-S (C-05), trailing DER bytes, cross-domain replay, tampered objects. |
| `policy-eval.json` | Deterministic evaluation order (docs/02 section 3.4): kill switch -> breaker -> DENY -> auto-rules -> REQUIRE_APPROVAL -> OBSERVE -> default. |
| `bundle-verify.json` | Ed25519 policy-bundle signature over `JCS(bundle without "signature")` (C-06), plus stale/invalid scenarios. |

## Regeneration

Vectors are generated deterministically by:

```sh
pnpm --filter @aithorized/core vectors
```

The embedded keys are **TEST-ONLY fixture keys** (marked in each file).
Never use them in production, and never replace them silently: downstream
CI in other components depends on the committed values.
