import { describe, expect, it } from 'vitest';
import { aithorizedConfigFromEnv, parsePolicyKey } from '../src/config.js';

const KEY = { keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' } };

describe('AITHORIZED_POLICY_KEY', () => {
  it('pins one key, or a list during a rotation', () => {
    expect(aithorizedConfigFromEnv({ agentKey: 'ak', agentId: 'agt_1', policyKey: JSON.stringify(KEY) }).pinnedPolicyKey).toEqual(KEY);
    const rotation = [KEY, { ...KEY, keyId: 'policy-v2' }];
    expect(parsePolicyKey(JSON.stringify(rotation))).toEqual(rotation);
  });

  it('refuses a malformed key instead of running unpinned', () => {
    expect(() => parsePolicyKey('{"keyId":"k","publicKeyJwk":{"kty":"EC"}}')).toThrow(/AITHORIZED_POLICY_KEY/);
    expect(() => parsePolicyKey('not json')).toThrow();
  });

  it('leaves the pin unset when the variable is missing (the SDK then fails closed)', () => {
    expect(aithorizedConfigFromEnv({ agentKey: 'ak', agentId: 'agt_1' }).pinnedPolicyKey).toBeUndefined();
  });
});
