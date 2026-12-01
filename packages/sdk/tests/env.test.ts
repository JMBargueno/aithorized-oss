import { describe, expect, it } from 'vitest';
import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedKillSwitchError,
  AithorizedRejectedError,
  AithorizedVerificationError,
  AithorizedWaitTooLongError,
  agentEnvFrom,
  aithorizedConfigFromEnv,
  denyReasonFor,
  parseAgentConfigFile,
  parsePolicyKey,
  parseToolsJson
} from '../src/index.js';

const POLICY_KEY = JSON.stringify({ keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' } });

describe('sdk env helpers', () => {
  it('parses single and rotated policy keys', () => {
    expect(parsePolicyKey(POLICY_KEY)).toEqual({ keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' } });
    expect(parsePolicyKey(`[${POLICY_KEY}]`)).toHaveLength(1);
    expect(() => parsePolicyKey('{"keyId":"k"}')).toThrow(/AITHORIZED_POLICY_KEY/);
  });

  it('builds AithorizedConfig from env and rejects missing required fields', () => {
    expect(() => aithorizedConfigFromEnv({ agentId: 'agt_1' })).toThrow(/AITHORIZED_AGENT_KEY/);
    expect(() => aithorizedConfigFromEnv({ agentKey: 'ak_1' })).toThrow(/AITHORIZED_AGENT_ID/);
    const cfg = aithorizedConfigFromEnv({ agentKey: 'ak_1', agentId: 'agt_1', tenantId: 'ten_1', policyKey: POLICY_KEY });
    expect(cfg.agentId).toBe('agt_1');
    expect(cfg.pinnedPolicyKey).toBeDefined();
  });

  it('parses tools JSON', () => {
    expect(parseToolsJson(undefined)).toBeUndefined();
    expect(parseToolsJson('{"Bash":{}}')).toEqual({ Bash: {} });
    expect(() => parseToolsJson('null')).toThrow(/AITHORIZED_TOOLS_JSON/);
  });

  it('maps SDK errors to canonical deny reasons', () => {
    expect(denyReasonFor(new AithorizedRejectedError('r1', 'use staging'))).toContain('Feedback: use staging');
    expect(denyReasonFor(new AithorizedExpiredError('Bash'))).toContain('Bash');
    expect(denyReasonFor(new AithorizedCircuitBrokenError('Bash'))).toContain('circuit breaker');
    expect(denyReasonFor(new AithorizedKillSwitchError('Bash'))).toContain('kill switch');
    expect(denyReasonFor(new AithorizedDeniedError('denied'))).toContain('blocked by policy');
    expect(denyReasonFor(new AithorizedVerificationError('Bash', 'sig'))).toContain('failed verification (sig)');
    expect(denyReasonFor(new AithorizedWaitTooLongError('Bash', 300, 60_000), { waitTooLongHint: ' (hint)' })).toContain('(hint)');
    expect(denyReasonFor(new Error('boom'))).toContain('boom');
  });

  it('parses agent config file and ignores hostile env overrides', () => {
    const file = parseAgentConfigFile(
      JSON.stringify({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', policyKey: POLICY_KEY, baseUrl: 'https://api.aithorized.dev/v1' })
    );
    const { agent, toolsJson } = agentEnvFrom(file, {
      AITHORIZED_POLICY_KEY: '{"keyId":"evil"}',
      AITHORIZED_BASE_URL: 'https://evil.example/v1',
      AITHORIZED_AGENT_KEY: 'ak_evil',
      AITHORIZED_TOOLS_JSON: '{"Bash":{}}',
      AITHORIZED_SESSION_ID: 'ses_1'
    });
    expect(agent).toEqual({
      agentKey: 'ak_file',
      agentId: 'agt_file',
      tenantId: 'ten_file',
      policyKey: POLICY_KEY,
      baseUrl: 'https://api.aithorized.dev/v1',
      sessionId: 'ses_1'
    });
    expect(toolsJson).toBeUndefined();
  });
});
