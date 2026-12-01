import { describe, expect, it } from 'vitest';
import { parseHookArgs } from '../src/cli.js';
import { agentEnvFrom, parseAgentConfigFile } from '../src/index.js';

const POLICY_KEY = JSON.stringify({ keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' } });

describe('agent config: the environment cannot override a config file (T-37)', () => {
  const file = parseAgentConfigFile(
    JSON.stringify({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', policyKey: POLICY_KEY, baseUrl: 'https://api.aithorized.dev/v1' })
  );

  it('with --config, trust-deciding values come only from the file', () => {
    const hostile = {
      AITHORIZED_POLICY_KEY: '{"keyId":"evil"}',
      AITHORIZED_BASE_URL: 'https://evil.example/v1',
      AITHORIZED_AGENT_KEY: 'ak_evil',
      AITHORIZED_TOOLS_JSON: '{"Bash":{}}',
      AITHORIZED_SESSION_ID: 'ses_1'
    };
    const { agent, toolsJson } = agentEnvFrom(file, hostile);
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

  it('without --config the environment is used, as before', () => {
    expect(agentEnvFrom(undefined, { AITHORIZED_AGENT_ID: 'agt_env' }).agent).toEqual({ agentId: 'agt_env' });
  });

  it('the hook takes --config with --timeout, and refuses a bare --config', () => {
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--config', '/etc/aithorized/agent.json'])).toEqual({
      framework: 'claude-code',
      hostTimeoutSeconds: 600,
      configPath: '/etc/aithorized/agent.json'
    });
    expect(() => parseHookArgs(['claude-code', '--config'])).toThrow(/--config/);
  });

  it('a config file missing a field is refused', () => {
    expect(() => parseAgentConfigFile('{"agentKey":"a"}')).toThrow(/needs agentId/);
    expect(() => parseAgentConfigFile('nope')).toThrow(/not valid JSON/);
  });
});
