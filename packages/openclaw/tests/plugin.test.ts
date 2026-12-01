import { AithorizedExpiredError, AithorizedRejectedError, type GuardOutcome } from '@aithorized/sdk';
import type { Guard } from '@aithorized/hook';
import { describe, expect, it } from 'vitest';
import { createBeforeToolCall } from '../src/guard-hook.js';
import { DEFAULT_BUDGET_MS, registerAithorized, resolveConfig, type PluginApi } from '../src/plugin.js';
import type { BeforeToolCallEvent, BeforeToolCallResult } from '../src/guard-hook.js';

const event = (toolName = 'exec', params: Record<string, unknown> = { command: 'ls' }): BeforeToolCallEvent => ({ toolName, params });
const guardReturning = (outcome: Partial<GuardOutcome>): Guard => ({
  guard: async (_a, args) => ({ decision: 'ALLOW', finalArgs: args, ...outcome }) as GuardOutcome
});
const guardThrowing = (err: Error): Guard => ({
  guard: async () => {
    throw err;
  }
});

/** A fake OpenClaw API that records registrations. */
function fakeApi(pluginConfig?: Record<string, unknown>) {
  const handlers: { handler: (e: BeforeToolCallEvent) => Promise<BeforeToolCallResult | undefined>; opts?: { priority?: number; timeoutMs?: number } }[] = [];
  const api: PluginApi = {
    ...(pluginConfig ? { pluginConfig } : {}),
    on: (_name, handler, opts) => void handlers.push({ handler, ...(opts ? { opts } : {}) }),
    logger: { info: () => {}, warn: () => {} }
  };
  return { api, handlers };
}

describe('before_tool_call handler', () => {
  it('allowed or approved unchanged: no decision, the call runs with its own arguments', async () => {
    for (const decision of ['ALLOW', 'OBSERVE', 'APPROVED'] as const) {
      const h = createBeforeToolCall(guardReturning({ decision }), { budgetMs: 5000 });
      expect(await h(event())).toBeUndefined();
    }
  });

  it('approved with edits: params are exactly what the human approved', async () => {
    const h = createBeforeToolCall(guardReturning({ decision: 'MODIFIED_APPROVED', finalArgs: { command: 'ls -la' } }), { budgetMs: 5000 });
    expect(await h(event())).toEqual({ params: { command: 'ls -la' } });
  });

  it('paused (signed pause): no decision, OpenClaw applies its own policy', async () => {
    const h = createBeforeToolCall(guardReturning({ decision: 'PAUSED' }), { budgetMs: 5000 });
    expect(await h(event())).toBeUndefined();
  });

  it('rejected: blocks with the reviewer feedback for the model', async () => {
    const h = createBeforeToolCall(guardThrowing(new AithorizedRejectedError('req_1', 'not on prod')), { budgetMs: 5000 });
    const r = await h(event());
    expect(r?.block).toBe(true);
    expect(r?.blockReason).toMatch(/not on prod/);
  });

  it('expired or any error: blocks (fail closed)', async () => {
    for (const err of [new AithorizedExpiredError('req_1'), new Error('network down')]) {
      const r = await createBeforeToolCall(guardThrowing(err), { budgetMs: 5000 })(event());
      expect(r?.block).toBe(true);
    }
  });

  it('passes its budget to the SDK as maxWaitMs, so a longer policy wait is refused up front', async () => {
    const seen: unknown[] = [];
    const guard: Guard = { guard: async (_a, args, opts) => (seen.push(opts), { decision: 'ALLOW', finalArgs: args }) };
    await createBeforeToolCall(guard, { budgetMs: 1234 })(event());
    expect(seen[0]).toEqual({ maxWaitMs: 1234 });
  });

  it('a phone that never answers: blocks when the budget runs out, never runs the call', async () => {
    const never: Guard = { guard: () => new Promise<GuardOutcome>(() => {}) };
    const started = Date.now();
    const r = await createBeforeToolCall(never, { budgetMs: 150 })(event());
    expect(r).toEqual({ block: true, blockReason: expect.stringMatching(/No human decision arrived in time/) });
    expect(Date.now() - started).toBeLessThan(2000);
  });
});

describe('registerAithorized', () => {
  it('registers one before_tool_call hook at the lowest priority, with a host timeout that covers the budget', () => {
    const { api, handlers } = fakeApi();
    registerAithorized(api, { env: {}, guard: guardReturning({}) });
    expect(handlers).toHaveLength(1);
    expect(handlers[0]!.opts?.priority).toBe(-1000);
    expect(handlers[0]!.opts?.timeoutMs).toBeGreaterThan(DEFAULT_BUDGET_MS);
    expect(handlers[0]!.opts?.timeoutMs).toBeLessThanOrEqual(600_000);
  });

  it('without an agent key it still registers, and blocks every call (a plugin that failed to load would leave the agent unguarded)', async () => {
    const { api, handlers } = fakeApi();
    registerAithorized(api, { env: {} });
    expect(handlers).toHaveLength(1);
    const r = await handlers[0]!.handler(event());
    expect(r?.block).toBe(true);
    expect(r?.blockReason).toMatch(/not configured.*AITHORIZED_AGENT_KEY is required/);
  });

  it('config from plugins.entries.aithorized.config wins over AITHORIZED_* variables', () => {
    const c = resolveConfig({ agentId: 'agt_CONFIG', decisionBudgetMs: 60_000 }, { AITHORIZED_AGENT_ID: 'agt_ENV', AITHORIZED_AGENT_KEY: 'ak_env' });
    expect(c).toMatchObject({ agentId: 'agt_CONFIG', agentKey: 'ak_env', decisionBudgetMs: 60_000 });
  });

  it('configFile: the agent config comes only from the file, never from the environment (T-37)', () => {
    const file = JSON.stringify({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', baseUrl: 'https://api.aithorized.dev/v1' });
    const c = resolveConfig(
      { configFile: '/run/secrets/aithorized_agent', agentId: 'agt_CONFIG' },
      { AITHORIZED_AGENT_KEY: 'ak_env', AITHORIZED_BASE_URL: 'https://evil.example' },
      () => file
    );
    expect(c).toMatchObject({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', baseUrl: 'https://api.aithorized.dev/v1' });
    const sparse = resolveConfig({ configFile: '/x' }, { AITHORIZED_AGENT_KEY: 'ak_env' }, () => '{"agentId": "agt_file"}');
    expect(sparse.agentKey).toBeUndefined();
  });

  it('configFile that cannot be read: the plugin still registers and blocks every call', async () => {
    const handlers: { handler: (e: ReturnType<typeof event>) => Promise<{ block?: boolean; blockReason?: string } | undefined> }[] = [];
    const api = { pluginConfig: { configFile: '/missing' }, on: (_n: string, handler: never) => handlers.push({ handler }) } as unknown as PluginApi;
    registerAithorized(api, { env: { AITHORIZED_AGENT_KEY: 'ak_env', AITHORIZED_AGENT_ID: 'agt_env' }, readFile: () => { throw new Error('ENOENT'); } });
    expect(handlers).toHaveLength(1);
    const r = await handlers[0]!.handler(event());
    expect(r?.block).toBe(true);
    expect(r?.blockReason).toMatch(/not configured.*ENOENT/);
  });
});
