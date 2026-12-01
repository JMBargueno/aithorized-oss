import { describe, expect, it } from 'vitest';
import {
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedRejectedError
} from '@aithorized/sdk';
import { McpProxy, type Guard, type MessageChannel, type ToolGuardOptions } from '../src/index.js';
import type { JsonRpcMessage } from '../src/jsonrpc.js';

class FakeChannel implements MessageChannel {
  sent: JsonRpcMessage[] = [];
  async send(message: JsonRpcMessage): Promise<void> {
    this.sent.push(message);
  }
}

function makeProxy(guard: Guard, upstream: MessageChannel, tools?: Record<string, ToolGuardOptions>) {
  const emitted: JsonRpcMessage[] = [];
  const proxy = new McpProxy({
    guard,
    upstream,
    emit: (message) => {
      emitted.push(message);
    },
    ...(tools ? { tools } : {})
  });
  return { proxy, emitted };
}

const toolCall = (id: number, name: string, args: unknown): JsonRpcMessage => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: args }
});

describe('McpProxy', () => {
  it('approve: forwards the call with the same args and relays the upstream result', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy(
      { guard: async (_action, args) => ({ decision: 'APPROVED', finalArgs: args, requestId: 'req_1' }) },
      upstream
    );
    await proxy.onAgentMessage(toolCall(1, 'sql.execute', { q: 'DELETE FROM t' }));
    expect(upstream.sent).toHaveLength(1);
    expect(upstream.sent[0]).toMatchObject({
      id: 1,
      method: 'tools/call',
      params: { name: 'sql.execute', arguments: { q: 'DELETE FROM t' } }
    });

    await proxy.onUpstreamMessage({ jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: '100 rows' }] } });
    expect(emitted).toHaveLength(1);
    expect(emitted[0]).toMatchObject({ id: 1, result: { content: [{ type: 'text', text: '100 rows' }] } });
  });

  it('modified: forwards the edited args and prepends a modification note', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({
      guard: async () => ({
        decision: 'MODIFIED_APPROVED',
        finalArgs: { chargeId: 'c', amount: 20000 },
        modifiedPaths: ['/amount'],
        requestId: 'req_2'
      })
    }, upstream);
    await proxy.onAgentMessage(toolCall(2, 'stripe.refund', { chargeId: 'c', amount: 45000 }));
    expect(upstream.sent[0]?.params).toMatchObject({
      name: 'stripe.refund',
      arguments: { chargeId: 'c', amount: 20000 }
    });

    await proxy.onUpstreamMessage({ jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: 'Refunded' }] } });
    const result = emitted[0]?.result as { content: { type: string; text: string }[] };
    expect(result.content).toHaveLength(2);
    expect(result.content[0]?.text).toContain('/amount changed from 45000 to 20000');
    expect(result.content[1]?.text).toBe('Refunded');
  });

  it('rejected: returns the error tool result and never calls upstream', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({
      guard: async () => {
        throw new AithorizedRejectedError('sql.execute', 'Take a backup first.');
      }
    }, upstream);
    await proxy.onAgentMessage(toolCall(3, 'sql.execute', { q: 'x' }));
    expect(upstream.sent).toHaveLength(0);
    expect(emitted).toHaveLength(1);
    const result = emitted[0]?.result as { isError: boolean; content: { text: string }[] };
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain('Take a backup first.');
  });

  it('expired: fails closed with the fixed message and no upstream call', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({
      guard: async () => {
        throw new AithorizedExpiredError('stripe.refund', 'req_4');
      }
    }, upstream);
    await proxy.onAgentMessage(toolCall(4, 'stripe.refund', { chargeId: 'c' }));
    expect(upstream.sent).toHaveLength(0);
    const result = emitted[0]?.result as { isError: boolean; _meta?: { aithorized: { status: string; requestId?: string } } };
    expect(result.isError).toBe(true);
    expect(result._meta?.aithorized.status).toBe('EXPIRED');
    expect(result._meta?.aithorized.requestId).toBe('req_4');
  });

  it('local DENY: fails closed without an upstream call', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({
      guard: async () => {
        throw new AithorizedDeniedError('dangerous.op', 'deny-rule');
      }
    }, upstream);
    await proxy.onAgentMessage(toolCall(5, 'dangerous.op', {}));
    expect(upstream.sent).toHaveLength(0);
    expect((emitted[0]?.result as { isError: boolean }).isError).toBe(true);
  });

  it('tools/list: transparent pass-through, response relayed unchanged', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({ guard: async () => ({ decision: 'ALLOW', finalArgs: {} }) }, upstream);
    await proxy.onAgentMessage({ jsonrpc: '2.0', id: 6, method: 'tools/list', params: {} });
    expect(upstream.sent).toHaveLength(1);
    expect(upstream.sent[0]).toMatchObject({ id: 6, method: 'tools/list' });

    await proxy.onUpstreamMessage({ jsonrpc: '2.0', id: 6, result: { tools: [{ name: 'sql.execute' }] } });
    expect(emitted[0]).toMatchObject({ id: 6, result: { tools: [{ name: 'sql.execute' }] } });
  });

  it('notifications: forwarded to the upstream, no response expected', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy({ guard: async () => ({ decision: 'ALLOW', finalArgs: {} }) }, upstream);
    await proxy.onAgentMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(upstream.sent).toHaveLength(1);
    expect(emitted).toHaveLength(0);
  });

  it('upstream tool error is relayed unchanged (not wrapped in a modification note)', async () => {
    const upstream = new FakeChannel();
    const { proxy, emitted } = makeProxy(
      { guard: async (_a, args) => ({ decision: 'APPROVED', finalArgs: args, requestId: 'req_7' }) },
      upstream
    );
    await proxy.onAgentMessage(toolCall(7, 'sql.execute', { q: 'x' }));
    await proxy.onUpstreamMessage({ jsonrpc: '2.0', id: 7, error: { code: -32000, message: 'db down' } });
    expect(emitted[0]).toMatchObject({ id: 7, error: { code: -32000, message: 'db down' } });
  });

  it('per-tool editableFields are passed to the guard', async () => {
    const upstream = new FakeChannel();
    let seenOptions: unknown;
    const { proxy } = makeProxy(
      { guard: async (_a, _args, options) => { seenOptions = options; return { decision: 'APPROVED', finalArgs: _args }; } },
      upstream,
      { 'stripe.refund': { editableFields: [{ path: '/amount', type: 'integer', max: 45000 }] } }
    );
    await proxy.onAgentMessage(toolCall(8, 'stripe.refund', { chargeId: 'c', amount: 45000 }));
    expect(seenOptions).toMatchObject({ editableFields: [{ path: '/amount', type: 'integer', max: 45000 }] });
  });
});
