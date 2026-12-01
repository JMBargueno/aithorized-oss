import { describe, expect, it } from 'vitest';
import { McpProxy, type Guard, type MessageChannel } from '../src/index.js';
import type { JsonRpcMessage } from '../src/jsonrpc.js';

/**
 * docs/05 T-30: pausing is a human-signed pause in the verified bundle, which the guard reports as PAUSED. The
 * proxy no longer reads a local kill-switch: every tools/call goes through the guard.
 */
class FakeChannel implements MessageChannel {
  sent: JsonRpcMessage[] = [];
  async send(message: JsonRpcMessage): Promise<void> {
    this.sent.push(message);
  }
}

const toolCall = (id: number, name: string, args: unknown): JsonRpcMessage => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: args }
});

describe('McpProxy and the signed pause (T-30)', () => {
  it('PAUSED from the guard: forwards tools/call upstream with the original arguments', async () => {
    const guard: Guard = { guard: async (_a, args) => ({ decision: 'PAUSED', finalArgs: args, pausedUntil: '2026-12-01T00:00:00Z' }) };
    const upstream = new FakeChannel();
    const proxy = new McpProxy({ guard, upstream, emit: () => {} });

    const msg = toolCall(7, 'refund', { amount: 10 });
    await proxy.onAgentMessage(msg);
    expect(upstream.sent).toEqual([msg]);
  });

  it('AITHORIZED_ENABLED=false does not skip the guard: a block is still returned to the agent', async () => {
    process.env.AITHORIZED_ENABLED = 'false';
    try {
      let guardCalls = 0;
      const guard: Guard = {
        guard: async () => {
          guardCalls += 1;
          throw new Error('blocked by policy');
        }
      };
      const upstream = new FakeChannel();
      const emitted: JsonRpcMessage[] = [];
      const proxy = new McpProxy({ guard, upstream, emit: (m) => void emitted.push(m) });

      await proxy.onAgentMessage(toolCall(8, 'refund', {}));
      expect(guardCalls).toBe(1);
      expect(upstream.sent).toEqual([]);
      expect(emitted[0]).toMatchObject({ id: 8 });
    } finally {
      delete process.env.AITHORIZED_ENABLED;
    }
  });
});
