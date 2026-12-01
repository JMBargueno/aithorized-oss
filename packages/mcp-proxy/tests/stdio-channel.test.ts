import { describe, expect, it } from 'vitest';
import { StdioChildChannel } from '../src/index.js';

/** A minimal stdio echo "server": returns each LNDJSON line it reads. */
const echoScript =
  'process.stdin.on("data", (d) => { for (const l of d.toString().split("\\n")) if (l.trim()) process.stdout.write(l + "\\n"); });';

describe('StdioChildChannel', () => {
  it('round-trips a message through a spawned stdio child', async () => {
    let received: unknown = null;
    let resolveFn: (value: unknown) => void = () => {};
    const gotMessage = new Promise<unknown>((r) => {
      resolveFn = r;
    });

    const channel = new StdioChildChannel({
      command: process.execPath,
      args: ['-e', echoScript],
      onMessage: (message) => {
        received = message;
        resolveFn(received);
      }
    });

    await channel.send({ jsonrpc: '2.0', id: 1, method: 'ping', params: { roundtrip: 'ok' } });
    const result = await Promise.race([gotMessage, new Promise((r) => setTimeout(() => r(null), 5000))]);
    channel.close();

    expect(result).toMatchObject({ id: 1, method: 'ping', params: { roundtrip: 'ok' } });
  });
});
