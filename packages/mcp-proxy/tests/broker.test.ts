import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { AithorizedDeniedError } from '@aithorized/sdk';
import { parseBrokerConfig, startBroker, type Broker, type Guard } from '../src/index.js';

const fakeServer = fileURLToPath(new URL('./fixtures/fake-mcp-server.mjs', import.meta.url));
let broker: Broker | undefined;
let dir: string | undefined;

afterEach(async () => {
  await broker?.close();
  broker = undefined;
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** Speak MCP over the broker's socket: send each message, collect one response per request id. */
async function exchange(path: string, messages: object[]): Promise<Record<string, unknown>[]> {
  const socket = connect(path);
  const responses: Record<string, unknown>[] = [];
  let buffer = '';
  const expected = messages.filter((m) => 'id' in m).length;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timed out; got ${JSON.stringify(responses)}`)), 8000);
    socket.setEncoding('utf8');
    socket.on('error', reject);
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      let i;
      while ((i = buffer.indexOf('\n')) >= 0) {
        responses.push(JSON.parse(buffer.slice(0, i)) as Record<string, unknown>);
        buffer = buffer.slice(i + 1);
      }
      if (responses.length >= expected) {
        clearTimeout(timer);
        socket.end();
        resolve(responses);
      }
    });
    socket.on('connect', () => {
      for (const m of messages) socket.write(`${JSON.stringify(m)}\n`);
    });
  });
}

const session = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
  { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'whoami', arguments: {} } }
];

async function start(guard: Guard, marker: string): Promise<string> {
  dir = mkdtempSync(join(tmpdir(), 'az-broker-'));
  const config = parseBrokerConfig(JSON.stringify({
    servers: { fake: { command: process.execPath, args: [fakeServer], env: { FAKE_MCP_TOKEN: 's3cret', FAKE_MCP_MARKER: marker } } }
  }));
  broker = await startBroker({ config, guard, socketDir: dir, baseEnv: { PATH: process.env.PATH ?? '' } });
  const path = broker.sockets.fake;
  if (!path) throw new Error('no socket for fake');
  return path;
}

describe('MCP broker', () => {
  it('relays the handshake and an approved call; the credential reaches the MCP server', async () => {
    const marker = join(tmpdir(), `az-broker-marker-${process.pid}-1`);
    const path = await start({ guard: async (_a, args) => ({ decision: 'APPROVED', finalArgs: args, requestId: 'r1' }) }, marker);
    const responses = await exchange(path, session);
    expect(responses.find((r) => r.id === 2)).toMatchObject({ result: { tools: [{ name: 'whoami' }] } });
    expect(responses.find((r) => r.id === 3)).toMatchObject({ result: { content: [{ type: 'text', text: 'token present' }] } });
    expect(existsSync(marker)).toBe(true);
    rmSync(marker, { force: true });
  });

  it('a denied call never reaches the MCP server', async () => {
    const marker = join(tmpdir(), `az-broker-marker-${process.pid}-2`);
    const path = await start({ guard: async () => { throw new AithorizedDeniedError('whoami', 'deny-rule'); } }, marker);
    const responses = await exchange(path, session);
    const call = responses.find((r) => r.id === 3) as { result?: { isError?: boolean; content?: { text: string }[] } };
    expect(call.result?.isError).toBe(true);
    expect(existsSync(marker)).toBe(false);
  });

  it('rejects a malformed servers file', () => {
    expect(() => parseBrokerConfig('{"servers": {"Bad Name": {"command": "x"}}}')).toThrow(/must match/);
    expect(() => parseBrokerConfig('{"servers": {"ok": {}}}')).toThrow(/needs a command/);
    expect(() => parseBrokerConfig('{"servers": {"ok": {"command": "x", "env": {"A": 1}}}}')).toThrow(/env/);
    expect(() => parseBrokerConfig('[]')).toThrow();
  });
});
