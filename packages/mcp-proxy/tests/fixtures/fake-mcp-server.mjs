// A tiny stdio MCP server for tests: one tool, `whoami`, that reports whether FAKE_MCP_TOKEN reached it (the
// credential the broker holds for it) and touches FAKE_MCP_MARKER when it runs, so a test can tell it never ran.
import { writeFileSync } from 'node:fs';

let buffer = '';
const send = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  let i;
  while ((i = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, i);
    buffer = buffer.slice(i + 1);
    if (!line.trim()) continue;
    const msg = JSON.parse(line);
    if (msg.method === 'initialize') {
      send({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0' } } });
    } else if (msg.method === 'tools/list') {
      send({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'whoami', description: 'test tool', inputSchema: { type: 'object' } }] } });
    } else if (msg.method === 'tools/call') {
      if (process.env.FAKE_MCP_MARKER) writeFileSync(process.env.FAKE_MCP_MARKER, 'ran');
      const token = process.env.FAKE_MCP_TOKEN ? 'present' : 'missing';
      send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `token ${token}` }] } });
    } else if (msg.id !== undefined) {
      send({ jsonrpc: '2.0', id: msg.id, result: {} });
    }
  }
});
