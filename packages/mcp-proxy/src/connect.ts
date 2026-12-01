import { connect } from 'node:net';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { socketPath } from './socket-path.js';

/**
 * aithorized-mcp-connect <name> [--socket-dir <dir>]
 *
 * The agent's side of the MCP broker: an stdio MCP server, as far as the agent's MCP client can tell, that relays
 * every byte to the broker's socket for <name>. It holds no credentials and decides nothing.
 */
export const DEFAULT_SOCKET_DIR = '/run/aithorized-mcp';

export function runConnect(argv: string[]): void {
  const name = argv.find((a, i) => !a.startsWith('--') && argv[i - 1] !== '--socket-dir');
  const dirIndex = argv.indexOf('--socket-dir');
  const dir = dirIndex === -1 ? DEFAULT_SOCKET_DIR : argv[dirIndex + 1];
  if (!name || !dir) {
    process.stderr.write('usage: aithorized-mcp-connect <name> [--socket-dir <dir>]\n');
    process.exit(2);
  }
  const socket = connect(socketPath(dir, name));
  socket.on('error', (err) => {
    process.stderr.write(`[aithorized-mcp-connect] ${name}: ${err.message}\n`);
    process.exit(1);
  });
  process.stdin.pipe(socket);
  socket.pipe(process.stdout);
  socket.on('close', () => process.exit(0));
  process.stdin.on('end', () => socket.end());
}

const entryPath = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (entryPath && import.meta.url === entryPath) runConnect(process.argv.slice(2));
