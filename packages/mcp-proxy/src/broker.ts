import { chmodSync, rmSync } from 'node:fs';
import { createServer, type Server, type Socket } from 'node:net';
import process from 'node:process';
import { LndjsonDecoder, encodeMessage } from './framing.js';
import { McpProxy, type Guard, type ToolGuardOptions } from './interceptor.js';
import type { JsonRpcMessage } from './jsonrpc.js';
import { socketPath } from './socket-path.js';
import { StdioChildChannel } from './upstream.js';

/**
 * The MCP broker (docs/05 T-38): the MCP proxy, run as its own user, out of the agent's reach.
 *
 * The stdio proxy runs as a child of the agent, so the downstream credentials it hands to each MCP server sit in a
 * process the agent owns (its environment is readable at /proc/<pid>/environ). The broker holds them instead: it runs
 * as another user, starts each MCP server itself, and listens on one unix socket per server. The agent's MCP client
 * reaches a server through `aithorized-mcp-connect <name>`, a bridge with no credentials, and every `tools/call` goes
 * through the same fail-closed approval lifecycle as the stdio proxy.
 */

/** One downstream MCP server, as the human configures it. */
export interface BrokerServer {
  /** The executable, or a whole command line when `args` is absent (run through the shell). */
  command: string;
  args?: string[];
  /** Credentials and settings for this server only. Never passed to the agent. */
  env?: Record<string, string>;
  cwd?: string;
  /** Per-tool guard overrides keyed by tool name. */
  tools?: Record<string, ToolGuardOptions>;
}

export interface BrokerConfig {
  servers: Record<string, BrokerServer>;
}

const NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** Parse and validate the broker's servers file (`{ "servers": { "<name>": { command, args?, env?, … } } }`). */
export function parseBrokerConfig(raw: string): BrokerConfig {
  const parsed = JSON.parse(raw) as { servers?: unknown };
  const servers = parsed?.servers;
  if (servers === null || typeof servers !== 'object' || Array.isArray(servers)) {
    throw new Error('the MCP servers file must be {"servers": {"<name>": {"command": …}}}');
  }
  for (const [name, server] of Object.entries(servers as Record<string, unknown>)) {
    if (!NAME.test(name)) throw new Error(`MCP server name "${name}" must match ${NAME.source}`);
    const s = server as Partial<BrokerServer> | null;
    if (!s || typeof s.command !== 'string' || s.command.length === 0) throw new Error(`MCP server "${name}" needs a command`);
    if (s.args !== undefined && (!Array.isArray(s.args) || s.args.some((a) => typeof a !== 'string'))) {
      throw new Error(`MCP server "${name}": args must be a list of strings`);
    }
    if (s.env !== undefined && (typeof s.env !== 'object' || s.env === null || Object.values(s.env).some((v) => typeof v !== 'string'))) {
      throw new Error(`MCP server "${name}": env must map names to strings`);
    }
  }
  return { servers: servers as Record<string, BrokerServer> };
}

export { socketPath };

export interface BrokerOptions {
  config: BrokerConfig;
  guard: Guard;
  socketDir: string;
  /** The base environment for every MCP server (PATH, HOME…); each server's own `env` is added on top. */
  baseEnv?: NodeJS.ProcessEnv;
  /** Unix socket file mode (POSIX only). Defaults to 0o660 (owner+group, never world-writable 0o666, PG-05). */
  socketMode?: number;
  /** Maximum concurrent connections per MCP server socket (prevents local fork-bomb DoS, PG-05). Default 16. */
  maxConnections?: number;
  log?: (line: string) => void;
}

const DEFAULT_SOCKET_MODE = 0o660;
const DEFAULT_MAX_CONNECTIONS = 16;

export interface Broker {
  sockets: Record<string, string>;
  close(): Promise<void>;
}

/** Start one socket per server. Each connection gets its own MCP server process and proxy. */
export async function startBroker(options: BrokerOptions): Promise<Broker> {
  const log = options.log ?? (() => {});
  const socketMode = options.socketMode ?? DEFAULT_SOCKET_MODE;
  const maxConnections = options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
  const servers: Server[] = [];
  const sockets: Record<string, string> = {};
  const live = new Set<Socket>();

  for (const [name, server] of Object.entries(options.config.servers)) {
    const path = socketPath(options.socketDir, name);
    if (process.platform !== 'win32') rmSync(path, { force: true });
    let activeForServer = 0;
    const listener = createServer((socket) => {
      if (activeForServer >= maxConnections) {
        log(`[aithorized-mcp-broker] ${name}: connection limit (${maxConnections}) reached; rejecting`);
        socket.destroy();
        return;
      }
      activeForServer++;
      live.add(socket);
      serveConnection(name, server, socket, options, log);
      socket.on('close', () => {
        activeForServer = Math.max(0, activeForServer - 1);
        live.delete(socket);
      });
    });
    await new Promise<void>((resolve, reject) => {
      listener.once('error', reject);
      listener.listen(path, () => resolve());
    });
    // Restrict socket to owner + group by default (PG-05).
    if (process.platform !== 'win32') chmodSync(path, socketMode);
    servers.push(listener);
    sockets[name] = path;
    log(`[aithorized-mcp-broker] ${name}: listening on ${path}`);
  }

  return {
    sockets,
    async close() {
      for (const socket of live) socket.destroy();
      await Promise.all(servers.map((s) => new Promise<void>((resolve) => s.close(() => resolve()))));
    }
  };
}

function serveConnection(name: string, server: BrokerServer, socket: Socket, options: BrokerOptions, log: (line: string) => void): void {
  const holder: { proxy: McpProxy | null } = { proxy: null };
  const env: NodeJS.ProcessEnv = { ...(options.baseEnv ?? {}), ...(server.env ?? {}) };
  const upstreamOptions: ConstructorParameters<typeof StdioChildChannel>[0] = {
    command: server.command,
    shell: server.args === undefined,
    env,
    onMessage: (message) => {
      void holder.proxy?.onUpstreamMessage(message);
    },
    onStderr: (line) => log(`[${name}] ${line}`),
    onClose: () => socket.end()
  };
  if (server.args) upstreamOptions.args = server.args;
  if (server.cwd) upstreamOptions.cwd = server.cwd;
  const upstream = new StdioChildChannel(upstreamOptions);
  upstream.child.on('error', (err) => {
    log(`[aithorized-mcp-broker] ${name}: could not start the MCP server: ${err.message}`);
    socket.destroy();
  });

  const proxyOptions: ConstructorParameters<typeof McpProxy>[0] = {
    guard: options.guard,
    upstream,
    emit: (message) => {
      if (!socket.destroyed) socket.write(encodeMessage(message));
    },
    log
  };
  if (server.tools) proxyOptions.tools = server.tools;
  holder.proxy = new McpProxy(proxyOptions);

  const decoder = new LndjsonDecoder();
  socket.setEncoding('utf8');
  socket.on('data', (chunk: string) => {
    let messages: unknown[];
    try {
      messages = decoder.feed(chunk);
    } catch {
      log(`[aithorized-mcp-broker] ${name}: malformed message from the agent; closing`);
      socket.destroy();
      return;
    }
    for (const message of messages) void holder.proxy?.onAgentMessage(message as JsonRpcMessage);
  });
  socket.on('close', () => upstream.close());
  socket.on('error', () => upstream.close());
}
