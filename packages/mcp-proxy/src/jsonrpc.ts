/**
 * JSON-RPC 2.0 message helpers for the MCP proxy.
 *
 * MCP transports (stdio, Streamable HTTP) carry JSON-RPC 2.0. A message is
 * a Request (has `id` + `method`), a Notification (no `id`, has `method`),
 * or a Response (has `id`, no `method`).
 */

export interface JsonRpcMessage {
  jsonrpc?: '2.0';
  id?: string | number;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export function isRequest(msg: JsonRpcMessage): boolean {
  return 'method' in msg && msg.method !== undefined && ('id' in msg) && msg.id !== undefined;
}

export function isNotification(msg: JsonRpcMessage): boolean {
  return 'method' in msg && msg.method !== undefined && !('id' in msg);
}

export function isResponse(msg: JsonRpcMessage): boolean {
  return !('method' in msg) && ('id' in msg);
}

/**
 * Whether a message has a request id, and that id. Responses share the id of
 * the request they answer, so this is how the proxy correlates a held
 * `tools/call` with the upstream response.
 */
export function requestIdOf(msg: JsonRpcMessage): string | number | undefined {
  return msg.id;
}

/** The method name of a request or notification, else undefined. */
export function methodOf(msg: JsonRpcMessage): string | undefined {
  return msg.method;
}

/** The MCP method used to invoke a tool. */
export const TOOLS_CALL = 'tools/call';
export const TOOLS_LIST = 'tools/list';
/** Additional sensitive MCP methods that must pass through the policy gate (PG-04). */
export const RESOURCES_READ = 'resources/read';
export const RESOURCES_SUBSCRIBE = 'resources/subscribe';
export const PROMPTS_GET = 'prompts/get';
export const SAMPLING_CREATE_MESSAGE = 'sampling/createMessage';

export const GUARDED_AGENT_METHODS: ReadonlySet<string> = new Set([
  TOOLS_CALL,
  RESOURCES_READ,
  RESOURCES_SUBSCRIBE,
  PROMPTS_GET
]);

export const GUARDED_UPSTREAM_METHODS: ReadonlySet<string> = new Set([
  SAMPLING_CREATE_MESSAGE
]);
