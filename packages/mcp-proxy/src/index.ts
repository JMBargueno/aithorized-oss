/**
 * @aithorized/mcp-proxy — an MCP proxy that re-exposes downstream MCP servers
 * unchanged and intercepts `tools/call` with the aithorized fail-closed
 * approval lifecycle (docs/02 section 3.1).
 */

export { McpProxy } from './interceptor.js';
export type { Guard, MessageChannel, McpProxyOptions, ToolGuardOptions } from './interceptor.js';

export { StdioChildChannel } from './upstream.js';
export type { StdioUpstreamOptions } from './upstream.js';

export { LndjsonDecoder, encodeMessage } from './framing.js';

export { isRequest, isResponse, isNotification, methodOf, requestIdOf, TOOLS_CALL, TOOLS_LIST } from './jsonrpc.js';
export type { JsonRpcMessage } from './jsonrpc.js';

export { rejectedToolResult, withModificationNote } from './tool-result.js';
export type { McpTextContent, McpToolResult } from './tool-result.js';

export { aithorizedConfigFromEnv, parseToolsJson } from './config.js';
export type { AithorizedEnv, McpProxyConfig, UpstreamSpec } from './config.js';

export { parseArgs, runCli } from './cli.js';
export type { ParsedArgs } from './cli.js';

export { parseBrokerConfig, socketPath, startBroker } from './broker.js';
export type { Broker, BrokerConfig, BrokerOptions, BrokerServer } from './broker.js';
