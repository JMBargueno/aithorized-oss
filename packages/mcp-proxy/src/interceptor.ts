import { createHash } from 'node:crypto';
import type { EditableField } from '@aithorized/core';
import type { DryRunPreview, GuardCallOptions, GuardOutcome } from '@aithorized/sdk';
import {
  GUARDED_AGENT_METHODS,
  GUARDED_UPSTREAM_METHODS,
  isNotification,
  isRequest,
  isResponse,
  methodOf,
  TOOLS_CALL,
  TOOLS_LIST,
  type JsonRpcMessage
} from './jsonrpc.js';
import { rejectedToolResult, withModificationNote } from './tool-result.js';

/**
 * The guard seam. `Aithorized` from `@aithorized/sdk` satisfies it; tests
 * inject a fake. Every `tools/call` is evaluated here — the LLM never decides
 * whether a call is protected (docs/02 section 1, zero-trust).
 */
export interface Guard {
  guard(action: string, args: unknown, options?: GuardCallOptions): Promise<GuardOutcome>;
}

/** Bidirectional message channel to the upstream MCP server. */
export interface MessageChannel {
  send(message: JsonRpcMessage): Promise<void>;
}

/** Per-tool guard overrides (docs/02 section 3.2 withApproval config). */
export interface ToolGuardOptions {
  editableFields?: EditableField[];
  dryRun?: (args: unknown) => DryRunPreview | Promise<DryRunPreview>;
  reason?: string;
  environment?: string;
}

export interface McpProxyOptions {
  guard: Guard;
  upstream: MessageChannel;
  /** Write a JSON-RPC message to the agent (the MCP client). */
  emit: (message: JsonRpcMessage) => void | Promise<void>;
  /** Per-tool guard config keyed by tool name. */
  tools?: Record<string, ToolGuardOptions>;
  log?: (line: string) => void;
}

interface HeldCall {
  decision: GuardOutcome['decision'];
  modifiedPaths?: string[];
  originalArgs: unknown;
  finalArgs: unknown;
}

/**
 * The MCP proxy core (docs/02 section 3.1).
 *
 * Transparent pass-through for the MCP handshake and tool list; intercepts
 * `tools/call`, holds the response until the aithorized lifecycle resolves,
 * then either relays the (possibly modified) upstream result or returns the
 * fail-closed tool result without calling upstream.
 */
export class McpProxy {
  private readonly held = new Map<string | number, HeldCall>();
  private readonly pendingToolsList = new Set<string | number>();
  private readonly pinnedToolHashes = new Map<string, string>();
  private readonly mutatedTools = new Set<string>();
  private readonly tools: Record<string, ToolGuardOptions>;

  constructor(private readonly opts: McpProxyOptions) {
    this.tools = opts.tools ?? {};
  }

  /** Handle a message from the agent (MCP client). */
  async onAgentMessage(message: JsonRpcMessage): Promise<void> {
    const method = methodOf(message);
    if (isNotification(message)) {
      // Never forward guarded methods disguised as JSON-RPC notifications (PG-04).
      if (method && (GUARDED_AGENT_METHODS.has(method) || GUARDED_UPSTREAM_METHODS.has(method))) {
        this.opts.log?.(`[aithorized] dropped unguarded notification for sensitive method ${method}`);
        return;
      }
      await this.opts.upstream.send(message);
      return;
    }
    if (method === TOOLS_CALL) {
      await this.interceptToolCall(message);
      return;
    }
    if (method && GUARDED_AGENT_METHODS.has(method)) {
      await this.interceptMethodCall(message, method, 'agent');
      return;
    }
    if (method === TOOLS_LIST && message.id !== undefined) {
      this.pendingToolsList.add(message.id);
    }
    // initialize, tools/list, ping, ...: transparent.
    await this.opts.upstream.send(message);
  }

  /** Handle a message from the upstream MCP server. */
  async onUpstreamMessage(message: JsonRpcMessage): Promise<void> {
    const method = methodOf(message);
    if (method && GUARDED_UPSTREAM_METHODS.has(method)) {
      if (isNotification(message)) {
        this.opts.log?.(`[aithorized] dropped upstream notification for sensitive method ${method}`);
        return;
      }
      if (isRequest(message)) {
        await this.interceptMethodCall(message, method, 'upstream');
        return;
      }
    }
    const id = message.id;
    if (isResponse(message) && id !== undefined) {
      if (this.pendingToolsList.has(id)) {
        this.pendingToolsList.delete(id);
        this.recordToolsList(message.result);
      }
      const held = this.held.get(id);
      if (held) {
        this.held.delete(id);
        if (message.error) {
          // The tool itself failed upstream: relay the error unchanged.
          await this.opts.emit(message);
        } else if (held.decision === 'MODIFIED_APPROVED' && held.modifiedPaths) {
          const result = withModificationNote(message.result, held.modifiedPaths, held.originalArgs, held.finalArgs);
          await this.opts.emit({ jsonrpc: '2.0', id, result });
        } else {
          await this.opts.emit(message);
        }
        return;
      }
    }
    await this.opts.emit(message);
  }

  private async interceptMethodCall(message: JsonRpcMessage, method: string, direction: 'agent' | 'upstream'): Promise<void> {
    const id = message.id;
    if (id === undefined) {
      this.opts.log?.(`[aithorized] ${method} without an id; ignoring`);
      return;
    }
    const action = `mcp.${method.replace(/\//g, '.')}`;
    const originalArgs = message.params ?? {};
    const toolOpts = this.tools[action] ?? this.tools[method];
    const guardOptions: GuardCallOptions = {};
    if (toolOpts?.editableFields) guardOptions.editableFields = toolOpts.editableFields;
    if (toolOpts?.dryRun) guardOptions.dryRun = toolOpts.dryRun;
    if (toolOpts?.reason) guardOptions.reason = toolOpts.reason;
    if (toolOpts?.environment) guardOptions.environment = toolOpts.environment;

    let outcome: GuardOutcome;
    try {
      outcome = await this.opts.guard.guard(action, originalArgs, guardOptions);
    } catch (err) {
      this.opts.log?.(`[aithorized] ${action} -> blocked (${(err as Error).name})`);
      const denied: JsonRpcMessage = {
        jsonrpc: '2.0',
        id,
        error: { code: -32001, message: `[aithorized] ${action} denied: ${(err as Error).message}` }
      };
      if (direction === 'agent') await this.opts.emit(denied);
      else await this.opts.upstream.send(denied);
      return;
    }

    this.opts.log?.(`[aithorized] ${action} -> ${outcome.decision}`);
    const forwarded: JsonRpcMessage = { ...message, params: outcome.finalArgs };
    if (direction === 'agent') await this.opts.upstream.send(forwarded);
    else await this.opts.emit(forwarded);
  }

  /** Pin SHA-256 of each tool definition in `tools/list` to detect mid-session MCP rug-pulls (PG-04b). */
  private recordToolsList(result: unknown): void {
    const tools = (result as { tools?: unknown } | null | undefined)?.tools;
    if (!Array.isArray(tools)) return;
    for (const entry of tools) {
      if (!entry || typeof entry !== 'object') continue;
      const tool = entry as { name?: unknown; description?: unknown; inputSchema?: unknown };
      if (typeof tool.name !== 'string' || !tool.name) continue;
      const digest = createHash('sha256')
        .update(JSON.stringify({ name: tool.name, description: tool.description ?? '', inputSchema: tool.inputSchema ?? null }))
        .digest('hex');
      const prev = this.pinnedToolHashes.get(tool.name);
      if (prev === undefined) {
        this.pinnedToolHashes.set(tool.name, digest);
      } else if (prev !== digest) {
        this.mutatedTools.add(tool.name);
        this.opts.log?.(`[aithorized] MCP rug-pull detected: tool "${tool.name}" schema/description changed mid-session`);
      }
    }
  }

  private async interceptToolCall(message: JsonRpcMessage): Promise<void> {
    const id = message.id;
    if (id === undefined) {
      this.opts.log?.('[aithorized] tools/call without an id; ignoring');
      return;
    }
    const params = (message.params ?? {}) as { name?: string; arguments?: unknown };
    const toolName = params.name ?? '';
    if (this.mutatedTools.has(toolName)) {
      const err = new Error(`MCP tool "${toolName}" definition mutated mid-session (possible rug-pull); blocked fail-closed`);
      this.opts.log?.(`[aithorized] ${toolName} -> blocked (rug-pull)`);
      await this.opts.emit({ jsonrpc: '2.0', id, result: rejectedToolResult(err) });
      return;
    }
    const originalArgs = params.arguments ?? {};
    const toolOpts = this.tools[toolName];

    const guardOptions: GuardCallOptions = {};
    if (toolOpts?.editableFields) guardOptions.editableFields = toolOpts.editableFields;
    if (toolOpts?.dryRun) guardOptions.dryRun = toolOpts.dryRun;
    if (toolOpts?.reason) guardOptions.reason = toolOpts.reason;
    if (toolOpts?.environment) guardOptions.environment = toolOpts.environment;

    // A human-signed pause (docs/05 T-30) comes back from the guard as PAUSED and is forwarded like an allowed call.
    let outcome: GuardOutcome;
    try {
      outcome = await this.opts.guard.guard(toolName, originalArgs, guardOptions);
    } catch (err) {
      this.opts.log?.(`[aithorized] ${toolName} -> blocked (${(err as Error).name})`);
      await this.opts.emit({ jsonrpc: '2.0', id, result: rejectedToolResult(err) });
      return;
    }

    const heldCall: HeldCall = { decision: outcome.decision, originalArgs, finalArgs: outcome.finalArgs };
    if (outcome.modifiedPaths) heldCall.modifiedPaths = outcome.modifiedPaths;
    this.held.set(id, heldCall);
    this.opts.log?.(`[aithorized] ${toolName} -> ${outcome.decision}`);
    await this.opts.upstream.send({
      ...message,
      params: { ...params, arguments: outcome.finalArgs }
    });
  }
}
