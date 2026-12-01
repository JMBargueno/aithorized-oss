/**
 * @aithorized/hook — Claude Code `PreToolUse` hook (docs/02 section 3.3).
 *
 * Gates a tool call with the aithorized fail-closed approval lifecycle and
 * returns a `permissionDecision` to Claude Code: `deny` (with human feedback)
 * on rejection, `allow` (with `updatedInput`) on a modified approval.
 */

export { runHook } from './handler.js';
export type { Guard, HookRunOptions, HookResult, ToolGuardOptions } from './handler.js';

export { parseHookPayload } from './payload.js';
export type { ClaudePreToolUsePayload } from './payload.js';

export { allowOutput, denyOutput } from './output.js';
export type { HookOutput, HookSpecificOutput, PermissionDecision } from './output.js';

export { aithorizedConfigFromEnv, parseToolsJson } from './config.js';
export type { AithorizedEnv } from './config.js';

export { readStdin, runHookCli } from './cli.js';

export { parseGenericPayload, runGeneric } from './generic.js';
export type { GenericDecision, GenericPayload } from './generic.js';

export { agentEnvFrom, parseAgentConfigFile, readAgentConfigFile } from './config-file.js';
export type { AgentConfigFile } from './config-file.js';
