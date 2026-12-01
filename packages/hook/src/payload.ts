/**
 * Claude Code `PreToolUse` hook payload (passed on stdin as JSON).
 *
 *   {
 *     "session_id": "...",
 *     "transcript_path": "...",
 *     "cwd": "...",
 *     "hook_event_name": "PreToolUse",
 *     "tool_name": "Bash",
 *     "tool_input": { ... }
 *   }
 */

export interface ClaudePreToolUsePayload {
  session_id?: string;
  transcript_path?: string;
  cwd?: string;
  hook_event_name?: string;
  /** The tool being called (set by Claude Code, not the LLM). */
  tool_name: string;
  /** The tool's input arguments, as the LLM produced them. */
  tool_input?: Record<string, unknown>;
}

/** Parse and validate a hook payload. Throws on invalid input (fail-closed). */
export function parseHookPayload(raw: string): ClaudePreToolUsePayload {
  const trimmed = raw.trim();
  if (trimmed.length === 0) throw new Error('hook payload is empty');
  const parsed = JSON.parse(trimmed) as Record<string, unknown>;
  if (parsed === null || typeof parsed !== 'object') throw new Error('hook payload is not an object');
  if (typeof parsed.tool_name !== 'string' || parsed.tool_name.length === 0) {
    throw new Error('hook payload is missing tool_name');
  }
  const toolInput = parsed.tool_input;
  if (toolInput !== undefined && (toolInput === null || typeof toolInput !== 'object')) {
    throw new Error('hook payload tool_input is not an object');
  }

  const result: ClaudePreToolUsePayload = { tool_name: parsed.tool_name };
  if (typeof parsed.session_id === 'string') result.session_id = parsed.session_id;
  if (typeof parsed.transcript_path === 'string') result.transcript_path = parsed.transcript_path;
  if (typeof parsed.cwd === 'string') result.cwd = parsed.cwd;
  if (typeof parsed.hook_event_name === 'string') result.hook_event_name = parsed.hook_event_name;
  if (toolInput) result.tool_input = toolInput as Record<string, unknown>;
  return result;
}
