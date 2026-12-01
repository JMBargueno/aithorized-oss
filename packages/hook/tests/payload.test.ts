import { describe, expect, it } from 'vitest';
import { parseHookPayload } from '../src/index.js';

describe('parseHookPayload', () => {
  it('parses a valid PreToolUse payload', () => {
    const raw = JSON.stringify({
      session_id: 'ses_1',
      hook_event_name: 'PreToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'rm -rf /' }
    });
    const payload = parseHookPayload(raw);
    expect(payload.tool_name).toBe('Bash');
    expect(payload.tool_input).toEqual({ command: 'rm -rf /' });
    expect(payload.session_id).toBe('ses_1');
  });

  it('allows a payload without tool_input', () => {
    const payload = parseHookPayload(JSON.stringify({ tool_name: 'Bash' }));
    expect(payload.tool_input).toBeUndefined();
  });

  it('throws on missing tool_name', () => {
    expect(() => parseHookPayload(JSON.stringify({ tool_input: {} }))).toThrowError(/tool_name/);
  });

  it('throws on empty or non-object input', () => {
    expect(() => parseHookPayload('   ')).toThrowError(/empty/);
    expect(() => parseHookPayload('42')).toThrowError(/not an object/);
  });
});
