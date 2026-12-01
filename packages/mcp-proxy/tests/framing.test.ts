import { describe, expect, it } from 'vitest';
import { LndjsonDecoder, encodeMessage } from '../src/index.js';

describe('LNDJSON framing', () => {
  it('encodes a message on a single line', () => {
    expect(encodeMessage({ jsonrpc: '2.0', id: 1, method: 'ping' })).toBe(
      '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
    );
  });

  it('splits messages that arrive in separate chunks', () => {
    const decoder = new LndjsonDecoder();
    const a = encodeMessage({ id: 1, result: 'x' });
    const b = encodeMessage({ id: 2, result: 'y' });
    // Split mid-way through the first line.
    const splitAt = Math.floor(a.length / 2);
    expect(decoder.feed(a.slice(0, splitAt))).toEqual([]);
    const rest = [...decoder.feed(a.slice(splitAt, a.length)), ...decoder.feed(b)];
    expect(rest).toEqual([{ id: 1, result: 'x' }, { id: 2, result: 'y' }]);
  });

  it('handles multiple messages in one chunk', () => {
    const decoder = new LndjsonDecoder();
    const chunk = encodeMessage({ id: 1 }) + encodeMessage({ id: 2 }) + encodeMessage({ id: 3 });
    expect(decoder.feed(chunk)).toHaveLength(3);
  });

  it('ignores blank lines', () => {
    const decoder = new LndjsonDecoder();
    expect(decoder.feed('\n\n{"id":1}\n\n')).toEqual([{ id: 1 }]);
  });
});
