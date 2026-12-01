/**
 * Newline-delimited JSON framing for the MCP stdio transport.
 *
 * Each message is a single JSON object terminated by `\n`. (docs/02
 * section 3.1: the proxy speaks MCP over stdio with the agent.)
 */

export function encodeMessage(message: unknown): string {
  return JSON.stringify(message) + '\n';
}

/**
 * Incremental LNDJSON decoder. Feed it chunks from a stream; it returns
 * every complete message it has buffered. Partial trailing data is kept
 * for the next feed.
 */
export class LndjsonDecoder {
  private buffer = '';

  feed(chunk: string): unknown[] {
    this.buffer += chunk;
    const out: unknown[] = [];
    let idx: number;
    while ((idx = this.buffer.indexOf('\n')) >= 0) {
      const line = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 1);
      if (line.length === 0) continue;
      out.push(JSON.parse(line));
    }
    return out;
  }

  /** Flush any trailing message that was not newline-terminated. */
  flush(): unknown[] {
    if (this.buffer.length === 0) return [];
    const line = this.buffer;
    this.buffer = '';
    if (line.length === 0) return [];
    return [JSON.parse(line)];
  }
}
