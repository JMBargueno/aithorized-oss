import { spawn, type ChildProcess } from 'node:child_process';
import { LndjsonDecoder, encodeMessage } from './framing.js';
import type { MessageChannel } from './interceptor.js';
import type { JsonRpcMessage } from './jsonrpc.js';

/**
 * Options for spawning a downstream MCP server over stdio
 * (docs/02 section 3.1).
 *
 * `env` is the *complete* environment for the child — this is where the
 * downstream credentials live (credential isolation): they are handed to the
 * upstream process, never to the agent.
 */
export interface StdioUpstreamOptions {
  command: string;
  args?: string[];
  /** Run `command` through the shell (for command strings like "npx -y …"). */
  shell?: boolean;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  onMessage: (message: JsonRpcMessage) => void;
  onStderr?: (line: string) => void;
  onClose?: (code: number | null) => void;
}

/**
 * A MessageChannel backed by a spawned stdio MCP server.
 *
 * Messages to the child are LNDJSON-encoded to its stdin; its stdout is
 * decoded back and delivered to `onMessage`.
 */
export class StdioChildChannel implements MessageChannel {
  readonly child: ChildProcess;
  private readonly decoder = new LndjsonDecoder();
  private readonly onMessage: (message: JsonRpcMessage) => void;
  private readonly onStderr: ((line: string) => void) | undefined;
  private readonly onClose: ((code: number | null) => void) | undefined;

  constructor(options: StdioUpstreamOptions) {
    this.onMessage = options.onMessage;
    this.onStderr = options.onStderr;
    this.onClose = options.onClose;
    this.child = spawn(options.command, options.args ?? [], {
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: options.shell,
      env: options.env,
      cwd: options.cwd
    });

    const stdout = this.child.stdout;
    const stderr = this.child.stderr;
    if (stdout) {
      stdout.setEncoding('utf8');
      stdout.on('data', (chunk: string) => {
        for (const message of this.decoder.feed(chunk)) this.onMessage(message as JsonRpcMessage);
      });
    }
    if (stderr) {
      stderr.setEncoding('utf8');
      stderr.on('data', (chunk: string) => {
        for (const line of chunk.split('\n')) {
          if (line.trim()) this.onStderr?.(line.trim());
        }
      });
    }
    this.child.on('close', (code) => this.onClose?.(code));
  }

  /** Write a message to the upstream, awaiting the write (with backpressure). */
  async send(message: JsonRpcMessage): Promise<void> {
    const stdin = this.child.stdin;
    if (!stdin) throw new Error('upstream stdin is not open');
    const data = encodeMessage(message);
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => reject(err);
      const written = stdin.write(data, (err) => (err ? reject(err) : resolve()));
      if (!written) {
        stdin.once('drain', () => resolve());
        stdin.once('error', onError);
      }
    });
  }

  /** Close the upstream process. */
  close(): void {
    if (!this.child.killed) this.child.kill();
  }
}
