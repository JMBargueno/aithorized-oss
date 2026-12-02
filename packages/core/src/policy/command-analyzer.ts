export type CommandIntent = 'read' | 'write' | 'delete' | 'network' | 'exec';

export interface DetectedTool {
  name: string;
  subcommand?: string;
  runtime?: string;
  primary: boolean;
  glob: string;
}

export interface DetectedPath {
  path: string;
  sensitive: boolean;
}

export interface DetectedFile {
  path: string;
  name: string;
  access: 'read' | 'write' | 'delete' | 'exec' | 'unknown';
  sensitive: boolean;
}

export interface CommandPatternSuggestion {
  id: string;
  kind: 'tool' | 'path' | 'file' | 'url';
  label: string;
  pattern: string;
  operator: 'glob' | 'regex';
}

export interface CommandAnalysis {
  tools: DetectedTool[];
  paths: DetectedPath[];
  files: DetectedFile[];
  urls: string[];
  urlHosts: string[];
  flags: string[];
  intents: CommandIntent[];
  hasSensitiveTarget: boolean;
  suggestions: CommandPatternSuggestion[];
}

const SHELL_NOISE = new Set(['cd', 'echo', 'printf', 'export', 'set', 'unset', 'true', 'false', 'exit', 'return', 'test', '[']);
const SHELL_WRAPPERS = new Set(['sudo', 'env', 'nohup', 'time', 'command', 'nice', 'ionice']);
const SHELL_RUNTIMES = new Set(['python', 'python3', 'node', 'bash', 'sh', 'zsh', 'npx', 'tsx', 'uv', 'ruby', 'perl', 'php']);
const PIPE_FILTERS = new Set(['head', 'tail', 'wc', 'sort', 'uniq', 'tr', 'cut', 'tee', 'less', 'more', 'cat', 'xargs']);

const READ_TOOLS = new Set(['cat', 'head', 'tail', 'less', 'more', 'grep', 'rg', 'find', 'ls', 'stat', 'read', 'get', 'list', 'psql', 'sqlite3']);
const WRITE_TOOLS = new Set(['cp', 'mv', 'tee', 'mkdir', 'touch', 'chmod', 'chown', 'ln', 'sed', 'awk', 'tar', 'unzip', 'zip']);
const DELETE_TOOLS = new Set(['rm', 'rmdir', 'unlink', 'shred']);
const NETWORK_TOOLS = new Set(['curl', 'wget', 'ssh', 'scp', 'rsync', 'nc', 'ncat', 'fetch', 'ping', 'dig']);

const READ_SUBCOMMANDS = new Set(['read', 'get', 'list', 'show', 'status', 'log', 'diff', 'search', 'inspect', 'view', 'describe']);
const WRITE_SUBCOMMANDS = new Set(['write', 'create', 'update', 'put', 'post', 'apply', 'push', 'install', 'add', 'set', 'deploy', 'send']);
const DELETE_SUBCOMMANDS = new Set(['delete', 'remove', 'rm', 'drop', 'destroy', 'purge', 'revoke', 'terminate', 'kill']);

const FLAGS_WITH_VALUE = new Set([
  '-c', '-f', '-o', '-i', '-d', '-n', '-m', '-p', '-u', '-H', '-X', '-C',
  '--account', '--config', '--dir', '--file', '--output', '--input', '--profile',
  '--region', '--namespace', '--project', '--filter', '--format', '--header', '--data'
]);

const KNOWN_FILE_EXT = /\.(py|sh|bash|zsh|js|mjs|cjs|ts|tsx|jsx|json|ya?ml|toml|ini|conf|cfg|env|sql|log|txt|csv|md|xml|html|css|pem|key|crt|db|sqlite)$/i;
const KNOWN_DOTFILES = /^\.(env(\..+)?|gitignore|npmrc|bashrc|zshrc|profile)$/i;
const SENSITIVE_PATTERN = /(^|\/)(\.ssh|\.aws|\.gnupg|\.hermes|\.env(\.|$)|etc\/|id_rsa|id_ed25519|credentials|secrets?|\.pem$|\.key$)/i;

function unquote(token: string): string {
  if (token.length >= 2) {
    const first = token[0];
    const last = token[token.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return token.slice(1, -1);
    }
  }
  return token;
}

function basenameOf(p: string): string {
  const cleaned = p.replace(/[\\/]+$/, '');
  const parts = cleaned.split(/[\\/]/);
  return parts[parts.length - 1] || cleaned;
}

function dirnameOf(p: string): string | null {
  const idx = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
  if (idx <= 0) return idx === 0 ? '/' : null;
  const dir = p.slice(0, idx);
  return dir && dir !== '.' ? dir : null;
}

function isSensitive(p: string): boolean {
  return SENSITIVE_PATTERN.test(p.replace(/\\/g, '/'));
}

function isUrl(token: string): boolean {
  return /^(https?|s3|gs):\/\/\S+/i.test(token);
}

/** Split command string into segments on `&&`, `||`, `;`, `|`, `\n` outside quotes. */
export function splitShellSegments(command: string): { segment: string; piped: boolean }[] {
  const out: { segment: string; piped: boolean }[] = [];
  let buf = '';
  let quote: '"' | "'" | null = null;
  let piped = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i] ?? '';
    const next = command[i + 1] ?? '';

    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < command.length) {
        buf += ch + next;
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      buf += ch;
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      buf += ch;
      continue;
    }

    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (buf.trim()) out.push({ segment: buf.trim(), piped });
      buf = '';
      piped = false;
      i++;
      continue;
    }

    if (ch === ';' || ch === '\n') {
      if (buf.trim()) out.push({ segment: buf.trim(), piped });
      buf = '';
      piped = false;
      continue;
    }

    if (ch === '|') {
      if (buf.trim()) out.push({ segment: buf.trim(), piped });
      buf = '';
      piped = true;
      continue;
    }

    buf += ch;
  }

  if (buf.trim()) out.push({ segment: buf.trim(), piped });
  return out;
}

/** Tokenize a single shell segment respecting quotes and escapes. */
export function tokenizeSegment(segment: string): string[] {
  const tokens: string[] = [];
  let buf = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i] ?? '';
    const next = segment[i + 1] ?? '';

    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < segment.length) {
        buf += next;
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }

    if (/\s/.test(ch)) {
      if (buf.length > 0) {
        tokens.push(buf);
        buf = '';
      }
      continue;
    }

    buf += ch;
  }

  if (buf.length > 0) tokens.push(buf);
  return tokens;
}

function classifyFileToken(token: string): 'file' | 'path' | 'none' {
  const t = token.replace(/^@/, '');
  if (!t || t === '~' || t === '.' || t === '..' || t === '/dev/null' || isUrl(t)) return 'none';
  if (/^[0-9]+$/.test(t)) return 'none';

  const looksLikePath = t.startsWith('/') || t.startsWith('~/') || t.startsWith('./') || t.startsWith('../') || /^[A-Za-z]:[\\/]/.test(t) || t.includes('/');
  const base = basenameOf(t);

  if (t.endsWith('/') || t.endsWith('\\')) return 'path';
  if (KNOWN_FILE_EXT.test(base) || KNOWN_DOTFILES.test(base)) return 'file';
  if (looksLikePath) return 'path';
  return 'none';
}

/** Analyze a shell command string for tools, subcommands, paths, files, URLs, flags, and intents. */
export function analyzeCommand(command: string, depth = 0): CommandAnalysis {
  const tools: DetectedTool[] = [];
  const pathMap = new Map<string, DetectedPath>();
  const fileMap = new Map<string, DetectedFile>();
  const urlSet = new Set<string>();
  const flagSet = new Set<string>();
  const intentSet = new Set<CommandIntent>();

  const recordPath = (rawPath: string) => {
    const p = rawPath.replace(/[\\/]+$/, '') || '/';
    if (!p || p === '.' || p === '~' || p === '/dev' || p === '/dev/null') return;
    if (!pathMap.has(p)) pathMap.set(p, { path: p, sensitive: isSensitive(p) });
  };

  const recordFile = (rawFile: string, access: DetectedFile['access']) => {
    const cleaned = rawFile.replace(/^@/, '');
    if (!cleaned || cleaned === '/dev/null') return;
    const existing = fileMap.get(cleaned);
    if (!existing) {
      fileMap.set(cleaned, {
        path: cleaned,
        name: basenameOf(cleaned),
        access,
        sensitive: isSensitive(cleaned)
      });
    } else if (existing.access === 'unknown' && access !== 'unknown') {
      existing.access = access;
    }
    const dir = dirnameOf(cleaned);
    if (dir) recordPath(dir);
  };

  const inspectToken = (raw: string, defaultAccess: DetectedFile['access']) => {
    const t = unquote(raw);
    if (!t || t === '/dev/null') return;
    if (isUrl(t)) {
      urlSet.add(t);
      intentSet.add('network');
      return;
    }
    const kind = classifyFileToken(t);
    if (kind === 'file') recordFile(t, defaultAccess);
    else if (kind === 'path') recordPath(t);
  };

  const mergeSubAnalysis = (sub: CommandAnalysis) => {
    for (const tool of sub.tools) tools.push(tool);
    for (const p of sub.paths) if (!pathMap.has(p.path)) pathMap.set(p.path, p);
    for (const f of sub.files) if (!fileMap.has(f.path)) fileMap.set(f.path, f);
    for (const u of sub.urls) urlSet.add(u);
    for (const fl of sub.flags) flagSet.add(fl);
    for (const i of sub.intents) intentSet.add(i);
  };

  // Extract $(...) subshells recursively (bounded depth)
  if (depth < 2) {
    const subshellRe = /\$\(([^()]+)\)/g;
    let m: RegExpExecArray | null;
    while ((m = subshellRe.exec(command)) !== null) {
      if (m[1]) mergeSubAnalysis(analyzeCommand(m[1], depth + 1));
    }
  }

  for (const { segment, piped } of splitShellSegments(command)) {
    const tokens = tokenizeSegment(segment);
    let idx = 0;

    // Strip VAR=val env prefixes
    while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx] ?? '')) {
      const eqPos = (tokens[idx] ?? '').indexOf('=');
      inspectToken((tokens[idx] ?? '').slice(eqPos + 1), 'unknown');
      idx++;
    }

    // Strip sudo / env / nohup wrappers
    while (idx < tokens.length && SHELL_WRAPPERS.has(basenameOf(tokens[idx] ?? '').toLowerCase())) {
      const wrapperName = basenameOf(tokens[idx] ?? '').toLowerCase();
      if (wrapperName === 'sudo') flagSet.add('sudo');
      idx++;
      while (idx < tokens.length && (tokens[idx] ?? '').startsWith('-')) {
        flagSet.add(tokens[idx] ?? '');
        idx++;
      }
    }

    const headRaw = tokens[idx];
    if (!headRaw) continue;
    const headBase = basenameOf(headRaw).toLowerCase();

    // Handle `cd <dir>` by recording its path, then skip noise
    if (headBase === 'cd') {
      const target = tokens[idx + 1];
      if (target) inspectToken(target, 'read');
      continue;
    }
    if (SHELL_NOISE.has(headBase)) continue;

    // Handle redirections across the segment
    const cleanTokens: string[] = [];
    for (let i = idx; i < tokens.length; i++) {
      const tok = tokens[i] ?? '';
      const redirMatch = tok.match(/^(?:\d*)(>>|>|<)(.*)$/);
      if (redirMatch) {
        const op = redirMatch[1];
        const inlineTarget = redirMatch[2];
        const target = inlineTarget || tokens[i + 1];
        if (!inlineTarget && target) i++;
        if (target && target !== '/dev/null' && !target.startsWith('&')) {
          const access: DetectedFile['access'] = op === '<' ? 'read' : 'write';
          inspectToken(target, access);
          intentSet.add(access === 'read' ? 'read' : 'write');
        }
        continue;
      }
      cleanTokens.push(tok);
    }

    const cmdToken = cleanTokens[0];
    if (!cmdToken) continue;
    const cmdName = basenameOf(cmdToken);
    const cmdLower = cmdName.toLowerCase();

    // Handle `bash -c "..."` / `sh -c "..."` inline scripts recursively
    if ((cmdLower === 'bash' || cmdLower === 'sh' || cmdLower === 'zsh') && depth < 2) {
      const cIdx = cleanTokens.indexOf('-c');
      const inlineScript = cIdx !== -1 ? cleanTokens[cIdx + 1] : undefined;
      if (inlineScript) {
        intentSet.add('exec');
        mergeSubAnalysis(analyzeCommand(inlineScript, depth + 1));
        continue;
      }
    }

    let toolName = cmdName;
    let runtime: string | undefined;
    let argStart = 1;

    // Resolve script target for runtimes (python3 ~/.hermes/bin/mailguard.py ...)
    if (SHELL_RUNTIMES.has(cmdLower)) {
      intentSet.add('exec');
      for (let i = 1; i < cleanTokens.length; i++) {
        const arg = cleanTokens[i] ?? '';
        if (arg.startsWith('-')) {
          flagSet.add(arg);
          if ((arg === '-c' || arg === '-e') && depth < 2) {
            // Inline python/node snippet; keep runtime as tool
            break;
          }
          continue;
        }
        runtime = cmdName;
        toolName = basenameOf(arg);
        recordFile(arg, 'exec');
        argStart = i + 1;
        break;
      }
    }

    // Determine default file access from tool
    let defaultAccess: DetectedFile['access'] = 'unknown';
    if (DELETE_TOOLS.has(cmdLower)) {
      defaultAccess = 'delete';
      intentSet.add('delete');
    } else if (WRITE_TOOLS.has(cmdLower)) {
      defaultAccess = 'write';
      intentSet.add('write');
    } else if (NETWORK_TOOLS.has(cmdLower)) {
      defaultAccess = 'read';
      intentSet.add('network');
    } else if (READ_TOOLS.has(cmdLower)) {
      defaultAccess = 'read';
      intentSet.add('read');
    }

    // Scan remaining args for subcommand, flags, files, paths, URLs
    let subcommand: string | undefined;
    for (let i = argStart; i < cleanTokens.length; i++) {
      const arg = cleanTokens[i] ?? '';
      if (arg.startsWith('-') && arg.length > 1) {
        const eqIdx = arg.indexOf('=');
        const flagName = eqIdx !== -1 ? arg.slice(0, eqIdx) : arg;
        flagSet.add(flagName);
        if (eqIdx !== -1) {
          inspectToken(arg.slice(eqIdx + 1), defaultAccess);
        } else if (FLAGS_WITH_VALUE.has(arg) && i + 1 < cleanTokens.length) {
          const val = cleanTokens[i + 1] ?? '';
          inspectToken(val, defaultAccess);
          i++;
        }
        continue;
      }

      if (isUrl(arg) || classifyFileToken(arg) !== 'none') {
        inspectToken(arg, defaultAccess);
        continue;
      }

      if (!subcommand && /^[a-zA-Z][a-zA-Z0-9_-]{1,24}$/.test(arg)) {
        subcommand = arg;
        const subLower = arg.toLowerCase();
        if (READ_SUBCOMMANDS.has(subLower)) intentSet.add('read');
        else if (WRITE_SUBCOMMANDS.has(subLower)) intentSet.add('write');
        else if (DELETE_SUBCOMMANDS.has(subLower)) intentSet.add('delete');
      }
    }

    const isPipeFilter = piped && PIPE_FILTERS.has(cmdLower) && !runtime;
    const glob = subcommand ? `*${toolName}*${subcommand}*` : `*${toolName}*`;

    tools.push({
      name: toolName,
      ...(subcommand ? { subcommand } : {}),
      ...(runtime ? { runtime } : {}),
      primary: !isPipeFilter,
      glob
    });
  }

  // Deduplicate tools by name+subcommand, prioritizing primary tools
  const dedupTools: DetectedTool[] = [];
  const seenToolKey = new Set<string>();
  for (const t of [...tools.filter((x) => x.primary), ...tools.filter((x) => !x.primary)]) {
    const k = `${t.name}:${t.subcommand ?? ''}`;
    if (!seenToolKey.has(k)) {
      seenToolKey.add(k);
      dedupTools.push(t);
    }
  }

  const paths = [...pathMap.values()];
  const files = [...fileMap.values()];
  const urls = [...urlSet];
  const urlHostSet = new Set<string>();
  for (const u of urls) {
    try {
      const parsed = new URL(u);
      if (parsed.host) urlHostSet.add(parsed.host);
    } catch {
      // ignore unparseable URLs
    }
  }
  const urlHosts = [...urlHostSet];
  const flags = [...flagSet];
  const intents = [...intentSet];
  const hasSensitiveTarget = paths.some((p) => p.sensitive) || files.some((f) => f.sensitive);

  // Build ranked, deduplicated pattern suggestions
  const suggestions: CommandPatternSuggestion[] = [];
  const seenPatterns = new Set<string>();
  const pushSuggestion = (s: Omit<CommandPatternSuggestion, 'id'>) => {
    if (seenPatterns.has(s.pattern)) return;
    seenPatterns.add(s.pattern);
    suggestions.push({ id: `sug_${suggestions.length}`, ...s });
  };

  for (const t of dedupTools.filter((x) => x.primary)) {
    pushSuggestion({ kind: 'tool', label: t.name, pattern: `*${t.name}*`, operator: 'glob' });
    if (t.subcommand) {
      pushSuggestion({ kind: 'tool', label: `${t.name} ${t.subcommand}`, pattern: `*${t.name}*${t.subcommand}*`, operator: 'glob' });
    }
  }
  for (const f of files) {
    pushSuggestion({ kind: 'file', label: f.name, pattern: `*${f.path}*`, operator: 'glob' });
  }
  for (const p of paths) {
    pushSuggestion({ kind: 'path', label: p.path, pattern: `*${p.path}/*`, operator: 'glob' });
  }
  for (const u of urls) {
    try {
      const parsed = new URL(u);
      pushSuggestion({ kind: 'url', label: parsed.host, pattern: `*${parsed.host}/*`, operator: 'glob' });
    } catch {
      pushSuggestion({ kind: 'url', label: u.slice(0, 28), pattern: `*${u}*`, operator: 'glob' });
    }
  }

  return { tools: dedupTools, paths, files, urls, urlHosts, flags, intents, hasSensitiveTarget, suggestions };
}
