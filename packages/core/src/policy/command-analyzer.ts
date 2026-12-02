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
  /** True when the command uses dynamic/obfuscated constructs (eval, unexpanded vars, pipe-to-shell, max depth, etc.). */
  opaque: boolean;
  /** Specific evasion/obfuscation signals detected during analysis. */
  evasionSignals: string[];
  suggestions: CommandPatternSuggestion[];
}

const SHELL_NOISE = new Set(['cd', 'echo', 'printf', 'export', 'set', 'unset', 'true', 'false', 'exit', 'return', 'test', '[', ':']);
const SHELL_WRAPPERS = new Set(['sudo', 'env', 'nohup', 'time', 'command', 'nice', 'ionice', 'exec']);
const SHELL_RUNTIMES = new Set(['python', 'python3', 'node', 'bash', 'sh', 'zsh', 'dash', 'ksh', 'npx', 'tsx', 'uv', 'ruby', 'perl', 'php']);
const PIPE_FILTERS = new Set(['head', 'tail', 'wc', 'sort', 'uniq', 'tr', 'cut', 'tee', 'less', 'more', 'cat']);
const EVAL_BUILTINS = new Set(['eval', 'source', '.']);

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

function normalizePath(raw: string): string {
  const unified = raw.replace(/\\/g, '/');
  if (!unified.includes('/..') && !unified.includes('../') && !unified.includes('/./') && !unified.includes('//')) {
    return unified;
  }
  const hasRoot = unified.startsWith('/');
  const hasHome = unified.startsWith('~/');
  const driveMatch = /^([A-Za-z]:)\//.exec(unified);
  const prefix = hasHome ? '~/' : driveMatch ? `${driveMatch[1]}/` : hasRoot ? '/' : '';
  const body = prefix ? unified.slice(prefix.length) : unified;
  const parts: string[] = [];
  for (const part of body.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (parts.length > 0 && parts[parts.length - 1] !== '..') {
        parts.pop();
      } else if (!hasRoot && !driveMatch) {
        parts.push('..');
      }
    } else {
      parts.push(part);
    }
  }
  return prefix + parts.join('/') || (hasRoot ? '/' : '.');
}

function isSensitive(p: string): boolean {
  return SENSITIVE_PATTERN.test(normalizePath(p));
}

function isUrl(token: string): boolean {
  return /^(https?|s3|gs):\/\/\S+/i.test(token);
}

/** Extract nested subshell / process-substitution / backtick inner commands outside single quotes. */
function extractEmbeddedCommands(command: string): { embedded: string[]; unclosed: boolean } {
  const embedded: string[] = [];
  let inSingle = false;
  let inDouble = false;
  let unclosed = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i] ?? '';
    const next = command[i + 1] ?? '';

    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '\\' && i + 1 < command.length) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = !inDouble;
      continue;
    }

    // Backtick command substitution: `...`
    if (ch === '`') {
      let j = i + 1;
      let inner = '';
      let closed = false;
      while (j < command.length) {
        const c = command[j] ?? '';
        if (c === '\\' && j + 1 < command.length) {
          inner += command[j + 1] ?? '';
          j += 2;
          continue;
        }
        if (c === '`') {
          closed = true;
          break;
        }
        inner += c;
        j++;
      }
      if (closed) {
        if (inner.trim()) embedded.push(inner.trim());
        i = j;
      } else {
        unclosed = true;
        if (inner.trim()) embedded.push(inner.trim());
        break;
      }
      continue;
    }

    // Balanced $(...), <(...), >(...)
    if ((ch === '$' || ch === '<' || ch === '>') && next === '(') {
      let depth = 1;
      let j = i + 2;
      let subSingle = false;
      let subDouble = false;
      while (j < command.length && depth > 0) {
        const c = command[j] ?? '';
        if (subSingle) {
          if (c === "'") subSingle = false;
        } else if (c === '\\' && j + 1 < command.length) {
          j += 2;
          continue;
        } else if (c === "'" && !subDouble) {
          subSingle = true;
        } else if (c === '"') {
          subDouble = !subDouble;
        } else if (!subDouble) {
          if (c === '(') depth++;
          else if (c === ')') depth--;
        }
        j++;
      }
      if (depth === 0) {
        const inner = command.slice(i + 2, j - 1).trim();
        if (inner) embedded.push(inner);
        i = j - 1;
      } else {
        unclosed = true;
        const inner = command.slice(i + 2).trim();
        if (inner) embedded.push(inner);
        break;
      }
    }
  }

  if (inSingle || inDouble) unclosed = true;
  return { embedded, unclosed };
}

function hasVarExpansion(token: string): boolean {
  return /\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\})/.test(token);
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

    if (ch === '\\' && i + 1 < segment.length) {
      buf += next;
      i++;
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

/** Analyze a shell command string for tools, subcommands, paths, files, URLs, flags, intents, and evasion signals. */
export function analyzeCommand(command: string, depth = 0): CommandAnalysis {
  const tools: DetectedTool[] = [];
  const pathMap = new Map<string, DetectedPath>();
  const fileMap = new Map<string, DetectedFile>();
  const urlSet = new Set<string>();
  const flagSet = new Set<string>();
  const intentSet = new Set<CommandIntent>();
  const evasionSet = new Set<string>();

  const recordPath = (rawPath: string) => {
    const normalized = normalizePath(rawPath).replace(/[\\/]+$/, '') || '/';
    if (!normalized || normalized === '.' || normalized === '~' || normalized === '/dev' || normalized === '/dev/null') return;
    if (!pathMap.has(normalized)) pathMap.set(normalized, { path: normalized, sensitive: isSensitive(normalized) });
  };

  const recordFile = (rawFile: string, access: DetectedFile['access']) => {
    const cleaned = normalizePath(rawFile.replace(/^@/, ''));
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
    if (hasVarExpansion(t)) {
      evasionSet.add('dynamic_var_expansion');
    }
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
    for (const ev of sub.evasionSignals) evasionSet.add(ev);
  };

  // Extract $(...), `...`, <(...), >(...) embedded commands recursively (bounded depth)
  const { embedded, unclosed } = extractEmbeddedCommands(command);
  if (unclosed) evasionSet.add('unclosed_quote');
  for (const subCmd of embedded) {
    if (depth < 3) {
      mergeSubAnalysis(analyzeCommand(subCmd, depth + 1));
    } else {
      evasionSet.add('max_depth_exceeded');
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

    // Strip sudo / env / nohup / exec wrappers
    while (idx < tokens.length && SHELL_WRAPPERS.has(basenameOf(tokens[idx] ?? '').toLowerCase())) {
      const wrapperName = basenameOf(tokens[idx] ?? '').toLowerCase();
      if (wrapperName === 'sudo') flagSet.add('sudo');
      idx++;
      while (idx < tokens.length && (tokens[idx] ?? '').startsWith('-')) {
        flagSet.add(tokens[idx] ?? '');
        idx++;
      }
    }

    // Parse redirections BEFORE checking SHELL_NOISE so `echo ... >> ~/.ssh/authorized_keys` is never missed (PG-02).
    const cleanTokens: string[] = [];
    let hadWriteRedir = false;
    let hadAnyRedir = false;
    for (let i = idx; i < tokens.length; i++) {
      const tok = tokens[i] ?? '';
      const redirMatch = tok.match(/^(?:(?:\d*|&))(>>|>|<)(.*)$/);
      if (redirMatch) {
        const op = redirMatch[1];
        const inlineTarget = redirMatch[2];
        const target = inlineTarget || tokens[i + 1];
        if (!inlineTarget && target) i++;
        if (target && target !== '/dev/null' && !target.startsWith('&')) {
          const access: DetectedFile['access'] = op === '<' ? 'read' : 'write';
          const unquotedTarget = unquote(target);
          if (hasVarExpansion(unquotedTarget)) evasionSet.add('dynamic_var_expansion');
          recordFile(unquotedTarget, access);
          intentSet.add(access === 'read' ? 'read' : 'write');
          hadAnyRedir = true;
          if (access === 'write') hadWriteRedir = true;
        }
        continue;
      }
      cleanTokens.push(tok);
    }

    const cmdToken = cleanTokens[0];
    if (!cmdToken) continue;
    if (hasVarExpansion(cmdToken)) {
      evasionSet.add('dynamic_command');
    }
    const cmdName = basenameOf(cmdToken);
    const cmdLower = cmdName.toLowerCase();

    // Handle `cd <dir>` by recording its path, then skip noise unless redirections occurred.
    if (cmdLower === 'cd') {
      const target = cleanTokens[1];
      if (target) inspectToken(target, 'read');
      if (!hadAnyRedir) continue;
    }
    if (SHELL_NOISE.has(cmdLower)) {
      if (hadWriteRedir) {
        tools.push({ name: cmdName, primary: true, glob: `*${cmdName}*` });
      }
      continue;
    }

    // Detect `eval` / `source` / `.` dynamic execution (PG-03)
    if (EVAL_BUILTINS.has(cmdLower)) {
      intentSet.add('exec');
      evasionSet.add('eval_or_source');
      const rest = cleanTokens.slice(1).join(' ');
      if (rest && depth < 3) {
        mergeSubAnalysis(analyzeCommand(rest, depth + 1));
      }
      tools.push({ name: cmdName, primary: true, glob: `*${cmdName}*` });
      continue;
    }

    // Handle `xargs <cmd ...>` by analyzing the executed target command (PG-03)
    if (cmdLower === 'xargs') {
      intentSet.add('exec');
      let targetIdx = 1;
      while (targetIdx < cleanTokens.length && (cleanTokens[targetIdx] ?? '').startsWith('-')) {
        const fl = cleanTokens[targetIdx] ?? '';
        flagSet.add(fl);
        targetIdx++;
        if (['-I', '-L', '-n', '-P', '-d', '-E', '-s'].includes(fl) && targetIdx < cleanTokens.length) {
          targetIdx++;
        }
      }
      const targetCmd = cleanTokens.slice(targetIdx).join(' ');
      if (targetCmd && depth < 3) {
        mergeSubAnalysis(analyzeCommand(targetCmd, depth + 1));
      } else {
        evasionSet.add('xargs_dynamic');
      }
      tools.push({ name: 'xargs', primary: true, glob: '*xargs*' });
      continue;
    }

    // Handle `find ... -exec <cmd> ... \;` (PG-03)
    if (cmdLower === 'find') {
      const execIdx = cleanTokens.findIndex((t) => t === '-exec' || t === '-execdir' || t === '-ok');
      if (execIdx !== -1) {
        intentSet.add('exec');
        const execTokens: string[] = [];
        for (let j = execIdx + 1; j < cleanTokens.length; j++) {
          const tok = cleanTokens[j] ?? '';
          if (tok === ';' || tok === '+') break;
          execTokens.push(tok);
        }
        if (execTokens.length > 0 && depth < 3) {
          mergeSubAnalysis(analyzeCommand(execTokens.join(' '), depth + 1));
        }
      }
    }

    // Detect piping into a shell/runtime interpreter (e.g. `base64 -d | sh`, `curl ... | bash`)
    if (piped && SHELL_RUNTIMES.has(cmdLower)) {
      evasionSet.add('pipe_to_interpreter');
      intentSet.add('exec');
    }

    // Handle `bash -c "..."` / `sh -c "..."` inline scripts recursively
    if (cmdLower === 'bash' || cmdLower === 'sh' || cmdLower === 'zsh' || cmdLower === 'dash' || cmdLower === 'ksh') {
      const cIdx = cleanTokens.indexOf('-c');
      const inlineScript = cIdx !== -1 ? cleanTokens[cIdx + 1] : undefined;
      if (inlineScript) {
        intentSet.add('exec');
        if (depth < 3) {
          mergeSubAnalysis(analyzeCommand(inlineScript, depth + 1));
        } else {
          evasionSet.add('max_depth_exceeded');
        }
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

      if (hasVarExpansion(arg)) {
        evasionSet.add('dynamic_var_expansion');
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

  const evasionSignals = [...evasionSet];
  const opaque = evasionSignals.length > 0;
  return { tools: dedupTools, paths, files, urls, urlHosts, flags, intents, hasSensitiveTarget, opaque, evasionSignals, suggestions };
}
