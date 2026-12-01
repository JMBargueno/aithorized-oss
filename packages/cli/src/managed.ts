/**
 * Claude Code's managed settings (code.claude.com/docs/en/managed-settings): the top settings tier. Hooks there
 * cannot be removed or disabled from user, project or local settings, and a managed deny cannot be overridden by an
 * allow. An unparseable managed file stops Claude Code from starting, so every edit here is a merge that keeps what
 * other administrators put there, and only touches entries aithorized owns.
 */
export interface ManagedHook {
  type: 'command';
  command: string;
  timeout: number;
  onFailure: 'block';
}

export interface AithorizedManagedEntries {
  matcher: string;
  hook: ManagedHook;
  deny: string[];
  managedHooksOnly: boolean;
}

type Json = Record<string, unknown>;

export function parseManaged(text: string | undefined): Json {
  if (text === undefined || text.trim() === '') return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error('the existing managed settings file is not valid JSON; fix it first (Claude Code would not start with it)');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('the existing managed settings file is not a JSON object');
  return parsed as Json;
}

/** Hook groups of PreToolUse with every aithorized hook (identified by its install root) taken out. */
function withoutOurHooks(groups: unknown, installRoot: string): unknown[] {
  if (!Array.isArray(groups)) return [];
  const out: unknown[] = [];
  for (const group of groups) {
    const hooks = (group as { hooks?: unknown }).hooks;
    if (!Array.isArray(hooks)) {
      out.push(group);
      continue;
    }
    const kept = hooks.filter((h) => !(typeof (h as { command?: unknown }).command === 'string' && (h as { command: string }).command.includes(installRoot)));
    if (kept.length > 0) out.push({ ...(group as Json), hooks: kept });
  }
  return out;
}

export function mergeManagedSettings(existing: string | undefined, ours: AithorizedManagedEntries, installRoot: string): string {
  const settings = parseManaged(existing);
  const hooks = { ...((settings.hooks as Json | undefined) ?? {}) };
  hooks.PreToolUse = [...withoutOurHooks(hooks.PreToolUse, installRoot), { matcher: ours.matcher, hooks: [ours.hook] }];
  settings.hooks = hooks;

  const permissions = { ...((settings.permissions as Json | undefined) ?? {}) };
  const deny = Array.isArray(permissions.deny) ? (permissions.deny as unknown[]).filter((d) => typeof d === 'string') as string[] : [];
  const legacy = legacyTwins(ours.deny);
  permissions.deny = [...new Set([...deny.filter((d) => !legacy.includes(d)), ...ours.deny])];
  permissions.disableBypassPermissionsMode = 'disable';
  settings.permissions = permissions;

  if (ours.managedHooksOnly) settings.allowManagedHooksOnly = true;
  const text = JSON.stringify(settings, null, 2) + '\n';
  parseManaged(text); // what we write must parse back
  return text;
}

/** The Write(path) twins of our Edit(path) rules, which earlier versions installed and Claude Code ignores. */
const legacyTwins = (ourDeny: string[]): string[] => ourDeny.filter((r) => r.startsWith('Edit(')).map((r) => `Write(${r.slice(5)}`);

/** Remove aithorized's hook and deny rules; keep everything else (other administrators' settings). */
export function removeFromManagedSettings(existing: string | undefined, installRoot: string, ourDeny: string[]): string {
  const settings = parseManaged(existing);
  const hooks = settings.hooks as Json | undefined;
  if (hooks && 'PreToolUse' in hooks) {
    const kept = withoutOurHooks(hooks.PreToolUse, installRoot);
    if (kept.length > 0) hooks.PreToolUse = kept;
    else delete hooks.PreToolUse;
    if (Object.keys(hooks).length === 0) delete settings.hooks;
  }
  const permissions = settings.permissions as Json | undefined;
  if (permissions && Array.isArray(permissions.deny)) {
    const drop = [...ourDeny, ...legacyTwins(ourDeny)];
    permissions.deny = (permissions.deny as unknown[]).filter((d) => !drop.includes(d as string));
    if ((permissions.deny as unknown[]).length === 0) delete permissions.deny;
  }
  return JSON.stringify(settings, null, 2) + '\n';
}

/** The aithorized hooks in a settings document (managed or not), by command. */
export function aithorizedHooksIn(settingsText: string | undefined, matches: (command: string) => boolean): ManagedHook[] {
  let settings: Json;
  try {
    settings = parseManaged(settingsText);
  } catch {
    return [];
  }
  const groups = (settings.hooks as Json | undefined)?.PreToolUse;
  if (!Array.isArray(groups)) return [];
  const found: ManagedHook[] = [];
  for (const group of groups) {
    for (const h of ((group as { hooks?: unknown }).hooks as unknown[] | undefined) ?? []) {
      const command = (h as { command?: unknown }).command;
      if (typeof command === 'string' && matches(command)) found.push(h as ManagedHook);
    }
  }
  return found;
}
