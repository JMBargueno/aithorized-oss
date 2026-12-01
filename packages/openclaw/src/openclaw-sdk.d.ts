/**
 * The part of `openclaw/plugin-sdk/plugin-entry` this plugin imports, from openclaw's src/plugin-sdk/plugin-entry.ts.
 * openclaw is a peer dependency (the host provides it at run time), so it is not installed here.
 */
declare module 'openclaw/plugin-sdk/plugin-entry' {
  export interface DefinePluginEntryOptions {
    id: string;
    name: string;
    description: string;
    register: (api: unknown) => void | Promise<void>;
  }
  export function definePluginEntry(options: DefinePluginEntryOptions): unknown;
}
