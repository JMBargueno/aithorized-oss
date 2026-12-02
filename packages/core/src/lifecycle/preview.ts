/**
 * Client-side Verified Preview types & pluggable PreviewProvider runner.
 * Previews are always computed deterministically outside the LLM.
 */

export type VerifiedPreview =
  | {
      kind: 'diff';
      title: string;
      filePath?: string;
      diff: string;
      additions: number;
      deletions: number;
    }
  | {
      kind: 'sql_impact';
      title: string;
      dialect: 'postgres' | 'mysql' | 'sqlite' | 'unknown';
      estimatedRows?: number;
      tables?: string[];
      statementType: string;
      readOnlyChecked: boolean;
    }
  | {
      kind: 'resource_delta';
      title: string;
      create: number;
      update: number;
      destroy: number;
      resources: string[];
    }
  | {
      kind: 'summary';
      title: string;
      items: Array<{ label: string; value: string }>;
    };

export interface PreviewProvider {
  name: string;
  supports: (tool: string, args: Record<string, unknown>) => boolean;
  generate: (tool: string, args: Record<string, unknown>) => Promise<VerifiedPreview | undefined>;
}

export function createUnifiedDiffPreview(filePath: string, before: string, after: string): VerifiedPreview {
  const beforeLines = before.split('\n');
  const afterLines = after.split('\n');
  const lines: string[] = [`--- a/${filePath}`, `+++ b/${filePath}`];
  let additions = 0;
  let deletions = 0;
  const maxLen = Math.max(beforeLines.length, afterLines.length);
  for (let i = 0; i < maxLen; i++) {
    const b = beforeLines[i];
    const a = afterLines[i];
    if (b === a) {
      if (b !== undefined) lines.push(` ${b}`);
    } else {
      if (b !== undefined) {
        lines.push(`-${b}`);
        deletions += 1;
      }
      if (a !== undefined) {
        lines.push(`+${a}`);
        additions += 1;
      }
    }
  }
  return {
    kind: 'diff',
    title: `Diff: ${filePath}`,
    filePath,
    diff: lines.join('\n'),
    additions,
    deletions
  };
}

export async function runPreviewProviders(
  providers: readonly PreviewProvider[],
  tool: string,
  args: Record<string, unknown>,
  timeoutMs = 1500
): Promise<VerifiedPreview | undefined> {
  for (const provider of providers) {
    if (!provider.supports(tool, args)) continue;
    try {
      const result = await Promise.race([
        provider.generate(tool, args),
        new Promise<undefined>((resolve) => setTimeout(() => resolve(undefined), timeoutMs))
      ]);
      if (result) return result;
    } catch {
      return {
        kind: 'summary',
        title: 'Preview unavailable',
        items: [{ label: 'Provider', value: `${provider.name} failed (fail-closed)` }]
      };
    }
  }
  return undefined;
}
