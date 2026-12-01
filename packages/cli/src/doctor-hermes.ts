import { join } from 'node:path';
import type { Check } from './doctor.js';
import { agentConfigFromEnvFile } from './envfile.js';
import { hasHermesTimeout } from './install-hermes.js';

export interface HermesDoctorDeps {
  platform: NodeJS.Platform;
  home: string;
  hermesDir?: string;
  readFile: (path: string) => string | undefined;
  exists: (path: string) => boolean;
  fileMode?: (path: string) => number | undefined;
  findHookBinary: () => string | undefined;
  fetchOk?: (url: string) => Promise<boolean>;
}

/**
 * Read-only health check for a Hermes Agent installation. Never prints credential values.
 */
export async function runHermesDoctor(deps: HermesDoctorDeps, opts: { online?: boolean } = {}): Promise<Check[]> {
  const checks: Check[] = [];
  const hermesDir = deps.hermesDir ?? join(deps.home, '.hermes');
  const pluginDir = join(hermesDir, 'plugins', 'aithorized');
  const hasPlugin = deps.exists(join(pluginDir, '__init__.py')) && deps.exists(join(pluginDir, 'plugin.yaml'));
  checks.push({
    status: hasPlugin ? 'PASS' : 'FAIL',
    message: hasPlugin ? `Hermes plugin installed at ${pluginDir}` : `Hermes plugin missing at ${pluginDir}; run aithorized install --hermes`
  });

  const configPath = join(hermesDir, 'config.yaml');
  const configText = deps.readFile(configPath);
  if (configText === undefined) {
    checks.push({ status: 'FAIL', message: `${configPath} not found (plugins.hook_callback_timeout: 600 required)` });
  } else if (!hasHermesTimeout(configText)) {
    checks.push({ status: 'FAIL', message: `plugins.hook_callback_timeout is missing or < 600 in ${configPath}` });
  } else {
    checks.push({ status: 'PASS', message: `plugins.hook_callback_timeout >= 600 in ${configPath}` });
  }

  const hookBin = deps.findHookBinary();
  checks.push({
    status: hookBin ? 'PASS' : 'FAIL',
    message: hookBin ? `aithorized-hook found at ${hookBin}` : 'aithorized-hook not found on PATH or in ~/.npm-global/bin; run npm install -g @aithorized/hook'
  });

  const envPath = join(deps.home, '.config', 'aithorized', 'agent.env');
  const envText = deps.readFile(envPath);
  let baseUrl: string | undefined;
  if (envText === undefined) {
    checks.push({ status: 'WARN', message: `${envPath} not found (ok if credentials are set in Hermes secret scope or service env)` });
  } else {
    try {
      const cfg = agentConfigFromEnvFile(envText);
      baseUrl = cfg.baseUrl;
      const mode = deps.fileMode?.(envPath);
      const permOk = deps.platform === 'win32' || mode === undefined || (mode & 0o077) === 0;
      checks.push({
        status: permOk ? 'PASS' : 'FAIL',
        message: permOk ? `${envPath} has valid AITHORIZED_* credentials` : `${envPath} is readable by group/others; run chmod 600 ${envPath}`
      });
    } catch (err) {
      checks.push({ status: 'FAIL', message: `${envPath} invalid: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  if (deps.platform === 'linux') {
    const systemdDir = join(deps.home, '.config', 'systemd', 'user');
    const services = ['hermes-serve.service', 'hermes-gateway.service'];
    for (const svc of services) {
      if (deps.exists(join(systemdDir, `${svc}.d`, 'aithorized.conf'))) {
        checks.push({ status: 'PASS', message: `systemd drop-in present for ${svc}` });
      }
    }
    if (!services.some((svc) => deps.exists(join(systemdDir, `${svc}.d`, 'aithorized.conf')))) {
      checks.push({ status: 'WARN', message: 'No systemd user drop-ins in ~/.config/systemd/user/*.d/aithorized.conf (needed only if running hermes-serve / hermes-gateway)' });
    }
  }

  if (opts.online && baseUrl && deps.fetchOk) {
    const healthUrl = `${baseUrl.replace(/\/+$/, '')}/health`;
    try {
      const ok = await deps.fetchOk(healthUrl);
      checks.push({ status: ok ? 'PASS' : 'FAIL', message: ok ? `API reachable at ${healthUrl}` : `API unhealthy at ${healthUrl}` });
    } catch (err) {
      checks.push({ status: 'FAIL', message: `Cannot reach ${healthUrl}: ${err instanceof Error ? err.message : String(err)}` });
    }
  }

  return checks;
}
