import { describe, expect, it } from 'vitest';
import { clientHeader } from '../src/transport.js';

describe('X-Aithorized-Client', () => {
  it('names the SDK version, the runtime and the OS', () => {
    const header = clientHeader('9.9.9');
    expect(header).toContain('app=@aithorized/sdk/9.9.9');
    expect(header).toContain(`runtime=node/${process.versions.node}`);
    expect(header).toContain(`os=${process.platform}`);
  });
});
