import { describe, expect, it } from 'vitest';

import { formatBytes, formatDeviceId, parseConnectTarget } from './format';

describe('format helpers', () => {
  it('formats 9-digit device IDs in groups of three', () => {
    expect(formatDeviceId('829401552')).toBe('829 401 552');
  });

  it('parses protocol prefixes from universal connect box', () => {
    expect(parseConnectTarget('ssh://root@10.0.0.5:22')).toEqual({
      protocol: 'ssh',
      target: 'root@10.0.0.5:22',
    });
    expect(parseConnectTarget('rdp://192.168.1.20')).toEqual({
      protocol: 'rdp',
      target: '192.168.1.20',
    });
    expect(parseConnectTarget('301 992 104')).toEqual({
      protocol: 'desk',
      target: '301992104',
    });
  });

  it('formats byte sizes cleanly', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1024 * 1024 * 2.5)).toBe('2.5 MB');
  });
});
