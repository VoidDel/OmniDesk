import type { ProtocolKind } from './types';

/** Formats a 9-digit OmniDesk ID as `XXX XXX XXX` for readability. */
export function formatDeviceId(raw: string): string {
  const digits = raw.replace(/\s+/g, '');
  if (/^\d{9}$/.test(digits)) {
    return `${digits.slice(0, 3)} ${digits.slice(3, 6)} ${digits.slice(6, 9)}`;
  }
  return raw.trim();
}

/** Parses a smart address bar target (`829 401 552`, `ssh://root@host:22`, `rdp://host`, etc.). */
export function parseConnectTarget(input: string): { protocol: ProtocolKind; target: string } {
  const trimmed = input.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('ssh://')) {
    return { protocol: 'ssh', target: trimmed.slice(6) };
  }
  if (lower.startsWith('sftp://')) {
    return { protocol: 'sftp', target: trimmed.slice(7) };
  }
  if (lower.startsWith('rdp://')) {
    return { protocol: 'rdp', target: trimmed.slice(6) };
  }
  return { protocol: 'desk', target: trimmed.replace(/\s+/g, '') };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[i]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}
