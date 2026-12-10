import { describe, expect, it } from 'vitest';

import type { DirectoryEntryInfo } from '../../lib/api';
import { baseName, isOldHostError, joinPath, runPool, walkFolder } from './transferOps';

const dir = (path: string, name: string): DirectoryEntryInfo => ({
  name,
  path,
  isDir: true,
  sizeBytes: 0,
  modifiedMs: 0,
});
const file = (path: string, name: string, sizeBytes = 1): DirectoryEntryInfo => ({
  name,
  path,
  isDir: false,
  sizeBytes,
  modifiedMs: 0,
});

describe('transferOps', () => {
  it('joins paths in the folder’s own style', () => {
    expect(joinPath('C:\\Users\\me', 'Docs/a')).toBe('C:\\Users\\me\\Docs\\a');
    expect(joinPath('C:\\', 'Docs')).toBe('C:\\Docs');
    expect(joinPath('/home/me/', 'Docs/a')).toBe('/home/me/Docs/a');
    expect(joinPath('/', 'tmp')).toBe('/tmp');
    expect(joinPath('/home', '')).toBe('/home');
  });

  it('takes the last path segment', () => {
    expect(baseName('C:\\Users\\me\\a.txt')).toBe('a.txt');
    expect(baseName('/home/me/Docs/')).toBe('Docs');
  });

  it('walks a folder tree keeping each file’s folder', async () => {
    const tree: Record<string, DirectoryEntryInfo[]> = {
      '/p': [dir('/p/sub', 'sub'), file('/p/a.txt', 'a.txt')],
      '/p/sub': [file('/p/sub/b.txt', 'b.txt')],
    };
    const files = await walkFolder(async (p) => tree[p] ?? [], dir('/p', 'p'));
    expect(files.map((f) => [f.path, f.relDir]).sort()).toEqual([
      ['/p/a.txt', 'p'],
      ['/p/sub/b.txt', 'p/sub'],
    ]);
    await expect(walkFolder(async (p) => tree[p] ?? [], dir('/p', 'p'), 1)).rejects.toThrow();
  });

  it('runs a pool with bounded concurrency and survives failures', async () => {
    let running = 0;
    let peak = 0;
    const seen: number[] = [];
    await runPool([1, 2, 3, 4, 5], 2, async (n) => {
      running += 1;
      peak = Math.max(peak, running);
      await new Promise((r) => setTimeout(r, 5));
      running -= 1;
      seen.push(n);
      if (n === 3) throw new Error('boom');
    });
    expect(peak).toBe(2);
    expect(seen.sort()).toEqual([1, 2, 3, 4, 5]);
  });

  it('recognises an older host’s path-guard error', () => {
    expect(isOldHostError('unsafe or escaping relative path: \u0000odtarget')).toBe(true);
    expect(isOldHostError('connection reset')).toBe(false);
  });
});
