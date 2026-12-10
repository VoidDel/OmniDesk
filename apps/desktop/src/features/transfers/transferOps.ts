import { api, PASTE_STAGING_TARGET, type DirectoryEntryInfo } from '../../lib/api';

/** Most files one folder transfer will walk; a guard against sending a whole drive by mistake. */
export const FOLDER_FILE_LIMIT = 5000;

/** A file found under a folder being sent, with the folder path (from the folder's own name). */
export interface WalkedFile extends DirectoryEntryInfo {
  relDir: string;
}

function separatorOf(dir: string): '\\' | '/' {
  return dir.includes('\\') || /^[A-Za-z]:/.test(dir) ? '\\' : '/';
}

/** `dir` joined with a `/`-separated relative path, in `dir`'s own separator style. */
export function joinPath(dir: string, rel: string): string {
  const sep = separatorOf(dir);
  const base = dir.replace(/[/\\]+$/, '');
  const tail = rel.split(/[/\\]+/).filter(Boolean).join(sep);
  return tail ? `${base}${sep}${tail}` : dir;
}

export function baseName(path: string): string {
  const trimmed = path.replace(/[/\\]+$/, '');
  const idx = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  return idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
}

function parentOf(path: string): string {
  const trimmed = path.replace(/[/\\]+$/, '');
  const idx = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  if (idx < 0) return trimmed;
  const parent = trimmed.slice(0, idx);
  if (/^[A-Za-z]:$/.test(parent)) return `${parent}\\`;
  return parent || '/';
}

/**
 * Every file under `folder`, depth first. `list` lists one directory (local or remote). Each file
 * carries `relDir`, its folder relative to `folder`'s parent, so the tree can be rebuilt.
 */
export async function walkFolder(
  list: (path: string) => Promise<DirectoryEntryInfo[]>,
  folder: DirectoryEntryInfo,
  limit = FOLDER_FILE_LIMIT,
): Promise<WalkedFile[]> {
  const out: WalkedFile[] = [];
  const stack: { path: string; rel: string }[] = [{ path: folder.path, rel: folder.name }];
  while (stack.length > 0) {
    const { path, rel } = stack.pop()!;
    const entries = await list(path);
    for (const entry of entries) {
      if (entry.isDir) {
        stack.push({ path: entry.path, rel: `${rel}/${entry.name}` });
      } else {
        out.push({ ...entry, relDir: rel });
        if (out.length > limit) {
          throw new Error(`more than ${limit} files in ${folder.name}`);
        }
      }
    }
  }
  return out;
}

export const listLocal = (path: string) =>
  api.browseLocalDirectory(path).then((res) => res.entries);

export const listRemote = (sessionId: string) => (path: string) =>
  api.listRemoteDirectory(sessionId, path).then((res) => res.entries);

/**
 * Directory entries for local paths from outside the app (a drop from Explorer, a clipboard
 * file list): each one is looked up in its parent folder to learn whether it is a folder.
 */
export async function describeLocalPaths(paths: string[]): Promise<DirectoryEntryInfo[]> {
  const byParent = new Map<string, string[]>();
  for (const path of paths) {
    const parent = parentOf(path);
    byParent.set(parent, [...(byParent.get(parent) ?? []), path]);
  }
  const out: DirectoryEntryInfo[] = [];
  for (const [parent, group] of byParent) {
    let entries: DirectoryEntryInfo[] = [];
    try {
      entries = await listLocal(parent);
    } catch {
      /* unreadable parent: treat the paths as files */
    }
    for (const path of group) {
      const name = baseName(path);
      const found =
        entries.find((e) => e.name === name) ??
        entries.find((e) => e.name.toLowerCase() === name.toLowerCase());
      out.push(
        found
          ? { ...found, path }
          : { name, path, isDir: false, sizeBytes: 0, modifiedMs: 0 },
      );
    }
  }
  return out;
}

/** Runs `worker` over `items`, at most `limit` at a time; never rejects. */
export async function runPool<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let next = 0;
  const lanes = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const item = items[next++];
      try {
        await worker(item);
      } catch {
        /* the worker reports its own failures */
      }
    }
  });
  await Promise.all(lanes);
}

export function newTransferId(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID()
    : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

/** A host older than targeted uploads rejects them with the path guard's error. */
export function isOldHostError(reason: string): boolean {
  return /unsafe or escaping relative path/i.test(reason);
}

export interface StagedFile {
  transferId: string;
  file: DirectoryEntryInfo;
}

/**
 * Uploads local files and folders to the host's paste staging folder, in a fresh batch folder.
 * Resolves with the paths (relative to the staging folder) of what to put on the host clipboard:
 * one per item dropped or pasted. Rejects with the first failure.
 */
export async function stageFilesForPaste(
  sessionId: string,
  items: DirectoryEntryInfo[],
  onStart: (staged: StagedFile[]) => void,
): Promise<string[]> {
  const batch = newTransferId().slice(0, 8);
  const jobs: { file: DirectoryEntryInfo; relDir: string; transferId: string }[] = [];
  const tops: string[] = [];
  for (const item of items) {
    if (item.isDir) {
      const files = await walkFolder(listLocal, item);
      for (const f of files) {
        jobs.push({ file: f, relDir: `${batch}/${f.relDir}`, transferId: newTransferId() });
      }
    } else {
      jobs.push({ file: item, relDir: batch, transferId: newTransferId() });
    }
    tops.push(`${batch}/${item.name}`);
  }
  onStart(jobs.map(({ transferId, file }) => ({ transferId, file })));
  let failure: unknown = null;
  await runPool(jobs, 3, async (job) => {
    if (failure) return;
    try {
      await api.sendFileToRemote(
        sessionId,
        job.file.path,
        PASTE_STAGING_TARGET,
        job.transferId,
        job.relDir,
      );
    } catch (err) {
      failure ??= err;
    }
  });
  if (failure) throw failure;
  return tops;
}
