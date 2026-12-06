import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', '..');
const repos = ['OmniDesk', 'OmniDesk-Server', 'OmniDesk-Console'];
const files = [
  'crates/omnidesk-proto/src/lib.rs',
  'crates/omnidesk-crypto/src/lib.rs',
];

const uiRepos = ['OmniDesk', 'OmniDesk-Console'];
const uiSharedSrcDir = resolve(root, 'OmniDesk', 'packages/ui-shared/src');
const uiSharedFiles = existsSync(uiSharedSrcDir)
  ? readdirSync(uiSharedSrcDir)
      .filter((f) => f.endsWith('.ts') || f.endsWith('.tsx'))
      .sort()
      .map((f) => `packages/ui-shared/src/${f}`)
  : [];

function sha256(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

let failed = false;

function verifySync(relFiles, targetRepos) {
  for (const rel of relFiles) {
    const hashes = new Map();
    for (const repo of targetRepos) {
      const abs = resolve(root, repo, rel);
      if (!existsSync(abs)) {
        console.log(`[skip] ${repo}/${rel} (sibling repo or file not present)`);
        continue;
      }
      hashes.set(repo, sha256(abs));
    }
    const unique = new Set(hashes.values());
    if (unique.size > 1) {
      failed = true;
      console.error(`[DIVERGED] ${rel}:`);
      for (const [repo, hash] of hashes.entries()) {
        console.error(`  ${repo}: ${hash}`);
      }
    } else if (hashes.size > 0) {
      console.log(`[OK] ${rel} synced across ${hashes.size} repos (${[...unique][0].slice(0, 12)})`);
    }
  }
}

verifySync(files, repos);
verifySync(uiSharedFiles, uiRepos);

if (failed) {
  process.exit(1);
}
