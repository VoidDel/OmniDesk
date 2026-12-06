import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', '..');
const repos = ['OmniDesk', 'OmniDesk-Server', 'OmniDesk-Console'];
const files = [
  'crates/omnidesk-proto/src/lib.rs',
  'crates/omnidesk-crypto/src/lib.rs',
];

function sha256(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

let failed = false;
for (const rel of files) {
  const hashes = new Map();
  for (const repo of repos) {
    const abs = resolve(root, repo, rel);
    if (!existsSync(abs)) {
      console.log(`[skip] ${repo}/${rel} (sibling repo not present)`);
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

if (failed) {
  process.exit(1);
}
