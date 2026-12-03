// Synchronizes canonical `omnidesk-proto` and `omnidesk-crypto` sources into sibling
// standalone repositories (`OmniDesk-Server`, `OmniDesk-Console`) when present, or verifies parity in `--check` mode.
import { copyFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const checkOnly = process.argv.includes('--check');
const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const siblings = [
  join(repoRoot, '..', 'OmniDesk-Server'),
  join(repoRoot, '..', 'OmniDesk-Console'),
];
const sharedFiles = [
  'crates/omnidesk-proto/src/lib.rs',
  'crates/omnidesk-crypto/src/lib.rs',
];

let drifted = false;
for (const sibling of siblings) {
  if (!existsSync(sibling)) continue;
  for (const rel of sharedFiles) {
    const src = join(repoRoot, rel);
    const dst = join(sibling, rel);
    if (!existsSync(dst)) continue;
    if (checkOnly) {
      if (readFileSync(src, 'utf8') !== readFileSync(dst, 'utf8')) {
        console.error(`Shared crate drift detected: ${dst}`);
        drifted = true;
      }
    } else {
      copyFileSync(src, dst);
      console.log(`Synced ${rel} -> ${sibling}`);
    }
  }
}

if (drifted) {
  process.exit(1);
}
