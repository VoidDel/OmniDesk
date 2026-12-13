import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', '..');

// The server and console build these crates from this repository, pinned to one commit.
const crates = ['omnidesk-proto', 'omnidesk-crypto'];
const crateUsers = ['OmniDesk-Server', 'OmniDesk-Console'];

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
      if (!existsSync(abs) && existsSync(resolve(root, repo, 'packages/ui-shared'))) {
        failed = true;
        console.error(`[MISSING] ${repo}/${rel}`);
        continue;
      }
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

for (const repo of crateUsers) {
  const manifest = resolve(root, repo, 'Cargo.toml');
  if (!existsSync(manifest)) {
    console.log(`[skip] ${repo} (sibling repo not present)`);
    continue;
  }
  const text = readFileSync(manifest, 'utf8');
  const revs = crates.map((c) => text.match(new RegExp(`^${c} = .*\\brev = "([0-9a-f]+)"`, 'm'))?.[1]);
  if (!revs[0] || revs.some((r) => r !== revs[0])) {
    failed = true;
    console.error(`[BAD PIN] ${repo}: ${crates.join(' and ')} must use the same git rev`);
    continue;
  }
  const diff = spawnSync(
    'git',
    ['diff', '--quiet', revs[0], 'HEAD', '--', ...crates.map((c) => `crates/${c}`)],
    { cwd: resolve(root, 'OmniDesk') },
  );
  // Not an error: a change lands here first and is picked up there next.
  console.log(`${diff.status === 0 ? '[OK]' : '[behind]'} ${repo} pins ${revs[0].slice(0, 12)}`);
}
verifySync(uiSharedFiles, uiRepos);

if (failed) {
  process.exit(1);
}
