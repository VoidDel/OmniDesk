// Copies built-in themes and schema from omni-ui into themes/, matching OmniZip and Omni Download.
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(new URL('../apps/desktop/package.json', import.meta.url));
const pkg = dirname(require.resolve('omni-ui/package.json'));
const dest = fileURLToPath(new URL('../themes/', import.meta.url));
mkdirSync(dest, { recursive: true });
for (const dir of ['builtin', 'schema']) {
  rmSync(join(dest, dir), { recursive: true, force: true });
  cpSync(join(pkg, 'themes', dir), join(dest, dir), { recursive: true });
}
console.log('themes/builtin and themes/schema synced from', pkg);
