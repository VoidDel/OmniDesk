// Verifies every locale file in locales/ has the exact same flattened keys as en-US.json.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = fileURLToPath(new URL('../locales/', import.meta.url));
const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();

function flatten(obj, prefix = '') {
  const keys = [];
  for (const [k, v] of Object.entries(obj)) {
    const next = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      keys.push(...flatten(v, next));
    } else {
      keys.push(next);
    }
  }
  return keys.sort();
}

const base = JSON.parse(readFileSync(join(dir, 'en-US.json'), 'utf8'));
const baseKeys = flatten(base);
let failed = false;

for (const file of files) {
  const data = JSON.parse(readFileSync(join(dir, file), 'utf8'));
  const keys = flatten(data);
  const missing = baseKeys.filter((k) => !keys.includes(k));
  const extra = keys.filter((k) => !baseKeys.includes(k));
  if (missing.length || extra.length) {
    console.error(`Locale mismatch in ${file}:`, { missing, extra });
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
console.log(`All ${files.length} locale catalogs match (${baseKeys.length} keys).`);
