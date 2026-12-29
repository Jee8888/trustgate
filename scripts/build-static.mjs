#!/usr/bin/env node
// Prepares static bundles only. Does not deploy anything.
import { cpSync, mkdirSync, readFileSync, writeFileSync, rmSync, existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { CONFIG } from '../config.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
const writeJson = (path, value) => writeFileSync(path, JSON.stringify(value, null, 2) + '\n');

export function configuredFiles(mode) {
  const origins = CONFIG[mode];
  if (!origins) throw new Error('Unknown mode: ' + mode);
  const output = new Map();
  const linksPath = join(ROOT, 'sites', 'trustgate', 'links.json');
  const links = readJson(linksPath);
  links.version = 1;
  links.networks ||= {};
  links.networks.trustgate = Object.fromEntries(
    ['peer1', 'peer2', 'peer3'].map(p => [p, origins[p].replace(/\/$/, '') + '/' + p])
  );
  output.set('trustgate/links.json', links);

  for (const p of ['peer1', 'peer2', 'peer3']) {
    const rel = p + '/agent-manifest.json';
    const manifest = readJson(join(ROOT, 'sites', rel));
    const filename = new URL(manifest.assuranceCredential).pathname.split('/').pop();
    manifest.assuranceCredential = origins.issuer.replace(/\/$/, '') + '/' + filename;
    output.set(rel, manifest);
  }
  return output;
}

function main() {
  const required = [
    'did.json', 'statuslist.jwt', 'demo-credential-peer1-valid.jwt',
    'demo-credential-peer2-revoked.jwt', 'demo-credential-peer3-changed.jwt'
  ];
  for (const f of required) {
    if (!existsSync(join(ROOT, 'sites', 'issuer', f))) throw new Error('Missing ' + f + '; run npm run generate');
  }
  const destination = join(ROOT, 'dist');
  rmSync(destination, { recursive: true, force: true });
  mkdirSync(destination, { recursive: true });

  for (const site of ['trustgate', 'peer1', 'peer2', 'peer3', 'issuer']) {
    // Only publish known public file types.
    cpSync(join(ROOT, 'sites', site), join(destination, site), {
      recursive: true,
      filter: source => {
        const name = source.split('/').pop();
        if (name.startsWith('.') || /\.(pem|key|jwk|log)$/.test(name)) return false;
        // Keep directories (such as the vendored runtime) and known public file types.
        return statSync(source).isDirectory() || /\.(html|json|jwt|js|mjs|css|txt|png|svg|ico|webp|map|wasm)$/.test(name);
      }
    });
    writeFileSync(join(destination, site, '_headers'),
      '/*\n  Access-Control-Allow-Origin: *\n  Access-Control-Allow-Methods: GET, OPTIONS\n  Cache-Control: no-store\n  X-Content-Type-Options: nosniff\n');
  }
  for (const [path, data] of configuredFiles('production')) writeJson(join(destination, path), data);
  mkdirSync(join(destination, 'trustgate', 'src'), { recursive: true });
  cpSync(join(ROOT, 'src', 'verifier.js'), join(destination, 'trustgate', 'src', 'verifier.js'));
  cpSync(join(ROOT, 'src', 'gate.js'), join(destination, 'trustgate', 'src', 'gate.js'));
  cpSync(join(ROOT, 'config.js'), join(destination, 'trustgate', 'config.js'));
  console.log('Prepared production static bundles in dist/. Nothing was deployed.');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(); } catch (e) { console.error(e.message); process.exitCode = 1; }
}
