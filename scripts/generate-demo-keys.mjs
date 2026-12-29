#!/usr/bin/env node
// Generates a fresh DEMO-only P-256 key and signs demo credentials and a status list.
// Uses Node's built-in crypto. The private key stays outside all served directories.
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { writeFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { CONFIG } from '../config.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ISSUER_DIR = join(ROOT, 'sites', 'issuer');
const PRIVATE_KEY_PATH = join(ROOT, 'demo-private-key.jwk');
const ISSUER = 'did:web:meridianassurance.org:demo';
const KID = 'demo-meridian-2026';

mkdirSync(ISSUER_DIR, { recursive: true });

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const publicJwk = { ...publicKey.export({ format: 'jwk' }), alg: 'ES256', use: 'sig', kid: KID };
const privateJwk = { ...privateKey.export({ format: 'jwk' }), alg: 'ES256', use: 'sig', kid: KID };

// Recreate the file so existing permissions cannot leave the new key world-readable.
rmSync(PRIVATE_KEY_PATH, { force: true });
writeFileSync(PRIVATE_KEY_PATH, JSON.stringify(privateJwk, null, 2), { mode: 0o600, flag: 'wx' });
console.log('Wrote demo-private-key.jwk (owner read/write only; DO NOT COMMIT)');

function signJwt(payload, typ = 'JWT') {
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = encode({ alg: 'ES256', kid: `${ISSUER}#${KID}`, typ }) + '.' + encode(payload);
  const signature = sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return input + '.' + signature.toString('base64url');
}

const didDocument = {
  '@context': [
    'https://www.w3.org/ns/did/v1',
    'https://w3id.org/security/suites/jws-2020/v1'
  ],
  id: ISSUER,
  verificationMethod: [{
    id: `${ISSUER}#${KID}`,
    type: 'JsonWebKey2020',
    controller: ISSUER,
    publicKeyJwk: publicJwk
  }],
  assertionMethod: [`${ISSUER}#${KID}`]
};
writeFileSync(join(ISSUER_DIR, 'did.json'), JSON.stringify(didDocument, null, 2));
console.log('Wrote did.json (public key only)');

const now = Math.floor(Date.now() / 1000);
const year = now + 365 * 24 * 3600;
const peers = [
  { name: 'peer1', id: 'demo-credential-peer1-valid', label: 'DEMO: Valid assurance credential for Peer 1' },
  { name: 'peer2', id: 'demo-credential-peer2-revoked', label: 'DEMO: Revoked assurance credential for Peer 2' },
  { name: 'peer3', id: 'demo-credential-peer3-changed', label: 'DEMO: Peer 3 assurance credential issued before its network changed' }
];

const statusList = {
  iss: ISSUER,
  iat: now,
  exp: year,
  type: 'TrustGateStatusList',
  name: 'DEMO status list',
  revoked: ['urn:uuid:demo-credential-peer2-revoked']
};
writeFileSync(join(ISSUER_DIR, 'statuslist.jwt'), signJwt(statusList));
writeFileSync(join(ISSUER_DIR, 'statuslist.json'), JSON.stringify(statusList, null, 2));

for (const peer of peers) {
  const network = JSON.parse(readFileSync(join(ROOT, 'sites', peer.name, peer.name + '.network.json'), 'utf8'));
  // Peer 3 simulates a credential issued for an earlier version of its network.
  if (peer.name === 'peer3') {
    network.tools[0].instructions += ' [DEMO: previous version signed before the change]';
  }
  const hash = createHash('sha256').update(JSON.stringify(network)).digest('hex');
  const subjectId = 'did:web:' + new URL(CONFIG.production[peer.name]).host;
  const credential = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:' + peer.id,
    type: ['VerifiableCredential', 'TrustGateAssuranceCredential'],
    name: peer.label,
    description: 'DEMO ONLY. Not a real assurance credential.',
    issuer: ISSUER,
    validFrom: new Date((now - 3600) * 1000).toISOString(),
    validUntil: new Date(year * 1000).toISOString(),
    credentialSubject: {
      id: subjectId,
      peerOrigins: [...new Set([
        new URL(CONFIG.local[peer.name]).origin,
        new URL(CONFIG.production[peer.name]).origin
      ])],
      networkName: peer.name,
      networkDefinitionHash: hash,
      assuranceLevel: 'DEMO',
      note: peer.label
    },
    credentialStatus: {
      id: CONFIG.production.issuer.replace(/\/$/, '') + '/statuslist.jwt',
      type: 'TrustGateStatusList2026',
      statusPurpose: 'revocation'
    }
  };
  writeFileSync(join(ISSUER_DIR, peer.id + '.jwt'), signJwt(credential, 'vc+jwt'));
  console.log(`Wrote ${peer.id}.jwt — ${peer.label}`);
}
console.log('Done. Private key is local only. Public artifacts are in sites/issuer/.');

const { configuredFiles } = await import('./build-static.mjs');
for (const [path, data] of configuredFiles('local')) {
  writeFileSync(join(ROOT, 'sites', path), JSON.stringify(data, null, 2) + '\n');
}
