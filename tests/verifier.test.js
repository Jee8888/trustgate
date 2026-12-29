import { describe, it, expect, beforeAll } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { verifyPeer, networkHash } from '../src/verifier.js';

const ISSUER = 'did:web:meridianassurance.org:demo';
const KID = ISSUER + '#demo-test';
const PEER = 'https://peer.example';
let issuer, other;

beforeAll(() => {
  issuer = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
});

function jwt(payload, { key = issuer.privateKey, alg = 'ES256', typ = 'vc+jwt' } = {}) {
  const enc = x => Buffer.from(JSON.stringify(x)).toString('base64url');
  const input = enc({ alg, kid: KID, typ }) + '.' + enc(payload);
  return input + '.' + sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
}

async function fixture(change = () => {}) {
  const now = Date.now();
  const network = { metadata: { description: 'DEMO test' }, tools: [] };
  const credential = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: 'urn:uuid:demo-test',
    type: ['VerifiableCredential', 'TrustGateAssuranceCredential'],
    name: 'DEMO credential',
    issuer: ISSUER,
    validFrom: new Date(now - 60000).toISOString(),
    validUntil: new Date(now + 3600000).toISOString(),
    credentialSubject: {
      id: 'did:web:peer.example',
      peerOrigins: [PEER],
      networkName: 'peer',
      networkDefinitionHash: await networkHash(JSON.stringify(network)),
      assuranceLevel: 'DEMO',
      note: 'DEMO credential — test'
    },
    credentialStatus: {
      id: 'https://meridianassurance.org/demo/statuslist.jwt',
      type: 'TrustGateStatusList2026',
      statusPurpose: 'revocation'
    }
  };
  const f = {
    network,
    credential,
    manifest: {
      assuranceCredential: 'https://meridianassurance.org/demo/cred.jwt',
      networks: [{ name: 'peer', hocon: './net.json' }]
    },
    did: {
      id: ISSUER,
      verificationMethod: [{
        id: KID, type: 'JsonWebKey2020', controller: ISSUER,
        publicKeyJwk: issuer.publicKey.export({ format: 'jwk' })
      }],
      assertionMethod: [KID]
    },
    status: { iss: ISSUER, type: 'TrustGateStatusList', revoked: [] },
    unavailable: []
  };
  await change(f);
  const credentialJwt = f.credentialJwt || jwt(f.credential, f.signOptions);
  const resources = {
    'https://peer.example/agent-manifest.json': JSON.stringify(f.manifest),
    'https://meridianassurance.org/demo/cred.jwt': credentialJwt,
    'https://meridianassurance.org/demo/did.json': JSON.stringify(f.did),
    'https://meridianassurance.org/demo/statuslist.jwt': f.statusJwt || jwt(f.status, { typ: 'JWT' }),
    'https://peer.example/net.json': JSON.stringify(f.currentNetwork || f.network),
    'http://localhost:8084/did.json': JSON.stringify(f.did),
    'http://localhost:8084/statuslist.jwt': f.statusJwt || jwt(f.status, { typ: 'JWT' })
  };
  const fetchImpl = async input => {
    const url = String(input);
    if (f.unavailable.includes(url)) throw new Error('Network unavailable');
    const body = resources[url];
    return body === undefined ? new Response('', { status: 404 }) : new Response(body);
  };
  return { f, resources, fetchImpl, credentialJwt };
}

async function run(change, options = {}) {
  const x = await fixture(change);
  if (options.mutate) options.mutate(x);
  return verifyPeer(PEER, { ...options.verify, fetchImpl: options.missingStatus
    ? async url => String(url).endsWith('statuslist.jwt') ? new Response('', { status: 404 }) : x.fetchImpl(url)
    : x.fetchImpl });
}

function tamperPayload(token, edit) {
  const [h, p, s] = token.split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  edit(payload);
  return h + '.' + Buffer.from(JSON.stringify(payload)).toString('base64url') + '.' + s;
}

describe('TrustGate verifier', () => {
  it('returns valid for a good credential and matching hash', async () => {
    expect((await run()).status).toBe('valid');
  });

  it('detects a credential signed by a different key', async () => {
    const r = await run(f => { f.signOptions = { key: other.privateKey }; });
    expect(r.status).toBe('error');
    expect(r.details.error).toMatch(/Signature/);
  });

  it('detects expired credential', async () => {
    const r = await run(f => { f.credential.validUntil = new Date(Date.now() - 1000).toISOString(); });
    expect(r.status).toBe('expired');
  });

  it('detects revoked credential', async () => {
    const r = await run(f => { f.status.revoked = [f.credential.id]; });
    expect(r.status).toBe('revoked');
  });

  it('detects hash mismatch (changed since testing)', async () => {
    const r = await run(f => { f.currentNetwork = { metadata: { description: 'changed' }, tools: [] }; });
    expect(r.status).toBe('changed');
  });

  it('returns none when no credential in manifest', async () => {
    const r = await run(f => { delete f.manifest.assuranceCredential; });
    expect(r.status).toBe('none');
  });
});

describe('TrustGate verification fails closed', () => {
  it('rejects a tampered credential payload', async () => {
    const r = await run(f => {
      f.credentialJwt = tamperPayload(jwt(f.credential), p => { p.credentialSubject.note = 'tampered'; });
    });
    expect(r.status).toBe('error');
    expect(r.details.error).toMatch(/Signature/);
  });

  it('rejects a tampered signature', async () => {
    const r = await run(f => {
      const [h, p, s] = jwt(f.credential).split('.');
      const bytes = Buffer.from(s, 'base64url');
      bytes[0] ^= 1;
      f.credentialJwt = [h, p, bytes.toString('base64url')].join('.');
    });
    expect(r.status).toBe('error');
  });

  it('rejects unsigned alg none credential', async () => {
    const r = await run(f => {
      const enc = x => Buffer.from(JSON.stringify(x)).toString('base64url');
      f.credentialJwt = enc({ alg: 'none', kid: KID }) + '.' + enc(f.credential) + '.';
    });
    expect(r.status).toBe('error');
  });

  it('rejects a not-yet-valid credential', async () => {
    expect((await run(f => { f.credential.validFrom = new Date(Date.now() + 60000).toISOString(); })).status).toBe('expired');
  });

  it('rejects a missing or invalid validity date', async () => {
    expect((await run(f => { delete f.credential.validUntil; })).status).toBe('error');
    expect((await run(f => { f.credential.validUntil = 'invalid'; })).status).toBe('error');
  });

  it('rejects a missing network hash', async () => {
    expect((await run(f => { delete f.credential.credentialSubject.networkDefinitionHash; })).status).toBe('error');
  });

  it('rejects a credential presented by a different peer', async () => {
    expect((await run(f => { f.credential.credentialSubject.peerOrigins = ['https://other.example']; })).status).toBe('error');
  });

  it('rejects another issuer', async () => {
    expect((await run(f => { f.credential.issuer = 'did:web:other.example'; })).status).toBe('error');
    expect((await run(f => { f.did.id = 'did:web:other.example'; })).status).toBe('error');
  });

  it('rejects a key not authorized for assertions', async () => {
    expect((await run(f => { f.did.assertionMethod = []; })).status).toBe('error');
  });

  it('rejects missing and unreachable status lists', async () => {
    expect((await run(undefined, { missingStatus: true })).status).toBe('error');
    expect((await run(f => { f.unavailable = ['https://meridianassurance.org/demo/statuslist.jwt']; })).status).toBe('error');
  });

  it('rejects tampered, wrongly signed and malformed status lists', async () => {
    expect((await run(f => {
      f.status.revoked = [f.credential.id];
      f.statusJwt = tamperPayload(jwt(f.status, { typ: 'JWT' }), p => { p.revoked = []; });
    })).status).toBe('error');
    expect((await run(f => { f.statusJwt = jwt(f.status, { key: other.privateKey, typ: 'JWT' }); })).status).toBe('error');
    expect((await run(f => { delete f.status.revoked; })).status).toBe('error');
  });

  it('supports the local issuer override', async () => {
    expect((await run(undefined, { verify: { issuerBase: 'http://localhost:8084' } })).status).toBe('valid');
  });
});
