/**
 * TrustGate Browser Verifier
 * Plain JS + WebCrypto. No server.
 * Verifies a W3C VC 2.0 (JWT form) signed by the demo issuer,
 * checks validity window, revocation via signed status list,
 * and SHA-256 hash of the peer's current network definition.
 *
 * Statuses returned: 'valid' | 'revoked' | 'expired' | 'changed' | 'none' | 'error'
 */

const ISSUER_DID = 'did:web:meridianassurance.org:demo';

export async function networkHash(networkText, cryptoImpl = globalThis.crypto) {
  const canonical = JSON.stringify(JSON.parse(networkText));
  const hashBuffer = await cryptoImpl.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function verifyPeer(peerOrigin, options = {}) {
  // issuerBase is a trusted caller override used only for local development.
  const { issuerBase, cryptoImpl = globalThis.crypto } = options;
  const fetchImpl = options.fetchImpl || ((url) => globalThis.fetch(url, { credentials: 'omit', cache: 'no-store' }));
  const result = {
    status: 'none',
    details: {},
    peerOrigin,
    timestamp: new Date().toISOString()
  };
  const fail = (status, reason) => {
    result.status = status;
    result.details.reason = reason;
    if (status === 'error') result.details.error = reason;
    return result;
  };

  try {
    const peer = new URL(peerOrigin);
    const manifestRes = await fetchImpl(new URL('/agent-manifest.json', peer).href);
    if (!manifestRes.ok) return fail('none', 'No agent-manifest.json');
    const manifest = await manifestRes.json();
    if (!manifest.assuranceCredential) return fail('none', 'Manifest has no assuranceCredential field');

    const credentialUrl = new URL(manifest.assuranceCredential, peer).href;
    result.details.credentialUrl = credentialUrl;
    const credRes = await fetchImpl(credentialUrl);
    if (!credRes.ok) return fail('error', 'Could not fetch credential');
    const jwt = (await credRes.text()).trim();
    result.details.jwtLength = jwt.length;

    const didDoc = await fetchDidDocument(ISSUER_DID, fetchImpl, issuerBase);
    if (didDoc.id !== ISSUER_DID) return fail('error', 'DID document does not match the trusted issuer');

    const parts = jwt.split('.');
    if (parts.length !== 3) return fail('error', 'Signature verification failed: malformed credential');
    const header = decodeJson(parts[0]);
    if (header.alg !== 'ES256') return fail('error', 'Signature verification failed: unsupported algorithm');

    const publicJwk = extractPublicKey(didDoc, header.kid);
    if (!publicJwk) return fail('error', 'No authorized verification method in DID document');

    const verified = await verifyJwt(jwt, publicJwk, cryptoImpl);
    if (!verified) return fail('error', 'Signature verification failed');
    result.details.payload = verified.payload;
    const payload = verified.payload;

    // Direct W3C VC 2.0 payload; nested vc is retained for VC 1.1-style JWTs.
    const legacy = payload.vc !== undefined;
    const vc = legacy ? payload.vc : payload;
    if (!vc || !Array.isArray(vc['@context']) || !vc['@context'].includes('https://www.w3.org/ns/credentials/v2') ||
        !Array.isArray(vc.type) || !vc.type.includes('VerifiableCredential') ||
        !vc.type.includes('TrustGateAssuranceCredential')) {
      return fail('error', 'Signed document is not a TrustGate assurance credential');
    }
    if (vc.issuer !== ISSUER_DID || (payload.iss !== undefined && payload.iss !== ISSUER_DID)) {
      return fail('error', 'Credential was not issued by the trusted issuer');
    }
    if (header.typ !== undefined && !['vc+jwt', 'vc', 'JWT'].includes(header.typ)) {
      return fail('error', 'Unsupported credential token type');
    }

    const subject = vc.credentialSubject || {};
    const credId = legacy ? payload.jti : vc.id;
    if (typeof credId !== 'string' || !credId) return fail('error', 'Credential has no identifier');

    const origins = subject.peerOrigins;
    if (!Array.isArray(origins) || !origins.includes(peer.origin)) {
      return fail('error', 'Credential was issued for a different peer origin');
    }

    const now = Date.now();
    const from = Date.parse(vc.validFrom);
    const until = Date.parse(vc.validUntil);
    if (!Number.isFinite(from) || !Number.isFinite(until)) {
      return fail('error', 'Credential validity window is missing or invalid');
    }
    if (now < from) return fail('expired', 'Not yet valid');
    if (now >= until) return fail('expired', 'Expired');
    for (const claim of ['nbf', 'exp']) {
      if (payload[claim] !== undefined && typeof payload[claim] !== 'number') {
        return fail('error', 'Credential validity window is missing or invalid');
      }
    }
    if (payload.nbf !== undefined && now < payload.nbf * 1000) return fail('expired', 'Not yet valid (nbf)');
    if (payload.exp !== undefined && now >= payload.exp * 1000) return fail('expired', 'Expired');

    // Always use the trusted issuer's status list; never fail open.
    const statusUrl = issuerBase
      ? issuerBase.replace(/\/$/, '') + '/statuslist.jwt'
      : 'https://meridianassurance.org/demo/statuslist.jwt';
    if (vc.credentialStatus?.statusPurpose !== 'revocation') {
      return fail('error', 'Credential has no revocation status');
    }
    try {
      const statusRes = await fetchImpl(statusUrl);
      if (!statusRes.ok) return fail('error', 'Could not fetch signed status list');
      const statusVerified = await verifyJwt((await statusRes.text()).trim(), publicJwk, cryptoImpl);
      const status = statusVerified?.payload;
      if (!status || status.iss !== ISSUER_DID || status.type !== 'TrustGateStatusList' ||
          !Array.isArray(status.revoked) ||
          (status.exp !== undefined && now >= status.exp * 1000)) {
        return fail('error', 'Signed status list verification failed');
      }
      if (status.revoked.includes(credId)) {
        return fail('revoked', 'Credential ID present in signed status list');
      }
    } catch (e) {
      return fail('error', 'Could not verify status list: ' + e.message);
    }

    const networks = Array.isArray(manifest.networks)
      ? manifest.networks.filter(n => n && n.name === subject.networkName)
      : [];
    if (typeof subject.networkName !== 'string' || networks.length !== 1 || typeof networks[0].hocon !== 'string') {
      return fail('error', 'Credential does not identify exactly one published network');
    }
    const networkUrl = new URL(networks[0].hocon, peer).href;
    const networkRes = await fetchImpl(networkUrl);
    if (!networkRes.ok) return fail('error', 'Could not fetch network definition');
    const networkText = await networkRes.text();

    if (typeof subject.networkDefinitionHash !== 'string' || !/^[a-f0-9]{64}$/.test(subject.networkDefinitionHash)) {
      return fail('error', 'Credential has no valid network definition hash');
    }
    const hashHex = await networkHash(networkText, cryptoImpl);
    result.details.computedHash = hashHex;
    result.details.claimedHash = subject.networkDefinitionHash;
    if (subject.networkDefinitionHash !== hashHex) {
      return fail('changed', 'Network definition hash mismatch — changed since testing');
    }

    result.status = 'valid';
    result.details.note = subject.note || vc.name || 'DEMO credential verified';
    return result;
  } catch (err) {
    return fail('error', err.message);
  }
}

async function fetchDidDocument(did, fetchImpl, issuerBase) {
  if (!did.startsWith('did:web:')) throw new Error('Only did:web supported in demo');
  let url;
  if (issuerBase) {
    url = issuerBase.replace(/\/$/, '') + '/did.json';
  } else {
    const parts = did.slice('did:web:'.length).split(':').map(decodeURIComponent);
    const host = parts[0];
    const path = parts.slice(1).join('/') || '.well-known';
    url = `https://${host}/${path}/did.json`;
  }
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error(`Failed to fetch DID document from ${url}`);
  return res.json();
}

function extractPublicKey(didDoc, kid) {
  if (typeof kid !== 'string' || !Array.isArray(didDoc.verificationMethod) || !Array.isArray(didDoc.assertionMethod)) {
    return null;
  }
  const methods = didDoc.verificationMethod.filter(vm =>
    vm && (vm.id === kid || vm.id === `${ISSUER_DID}#${kid}`));
  if (methods.length !== 1) return null;
  const vm = methods[0];
  const authorized = didDoc.assertionMethod.some(a => (typeof a === 'string' ? a : a?.id) === vm.id);
  if (!authorized || vm.controller !== ISSUER_DID || !vm.publicKeyJwk || vm.publicKeyJwk.d) return null;
  return vm.publicKeyJwk;
}

async function verifyJwt(jwt, publicJwk, cryptoImpl) {
  const parts = jwt.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, signatureB64] = parts;

  const header = decodeJson(headerB64);
  const payload = decodeJson(payloadB64);

  if (header.alg !== 'ES256') return null;

  const key = await cryptoImpl.subtle.importKey(
    'jwk',
    publicJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  const data = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = base64UrlToUint8Array(signatureB64);

  const ok = await cryptoImpl.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    signature,
    data
  );

  return ok ? { header, payload } : null;
}

function atobUrl(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return atob(str);
}

function decodeJson(str) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(base64UrlToUint8Array(str)));
}

function base64UrlToUint8Array(str) {
  const binary = atobUrl(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// Export for tests
export { verifyJwt, fetchDidDocument };
