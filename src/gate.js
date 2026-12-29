/**
 * TrustGate gating policy for the nsDeploy browser runtime.
 *
 * Pure decision logic (unit tested) plus the runtime hooks that enforce it:
 *  - engine.requestConsent is wrapped so the peer's assurance credential is verified
 *    BEFORE the runtime's consent card is shown, and the result is rendered on that card.
 *  - engine._resolvePeer is wrapped so a peer network is only fetched, compiled and run
 *    when the gate recorded an explicit user approval for that consent.
 *
 * Policy:
 *  - block: a peer whose status is not "valid" is blocked; its consent card offers no Allow.
 *  - warn:  a peer whose status is not "valid" shows a warning and needs an explicit Allow
 *           (a remembered "Always allow" is ignored).
 *  - allow: the status is shown and the runtime's normal consent applies.
 *  A valid peer always needs the runtime's normal consent before it loads.
 */

export const STATUSES = ['valid', 'revoked', 'expired', 'changed', 'none', 'error'];
export const POLICIES = ['allow', 'warn', 'block'];

export function decideGate(status, policy) {
  const s = STATUSES.includes(status) ? status : 'error';
  const p = POLICIES.includes(policy) ? policy : 'block';
  if (s === 'valid') return { action: 'consent', blocked: false, warn: false };
  if (p === 'block') return { action: 'block', blocked: true, warn: false };
  if (p === 'warn') return { action: 'warn', blocked: false, warn: true };
  return { action: 'consent', blocked: false, warn: false };
}

/** Map the consent card's peer label (a host, e.g. "localhost:8081") to a peer origin. */
export function originForHost(host, origins) {
  for (const value of Object.values(origins || {})) {
    try { if (new URL(value).host === host) return new URL(value).origin; } catch {}
  }
  for (const scheme of ['http://', 'https://']) {
    try { const u = new URL(scheme + host); if (u.host === host) return u.origin; } catch {}
  }
  return null;
}

export function installTrustGate(engine, options) {
  const { verify, getPolicy, origins, renderResult, log = () => {} } = options;
  const approvals = new Map(); // host -> { approved, status, policy }
  const state = { checks: [], executions: [], blocks: [] };
  const issuerOpts = () => (options.issuerBase ? { issuerBase: options.issuerBase() } : {});

  // Identity of the credential that was verified: its URL plus its signed content.
  function credentialId(v) {
    const d = v?.details || {};
    return JSON.stringify([d.credentialUrl ?? null, d.payload ?? null]);
  }

  async function check(host) {
    const origin = originForHost(host, origins());
    let verification;
    if (!origin) verification = { status: 'error', details: { reason: 'Unknown peer origin' } };
    else {
      try { verification = await (options.verify || verify)(origin, issuerOpts()); }
      catch (e) { verification = { status: 'error', details: { reason: String(e?.message || e) } }; }
    }
    const policy = getPolicy();
    const decision = decideGate(verification.status, policy);
    const record = { host, origin, status: verification.status, policy, decision: decision.action, verification, credential: credentialId(verification) };
    state.checks.push(record);
    return { record, decision };
  }

  const runtimeConsent = engine.requestConsent.bind(engine);
  const runtimeResolvePeer = engine._resolvePeer.bind(engine);

  engine.requestConsent = async function trustGateConsent(info) {
    if (info?.kind && info.kind !== 'network') return runtimeConsent(info);
    const host = info.peerOrigin;
    const { record, decision } = await check(host);
    approvals.delete(host);

    if (decision.blocked) {
      renderResult({ info, record, decision, blocked: true });
      approvals.set(host, { approved: false, status: record.status, policy: record.policy, credential: record.credential });
      state.blocks.push({ host, status: record.status, policy: record.policy, reason: 'blocked by policy' });
      log(`TrustGate blocked ${host}: credential status ${record.status}, policy ${record.policy}. The peer network was not loaded.`);
      return 'decline';
    }

    // Warn: never reuse a remembered "Always allow" for a non-valid peer.
    const remembered = engine.consent?.get(host);
    if (decision.warn) engine.consent?.delete(host);
    const pending = runtimeConsent(info);
    // The runtime inserts its consent card synchronously before awaiting the click.
    queueMicrotask(() => renderResult({ info, record, decision, blocked: false }));
    const answer = await pending;
    // Restore a remembered "Always allow" only after the consent decision, so it cannot
    // auto-approve a warned peer while the runtime is still deciding.
    if (decision.warn && remembered && answer !== 'always') engine.consent?.set(host, remembered);
    const approved = answer === 'allow' || answer === 'always';
    approvals.set(host, { approved, status: record.status, policy: record.policy, credential: record.credential });
    if (!approved) log(`Consent declined for ${host}; the peer network was not loaded.`);
    return answer;
  };

  // Load-time enforcement. The runtime fetches a peer's manifest and network only after
  // consent, immediately before compiling and running it. Guarding fetch here means a
  // peer is loaded only after a recorded TrustGate approval, and the credential is
  // re-verified at that moment (catches revocation or a changed network after consent).
  const peerOrigins = () => {
    const set = new Set();
    for (const [k, v] of Object.entries(origins() || {})) {
      if (!/^peer/.test(k)) continue;
      try { set.add(new URL(v).origin); } catch {}
    }
    return set;
  };
  const nativeFetch = globalThis.fetch.bind(globalThis);
  let verifyDepth = 0;
  const guardedVerify = async (origin, opts) => {
    verifyDepth++;
    try { return await verify(origin, opts); } finally { verifyDepth--; }
  };
  // Route gate checks through the guarded verifier so their own fetches are not blocked.
  options.verify = guardedVerify;
  const recheckCache = new Map();
  globalThis.fetch = async (input, init) => {
    let url = null;
    try { url = new URL(typeof input === 'string' ? input : input?.url ?? String(input), location.href); } catch {}
    if (url && verifyDepth === 0 && url.origin !== location.origin && peerOrigins().has(url.origin)
        && /\/(agent-manifest\.json|[^/]*\.network\.json|links\.json)$/.test(url.pathname)) {
      const host = url.host;
      const approval = approvals.get(host);
      const deny = (reason, status) => {
        state.blocks.push({ host, status: status ?? approval?.status ?? null, policy: getPolicy(), reason });
        log(`TrustGate blocked loading ${host}: ${reason}.`);
        return new Response('Blocked by TrustGate', { status: 403, statusText: 'Blocked by TrustGate' });
      };
      if (!approval || !approval.approved) return deny('no TrustGate approval or consent');
      let pending = recheckCache.get(host);
      if (!pending || Date.now() - pending.at > 1500) {
        pending = { at: Date.now(), p: check(host) };
        recheckCache.set(host, pending);
      }
      const { record, decision } = await pending.p;
      if (decision.blocked) return deny('blocked by policy on re-check', record.status);
      if (record.credential !== approval.credential && record.status === approval.status) return deny('the peer\'s credential changed after consent', record.status);
      if (record.status !== approval.status) return deny(`status changed from ${approval.status} to ${record.status} after consent`, record.status);
      if (!state.executions.some(e => e.host === host && e.turn === approval.turn)) {
        state.executions.push({ host, status: record.status, policy: record.policy, turn: approval.turn, at: new Date().toISOString() });
        log(`TrustGate allowed ${host} (status ${record.status}); the runtime is loading and running the peer network in this browser.`);
      }
    }
    return nativeFetch(input, init);
  };

  return state;
}
