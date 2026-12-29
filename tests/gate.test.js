import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { installTrustGate, decideGate } from '../src/gate.js';

// Unit tests for the TrustGate gate around a stand-in of the nsDeploy runtime engine.
// The stand-in follows the runtime's order: consent first, then fetch the peer's
// manifest and network definition, then run the peer.

globalThis.location ??= { href: 'http://localhost:8080/', origin: 'http://localhost:8080' };

const ORIGINS = {
  peer1: 'http://localhost:8081',
  peer2: 'http://localhost:8082',
  peer3: 'http://localhost:8083'
};
const HOST = { peer1: 'localhost:8081', peer2: 'localhost:8082', peer3: 'localhost:8083' };

function credential(id, extra = {}) {
  return { details: { credentialUrl: 'http://localhost:8084/' + id + '.jwt', payload: { id, ...extra } } };
}

function makeEngine({ ui }) {
  const store = new Map();
  const engine = {
    consent: {
      get: h => store.get(h),
      set: (h, v) => store.set(h, v),
      delete: h => store.delete(h),
      clear: () => store.clear()
    },
    consentTail: Promise.resolve(),
    prompts: [],
    runs: [],
    async requestConsent(info) {
      const decide = async () => {
        if (this.consent.get(info.peerOrigin) === 'always') return 'allow';
        this.prompts.push(info.peerOrigin);
        const decision = await ui(info);
        if (decision === 'always') { this.consent.set(info.peerOrigin, 'always'); return 'allow'; }
        return decision || 'allow';
      };
      const pending = this.consentTail.then(decide, decide);
      this.consentTail = pending.then(() => undefined, () => undefined);
      return pending;
    },
    async _resolvePeer(url) {
      const host = new URL(url).host;
      const decision = await this.requestConsent({ kind: 'network', peerLabel: host, peerOrigin: host });
      this.afterConsent?.();
      if (decision === 'decline') return { answer: 'declined' };
      const site = new URL(url).origin;
      const manifest = await fetch(site + '/agent-manifest.json');
      if (!manifest.ok) return { answer: 'not loaded: ' + manifest.status };
      const network = await fetch(site + '/' + new URL(url).pathname.slice(1) + '.network.json');
      if (!network.ok) return { answer: 'not loaded: ' + network.status };
      this.runs.push(host);
      return { ran: true };
    }
  };
  return engine;
}

let peerFetches;
let originalFetch;

beforeEach(() => {
  peerFetches = [];
  originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = new URL(typeof input === 'string' ? input : input.url, location.href);
    if (Object.values(ORIGINS).includes(url.origin)) peerFetches.push(url.href);
    return new Response('{}', { status: 200 });
  };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function setup({ statuses, policy, ui }) {
  const state = { policy, statuses: { ...statuses }, rendered: [], logs: [] };
  const engine = makeEngine({ ui: ui || (() => 'allow') });
  const verify = async (origin) => {
    // The verifier reads the peer manifest and the issuer files itself.
    await fetch(origin + '/agent-manifest.json');
    const peer = Object.keys(ORIGINS).find(k => ORIGINS[k] === origin);
    const entry = state.statuses[peer];
    return { status: entry.status, details: { reason: 'DEMO ' + entry.status, ...(entry.credential || credential(peer)).details } };
  };
  const gate = installTrustGate(engine, {
    verify,
    getPolicy: () => state.policy,
    origins: () => ORIGINS,
    renderResult: r => state.rendered.push(r),
    log: m => state.logs.push(m)
  });
  // Fetches made by the verifier are not peer loads; count only loads after the gate is installed.
  const loads = () => peerFetches.filter(u => /agent-manifest\.json|network\.json/.test(u));
  return { engine, gate, state, loads };
}

const peerLoads = peer => peerFetches.filter(u => u.startsWith(ORIGINS[peer]) );

describe('TrustGate gating', () => {
  it('decides allow, warn and block from status and policy', () => {
    expect(decideGate('valid', 'block').action).toBe('consent');
    expect(decideGate('revoked', 'block').blocked).toBe(true);
    expect(decideGate('changed', 'warn').warn).toBe(true);
    expect(decideGate('revoked', 'allow').action).toBe('consent');
    expect(decideGate('unknown', 'nonsense').blocked).toBe(true);
  });

  it('never fetches or runs a blocked peer', async () => {
    const { engine, gate } = setup({ statuses: { peer2: { status: 'revoked' } }, policy: 'block' });
    const before = peerLoads('peer2').length;
    const result = await engine._resolvePeer(ORIGINS.peer2 + '/peer2');
    expect(result.answer).toBe('declined');
    expect(engine.prompts).toEqual([]);
    expect(engine.runs).toEqual([]);
    // Only the verifier's own manifest read happened; the runtime never loaded the peer.
    expect(peerLoads('peer2').length - before).toBe(1);
    expect(gate.blocks.map(b => b.reason)).toContain('blocked by policy');
    expect(gate.executions).toEqual([]);
    // Even a direct load attempt without approval is refused by the fetch guard.
    const direct = await fetch(ORIGINS.peer2 + '/peer2.network.json');
    expect(direct.status).toBe(403);
    expect(engine.runs).toEqual([]);
  });

  it('under warn, runs nothing without explicit consent and ignores a remembered Always allow', async () => {
    let answer = 'decline';
    const { engine, gate, state } = setup({
      statuses: { peer3: { status: 'changed' } }, policy: 'warn', ui: () => answer
    });
    engine.consent.set(HOST.peer3, 'always');
    const declined = await engine._resolvePeer(ORIGINS.peer3 + '/peer3');
    expect(declined.answer).toBe('declined');
    expect(engine.prompts).toEqual([HOST.peer3]);
    expect(engine.runs).toEqual([]);
    expect(gate.executions).toEqual([]);
    expect(state.rendered[0].decision.warn).toBe(true);

    answer = 'allow';
    const allowed = await engine._resolvePeer(ORIGINS.peer3 + '/peer3');
    expect(allowed.ran).toBe(true);
    expect(engine.prompts).toEqual([HOST.peer3, HOST.peer3]);
    expect(engine.runs).toEqual([HOST.peer3]);
  });

  it('runs an allowed valid peer', async () => {
    const { engine, gate } = setup({ statuses: { peer1: { status: 'valid' } }, policy: 'block' });
    const result = await engine._resolvePeer(ORIGINS.peer1 + '/peer1');
    expect(result.ran).toBe(true);
    expect(engine.prompts).toEqual([HOST.peer1]);
    expect(peerLoads('peer1')).toContain(ORIGINS.peer1 + '/peer1.network.json');
    expect(gate.executions.map(e => [e.host, e.status])).toEqual([[HOST.peer1, 'valid']]);
  });

  it('does not run a valid peer when the user declines consent', async () => {
    const { engine } = setup({ statuses: { peer1: { status: 'valid' } }, policy: 'allow', ui: () => 'decline' });
    const result = await engine._resolvePeer(ORIGINS.peer1 + '/peer1');
    expect(result.answer).toBe('declined');
    expect(engine.runs).toEqual([]);
  });

  it('shows the status of a changed or revoked peer under the allow policy', async () => {
    const { engine, state } = setup({
      statuses: { peer2: { status: 'revoked' }, peer3: { status: 'changed' } }, policy: 'allow'
    });
    await engine._resolvePeer(ORIGINS.peer2 + '/peer2');
    await engine._resolvePeer(ORIGINS.peer3 + '/peer3');
    expect(state.rendered.map(r => [r.record.status, r.blocked, r.decision.action])).toEqual([
      ['revoked', false, 'consent'],
      ['changed', false, 'consent']
    ]);
    expect(engine.runs).toEqual([HOST.peer2, HOST.peer3]);
  });

  it('rejects at load time a credential swapped after consent', async () => {
    const statuses = { peer1: { status: 'valid', credential: credential('demo-credential-peer1-valid') } };
    const { engine, gate, state } = setup({ statuses, policy: 'allow' });
    engine.afterConsent = () => {
      // The peer swaps its credential for another valid one after the user consented.
      state.statuses.peer1 = { status: 'valid', credential: credential('demo-credential-peer1-valid', { swapped: true }) };
    };
    const result = await engine._resolvePeer(ORIGINS.peer1 + '/peer1');
    expect(gate.blocks.map(b => b.reason)).toContain("the peer's credential changed after consent");
    expect(gate.executions).toEqual([]);
  });

  it('rejects at load time a peer revoked after consent', async () => {
    const statuses = { peer1: { status: 'valid' } };
    const { engine, gate, state } = setup({ statuses, policy: 'allow' });
    engine.afterConsent = () => {
      state.statuses.peer1 = { status: 'revoked' };
    };
    const result = await engine._resolvePeer(ORIGINS.peer1 + '/peer1');
    expect(result.ran).toBeUndefined();
    expect(engine.runs).toEqual([]);
    expect(gate.blocks.some(b => /status changed from valid to revoked/.test(b.reason))).toBe(true);
  });
});
