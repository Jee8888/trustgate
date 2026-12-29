# TrustGate — Handoff

## Exact run and test commands

```bash
# From the repository root
npm install
npm run generate          # generates fresh demo P-256 key + signs credentials (private key local only)
npm run serve             # multi-origin static servers on :8080–8084
# In another terminal once serve is up:
npm test                  # 26 Vitest tests (verifier + gating)
npm run build             # prepares production static files in dist/, including the runtime; does not deploy
# Optional conformance check, from a checkout of cognizant-ai-labs/agentic-web:
node conformance/check_site.mjs http://localhost:8080/ --local-site --scripted-only
```

Open http://localhost:8080, choose a policy, click a peer, press **Send**, and answer the runtime's consent card.

## Current state (29 December 2026, Bangkok time, UTC+7)

- The official nsDeploy browser runtime (commit `58e5f31`) is vendored in `sites/trustgate/runtime/` and runs the TrustGate network in the browser.
- `src/gate.js` verifies the peer's credential before the runtime's consent card, renders the result on the card, enforces the policy, and guards peer fetches at load time with a re-check.
- All 26 tests pass.
- All 9 policy × peer combinations behave as intended in headless Chrome (see `REVIEW.md`).
- The official conformance checker reports PASS locally (HTTPS warning is expected on localhost; grounded-capability warning because the check does not contact partners).
- Screenshots: `docs/valid-peer-running.png`, `docs/revoked-peer-blocked.png`, `docs/changed-peer-warned.png`.

## Remaining before submission

- Deployment to Cloudflare and publication of the DEMO issuer files under `https://meridianassurance.org/demo/`, subject to approval.
- Re-run the conformance checker against the deployed HTTPS site, including its real-model request (needs an Otari key).
- Cross-browser testing beyond local headless Chrome.
- Public source repository, screenshots, and a public YouTube video under two minutes narrated by Jeevan.
- Devpost registration and submission, subject to approval.
- Deadline: Monday 11 January 2027, 23:00 Bangkok time (UTC+7).

## Deploy plan (awaiting approval)

1. `npm run generate && npm run build`.
2. Cloudflare Pages projects (or Workers static assets), one origin each:
   - `dist/trustgate` → https://trustgate.meridianassurance.org
   - `dist/peer1` → https://peer-1.meridianassurance.org
   - `dist/peer2` → https://peer-2.meridianassurance.org
   - `dist/peer3` → https://peer-3.meridianassurance.org
3. `dist/issuer/` → https://meridianassurance.org/demo/ served by the existing main-site Worker, with CORS.
4. Smoke-test the 3 × 3 matrix on the live origins and run the conformance checker.

## Demo script (under 2 minutes, for Jeevan to narrate)

**0:00–0:15**
"This is TrustGate, by Meridian Assurance. The Open Agentic Web spec says consent and sandboxing don't establish trust in a peer agent. TrustGate adds an independent, signed, revocable credential that the browser checks before the runtime loads a peer."

**0:15–0:40** (policy: Allow with status; click Peer 1, press Send)
"The TrustGate agent network runs here in the browser on the nsDeploy runtime. I ask it to consult Peer 1. Before the runtime asks for my consent, TrustGate checks Peer 1's credential: the signature against the demo issuer's DID document, the validity dates, the signed revocation list, and the hash of Peer 1's current network definition. Status: valid. I click Allow, and the runtime loads and runs Peer 1."

**0:40–1:00** (policy: Block non-valid; click Peer 2, press Send)
"Now Peer 2, with the policy set to block peers that aren't valid. Peer 2's credential is on the signed revocation list. Status: revoked. TrustGate blocks it: there's no Allow button, and Peer 2's network is never loaded or run."

**1:00–1:20** (policy: Warn on non-valid; click Peer 3, press Send)
"Peer 3 changed its network after it was tested, so the hash no longer matches. Status: changed since testing. With the warn policy, I see a warning, and 'Always allow' is removed, so continuing takes an explicit Allow."

**1:20–1:40**
"All checks run in the browser with WebCrypto. TrustGate checks the credential again when the peer is loaded, so a credential swapped or revoked after consent is refused. The credentials are issued by the demo identity and labelled DEMO."

**1:40–1:55**
"That's the gap the spec itself points out, closed with an open, independent assurance check that runs before consent on the Open Agentic Web."

Video must be you narrating, not AI-generated.
Apache-2.0. No real private keys included.
