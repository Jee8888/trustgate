# TrustGate review

Updated 29 December 2026, Bangkok time (UTC+7).
Verdict: the local build runs the TrustGate agent network on the vendored nsDeploy browser runtime, gates peer loading on the credential check, passes all 26 tests and passes the official conformance checker locally. Still needed before submission: deployment, the public repository, the video and Devpost, each subject to approval.

## Fixed in the first review

- Fixed undefined `issuerBase`, which caused every credential verification to fail.
- Made verification fail closed when the signed status list or required credential fields are missing or invalid.
- Bound credentials to the peer origin and named network, and checked the issuer and DID signing key authorization.
- Generated direct W3C VC 2.0 credential payloads.
- Made Peer 3 automatically demonstrate a changed network after each generation.
- Enforced the block policy, rendered output as text, and asked before contacting a peer.
- Connected the UI and static files to `config.js`, populated `links.json`, and added `npm run build`.
- Private-key file permissions 0600; working key generator; hardened loopback server; Vitest upgraded.

## Runtime integration

- Vendored the official nsDeploy browser runtime (`sites/trustgate/runtime/`, commit `58e5f31`).
- `src/gate.js` wraps the runtime's consent step so the peer credential is verified first and shown on the consent card, and guards fetches of peer files so a peer loads only after a recorded approval.

## Fixed in this pass

- Removed leftover markup in `index.html` that duplicated the header, peer buttons and policy controls.
- Warn policy: a remembered "Always allow" was restored before the runtime made its consent decision, so it could auto-approve a warned peer. It is now restored only after the decision.
- Load-time re-check now also refuses a peer whose credential was swapped for a different one after consent, even if the new status is still valid.
- Peer answers are shown as readable text instead of the mock model's raw CRUSE JSON; blocked peers show a clear "TrustGate blocked" message instead of "The user declined".
- Deleted `sites/trustgate/probe.html`.
- `npm run build` skipped directories, so the runtime was missing from `dist/trustgate`. Fixed; the build now includes the runtime and still excludes key files.
- Added 8 gating tests (`tests/gate.test.js`).

## Results

- Tests: 26 of 26 pass (18 verifier, 8 gating).
- Headless Chrome, local server, all policy × peer combinations:

| Policy | Peer 1 (valid) | Peer 2 (revoked) | Peer 3 (changed) |
|---|---|---|---|
| Allow | VALID, consent, runs | REVOKED shown, consent, runs | CHANGED shown, consent, runs |
| Warn | VALID, consent, runs | REVOKED warning, no "Always allow", runs after explicit Allow | CHANGED warning, no "Always allow", runs after explicit Allow |
| Block | VALID, consent, runs | REVOKED, blocked, never loaded or run | CHANGED, blocked, never loaded or run |

- Conformance (`check_site.mjs http://localhost:8080/ --local-site --scripted-only`): PASS. Warnings: HTTP on localhost (expected), grounded capability via partner only. Real-model request skipped.

## Remaining

- The demo uses the runtime's mock model, so peer answers are generic mock text.
- The gate maps consent cards to peers by host name; multi-hop peer calls are not gated separately.
- Deploy, public repo, video, Devpost: awaiting approval.
