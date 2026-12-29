# TrustGate

**Independent, signed, revocable W3C Verifiable Credentials for peer agent networks on the Open Agentic Web.**

TrustGate is an open-source entry for the [Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/).
TrustGate is an agentic website whose agent network runs in the browser on the nsDeploy reference runtime. When its agent wants to consult a peer agent network on another site, TrustGate verifies the peer's signed assurance credential (issued by an independent tester) **before** the runtime shows its consent card, and shows the result on that card. The peer network is loaded and run only if the user's policy and consent allow it.

The MVP specification notes that consent and sandboxing do not establish trust in a peer. TrustGate adds independent evidence.

## Live demo

- TrustGate: https://trustgate.meridianassurance.org
- Peer 1 (valid credential): https://peer-1.meridianassurance.org
- Peer 2 (revoked credential): https://peer-2.meridianassurance.org
- Peer 3 (changed since testing): https://peer-3.meridianassurance.org
- Demo issuer (did:web:meridianassurance.org:demo): https://meridianassurance.org/demo/did.json

All credentials are DEMO credentials signed with a demo-only key.

## What it does

- A conforming agentic site: `agent-manifest.json`, a Neuro SAN JSON network definition (`trustgate.network.json`), `links.json`, the vendored nsDeploy browser runtime (`runtime/`, commit `58e5f31`, Apache-2.0) and a chat interface.
- Three demo peer sites on separate origins, each publishing a manifest that links to its DEMO credential:
  - Peer 1: valid credential
  - Peer 2: revoked credential
  - Peer 3: network definition changed after the credential was issued
- A browser-only verifier (plain JS + WebCrypto, no server):
  - Fetches the issuer DID document (`did:web:meridianassurance.org:demo`)
  - Verifies the ES256 (P-256) signature on a W3C VC 2.0 credential (JWT form)
  - Checks `validFrom` / `validUntil`
  - Checks revocation against a signed, CORS-enabled status list
  - Compares the SHA-256 of the peer's current network definition with the hash in the credential
  - Checks that the credential is bound to this peer origin and network name
- Statuses: `valid` / `revoked` / `expired` / `changed` / `none` (plus `error` when verification cannot complete, treated as not valid).
- User policy for peers that are not valid:
  - **Allow with status**: the status is shown on the consent card; the runtime's normal consent decides.
  - **Warn on non-valid**: a warning is shown, "Always allow" is removed, and a remembered "Always allow" is ignored, so the peer runs only after an explicit Allow.
  - **Block non-valid**: no consent card is offered; the peer network is never loaded or run.
- Load-time re-check: when the runtime fetches the peer after consent, TrustGate verifies the credential again and refuses the load if the status changed or the credential was swapped.
- A fetch guard: the runtime can fetch a peer's manifest, network definition or links only after a recorded TrustGate approval for that consent.
- Peer answers are shown as readable text, not raw JSON.

**All credentials are labeled DEMO and issued by the demo identity `did:web:meridianassurance.org:demo`. No real private keys, customer claims, or accreditation statements are included.** The demo runs on the runtime's built-in mock model; a visitor can add their own key in **AI model settings**, and it stays in their browser.

## How to run locally

```bash
npm install
npm run generate          # creates fresh demo keys + signed credentials (private key stays local)
npm run serve             # starts five static servers on ports 8080–8084
```

Open http://localhost:8080, choose a policy, click a peer, press **Send**, then answer the consent card.

- TrustGate: http://localhost:8080
- Peer 1 (valid): http://localhost:8081
- Peer 2 (revoked): http://localhost:8082
- Peer 3 (changed): http://localhost:8083
- DEMO issuer files: http://localhost:8084

## How to generate demo keys

```bash
node scripts/generate-demo-keys.mjs
```

This writes:
- `sites/issuer/did.json` (public key only)
- Three signed DEMO credential JWTs
- Signed DEMO status list

The private key is written to `demo-private-key.jwk` in the repository root, outside the served directories, with owner-only permissions (0600). It is gitignored. Never commit or publish it.
Every run generates a new key. Publish all newly generated issuer files together.
Peer 3's demo credential is automatically signed against a simulated earlier version of its network, so it shows **changed** without manual edits.

The network hash is SHA-256 (lowercase hex) of the UTF-8 encoding of `JSON.stringify(JSON.parse(networkText))`.

## How a publisher adds a credential link

In your `agent-manifest.json` add:

```json
"assuranceCredential": "https://your-issuer.example/credentials/your-credential.jwt"
```

A TrustGate-style caller fetches it before showing the consent prompt. The trusted DEMO issuer must sign that credential.
Its `credentialSubject` must contain `peerOrigins` (an array of allowed peer origins), `networkName` (the exact network name in the manifest), and `networkDefinitionHash`.
Only the DEMO issuer `did:web:meridianassurance.org:demo` is currently trusted.

## How to deploy

Static hosting on Cloudflare Pages or Workers static assets. Nothing here deploys by itself.

1. Check production origins in `config.js`. With `mode: "auto"`, the UI uses local origins on localhost and production origins elsewhere.
2. Run `npm run generate`, then `npm run build`. The build only prepares files in `dist/`, including the runtime; it does not deploy.
3. Deploy each of `dist/trustgate`, `dist/peer1`, `dist/peer2` and `dist/peer3` to its own HTTPS origin. These include CORS and cache headers in `_headers`. The TrustGate bundle also includes the runtime, verifier, gate and configuration modules.
4. Publish the contents of `dist/issuer/` under `https://meridianassurance.org/demo/`, including `did.json`, `statuslist.jwt` and the credential JWTs, with CORS enabled. The existing main-site Worker must serve these files and set the headers itself.
5. Obtain approval before deploying or publishing the repository.

If you change peer origins in `config.js`, regenerate the credentials because they are bound to those origins.

## Tests

```bash
npm test
```

26 tests: 18 verifier tests (valid, bad signature, expired, revoked, hash mismatch, missing credential, tampering and fail-closed cases) and 8 gating tests (blocked peers never load or run, warn needs explicit consent and ignores a remembered "Always allow", an allowed valid peer runs, declined consent, status shown under allow, and load-time rejection of a swapped credential or a revocation after consent).

Conformance: the official `conformance/check_site.mjs` from the agentic-web repository, run locally with `--local-site --scripted-only`, reports **PASS** for the TrustGate site.

Screenshots of the local demo are in `docs/`.

## License

Apache-2.0. The vendored nsDeploy runtime is Apache-2.0; see `sites/trustgate/runtime/LICENSE.txt`.

## Author

Jeevan Ananthan
Meridian Assurance (Singapore)
Independent tester of AI agents that issues signed, revocable W3C Verifiable Credentials.
