# AgentTrust

**A 100% client-side Inspector, Spec Validator, and Trust Registry for the Open Agentic Web**
(Cognizant AI Lab **MVP Profile 0.3**, compatible with 0.2)

AgentTrust runs entirely inside the visitor's browser tab. It reads a target site's public `agent-manifest.json` and resolved network definition using standard Fetch/CORS, validates them against MVP Profile 0.3, scores trust across four axes, and issues an embeddable HTML/SVG badge plus a SHA-256 content-hashed JSON audit receipt. **No backend, no proxies, no telemetry, no key forwarding.**

---

## Quick start

Any static file server works; no build step, no npm install, no server-side runtime.

```bash
# Python (adds CORS on public artifacts if you use the helper below)
python -m http.server 8080

# or Node
npx serve .
```

Open `http://127.0.0.1:8080/` and click **Audit Reference Site** (offline bundled sample manifest, score **94/100**) or **Audit AgentTrust** (audits this site's own manifest).

For cross-origin peer composition, publish the public agent files with `Access-Control-Allow-Origin: *`. GitHub Pages and Vercel static hosting already send this header for JSON assets. For local development with full CORS:

```bash
node -e "
const http=require('http'),fs=require('fs'),path=require('path');
const types={'.html':'text/html','.css':'text/css','.js':'text/javascript','.mjs':'text/javascript','.json':'application/json','.hocon':'text/plain'};
http.createServer((req,res)=>{
  const p=path.join(process.cwd(),decodeURIComponent(req.url.split('?')[0]));
  const f=fs.existsSync(p)&&fs.statSync(p).isFile()?p:path.join(p,'index.html');
  fs.readFile(f,(e,d)=>{
    if(e){res.writeHead(404,{'Access-Control-Allow-Origin':'*'});return res.end('Not found');}
    res.writeHead(200,{'Content-Type':types[path.extname(f)]||'application/octet-stream','Access-Control-Allow-Origin':'*','X-Content-Type-Options':'nosniff'});
    res.end(d);
  });
}).listen(8080,()=>console.log('http://127.0.0.1:8080'));
"
```

Deploy to **GitHub Pages** (repo Settings → Pages → Deploy from branch) or **Vercel** (import repo, no build command, output directory `.`). Recommended production response header (not settable via `<meta>`): `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' https:; object-src 'none'; frame-ancestors 'none'`.

---

## Architecture & file map

| File | Role | MVP 0.3 mapping |
| --- | --- | --- |
| `index.html` | Dark-mode developer UI, strict CSP `<meta>`, consent card, BYOK drawer | §3.1, §4, §5 |
| `styles.css` | Responsive zero-dependency stylesheet | — |
| `app.js` | UI controller, live transport, bundled offline reference fixture, trace/scorecard/badge rendering, BYOK storage | §3.3, §4, §5 |
| `agent-manifest.json` | Site index: `networks`, `llm_router`, `peer_policy`, `actions.agentTools` (4 effect-annotated descriptors), `deployment`, `linking` | §3.3, §4, §5 |
| `agenttrust_auditor.network.json` | Resolved data-only agent network (front agent + `website_*` toolbox entries) | §2.1, §2.2 |
| `agenttrust_auditor.hocon` | Human-readable HOCON authoring source of the same network | §2 |
| `site-actions.js` | `registerActions(registry)` — implements `inspect_manifest`, `verify_cors_and_csp`, `audit_peer_policies`, `generate_trust_badge` | §3.1, §4 |
| `runtime/runtime.js` | Browser agent loop & `website_*` tool dispatcher, consent gate, argument validation, key-isolation guard, BYOK router adapter | §3.1, §3.2, §4, §5 |
| `lib/oaw-validator.mjs` | Reusable zero-dependency ES module for Browser + Node.js: schema, HOCON/JSON, permissions, isolation, SRI, scoring, canonical SHA-256 receipts | §2, §3.3, §4, §5 |

### Data flow

```text
[Visitor / calling agent]
        │  URL or ?audit=<url>
        ▼
[index.html + app.js] ◄──► [BYOK / Mozilla Otari router — optional, key stays on caller origin]
        │
        ▼
[runtime/runtime.js + site-actions.js]  ── website_* tools, consent, trace, budgets
        │
        ├─► 1. GET agent-manifest.json + resolved .network.json (credentials: omit, CORS enforced)
        ├─► 2. lib/oaw-validator.mjs (schema, HOCON/JSON, effects, key isolation, SRI, peer policy)
        ├─► 3. Compute canonical SHA-256 receipt (crypto.subtle.digest)
        └─► 4. Render 0–100 scorecard, trace, embeddable badge, downloadable receipt
```

---

## MVP Profile 0.3 compliance checklist

- [x] **Static, zero-backend** — pure HTML/CSS/ES Modules; deployable to GitHub Pages or Vercel.
- [x] **§2.1 / §2.2 Portable network** — Neuro SAN-compatible JSON network with unique agent names, `function.description`, JSON Schema `parameters`, `instructions`, and `tools`; fully resolved, no `include` or `${...}` substitutions. The human-readable HOCON source resolves to the published JSON exactly.
- [x] **§3.1 Minimum runtime** — parses/validates before execution, registers site actions as `website_*`, validates arguments against input schemas, enforces step/time budgets, shows confirmation for `irreversible` effects, fails closed on unavailable capabilities.
- [x] **§3.2 Peer protocol** — resolves an external network URL to its site base + `agent-manifest.json`, reads the exact `hocon` entry, obtains consent before third-party contact, never replaces the caller's router.
- [x] **§3.3 Minimum public files** — `agent-manifest.json` + resolved `agenttrust_auditor.network.json` at the declared path; optional discovery of `links.json`, `agent-mcp.json`, `.well-known/agent-card.json`, `.well-known/nsdeploy.json`.
- [x] **§3.4 Browser origin / CORS** — `credentials: "omit"`, no proxy bypass. Missing CORS headers fail closed with **`CORS Blocked — Failed Interoperability Check`**.
- [x] **§4 Pluggable inference** — BYOK profiles for **Mozilla Otari**, **OpenAI**, **Anthropic** (native Messages adapter), **Google Gemini** (OpenAI-compatible), and custom OpenAI-compatible endpoints. Key stored only in session memory or opt-in `localStorage`, with one-click **Clear Keys**.
- [x] **§5 Security & privacy** — strict credential isolation (scrubbed from prompts, action arguments, traces, URLs, and receipts), no `eval()`/`Function()` on remote artifacts, coded-tool SRI checks, deny-by-default private context, explicit origin consent, observable execution trace.
- [x] **Trust outputs** — 0–100 scorecard, copy-paste HTML/SVG badge, SHA-256 content-hashed JSON receipt.

> Note on `actions.agentTools`: this manifest uses effect-annotated descriptor objects
> (`{name, effect, description, inputSchema}`), a superset of the MVP name-list
> form `["inspect_manifest", ...]`. The validator accepts **both** forms.

---

## Trust & provenance scoring rubric (0–100)

| Category | Max | What is checked |
| --- | ---: | --- |
| **Spec Conformance** | 30 | Parseable `agent-manifest.json`; `networks[].name/front_man/hocon`; resolved network parses (JSON or HOCON-lite); valid `front_man` with schema & instructions; `llm_router`; `peer_policy`; protocol/deployment metadata. |
| **Security & Key Isolation** | 30 | No embedded credential literals or key-forwarding policies; explicit `read`/`write`/`irreversible` effects on `agentTools`; tool schemas never solicit keys/tokens; SRI on optional coded-tool bundles; no prompt-injection or `eval` patterns. |
| **Cross-Site / Peer Hygiene** | 20 | Live browser-enforced CORS compatibility (and CSP posture); explicit `peer_policy.mode` + `allowed_peers`; safe HTTPS peer URLs; credential-less artifact fetches. |
| **Transparency / Provenance** | 20 | Human-readable brand & network description; documented LLM agent capabilities; disclosed limitations or sample queries; contact/source/license metadata; local SHA-256 receipt. |

If no manifest can be read (e.g., CORS blocked), **all categories score 0** and the verdict is `UNVERIFIABLE — CORS Blocked`; no badge is issued. This is deliberate fail-closed behavior.

### Cryptographic receipt

The canonical report is serialized with recursively sorted keys, hashed locally with `crypto.subtle.digest('SHA-256', ...)`, and bundled with SHA-256 hashes of the raw manifest and network artifacts. It is a **content-integrity hash**, not a third-party signature; no server or private key is involved. Download from the UI via **Download Receipt**.

---

## Reusable validator (Browser + Node.js CI)

`lib/oaw-validator.mjs` has zero dependencies and can gate CI builds:

```js
// check-site.mjs
import { readFileSync } from 'node:fs';
import { validateArtifactSet, validateManifest, validateNetwork, parseHoconLite } from './lib/oaw-validator.mjs';

const manifestText = readFileSync('agent-manifest.json', 'utf8');
const networkText = readFileSync('agenttrust_auditor.network.json', 'utf8');
const manifest = parseHoconLite(manifestText).data;
const network = parseHoconLite(networkText).data;

console.log(validateManifest(manifest));
console.log(validateNetwork(network, manifest));
const { score, receipt } = await validateArtifactSet({
  targetUrl: 'https://your-site.example/',
  manifest, manifestText, network, networkText,
  cors: { mode: 'same-origin', ok: true, status: 200 },
});
console.log(score.total, score.verdict, receipt.receipt.digest);
if (score.total < 75) process.exit(1);
```

Key exports: `parseHoconLite`, `validateManifest`, `validateNetwork`, `auditToolPermissions`, `scanKeyIsolation`, `checkCodedToolIntegrity`, `auditPeerPolicies`, `evaluateCors`, `scoreAudit`, `canonicalize`, `sha256Hex`, `verifySri`, `scrubSecrets`, `buildAuditReport`, `createAuditReceipt`, `validateArtifactSet`.

---

## Threat model & key isolation

1. **Zero untrusted execution** — audited manifests, instructions, and coded-tool bundles are parsed as static data only. No `eval`, `new Function`, or remote script injection.
2. **Router-only credential disclosure** — the BYOK key is attached only to requests to the user-selected router URL. `runtime.assertKeyIsolation()` throws if a key would leave for any other destination; `scrubSecrets()` redacts credential patterns before trace events, prompts, or receipts.
3. **Fail-closed CORS** — sites lacking `Access-Control-Allow-Origin` are reported as failed interoperability checks rather than bypassed through insecure proxies.
4. **Origin consent** — third-party contacts require explicit approval identifying the destination origin and purpose; user-initiated audits approve that exact origin.
5. **Tab-scoped** — all state lives in the browser tab (plus optional origin-scoped `localStorage` for the BYOK profile, deletable in one click).

---

## Open-source usage & citation

Licensed under **Apache-2.0**. Fork, self-host, or embed badges in your own agentic website. To be listed among interoperable sites, add your deployment to the [Agentic Websites directory](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/agentic_websites.md) and verify it with `node conformance/check_site.mjs https://your-site.example/` from the spec repository.

**Research reference:** Kunal Mohanta, *"AgentTrust: Client-Side Conformance Verification and Cryptographic Provenance for the Open Agentic Web"*, Open Agentic Web Challenge (Cognizant AI Lab, MIT NANDA, Mozilla Otari & AWS), December 2026.

### References
1. Cognizant AI Lab, *Minimum Viable Specification for a Worldwide Agentic Web (MVP Profile 0.3)*, 18 Nov 2026. https://github.com/cognizant-ai-labs/agentic-web
2. nsDeploy browser runtime — https://github.com/cognizant-ai-lab/nsdeploy
3. W3C Web Cryptography API (`SubtleCrypto.digest`) — https://www.w3.org/TR/WebCryptoAPI/
