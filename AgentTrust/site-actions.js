/**
 * AgentTrust site actions — registered with the browser runtime as website_* tools
 * -----------------------------------------------------------------------------
 * MVP Profile 0.3 §3.1 / §3.2:
 *   "A site action is a capability owned by a web site and explicitly registered
 *    with the browser runtime... The runtime offers them to the model as
 *    website_<name> tools."
 *
 * The four actions below are listed in agent-manifest.json -> actions.agentTools
 * with explicit effect annotations (read / write) and JSON Schemas.
 *
 * Security invariants:
 *   - No action accepts an API key, token, or secret argument.
 *   - All fetches use credentials: "omit" and carry no Authorization header.
 *   - Every returned object passes through scrubSecrets() before reaching a
 *     prompt, execution trace, or downloadable receipt (MVP 0.3 §4).
 *   - Target artifacts are parsed as static text only; never eval()'d.
 */

import {
  validateTargetUrl,
  siteBaseFromUrl,
  parseHoconLite,
  validateManifest,
  validateNetwork,
  auditToolPermissions,
  scanKeyIsolation,
  checkCodedToolIntegrity,
  auditPeerPolicies as auditPeerPoliciesStatic,
  evaluateCors,
  scoreAudit,
  buildAuditReport,
  createAuditReceipt,
  sha256Hex,
  scrubSecrets,
} from './lib/oaw-validator.mjs';

/** Tab-scoped audit state. Never persisted to storage and never contains keys. */
const state = {
  targetUrl: null,
  baseUrl: null,
  manifest: null,
  manifestText: '',
  network: null,
  networkText: '',
  networkFormat: null,
  links: null,
  linksText: '',
  optionalArtifacts: [],
  cors: null,
  score: null,
  report: null,
  receipt: null,
};

export function getAuditState() {
  return scrubSecrets(state);
}

export function resetAuditState() {
  for (const key of Object.keys(state)) state[key] = null;
  state.manifestText = '';
  state.networkText = '';
  state.linksText = '';
  state.optionalArtifacts = [];
}

/**
 * Fallback credential-less public-artifact fetch when this module is loaded by
 * a runtime that does not provide registry.fetchPublicArtifact.
 */
export async function fetchPublicArtifact(url, timeoutMs = 12000) {
  const parsed = validateTargetUrl(url);
  if (!parsed.ok) {
    return { ok: false, status: 0, text: '', blocked: false, unreachable: true, reason: parsed.error, url };
  }
  const sameOrigin = new URL(parsed.url).origin === globalThis.location?.origin;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(parsed.url, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      signal: controller.signal,
      headers: { Accept: 'application/json, text/plain, */*' },
    });
    const text = await res.text();
    return {
      ok: res.ok,
      status: res.status,
      text,
      url: parsed.url,
      finalUrl: res.url,
      blocked: false,
      unreachable: false,
      mode: sameOrigin ? 'same-origin' : 'cross-origin',
      allowedOrigin: res.headers.get('Access-Control-Allow-Origin'),
      exposedHeaders: res.headers.get('Access-Control-Expose-Headers'),
      csp: res.headers.get('Content-Security-Policy') || res.headers.get('Content-Security-Policy-Report-Only'),
    };
  } catch (err) {
    let noCorsReachable = false;
    try {
      const probe = await fetch(parsed.url, { mode: 'no-cors', credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(6000) });
      noCorsReachable = probe.type === 'opaque' || probe.ok;
    } catch { /* host truly unreachable */ }
    const blocked = noCorsReachable || (!sameOrigin && /failed to fetch|networkerror|load failed/i.test(err.message));
    return {
      ok: false,
      status: 0,
      text: '',
      url: parsed.url,
      blocked,
      unreachable: !blocked,
      reason: blocked
        ? 'CORS Blocked — Failed Interoperability Check: browser refused cross-origin read (missing or invalid Access-Control-Allow-Origin)'
        : `Origin unreachable: ${err.message}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

function getFetcher(registry) {
  return typeof registry?.fetchPublicArtifact === 'function' ? registry.fetchPublicArtifact : fetchPublicArtifact;
}

function emit(registry, event) {
  if (typeof registry?.emit === 'function') registry.emit(scrubSecrets(event));
}

/** Optional discovery artifacts (MVP 0.3 §3.3) — best effort, never fatal. */
async function resolveOptionalArtifacts(base, fetcher, registry) {
  const candidates = [
    ['links.json', new URL('links.json', base).href],
    ['agent-mcp.json', new URL('agent-mcp.json', base).href],
    ['a2a-agent-card', new URL('.well-known/agent-card.json', base).href],
    ['nsdeploy-discovery', new URL('.well-known/nsdeploy.json', base).href],
  ];
  const results = [];
  await Promise.all(candidates.map(async ([label, url]) => {
    try {
      const res = await fetcher(url, 6000);
      results.push({ label, url, status: res.status, present: res.ok, blocked: Boolean(res.blocked) });
      if (res.ok && label === 'links.json') {
        const parsed = parseHoconLite(res.text);
        if (parsed.ok) {
          state.links = parsed.data;
          state.linksText = res.text;
        }
      }
      emit(registry, { tool: 'discover_optional_artifacts', status: res.ok ? 'ok' : 'info', detail: `${label}: HTTP ${res.status}` });
    } catch (err) {
      results.push({ label, url, status: 0, present: false, blocked: false, error: String(err.message || err) });
    }
  }));
  return results.sort((a, b) => a.label.localeCompare(b.label));
}

/** Recompute score, canonical report and SHA-256 receipt from current state. */
export async function recomputeScore(registry) {
  const { score, report, receipt } = await (async () => {
    const s = scoreAudit({
      manifest: state.manifest,
      manifestText: state.manifestText,
      network: state.network,
      networkText: state.networkText,
      linksText: state.linksText,
      cors: state.cors,
      receiptReady: true,
    });
    const r = buildAuditReport({
      targetUrl: state.targetUrl,
      manifest: state.manifest,
      manifestText: state.manifestText,
      network: state.network,
      networkText: state.networkText,
      linksText: state.linksText,
      cors: state.cors,
      receiptReady: true,
    });
    const hashes = {
      manifest_sha256: state.manifestText ? await sha256Hex(state.manifestText) : null,
      network_sha256: state.networkText ? await sha256Hex(state.networkText) : null,
    };
    return { score: s, report: r, receipt: await createAuditReceipt(r, hashes) };
  })();
  state.score = score;
  state.report = report;
  state.receipt = receipt;
  emit(registry, {
    tool: 'compute_sha256_receipt',
    status: 'ok',
    detail: `Score ${score.total}/100; SHA-256 ${receipt.receipt.digest.slice(0, 16)}…`,
  });
  return scrubSecrets({ score, report, receipt });
}

/**
 * Action 1 (read): website_inspect_manifest
 * Discovers agent-manifest.json, the declared network definition, and optional
 * peer-link / MCP / A2A artifacts in parallel where possible.
 */
async function inspectManifest(args, registry) {
  resetAuditState();
  const parsed = validateTargetUrl(args.url);
  if (!parsed.ok) return scrubSecrets({ ok: false, reason: parsed.error });
  const fetcher = getFetcher(registry);
  state.targetUrl = parsed.url;
  state.baseUrl = siteBaseFromUrl(parsed.url);

  const manifestUrl = new URL('agent-manifest.json', state.baseUrl).href;
  emit(registry, { tool: 'fetch_agent_manifest', status: 'running', detail: `GET ${manifestUrl} (credentials: omit)` });
  const manifestRes = await fetcher(manifestUrl);
  state.cors = manifestRes;

  if (manifestRes.blocked) {
    const failed = {
      ok: false,
      cors_blocked: true,
      status: 'CORS Blocked — Failed Interoperability Check',
      reason: manifestRes.reason,
      url: manifestUrl,
    };
    emit(registry, { tool: 'fetch_agent_manifest', status: 'cors-blocked', detail: failed.reason });
    return scrubSecrets(failed);
  }
  if (!manifestRes.ok || !manifestRes.text) {
    const failed = {
      ok: false,
      status: `HTTP ${manifestRes.status || 'error'}`,
      reason: manifestRes.reason || `No agent-manifest.json at ${manifestUrl}`,
      url: manifestUrl,
    };
    emit(registry, { tool: 'fetch_agent_manifest', status: 'failed', detail: failed.reason });
    return scrubSecrets(failed);
  }

  const manifestParse = parseHoconLite(manifestRes.text);
  if (!manifestParse.ok) {
    emit(registry, { tool: 'parse_hocon_json', status: 'failed', detail: manifestParse.errors.join('; ') });
    return scrubSecrets({ ok: false, reason: `Invalid agent-manifest.json: ${manifestParse.errors.join('; ')}` });
  }
  state.manifest = manifestParse.data;
  state.manifestText = manifestRes.text;
  const manifestCheck = validateManifest(state.manifest);
  emit(registry, {
    tool: 'fetch_agent_manifest',
    status: 'ok',
    detail: `HTTP ${manifestRes.status}, ${manifestRes.text.length} bytes, ${state.manifest.networks?.length || 0} network(s)`,
  });

  const entry = Array.isArray(state.manifest.networks) ? state.manifest.networks[0] : null;
  let networkResult = null;
  if (entry?.hocon) {
    const networkUrl = new URL(entry.hocon, state.baseUrl).href;
    emit(registry, { tool: 'parse_hocon_json', status: 'running', detail: `GET ${networkUrl} (resolved network definition)` });
    const networkRes = await fetcher(networkUrl);
    if (networkRes.ok && networkRes.text) {
      const netParse = parseHoconLite(networkRes.text);
      if (netParse.ok) {
        state.network = netParse.data;
        state.networkText = networkRes.text;
        state.networkFormat = netParse.format;
        emit(registry, { tool: 'parse_hocon_json', status: 'ok', detail: `Parsed ${netParse.format.toUpperCase()} network "${entry.name}" with ${state.network.tools?.length || 0} agent/tool entries` });
      } else {
        emit(registry, { tool: 'parse_hocon_json', status: 'failed', detail: netParse.errors.join('; ') });
      }
    } else if (networkRes.blocked) {
      emit(registry, { tool: 'parse_hocon_json', status: 'cors-blocked', detail: `Network definition: ${networkRes.reason}` });
    } else {
      emit(registry, { tool: 'parse_hocon_json', status: 'failed', detail: `Network definition HTTP ${networkRes.status || 'error'}` });
    }
    networkResult = { url: networkUrl, status: networkRes.status, blocked: Boolean(networkRes.blocked), parsed: Boolean(state.network) };
  }

  state.optionalArtifacts = await resolveOptionalArtifacts(state.baseUrl, fetcher, registry);
  const toolAudit = auditToolPermissions(state.manifest, state.network);

  return scrubSecrets({
    ok: true,
    url: state.targetUrl,
    base: state.baseUrl,
    manifest_url: manifestUrl,
    manifest_format: manifestParse.format,
    manifest_errors: manifestCheck.errors,
    manifest_warnings: manifestCheck.warnings,
    network: networkResult,
    optional_artifacts: state.optionalArtifacts,
    tool_permissions: toolAudit,
    isolation: scanKeyIsolation({ manifest: state.manifest, manifestText: state.manifestText, network: state.network, networkText: state.networkText, linksText: state.linksText }),
    coded_tools: checkCodedToolIntegrity(state.manifest),
  });
}

/**
 * Action 2 (read): website_verify_cors_and_csp
 * Reports the browser-enforced CORS result and any CSP directives exposed on
 * the public artifacts. A failed CORS check never throws — it fails closed.
 */
async function verifyCorsAndCsp(args, registry) {
  const fetcher = getFetcher(registry);
  if (args?.url && (!state.manifest || args.url !== state.targetUrl)) {
    const parsed = validateTargetUrl(args.url);
    if (!parsed.ok) return scrubSecrets({ ok: false, reason: parsed.error });
    const res = await fetcher(new URL('agent-manifest.json', siteBaseFromUrl(parsed.url)).href);
    state.targetUrl = parsed.url;
    state.baseUrl = siteBaseFromUrl(parsed.url);
    state.cors = res;
  }
  const cors = state.cors;
  if (!cors) return scrubSecrets({ ok: false, reason: 'No CORS observation yet; run website_inspect_manifest first.' });

  let pageCsp = cors.csp || null;
  if (!pageCsp && state.baseUrl && !cors.blocked) {
    try {
      const pageRes = await fetcher(new URL('./', state.baseUrl).href, 6000);
      if (pageRes.csp) pageCsp = pageRes.csp;
    } catch { /* CSP is optional metadata */ }
  }
  const evaluated = evaluateCors({ ...cors, csp: pageCsp });
  state.cors = { ...cors, csp: pageCsp };
  emit(registry, {
    tool: 'check_cors',
    status: evaluated.permitted ? 'ok' : 'cors-blocked',
    detail: `${evaluated.label}: ${evaluated.detail}`,
  });
  return scrubSecrets({
    ok: true,
    cors: evaluated,
    status: cors.status,
    mode: cors.mode,
    allowed_origin: cors.allowedOrigin,
    exposed_headers: cors.exposedHeaders,
    csp_present: evaluated.cspPresent,
    csp_directives: evaluated.cspFindings,
  });
}

/**
 * Action 3 (read): website_audit_peer_policies
 * Produces the full 0–100 trust score, category breakdown, findings, canonical
 * report and SHA-256 receipt. This is the deterministic scoring engine result.
 */
async function auditPeerPolicies(args, registry) {
  if (!state.manifest && args?.url) await inspectManifest({ url: args.url }, registry);
  if (!state.manifest && !state.cors) {
    return scrubSecrets({ ok: false, reason: 'No inspected site available.' });
  }
  emit(registry, { tool: 'audit_tool_permissions', status: 'running', detail: 'Evaluating schema, effects, key isolation, peer policy, and provenance' });
  const peerAudit = auditPeerPoliciesStatic(state.manifest, state.network, state.cors);
  const computed = await recomputeScore(registry);
  emit(registry, {
    tool: 'audit_peer_policies',
    status: computed.score.verdict.startsWith('UNVERIFIABLE') ? 'cors-blocked' : 'ok',
    detail: `${computed.score.total}/100 — ${computed.score.verdict}`,
  });
  return scrubSecrets({
    ok: true,
    peer_audit: peerAudit,
    score: computed.score,
    report: computed.report,
    receipt: computed.receipt,
  });
}

/** Build the embeddable HTML/SVG snippet from a verified scorecard. */
export function buildTrustBadge(score, targetUrl, format = 'html') {
  const safeScore = Number.isFinite(score?.total) ? score.total : 0;
  const verdict = score?.verdict || 'UNVERIFIED';
  const color = safeScore >= 90 ? '#38e0c0' : safeScore >= 75 ? '#f5b84c' : '#ff6b6b';
  const label = `Verified AgentTrust ${safeScore}/100`;
  const auditLink = `https://agenttrust.org/?audit=${encodeURIComponent(targetUrl || '')}`;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="228" height="28" role="img" aria-label="${label}"><rect width="228" height="28" rx="6" fill="#0b0f14"/><rect x="1" y="1" width="66" height="26" rx="5" fill="${color}"/><text x="34" y="18" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" fill="#0b0f14" text-anchor="middle">AGENTTRUST</text><text x="78" y="18" font-family="system-ui,-apple-system,sans-serif" font-size="11.5" font-weight="600" fill="#e8f0f8">${label} · ${escapeXml(verdict.split(' — ')[0])}</text></svg>`;
  const encodedSvg = `data:image/svg+xml,${encodeURIComponent(svg)}`;
  if (format === 'svg') return svg;
  if (format === 'text') return `<a href="${escapeAttr(auditLink)}" rel="noopener noreferrer">${label}</a>`;
  return `<a href="${escapeAttr(auditLink)}" rel="noopener noreferrer" title="AgentTrust MVP 0.3 audit for ${escapeAttr(targetUrl || '')}"><img src="${encodedSvg}" alt="${escapeAttr(label)}" width="228" height="28"></a>`;
}

function escapeXml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
}
function escapeAttr(value) {
  return escapeXml(value);
}

/**
 * Action 4 (write): website_generate_trust_badge
 * "write" is declared conservatively because it emits a shareable artifact.
 * It writes exclusively to the visitor's local tab; no network calls are made.
 */
async function generateTrustBadge(args, registry) {
  if (!state.score) await recomputeScore(registry);
  const format = ['html', 'svg', 'text'].includes(args?.format) ? args.format : 'html';
  const badge = buildTrustBadge(state.score, state.targetUrl, format);
  emit(registry, {
    tool: 'generate_trust_badge',
    status: 'ok',
    detail: `Generated ${format.toUpperCase()} badge and SHA-256 receipt for ${state.score.total}/100 (local only)`,
  });
  return scrubSecrets({
    ok: true,
    format,
    badge,
    score: state.score.total,
    verdict: state.score.verdict,
    receipt: state.receipt,
  });
}

/** Action catalog — consumed by the runtime registry. */
export const SITE_ACTIONS = [
  { name: 'inspect_manifest', description: 'Fetch and parse agent-manifest.json and its resolved network definition with CORS enforced.', effect: 'read', inputSchema: { type: 'object', additionalProperties: false, required: ['url'], properties: { url: { type: 'string', format: 'uri' } } }, execute: inspectManifest },
  { name: 'verify_cors_and_csp', description: 'Check cross-origin accessibility and published Content-Security-Policy directives.', effect: 'read', inputSchema: { type: 'object', additionalProperties: false, properties: { url: { type: 'string', format: 'uri' } } }, execute: verifyCorsAndCsp },
  { name: 'audit_peer_policies', description: 'Evaluate peer policy, tool effects, key isolation, and compute the SHA-256 receipt.', effect: 'read', inputSchema: { type: 'object', additionalProperties: false, properties: { url: { type: 'string', format: 'uri' } } }, execute: auditPeerPolicies },
  { name: 'generate_trust_badge', description: 'Render an embeddable HTML/SVG trust badge and JSON receipt in the visitor tab.', effect: 'write', inputSchema: { type: 'object', additionalProperties: false, properties: { format: { type: 'string', enum: ['html', 'svg', 'text'] } } }, execute: generateTrustBadge },
];

/**
 * nsDeploy-compatible registration entry point (MVP 0.3 §3.1).
 * The runtime calls registerActions(registry); each action becomes website_<name>.
 */
export function registerActions(registry) {
  for (const action of SITE_ACTIONS) {
    registry.register(action);
  }
  return SITE_ACTIONS.map((a) => `website_${a.name}`);
}

export const registerActionsExport = registerActions;
