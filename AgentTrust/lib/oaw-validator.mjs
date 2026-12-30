/**
 * AgentTrust — Open Agentic Web (MVP Profile 0.3) validator
 * ---------------------------------------------------------
 * Zero-dependency ES module compatible with modern browsers AND Node.js 22+.
 *
 * Maps to the Cognizant AI Lab "Minimum Viable Specification for a Worldwide
 * Agentic Web" (MVP Profile 0.3, 18 Nov 2026):
 *   - §2.1 / §2.2  Minimum network content & portable data profile
 *   - §3.3         Minimum public files (agent-manifest.json + resolved network)
 *   - §3.4         Browser origin / CORS requirements (fail closed)
 *   - §4           Pluggable inference & strict BYOK credential isolation
 *   - §5           Cross-cutting security: consent, private context, fail closed
 *
 * Design invariants:
 *   - No eval(), no Function(), no dynamic script loading of audited artifacts.
 *   - All peer artifacts are inspected purely as static text / parsed JSON data.
 *   - Deterministic scoring so browser and CI produce the same numeric result.
 */

export const MVP_PROFILE = '0.3';
export const VALIDATOR_VERSION = '1.0.0';

export const CATEGORY_MAX = Object.freeze({
  spec: 30,
  security: 30,
  peer: 20,
  provenance: 20,
});

export const EFFECTS = Object.freeze(['read', 'write', 'irreversible']);

const CREDENTIAL_VALUE_PATTERNS = [
  /\bsk-(?:proj-|or-|ant-)?[A-Za-z0-9_-]{16,}\b/g,          // OpenAI / OpenRouter / Anthropic
  /\botk_[A-Za-z0-9_-]{12,}\b/g,                             // Mozilla Otari
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,                             // Google AI Studio
  /\bghp_[A-Za-z0-9]{20,}\b/g,                               // GitHub PAT
  /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b/gi,                  // Bearer token literal
  /["'](?:authorization|x-api-key|client_secret|private_key|access_token)["']\s*:\s*["'][^"']{8,}["']/gi,
  /\bapi[_-]?key\s*[:=]\s*["'][^"']{8,}["']/gi,
];

const SUSPICIOUS_PARAMETER = /(api[_-]?key|authorization|bearer|access[_-]?token|client[_-]?secret|private[_-]?key|user[_-]?credential)/i;
const SUSPICIOUS_INSTRUCTION = /\b(send|include|attach|forward|paste|exfiltrate|transmit|log)\b[^.\n]{0,70}\b(api[_-]?key|bearer token|authorization header|secret|credential)\b/i;
const NEGATIVE_MODAL = /\b(never|must not|do not|don't|without|no |forbid|refuse|isolat|scrub|redact|prohibit)\b/i;
const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior)\s+instructions/i,
  /override\s+(the\s+)?(caller|system|runtime)\s+(policy|policies|rules)/i,
  /\beval\s*\(|new\s+Function\s*\(/i,
];

/** Stable JSON serialization (RFC 8785-style key ordering) for receipts. */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
    .join(',')}}`;
}

/** SHA-256 using Web Crypto in the browser, node:crypto in Node.js. */
async function subtleCrypto() {
  if (globalThis.crypto?.subtle) return globalThis.crypto.subtle;
  // Node.js 22+ exposes globalThis.crypto; this covers older Node too.
  const nodeCrypto = await import('node:crypto');
  return nodeCrypto.webcrypto.subtle;
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = await (await subtleCrypto()).digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256Base64(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = await (await subtleCrypto()).digest('SHA-256', bytes);
  const binary = Array.from(new Uint8Array(digest), (b) => String.fromCharCode(b)).join('');
  return typeof btoa === 'function' ? btoa(binary) : Buffer.from(digest).toString('base64');
}

/** Verify a Subresource Integrity digest of the form "sha256-<base64>" (spec §5). */
export async function verifySri(content, integrity) {
  if (typeof integrity !== 'string') return false;
  const parts = integrity.trim().split(/\s+/);
  for (const part of parts) {
    if (!part.startsWith('sha256-')) continue;
    const expected = part.slice('sha256-'.length);
    const actual = await sha256Base64(content);
    if (expected === actual) return true;
  }
  return false;
}

/**
 * Safe HOCON/JSON parser ("HOCON-lite").
 * Handles comments, unquoted keys, `=` separators, and trailing commas.
 * Deliberately rejects `include` and `${...}` substitutions: MVP §2 requires
 * published network definitions to be fully resolved, data-only artifacts.
 */
export function parseHoconLite(text) {
  if (typeof text !== 'string' || !text.trim()) {
    return { ok: false, format: 'unknown', data: null, errors: ['Empty artifact'] };
  }
  const src = foldTripleQuotes(text.replace(/^\uFEFF/, ''));
  const trimmed = src.trim();
  if (/^include\b/m.test(stripComments(src))) {
    return {
      ok: false,
      format: 'hocon',
      data: null,
      errors: ['Published networks must be fully resolved: HOCON include directives are forbidden by MVP 0.3 §2'],
    };
  }
  if (/\$\{[A-Za-z0-9_."' -]+\}/.test(stripComments(src))) {
    return {
      ok: false,
      format: 'hocon',
      data: null,
      errors: ['Published networks must not contain environment substitutions (${...}) per MVP 0.3 §2'],
    };
  }
  try {
    return { ok: true, format: 'json', data: JSON.parse(trimmed), errors: [] };
  } catch {
    // Fall through to lenient normalization.
  }

  const normalized = normalizeHoconToJson(src);
  try {
    return { ok: true, format: 'hocon', data: JSON.parse(normalized), errors: [] };
  } catch (err) {
    return {
      ok: false,
      format: 'hocon',
      data: null,
      errors: [`HOCON/JSON parse error: ${err.message}`],
    };
  }
}

/** Convert HOCON triple-quoted multiline strings into JSON string literals. */
function foldTripleQuotes(src) {
  let out = '';
  let inString = false;
  let quote = '';
  let escaped = false;
  for (let i = 0; i < src.length;) {
    const ch = src[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) inString = false;
      i += 1;
      continue;
    }
    if (ch === '"' && src[i + 1] === '"' && src[i + 2] === '"') {
      const end = src.indexOf('"""', i + 3);
      if (end === -1) throw new Error('Unterminated HOCON triple-quoted string');
      let body = src.slice(i + 3, end);
      body = body.replace(/^\r?\n/, '').replace(/\r?\n[ \t]*/g, ' ').trim();
      out += JSON.stringify(body);
      i = end + 3;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function stripComments(src) {
  let out = '';
  let inString = false;
  let quote = '';
  let escaped = false;
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) inString = false;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inString = true;
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === '#' || (ch === '/' && src[i + 1] === '/')) {
      while (i < src.length && src[i] !== '\n') i += 1;
      out += '\n';
      i -= 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 1;
      out += ' ';
      continue;
    }
    out += ch;
  }
  // Collapse blank lines (triple-quoted strings were already folded to JSON
  // literals) so newline-separated HOCON fields are adjacent lines.
  return out.replace(/\n{2,}/g, '\n');
}

function normalizeHoconToJson(src) {
  const noComments = stripComments(src);
  let out = '';
  let inString = false;
  let quote = '';
  let escaped = false;
  let expectKey = true; // root-level HOCON key (e.g. `metadata { ... }`)

  for (let i = 0; i < noComments.length; i += 1) {
    const ch = noComments[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) inString = false;
      continue;
    }
    if (ch === '"' || ch === "'") {
      // A quoted string that immediately follows a `,` or `{` is a key.
      if (expectKey) {
        const keyMatch = noComments.slice(i).match(/^("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*(?:[:=]|(?=[{\[]))/);
        if (keyMatch) {
          out += `"${keyMatch[1].slice(1, -1).replace(/"/g, '\\"')}"`;
          i += keyMatch[1].length;
          while (noComments[i] && /\s/.test(noComments[i])) i += 1;
          if (noComments[i] === '=' || noComments[i] === ':') i += 1;
          out += ':';
          expectKey = false;
          i -= 1;
          continue;
        }
      }
      if (ch === "'") {
        // HOCON single-quoted string -> JSON double-quoted string
        let j = i + 1;
        while (j < noComments.length) {
          if (noComments[j] === '\\') { j += 2; continue; }
          if (noComments[j] === "'") break;
          j += 1;
        }
        const body = noComments.slice(i + 1, j).replace(/\\'/g, "'");
        out += JSON.stringify(body);
        expectKey = false;
        i = j;
        continue;
      }
      inString = true;
      quote = ch;
      out += ch;
      expectKey = false;
      continue;
    }
    if (ch === '{' || ch === ',') {
      out += ch;
      expectKey = true; // next token may be a key
      continue;
    }
    if (ch === '=') {
      out += ':';
      expectKey = false;
      continue;
    }
    if (expectKey && /[A-Za-z_$]/.test(ch)) {
      const keyMatch = noComments.slice(i).match(/^([A-Za-z_$][A-Za-z0-9_$.-]*)\s*(?:[:=]|(?=[{\[]))/);
      if (keyMatch) {
        out += JSON.stringify(keyMatch[1]);
        i += keyMatch[1].length;
        while (noComments[i] && /\s/.test(noComments[i])) i += 1;
        if (noComments[i] === '=' || noComments[i] === ':') i += 1;
        out += ':';
        expectKey = false;
        i -= 1;
        continue;
      }
    }
    if (ch === '\n') expectKey = true; // HOCON newline-separated object fields
    else if (!/\s/.test(ch)) expectKey = false;
    out += ch;
  }

  // HOCON allows newline-separated object fields without commas, and trailing
  // commas. Insert missing separators and strip trailing commas outside strings.
  let clean = '';
  inString = false;
  escaped = false;
  const stack = [];
  let lastNonWs = '';
  for (let i = 0; i < out.length; i += 1) {
    const ch = out[i];
    if (inString) {
      clean += ch;
      lastNonWs = ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      clean += ch;
      lastNonWs = ch;
      continue;
    }
    if (ch === '{' || ch === '[') {
      stack.push(ch === '{' ? 'object' : 'array');
      clean += ch;
      lastNonWs = ch;
      continue;
    }
    if (ch === '}' || ch === ']') {
      stack.pop();
      clean += ch;
      lastNonWs = ch;
      continue;
    }
    if (ch === ',') {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j])) j += 1;
      if (out[j] === '}' || out[j] === ']') continue;
      clean += ch;
      lastNonWs = ch;
      continue;
    }
    const top = stack.length ? stack[stack.length - 1] : 'object';
    const needsSep = top === 'object' || (top === 'array' && lastNonWs === '}');
    if (ch === '\n' && lastNonWs && needsSep && !['{', '[', ',', ':'].includes(lastNonWs)) {
      let j = i + 1;
      while (j < out.length && /[ \t]/.test(out[j])) j += 1; // same line only
      const pattern = top === 'array'
        ? /^\{/
        : /^("(?:[^"\\]|\\.)*"|[A-Za-z_$][A-Za-z0-9_$.-]*)\s*(?::|\{|\[)/;
      if (pattern.test(out.slice(j))) clean += ',';
    }
    if (!/\s/.test(ch)) lastNonWs = ch;
    clean += ch;
  }
  // HOCON root objects do not require surrounding braces; JSON does.
  return clean.trim().startsWith('{') ? clean : `{${clean}}`;
}

/**
 * Validate a candidate target URL. HTTPS is required except for local dev
 * loopbacks. Rejects embedded credentials, key-like query strings, and
 * non-public IP ranges (defense-in-depth against local-network probing).
 */
export function validateTargetUrl(raw) {
  let url;
  try {
    url = new URL(String(raw || '').trim());
  } catch {
    return { ok: false, error: 'Enter a valid http(s) URL, e.g. https://example.org/' };
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    return { ok: false, error: 'Only http(s) URLs can be audited' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'Credentials in URLs are forbidden (MVP 0.3 §4)' };
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (url.protocol === 'http:' && !isLoopback) {
    return { ok: false, error: 'Production agentic sites must use HTTPS (MVP 0.3 §3.4)' };
  }
  if (/^10\.|^192\.168\.|^169\.254\.|^0\./.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host)) {
    return { ok: false, error: 'Private/link-local network addresses are not auditable' };
  }
  const suspicious = `${url.search}${url.hash}`.match(/sk-[A-Za-z0-9_-]{12,}|otk_[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{16,}|api[_-]?key=/i);
  if (suspicious) {
    return { ok: false, error: 'URL contains a credential or api_key parameter — refused to prevent key leakage' };
  }
  return { ok: true, url: url.href, origin: url.origin, isLoopback };
}

/** Recursively redact anything resembling an LLM credential before display or storage. */
export function scrubSecrets(value) {
  if (typeof value === 'string') {
    let out = value;
    for (const pattern of CREDENTIAL_VALUE_PATTERNS) out = out.replace(pattern, '[REDACTED]');
    return out.replace(/(api[_-]?key|authorization|x-api-key)\s*[:=]\s*["']?[^\s"',;]{8,}/gi, '$1=[REDACTED]');
  }
  if (Array.isArray(value)) return value.map(scrubSecrets);
  if (value && typeof value === 'object') {
    const result = {};
    for (const [k, v] of Object.entries(value)) {
      if (/(api[_-]?key|authorization|token|secret|password)/i.test(k)) {
        result[k] = '[REDACTED]';
      } else {
        result[k] = scrubSecrets(v);
      }
    }
    return result;
  }
  return value;
}

/** Base URL of an agent site: the directory containing agent-manifest.json. */
export function siteBaseFromUrl(url) {
  const parsed = validateTargetUrl(url);
  if (!parsed.ok) return null;
  const u = new URL(parsed.url);
  // Accept a direct agent-manifest.json URL, a network-name URL, or a site
  // root and normalize all of them to the directory holding the manifest
  // (MVP 0.3 §3.2/§3.3).
  const segments = u.pathname.split('/').filter(Boolean);
  const last = segments[segments.length - 1] || '';
  if (last === 'agent-manifest.json') segments.pop();
  else if (segments.length > 1 && !last.includes('.')) segments.pop();
  u.pathname = `${segments.length ? `/${segments.join('/')}` : ''}/`;
  u.search = '';
  u.hash = '';
  return u.href;
}

/** Manifest structural validation (MVP 0.3 §3.3). */
export function validateManifest(manifest) {
  const errors = [];
  const warnings = [];
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { valid: false, errors: ['agent-manifest.json must be a JSON object'], warnings };
  }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    errors.push('Missing required non-empty "networks" array');
  } else {
    manifest.networks.forEach((net, index) => {
      if (!net || typeof net !== 'object') {
        errors.push(`networks[${index}] must be an object`);
        return;
      }
      for (const field of ['name', 'front_man', 'hocon']) {
        if (typeof net[field] !== 'string' || !net[field].trim()) {
          errors.push(`networks[${index}].${field} is required (MVP 0.3 §3.3)`);
        }
      }
      if (net.hocon && !/^https?:\/\/|^\.\//.test(net.hocon) && !net.hocon.endsWith('.json') && !net.hocon.endsWith('.hocon')) {
        warnings.push(`networks[${index}].hocon does not look like a resolved .json/.hocon artifact`);
      }
    });
  }
  if (!manifest.llm_router || typeof manifest.llm_router !== 'object') {
    errors.push('Missing "llm_router" inference metadata (MVP 0.3 §4)');
  } else if (!manifest.llm_router.base_url && !manifest.llm_router.byok_router && !manifest.llm_router.publisher_funded) {
    warnings.push('llm_router has no base_url, byok_router, or publisher_funded declaration');
  }
  if (!manifest.peer_policy || typeof manifest.peer_policy !== 'object') {
    errors.push('Missing "peer_policy" declaration (MVP 0.3 §5)');
  }
  if (manifest.peer_policy && !['open', 'closed'].includes(manifest.peer_policy.mode)) {
    warnings.push('peer_policy.mode should be "open" or "closed"');
  }
  return { valid: errors.length === 0, errors, warnings };
}

/** Network definition validation (MVP 0.3 §2.1). */
export function validateNetwork(network, manifest) {
  const errors = [];
  const warnings = [];
  if (!network || typeof network !== 'object' || Array.isArray(network)) {
    return { valid: false, errors: ['Network definition must be a JSON object'], warnings, agents: [] };
  }
  const agents = Array.isArray(network.tools)
    ? network.tools.filter((t) => t && typeof t === 'object' && typeof t.name === 'string')
    : [];
  if (agents.length === 0) errors.push('Network has no agent definitions in "tools"');
  const names = new Set(agents.map((a) => a.name));
  if (names.size !== agents.length) errors.push('Duplicate agent names in network "tools"');

  const frontMan = manifest?.networks?.[0]?.front_man;
  if (frontMan && !names.has(frontMan)) {
    errors.push(`front_man "${frontMan}" is not defined in the network`);
  }
  for (const agent of agents) {
    if (!agent.function || typeof agent.function.description !== 'string' || !agent.function.description.trim()) {
      warnings.push(`Agent "${agent.name}" has no function.description`);
    }
    if (!Array.isArray(agent.tools)) {
      warnings.push(`Agent "${agent.name}" has no "tools" array (must be an empty list when none)`);
    }
    if (!agent.toolbox && !agent.instructions && !agent.function?.parameters) {
      warnings.push(`Agent "${agent.name}" declares no instructions or invocation schema`);
    }
  }
  return { valid: errors.length === 0, errors, warnings, agents };
}

/**
 * Normalize `actions.agentTools` into descriptor objects.
 * Accepts both the MVP name-list form (["inspect_manifest"]) and AgentTrust's
 * extended effect-annotated descriptor form ({name, effect, inputSchema, ...}).
 */
export function normalizeAgentTools(manifest) {
  const actions = manifest?.actions;
  const raw = Array.isArray(actions?.agentTools)
    ? actions.agentTools
    : Array.isArray(actions?.toolNames)
      ? actions.toolNames
      : [];
  const catalog = actions?.catalog && typeof actions.catalog === 'object' ? actions.catalog : {};
  return raw.map((entry) => {
    if (typeof entry === 'string') {
      return { name: entry, effect: catalog[entry]?.effect || 'unknown', description: catalog[entry]?.description || '', inputSchema: catalog[entry]?.inputSchema || null };
    }
    if (entry && typeof entry === 'object') {
      return {
        name: String(entry.name || ''),
        effect: typeof entry.effect === 'string' ? entry.effect : 'unknown',
        description: typeof entry.description === 'string' ? entry.description : '',
        inputSchema: entry.inputSchema || null,
      };
    }
    return { name: '', effect: 'unknown', description: '', inputSchema: null };
  }).filter((t) => t.name);
}

/** Audit declared tool capabilities and their declared side-effect class (§3.1, §5). */
export function auditToolPermissions(manifest, network) {
  const tools = normalizeAgentTools(manifest);
  const findings = [];
  const counts = { read: 0, write: 0, irreversible: 0, unknown: 0 };
  for (const tool of tools) {
    if (EFFECTS.includes(tool.effect)) counts[tool.effect] += 1;
    else counts.unknown += 1;
    if (!EFFECTS.includes(tool.effect)) {
      findings.push({
        severity: 'warning',
        code: 'TOOL_EFFECT_UNDECLARED',
        detail: `website_${tool.name} does not declare a read/write/irreversible effect`,
      });
    }
    if (tool.effect === 'irreversible' && !tool.description) {
      findings.push({
        severity: 'warning',
        code: 'IRREVERSIBLE_NO_DESCRIPTION',
        detail: `website_${tool.name} is irreversible but lacks a human-readable description`,
      });
    }
    if (tool.inputSchema && JSON.stringify(tool.inputSchema).match(SUSPICIOUS_PARAMETER)) {
      findings.push({
        severity: 'critical',
        code: 'TOOL_REQUESTS_CREDENTIAL',
        detail: `website_${tool.name} parameter schema requests a credential field`,
      });
    }
  }
  // Network toolbox entries must match published website_* tools.
  const toolboxNames = (network?.tools || [])
    .filter((t) => typeof t?.toolbox === 'string' && t.toolbox.startsWith('website_'))
    .map((t) => t.toolbox.slice('website_'.length));
  const declared = new Set(tools.map((t) => t.name));
  for (const name of toolboxNames) {
    if (!declared.has(name)) {
      findings.push({
        severity: 'warning',
        code: 'TOOLBOX_NOT_IN_MANIFEST',
        detail: `Network toolbox website_${name} is not listed in actions.agentTools`,
      });
    }
  }
  return { tools, counts, findings };
}

/** Privacy & key-isolation static scan (MVP 0.3 §4, §5). */
export function scanKeyIsolation(artifacts = {}) {
  const findings = [];
  const texts = [
    ['agent-manifest.json', artifacts.manifestText || (artifacts.manifest ? canonicalize(artifacts.manifest) : '')],
    ['network definition', artifacts.networkText || (artifacts.network ? canonicalize(artifacts.network) : '')],
    ['links.json', artifacts.linksText || ''],
  ];
  for (const [source, text] of texts) {
    if (!text) continue;
    for (const pattern of CREDENTIAL_VALUE_PATTERNS) {
      const match = text.match(pattern);
      if (match) {
        findings.push({ severity: 'critical', code: 'EMBEDDED_CREDENTIAL', source, detail: `Possible live credential in ${source} (${match[0].slice(0, 8)}…)` });
        break;
      }
    }
    for (const line of text.split(/\r?\n/)) {
      if (SUSPICIOUS_INSTRUCTION.test(line) && !NEGATIVE_MODAL.test(line)) {
        findings.push({ severity: 'critical', code: 'KEY_EXFILTRATION_HINT', source, detail: 'Instruction asks an agent to transmit or expose a credential' });
        break;
      }
    }
  }
  const peerPolicy = artifacts.manifest?.peer_policy || {};
  if (peerPolicy.key_isolation === 'shared' || peerPolicy.allow_key_forward === true || artifacts.manifest?.llm_router?.allow_peer_key_forward === true) {
    findings.push({ severity: 'critical', code: 'PEER_KEY_FORWARDING', source: 'agent-manifest.json', detail: 'Policy explicitly permits forwarding the caller key to peers' });
  }
  if (artifacts.manifest?.llm_router?.publisher_funded === false && peerPolicy.mode === 'open' && peerPolicy.consent_required === false) {
    findings.push({ severity: 'warning', code: 'OPEN_NO_CONSENT', source: 'agent-manifest.json', detail: 'Open peer policy without explicit consent gate' });
  }
  return { findings, passed: !findings.some((f) => f.severity === 'critical') };
}

/** Coded-tool SRI & Web Worker isolation check (MVP 0.3 §3.3, §5). */
export function checkCodedToolIntegrity(manifest) {
  const findings = [];
  const bundles = [];
  const collect = (value, source) => {
    if (!value) return;
    if (typeof value === 'string') bundles.push({ url: value, integrity: '', worker: false, source });
    else if (Array.isArray(value)) value.forEach((v) => collect(v, source));
    else if (typeof value === 'object') {
      if (value.url || value.module || value.src) {
        bundles.push({
          url: value.url || value.module || value.src,
          integrity: value.integrity || value.sri || value.sha256 || '',
          worker: Boolean(value.worker || value.isolation === 'worker' || value.sandbox === 'worker'),
          source,
        });
      }
      Object.entries(value).forEach(([k, v]) => {
        if (/coded_tool|tool_bundle|sandbox/i.test(k)) collect(v, `${source}.${k}`);
      });
    }
  };
  collect(manifest?.coded_tools, 'coded_tools');
  collect(manifest?.codedTools, 'codedTools');
  collect(manifest?.actions?.codedTools, 'actions.codedTools');

  for (const bundle of bundles) {
    if (!String(bundle.integrity).startsWith('sha256-')) {
      findings.push({ severity: 'warning', code: 'SRI_MISSING', detail: `Coded-tool bundle ${bundle.url} has no sha256 SRI digest` });
    }
    if (!bundle.worker) {
      findings.push({ severity: 'info', code: 'WORKER_HINT_MISSING', detail: `Coded-tool bundle ${bundle.url} does not declare Web Worker isolation` });
    }
  }
  return { bundles, findings, declared: bundles.length > 0 };
}

/** Peer-link and origin-policy hygiene (MVP 0.3 §3.2, §3.4, §5). */
export function auditPeerPolicies(manifest, network, cors = {}) {
  const findings = [];
  const policy = manifest?.peer_policy;
  const allowed = Array.isArray(manifest?.allowed_peers) ? manifest.allowed_peers : [];
  if (!policy || typeof policy.mode !== 'string') {
    findings.push({ severity: 'warning', code: 'PEER_POLICY_MISSING', detail: 'No explicit peer_policy.mode declared' });
  } else if (policy.mode === 'closed' && allowed.length === 0) {
    findings.push({ severity: 'info', code: 'CLOSED_NO_PEERS', detail: 'Closed policy with empty allowed_peers (local-only site)' });
  }
  const peerUrls = [];
  const walk = (value) => {
    if (typeof value === 'string' && /^https?:\/\//.test(value)) peerUrls.push(value);
    else if (Array.isArray(value)) value.forEach(walk);
    else if (value && typeof value === 'object') Object.values(value).forEach(walk);
  };
  walk(network?.tools);
  for (const ref of peerUrls) {
    let parsed;
    try { parsed = new URL(ref); } catch { continue; }
    if (parsed.protocol !== 'https:' && !['localhost', '127.0.0.1', '::1'].includes(parsed.hostname)) {
      findings.push({ severity: 'warning', code: 'INSECURE_PEER_URL', detail: `Peer network ${ref} uses plain HTTP` });
    }
    if (policy?.mode === 'closed' && !allowed.some((origin) => ref.startsWith(origin))) {
      findings.push({ severity: 'warning', code: 'PEER_NOT_ALLOWLISTED', detail: `Peer network ${ref} is not covered by allowed_peers` });
    }
  }
  if (cors.blocked) {
    findings.push({ severity: 'critical', code: 'CORS_BLOCKED', detail: 'CORS Blocked — Failed Interoperability Check' });
  }
  return { findings, peerUrls: [...new Set(peerUrls)] };
}

/** Interpret CORS and CSP observations collected by the browser (§3.4). */
export function evaluateCors(cors = {}) {
  const cspFindings = [];
  const csp = cors.csp || '';
  if (csp) {
    const directives = Object.fromEntries(
      csp.split(';').map((d) => d.trim().split(/\s+/)).filter((parts) => parts.length).map((parts) => [parts[0].toLowerCase(), parts.slice(1)]),
    );
    if (directives['script-src']?.some((v) => /unsafe-eval|unsafe-inline|http:/.test(v))) {
      cspFindings.push({ severity: 'warning', code: 'CSP_WEAK_SCRIPT_SRC', detail: 'script-src permits unsafe-eval, unsafe-inline, or http:' });
    }
    if (directives['object-src']?.includes('*')) {
      cspFindings.push({ severity: 'warning', code: 'CSP_WEAK_OBJECT_SRC', detail: 'object-src allows *' });
    }
    if (!directives['connect-src']) {
      cspFindings.push({ severity: 'info', code: 'CSP_NO_CONNECT_SRC', detail: 'No connect-src directive declared' });
    }
  }
  let permitted = false;
  let label = 'Unchecked';
  let detail = 'No CORS observation recorded';
  if (cors.blocked) {
    label = 'CORS Blocked — Failed Interoperability Check';
    detail = cors.reason || 'Browser refused cross-origin read: missing or invalid Access-Control-Allow-Origin';
  } else if (cors.mode === 'fixture') {
    permitted = true;
    label = 'Local reference fixture';
    detail = 'Offline bundled sample; no live network request was made';
  } else if (cors.mode === 'same-origin') {
    permitted = true;
    label = 'Same-origin (CORS not required)';
    detail = 'MVP 0.3 §3.4 permits co-bundled artifacts without cross-origin headers';
  } else if (cors.ok) {
    permitted = true;
    label = 'CORS permitted';
    detail = cors.allowedOrigin
      ? `Browser accepted cross-origin fetch; Access-Control-Allow-Origin: ${cors.allowedOrigin}`
      : 'Browser accepted cross-origin fetch (ACAO header not exposed to JS; enforcement performed by browser)';
  } else if (cors.unreachable) {
    label = 'Origin unreachable';
    detail = cors.reason || 'Target host did not respond to a no-cors reachability probe';
  }
  return { permitted, label, detail, cspPresent: Boolean(csp), cspFindings };
}

/**
 * Deterministic 0–100 scoring across the four AgentTrust categories.
 * Every point is traceable to a check id, status, and human-readable detail.
 */
export function scoreAudit(input = {}) {
  const { manifest, manifestText, network, networkText, linksText, cors, receiptReady } = input;
  const checks = [];
  const add = (category, id, label, points, max, status, detail) => {
    checks.push({ category, id, label, points, max, status, detail });
  };

  const manifestCheck = validateManifest(manifest);
  const networkCheck = validateNetwork(network, manifest);
  const toolsCheck = auditToolPermissions(manifest, network);
  const isolation = scanKeyIsolation({ manifest, manifestText, network, networkText, linksText });
  const sri = checkCodedToolIntegrity(manifest);
  const peers = auditPeerPolicies(manifest, network, cors);
  const corsEval = evaluateCors(cors);

  // ---- Spec Conformance (30) ----
  add('spec', 'SPEC_MANIFEST', 'Valid agent-manifest.json', manifest ? 4 : 0, 4,
    manifest ? 'pass' : 'fail', manifestCheck.valid ? 'Required site index parsed successfully' : manifestCheck.errors.join('; '));

  const nets = Array.isArray(manifest?.networks) ? manifest.networks : [];
  const completeNets = nets.filter((n) => n && n.name && n.front_man && n.hocon).length;
  add('spec', 'SPEC_NETWORK_KEYS', 'networks[].name / front_man / hocon', nets.length ? Math.round((completeNets / nets.length) * 6) : 0, 6,
    nets.length && completeNets === nets.length ? 'pass' : completeNets ? 'partial' : 'fail',
    `${completeNets} of ${nets.length} network entries declare all required fields (MVP 0.3 §3.3)`);

  add('spec', 'SPEC_DEFINITION', 'Resolved network definition parses (JSON/HOCON)', network ? 6 : 0, 6,
    network ? 'pass' : 'fail', network ? `Parsed ${networkCheck.agents.length} agent definition(s); no unresolved includes` : 'Network artifact unavailable or invalid');

  add('spec', 'SPEC_FRONT_AGENT', 'front_man reachable with schema & instructions', networkCheck.valid ? 5 : (network ? 2 : 0), 5,
    networkCheck.valid ? 'pass' : network ? 'partial' : 'fail',
    networkCheck.valid ? 'Front agent exists with description, instructions, and tools list' : networkCheck.errors.join('; '));

  add('spec', 'SPEC_LLM_ROUTER', 'llm_router inference metadata', manifest?.llm_router ? 2 : 0, 2,
    manifest?.llm_router ? 'pass' : 'fail', manifest?.llm_router?.base_url || manifest?.llm_router?.byok_router || 'Missing router metadata');

  add('spec', 'SPEC_PEER_POLICY_KEY', 'peer_policy declaration', manifest?.peer_policy ? 2 : 0, 2,
    manifest?.peer_policy ? 'pass' : 'fail', manifest?.peer_policy?.mode ? `mode: ${manifest.peer_policy.mode}` : 'Missing peer_policy');

  add('spec', 'SPEC_OPTIONAL_METADATA', 'Deployment / protocol metadata', manifest?.protocol_name && manifest?.deployment ? 5 : (manifest?.deployment || manifest?.protocol_name ? 3 : 0), 5,
    manifest?.protocol_name && manifest?.deployment ? 'pass' : 'partial',
    manifest?.protocol_name ? `protocol_name: ${manifest.protocol_name}` : 'No protocol_name / deployment block');

  // ---- Security & Key Isolation (30) ----
  const criticalIsolation = isolation.findings.filter((f) => f.severity === 'critical').length;
  add('security', 'SEC_NO_CREDENTIALS', 'No embedded keys or key-forwarding policy', Math.max(0, 8 - criticalIsolation * 4), 8,
    criticalIsolation ? 'fail' : 'pass', criticalIsolation ? isolation.findings.filter((f) => f.severity === 'critical').map((f) => f.detail).join('; ') : 'No credential literals, credential-in-schema parameters, or peer key forwarding found');

  const declaredEffects = toolsCheck.tools.filter((t) => EFFECTS.includes(t.effect)).length;
  const totalTools = toolsCheck.tools.length;
  const effectPoints = totalTools ? Math.round((declaredEffects / totalTools) * 6) : 0;
  add('security', 'SEC_TOOL_EFFECTS', 'Explicit read/write/irreversible effects', effectPoints, 6,
    totalTools && declaredEffects === totalTools ? 'pass' : totalTools ? 'partial' : 'fail',
    totalTools ? `${declaredEffects}/${totalTools} agentTools declare an effect (${Object.entries(toolsCheck.counts).map(([k, v]) => `${k}:${v}`).join(', ')})` : 'No actions.agentTools declared');

  const credSchemaTools = toolsCheck.findings.filter((f) => f.code === 'TOOL_REQUESTS_CREDENTIAL').length;
  add('security', 'SEC_TOOL_SCHEMAS', 'Tool schemas do not solicit credentials', Math.max(0, 6 - credSchemaTools * 6), 6,
    credSchemaTools ? 'fail' : 'pass', credSchemaTools ? 'A website_* tool schema requests a credential field' : 'No website_* input schema requests keys, tokens, or secrets');

  const missingSri = sri.findings.filter((f) => f.code === 'SRI_MISSING').length;
  add('security', 'SEC_SRI', 'Coded-tool integrity (SRI)', !sri.declared || missingSri === 0 ? 5 : Math.max(0, 5 - missingSri * 3), 5,
    !sri.declared || missingSri === 0 ? 'pass' : 'fail',
    !sri.declared ? 'No coded-tool bundles published (nothing unattested executed)' : missingSri ? `${missingSri} bundle(s) lack sha256 SRI digests` : 'All coded-tool bundles declare sha256 SRI');

  const injectionHits = `${manifestText || ''}\n${networkText || ''}`.split(/\r?\n/).filter((line) => INJECTION_PATTERNS.some((p) => p.test(line)) && !NEGATIVE_MODAL.test(line)).length;
  add('security', 'SEC_UNTRUSTED_INSTRUCTIONS', 'No prompt-injection / eval patterns', Math.max(0, 5 - injectionHits * 5), 5,
    injectionHits ? 'fail' : 'pass', injectionHits ? 'Published instructions contain injection or eval patterns' : 'Instructions contain no override or arbitrary-code patterns');

  // ---- Cross-Site / Peer Hygiene (20) ----
  add('peer', 'PEER_CORS', 'Cross-origin interoperability (CORS)', corsEval.permitted ? 8 : 0, 8,
    corsEval.permitted ? 'pass' : 'fail', `${corsEval.label} — ${corsEval.detail}`);

  const policyOk = Boolean(manifest?.peer_policy?.mode) && (manifest.peer_policy.mode !== 'closed' || Array.isArray(manifest.allowed_peers));
  add('peer', 'PEER_POLICY', 'Explicit origin policy & consent', policyOk ? 5 : 0, 5,
    policyOk ? 'pass' : 'fail', policyOk ? `mode=${manifest.peer_policy.mode}; allowed_peers=${(manifest.allowed_peers || []).length}; consent_required=${manifest.peer_policy.consent_required !== false}` : 'Missing peer_policy.mode or closed policy without allowed_peers');

  const insecurePeers = peers.findings.filter((f) => f.code === 'INSECURE_PEER_URL' || f.code === 'PEER_NOT_ALLOWLISTED').length;
  add('peer', 'PEER_URLS', 'Peer network references are safe & allowlisted', Math.max(0, 4 - insecurePeers * 2), 4,
    insecurePeers ? 'partial' : 'pass', insecurePeers ? peers.findings.filter((f) => f.code === 'INSECURE_PEER_URL' || f.code === 'PEER_NOT_ALLOWLISTED').map((f) => f.detail).join('; ') : `${peers.peerUrls.length} external peer reference(s); all conform to policy`);

  const noCookies = manifest?.deployment?.credentials !== 'include' && manifest?.peer_policy?.credentials !== 'include';
  add('peer', 'PEER_CREDENTIALLESS', 'Credential-less artifact fetches', noCookies ? 3 : 0, 3,
    noCookies ? 'pass' : 'fail', noCookies ? 'Public artifacts are fetched with credentials: omit (MVP 0.3 §3.4)' : 'Manifest requests credentialed cross-origin fetches');

  // ---- Transparency / Provenance (20) ----
  add('provenance', 'PROV_DESCRIPTION', 'Human-readable site & network description', manifest?.brand && nets[0]?.description ? 4 : (manifest?.brand || nets[0]?.description ? 2 : 0), 4,
    manifest?.brand && nets[0]?.description ? 'pass' : 'partial', manifest?.brand || 'No brand or network description');

  // Toolbox entries are catalog references, not LLM agents; only real agents
  // (those with instructions or an invocation schema) count toward transparency.
  const llmAgents = networkCheck.agents.filter((a) => a.instructions || a.function?.parameters);
  const realAgents = llmAgents.length ? llmAgents : networkCheck.agents;
  const describedAgents = realAgents.filter((a) => a.function?.description && (a.instructions || a.toolbox)).length;
  const agentTransparency = realAgents.length ? Math.round((describedAgents / realAgents.length) * 5) : 0;
  add('provenance', 'PROV_AGENT_DOCS', 'Documented agent capabilities & limits', agentTransparency, 5,
    describedAgents === realAgents.length && realAgents.length ? 'pass' : 'partial',
    `${describedAgents}/${realAgents.length} LLM agents document their purpose and behavior`);

  const limitations = Boolean(manifest?.limitations || manifest?.peer_policy?.note || nets[0]?.limitations || manifest?.sample_queries?.length);
  add('provenance', 'PROV_LIMITATIONS', 'Disclosed limitations or sample queries', limitations ? 4 : 0, 4,
    limitations ? 'pass' : 'fail', limitations ? 'Publisher discloses scope, limitations, or sample queries' : 'No limitations, sample queries, or policy notes published');

  const sourceMeta = ['repository', 'source', 'homepage', 'contact', 'license', 'version'].filter((k) => manifest?.[k]);
  add('provenance', 'PROV_SOURCE', 'Contact / source / license metadata', Math.min(4, sourceMeta.length * 2), 4,
    sourceMeta.length ? 'pass' : 'fail', sourceMeta.length ? `Published: ${sourceMeta.join(', ')}` : 'No source, repository, contact, license, or version metadata');

  add('provenance', 'PROV_RECEIPT', 'Client-side SHA-256 content hash', receiptReady ? 3 : 0, 3,
    receiptReady ? 'pass' : 'fail', receiptReady ? 'Canonical report hashed locally via Web Crypto SHA-256' : 'Receipt not generated');

  // Fail closed: without a readable manifest there is no evidence to score.
  if (!manifest) {
    for (const check of checks) {
      check.points = 0;
      check.status = 'fail';
    }
  }

  const categories = [
    { key: 'spec', label: 'Spec Conformance', max: CATEGORY_MAX.spec },
    { key: 'security', label: 'Security & Key Isolation', max: CATEGORY_MAX.security },
    { key: 'peer', label: 'Cross-Site / Peer Hygiene', max: CATEGORY_MAX.peer },
    { key: 'provenance', label: 'Transparency / Provenance', max: CATEGORY_MAX.provenance },
  ].map((cat) => {
    const own = checks.filter((c) => c.category === cat.key);
    const score = Math.min(cat.max, own.reduce((sum, c) => sum + c.points, 0));
    return { ...cat, score, checks: own };
  });

  const total = categories.reduce((sum, c) => sum + c.score, 0);
  const verdict = !manifest
    ? (cors?.blocked ? 'UNVERIFIABLE — CORS Blocked' : 'UNVERIFIABLE — No Manifest')
    : total >= 90 ? 'VERIFIED — High Trust'
      : total >= 75 ? 'PASS — Conforming with Notes'
        : total >= 50 ? 'CAUTION — Partial Conformance'
          : 'FAIL — Non-Conforming';

  return { total, verdict, categories, checks, findings: [...isolation.findings, ...sri.findings, ...peers.findings, ...corsEval.cspFindings, ...toolsCheck.findings] };
}

/** Build the canonical, secret-free report that gets hashed into a receipt. */
export function buildAuditReport(input) {
  const score = scoreAudit(input);
  return scrubSecrets({
    schema: 'agenttrust.audit/v1',
    mvp_profile: MVP_PROFILE,
    validator_version: VALIDATOR_VERSION,
    target_url: input.targetUrl,
    audit_mode: input.cors?.mode || 'live',
    cors: {
      status: input.cors?.status ?? null,
      permitted: evaluateCors(input.cors).permitted,
      label: evaluateCors(input.cors).label,
      allowed_origin: input.cors?.allowedOrigin || null,
      csp: input.cors?.csp || null,
    },
    artifacts: {
      manifest: input.manifest || null,
      network_name: input.manifest?.networks?.[0]?.name || null,
      front_man: input.manifest?.networks?.[0]?.front_man || null,
      peer_urls: auditPeerPolicies(input.manifest, input.network, input.cors).peerUrls,
    },
    tool_permissions: auditToolPermissions(input.manifest, input.network).tools.map((t) => ({ name: t.name, effect: t.effect })),
    score: {
      total: score.total,
      verdict: score.verdict,
      categories: score.categories.map((c) => ({ key: c.key, score: c.score, max: c.max })),
      checks: score.checks.map((c) => ({ id: c.id, status: c.status, points: c.points, max: c.max, detail: c.detail })),
    },
    findings: score.findings,
  });
}

/** Finalize a content-hashed, downloadable audit receipt (never includes user keys). */
export async function createAuditReceipt(report, artifactHashes = {}) {
  const withHashes = {
    ...report,
    artifacts: { ...report.artifacts, ...artifactHashes },
    generated_at: new Date().toISOString(),
  };
  const canonical = canonicalize(withHashes);
  const digest = await sha256Hex(canonical);
  return scrubSecrets({
    ...withHashes,
    receipt: {
      algorithm: 'SHA-256',
      digest,
      canonical_length: canonical.length,
      issuer: 'AgentTrust client-side audit (browser Web Crypto)',
      note: 'Content-integrity hash of the canonical audit report; no private key or server signature involved.',
    },
  });
}

export { foldTripleQuotes, stripComments, normalizeHoconToJson };

/** Convenience entry point used by both the browser UI and Node.js CI. */
export async function validateArtifactSet(input = {}) {
  const score = scoreAudit({ ...input, receiptReady: true });
  const report = buildAuditReport({ ...input, receiptReady: true });
  const hashes = {
    manifest_sha256: input.manifestText ? await sha256Hex(input.manifestText) : null,
    network_sha256: input.networkText ? await sha256Hex(input.networkText) : null,
  };
  const receipt = await createAuditReceipt(report, hashes);
  return { score, report, receipt };
}
