import {
  formatDisplayHost,
  sortOriginsForDisplay,
  summarizeOrigins,
} from './format.js';
import { normalizeOrigin, scoreToStatusColor } from './scoring.js';
import type { AuditResult, OriginRole } from './types.js';

export const MAX_PROMPT_ORIGINS = 15;
export const AI_CONFIG_STORAGE_KEY = 'pqc_ai_config';

export type AiApiFormat = 'openai' | 'anthropic';

export interface CloudAiConfig {
  enabled: boolean;
  apiFormat: AiApiFormat;
  baseUrl: string;
  model: string;
  apiKey: string;
}

export interface CloudPreset {
  id: 'gemini' | 'openai' | 'claude' | 'openrouter';
  label: string;
  apiFormat: AiApiFormat;
  baseUrl: string;
  defaultModel: string;
  keyPlaceholder: string;
}

export interface ParsedDynamicScore {
  dynamicScore: number;
  summary: string;
  originRoles: Record<string, OriginRole>;
}

export const CLOUD_PRESETS: readonly CloudPreset[] = [
  {
    id: 'gemini',
    label: 'Gemini',
    apiFormat: 'openai',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    defaultModel: 'gemini-flash-latest',
    keyPlaceholder: 'AIza...',
  },
  {
    id: 'openai',
    label: 'OpenAI',
    apiFormat: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    keyPlaceholder: 'sk-...',
  },
  {
    id: 'claude',
    label: 'Claude',
    apiFormat: 'anthropic',
    baseUrl: 'https://api.anthropic.com/v1',
    defaultModel: 'claude-haiku-4-5',
    keyPlaceholder: 'sk-ant-...',
  },
  {
    id: 'openrouter',
    label: 'OpenRouter',
    apiFormat: 'openai',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'google/gemini-2.5-flash',
    keyPlaceholder: 'sk-or-...',
  },
];

export const RISK_SYSTEM_PROMPT = [
  'You are a cryptography security analyst computing a single contextual 0-100 Post-Quantum (HNDL) score for a browser tab.',
  'Given ONLY a site hostname, its static baseline PQC score (0-100), and observed network origins with TLS/QUIC metadata:',
  '1. Start from the static baseline score and adjust it into dynamicScore (integer 0-100, higher is safer) based on Harvest-Now-Decrypt-Later data sensitivity and origin roles:',
  '   - Lower the score if the site handles high-sensitivity long-lived data (banking, healthcare, email, auth, checkout) and primary/auth/API origins lack MLKEM or use TLS 1.2.',
  '   - Raise the score modestly (never above 79 if the main document lacks MLKEM) if non-PQC origins are low-sensitivity public static CDNs/images while primary/API origins use MLKEM.',
  '   - Keep the score at 0 if a primary/API origin is insecure/plaintext.',
  '2. Classify each listed origin into one role: primary, auth_payment, api, tracker_ads, cdn_static, or other.',
  '3. Write ONE concise sentence (max 180 chars) in summary explaining the dynamic score (include the site type, e.g. banking/e-commerce/news). Never contradict the provided TLS/KEX facts.',
  'Return ONLY valid JSON matching the requested shape.',
].join('\n');

const VALID_ORIGIN_ROLES = new Set<OriginRole>([
  'primary',
  'auth_payment',
  'api',
  'tracker_ads',
  'cdn_static',
  'other',
]);

const LOCALHOST_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

const CAP_INSECURE_PRIMARY_API = 'Plaintext or insecure primary/API origin';
const CAP_MAIN_DOCUMENT_NO_PQC = 'Main document lacks PQC key exchange';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asOriginRole(value: unknown): OriginRole | null {
  if (typeof value !== 'string') {
    return null;
  }
  const normalized = value.trim().toLowerCase() as OriginRole;
  return VALID_ORIGIN_ROLES.has(normalized) ? normalized : null;
}

function clampString(value: unknown, maxLength: number): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim().replace(/\s+/g, ' ');
  if (trimmed.length === 0) {
    return null;
  }
  return trimmed.length > maxLength
    ? `${trimmed.slice(0, maxLength - 1)}…`
    : trimmed;
}

export function formatOriginRoleLabel(role: OriginRole): string {
  switch (role) {
    case 'primary':
      return 'Primary';
    case 'auth_payment':
      return 'Auth / Pay';
    case 'api':
      return 'API';
    case 'tracker_ads':
      return 'Tracker / Ads';
    case 'cdn_static':
      return 'Static CDN';
    case 'other':
      return 'Other';
  }
}

export type NormalizedBackendUrlResult =
  | { baseUrl: string; originPattern: string }
  | { error: string };

/**
 * Validates and normalizes a model backend base URL.
 * Requires `https://` for remote hosts (only allowing `http://` for localhost/127.0.0.1)
 * so API keys are never transmitted in plaintext over the network.
 */
export function normalizeBackendBaseUrl(
  rawUrl: string,
): NormalizedBackendUrlResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { error: 'Enter a backend Base URL.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { error: 'Enter a valid URL (e.g., https://api.openai.com/v1).' };
  }

  const isLocal = LOCALHOST_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
    return {
      error: 'Remote endpoints must use https:// to protect your API key.',
    };
  }

  let pathname = parsed.pathname.replace(/\/+$/, '');
  if (pathname.endsWith('/chat/completions')) {
    pathname = pathname.slice(0, -'/chat/completions'.length);
  } else if (pathname.endsWith('/messages')) {
    pathname = pathname.slice(0, -'/messages'.length);
  }
  pathname = pathname.replace(/\/+$/, '');

  return {
    baseUrl: `${parsed.origin}${pathname}`,
    originPattern: `${parsed.origin}/*`,
  };
}

export function buildEndpointUrl(
  baseUrl: string,
  apiFormat: AiApiFormat,
): string {
  const clean = baseUrl.replace(/\/+$/, '');
  return apiFormat === 'anthropic'
    ? `${clean}/messages`
    : `${clean}/chat/completions`;
}

/**
 * Builds a privacy-preserving, token-budgeted prompt for the configured cloud model.
 * Never includes full URL paths, query strings, or page contents—only hostnames and TLS metadata.
 */
export function buildDynamicScorePrompt(result: AuditResult): string {
  const host = formatDisplayHost(result.pageUrl);
  const sorted = sortOriginsForDisplay(result.origins);
  const summary = summarizeOrigins(sorted);
  const subset = sorted.slice(0, MAX_PROMPT_ORIGINS);

  const lines: string[] = [
    `Site host: ${host}`,
    `Static baseline PQC score: ${result.overallScore}/100 (${result.statusColor})`,
    `Origins observed: ${summary.total} total, ${summary.pqcReady} PQC-ready, ${summary.insecure} insecure`,
  ];

  if (result.capApplied) {
    lines.push(`Weakest-link cap applied: ${result.capApplied}`);
  }

  if (subset.length > 0) {
    lines.push(`Top ${subset.length} origins (lowest score first):`);
    for (const origin of subset) {
      const proto = origin.protocol || 'none';
      const kex = origin.keyExchangeGroup || 'none';
      lines.push(
        `- ${origin.origin} | ${origin.tier} (${origin.baseScore}) | ${proto} | ${kex} | ${origin.weight}x | ${origin.requestCount} reqs`,
      );
    }
  } else {
    lines.push('No network origins were captured.');
  }

  lines.push(
    'Respond with JSON only: {"dynamicScore":0-100,"summary":"...","originRoles":[{"origin":"...","role":"primary|auth_payment|api|tracker_ads|cdn_static|other"}]}',
  );

  return lines.join('\n');
}

export function buildOpenAiChatPayload(
  result: AuditResult,
  model: string,
  useJsonMode = true,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    model,
    temperature: 0.1,
    messages: [
      { role: 'system', content: RISK_SYSTEM_PROMPT },
      { role: 'user', content: buildDynamicScorePrompt(result) },
    ],
  };

  if (useJsonMode) {
    payload['response_format'] = { type: 'json_object' };
  }

  return payload;
}

export function buildAnthropicPayload(
  result: AuditResult,
  model: string,
): Record<string, unknown> {
  return {
    model,
    max_tokens: 512,
    temperature: 0.1,
    system: RISK_SYSTEM_PROMPT,
    messages: [{ role: 'user', content: buildDynamicScorePrompt(result) }],
  };
}

export function extractOpenAiChatContent(data: unknown): string | null {
  if (!isRecord(data) || !Array.isArray(data['choices'])) {
    return null;
  }
  const first: unknown = data['choices'][0];
  if (!isRecord(first)) {
    return null;
  }
  const message = first['message'];
  if (!isRecord(message)) {
    return null;
  }
  const content = message['content'];
  if (typeof content === 'string') {
    return content;
  }
  if (Array.isArray(content)) {
    const parts: string[] = [];
    for (const part of content) {
      if (isRecord(part) && typeof part['text'] === 'string') {
        parts.push(part['text']);
      }
    }
    return parts.length > 0 ? parts.join('') : null;
  }
  return null;
}

export function extractAnthropicContent(data: unknown): string | null {
  if (!isRecord(data) || !Array.isArray(data['content'])) {
    return null;
  }
  const parts: string[] = [];
  for (const block of data['content']) {
    if (
      isRecord(block) &&
      block['type'] === 'text' &&
      typeof block['text'] === 'string'
    ) {
      parts.push(block['text']);
    }
  }
  return parts.length > 0 ? parts.join('') : null;
}

export function extractApiErrorMessage(data: unknown, status: number): string {
  const payload = Array.isArray(data) ? data[0] : data;
  if (isRecord(payload)) {
    const err = payload['error'];
    if (
      isRecord(err) &&
      typeof err['message'] === 'string' &&
      err['message'].trim()
    ) {
      return `API ${status}: ${err['message'].trim()}`;
    }
    if (typeof err === 'string' && err.trim()) {
      return `API ${status}: ${err.trim()}`;
    }
    if (typeof payload['message'] === 'string' && payload['message'].trim()) {
      return `API ${status}: ${payload['message'].trim()}`;
    }
  }
  return `Model API request failed (HTTP ${status}).`;
}

function stripJsonFences(raw: string): string {
  const trimmed = raw.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  if (fenced && fenced[1] !== undefined) {
    return fenced[1].trim();
  }
  const firstBrace = trimmed.indexOf('{');
  const lastBrace = trimmed.lastIndexOf('}');
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return trimmed.slice(firstBrace, lastBrace + 1);
  }
  return trimmed;
}

function parseOriginRoles(rawRoles: unknown): Record<string, OriginRole> {
  const roles: Record<string, OriginRole> = {};

  if (Array.isArray(rawRoles)) {
    for (const item of rawRoles) {
      if (!isRecord(item)) {
        continue;
      }
      const origin = clampString(item['origin'], 255);
      const role = asOriginRole(item['role']);
      if (origin !== null && role !== null) {
        roles[origin] = role;
      }
    }
    return roles;
  }

  if (isRecord(rawRoles)) {
    for (const [originKey, roleVal] of Object.entries(rawRoles)) {
      const origin = clampString(originKey, 255);
      const role = asOriginRole(roleVal);
      if (origin !== null && role !== null) {
        roles[origin] = role;
      }
    }
  }

  return roles;
}

/**
 * Parses and validates JSON returned by the cloud model into a `ParsedDynamicScore`.
 */
export function parseDynamicScore(raw: string): ParsedDynamicScore | null {
  const cleaned = stripJsonFences(raw);
  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch {
    return null;
  }

  if (!isRecord(parsed)) {
    return null;
  }

  const rawScore = parsed['dynamicScore'];
  if (typeof rawScore !== 'number' || !Number.isFinite(rawScore)) {
    return null;
  }

  const summary = clampString(parsed['summary'], 240);
  if (summary === null) {
    return null;
  }

  return {
    dynamicScore: Math.round(Math.min(100, Math.max(0, rawScore))),
    summary,
    originRoles: parseOriginRoles(parsed['originRoles']),
  };
}

/**
 * Merges a parsed dynamic AI score onto the static AuditResult while enforcing
 * deterministic cryptographic safety guardrails.
 */
export function applyDynamicScore(
  staticResult: AuditResult,
  dynamic: ParsedDynamicScore,
): AuditResult {
  let finalScore = Math.round(Math.min(100, Math.max(0, dynamic.dynamicScore)));

  const pageOrigin = normalizeOrigin(staticResult.pageUrl);
  const mainOriginScore =
    pageOrigin !== null
      ? staticResult.origins.find((o) => o.origin === pageOrigin)
      : undefined;

  const hasInsecurePrimaryCap =
    staticResult.capApplied === CAP_INSECURE_PRIMARY_API ||
    mainOriginScore?.tier === 'insecure' ||
    (staticResult.origins.length > 0 &&
      staticResult.overallScore === 0 &&
      staticResult.origins.every((o) => o.tier === 'insecure'));

  const mainLacksPqc =
    staticResult.capApplied === CAP_MAIN_DOCUMENT_NO_PQC ||
    (mainOriginScore !== undefined && mainOriginScore.tier !== 'pqc_ready');

  if (hasInsecurePrimaryCap) {
    finalScore = 0;
  } else if (mainLacksPqc && finalScore > 79) {
    finalScore = 79;
  }

  return {
    ...staticResult,
    overallScore: finalScore,
    statusColor: scoreToStatusColor(finalScore),
    scoreMode: 'dynamic',
    scoreSummary: dynamic.summary,
    originRoles: dynamic.originRoles,
  };
}

export function isCloudAiConfig(value: unknown): value is CloudAiConfig {
  if (!isRecord(value)) {
    return false;
  }
  const format = value['apiFormat'];
  return (
    typeof value['enabled'] === 'boolean' &&
    (format === 'openai' || format === 'anthropic') &&
    typeof value['baseUrl'] === 'string' &&
    typeof value['model'] === 'string' &&
    typeof value['apiKey'] === 'string'
  );
}

/**
 * Looks up a classified origin role, matching both exact `hostname:port` and bare `hostname`
 * in case the model omitted `:443`.
 */
export function lookupOriginRole(
  originRoles: Readonly<Record<string, OriginRole>>,
  origin: string,
): OriginRole | undefined {
  const direct = originRoles[origin];
  if (direct !== undefined) {
    return direct;
  }
  if (origin.endsWith(':443')) {
    return originRoles[origin.slice(0, -4)];
  }
  return undefined;
}
