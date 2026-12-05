import {
  formatDisplayHost,
  formatDisplayOrigin,
  sortOriginsForDisplay,
  summarizeOrigins,
} from './format.js';
import { formatOriginAttributionLabel, lookupOriginAttribution } from './risk.js';
import type { AuditResult, OriginScore } from './types.js';

export const MAX_CHAT_HISTORY_MESSAGES = 10;
export const MAX_CHAT_CONTEXT_ORIGINS = 25;

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface TabChatState {
  auditedAt: number;
  messages: ChatMessage[];
}

export const STARTER_QUESTIONS: readonly string[] = [
  'Why is the score at this level?',
  'Which non-PQC origins actually matter most here?',
];

export interface ScoringRuleSection {
  title: string;
  items: readonly string[];
}

export const SCORING_RULES_SECTIONS: readonly ScoringRuleSection[] = [
  {
    title: 'Per-Origin Tiers & Base Scores (worst-case connection per host:port wins)',
    items: [
      'PQC Ready (100): TLS 1.3 or QUIC with MLKEM in keyExchangeGroup (e.g., X25519MLKEM768, SecP384r1MLKEM1024).',
      'Classical Modern (65): TLS 1.3 or QUIC without MLKEM (e.g., X25519, P-256).',
      'Legacy (30): TLS 1.2.',
      'Insecure (0): http://, ws://, TLS 1.0, TLS 1.1, or insecure TLS state.',
    ],
  },
  {
    title: 'Resource Weights (highest observed type per origin wins)',
    items: [
      '3x: Document, XHR, Fetch, WebSocket.',
      '2x: Script, Subdocument (cross-origin iframe Document is mapped to Subdocument).',
      '1x: Image, Stylesheet, Font, Media, Ping, Other.',
    ],
  },
  {
    title: 'Static Aggregation & Weakest-Link Caps',
    items: [
      'Weighted average = round(sum(baseScore * weight) / sum(weight)).',
      'Cap 1: Any insecure (0) origin with Document, XHR, or Fetch caps overallScore at 0.',
      'Cap 2: If the main Document origin is classical_modern (65), overallScore is capped at 79 (cannot be green).',
      'Status colors: green (80–100), yellow (50–79), red (0–49).',
    ],
  },
  {
    title: 'Dynamic Scoring Mode (when Cloud AI is enabled)',
    items: [
      'Starts from the static baseline and adjusts 0–100 based on HNDL data sensitivity, inferred owner (hostname + TLS cert SAN domains), and origin purpose (Primary, Auth / Pay, API, Telemetry, Tracker / Ads, Static CDN, Other).',
      'Hard guardrails: Dynamic mode never overrides the 0 insecure primary/API cap and never raises a non-PQC main document above 79.',
      'Ad or telemetry subdomains prefixed with api. (e.g., api.*.advertising.*) should be evaluated by actual function rather than prefix alone.',
    ],
  },
  {
    title: 'Capture Scope & Filtering',
    items: [
      'Captures main frame, cross-origin iframes (OOPIFs), Web Workers, and WebSockets (ws:// directly; wss://-only origins via a lightweight pre-detach GET TLS probe).',
      'Ignores non-network URLs (chrome://, data:, blob:, about:), cached responses without protocol metadata, and uninspectable https/wss responses where Chrome omits securityDetails without flagging insecure.',
    ],
  },
];

export function formatScoringRulesForPrompt(
  sections: readonly ScoringRuleSection[] = SCORING_RULES_SECTIONS,
): string {
  return sections
    .map((section, idx) => {
      const bullets = section.items.map((item) => `   - ${item}`).join('\n');
      return `${idx + 1}. ${section.title}:\n${bullets}`;
    })
    .join('\n');
}

export const CHAT_SYSTEM_PROMPT = [
  'You are the built-in Lattice Lens security assistant explaining a tab audit result concisely (2-4 sentences or short bullets, plain text—no heavy markdown tables).',
  'Ground every answer strictly in the audited data and the exact scoring/labeling rules below:',
  '',
  '=== LATTICE LENS SCORING RULES ===',
  formatScoringRulesForPrompt(),
  '',
  'Answer the user directly, explain exact weights/caps/labels when relevant, and be honest if an origin classification looks over- or under-penalized.',
  'When web search is enabled, use it to look up unfamiliar hostnames or internal service names (e.g. unagi.amazon.com, b.wal.co) so you can give accurate real-world context.',
].join('\n');

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function getChatStorageKey(tabId: number): string {
  return `chat_${tabId}`;
}

export function isTabChatState(value: unknown): value is TabChatState {
  if (!isRecord(value)) {
    return false;
  }
  if (typeof value['auditedAt'] !== 'number' || !Array.isArray(value['messages'])) {
    return false;
  }
  return value['messages'].every(
    (msg) =>
      isRecord(msg) &&
      (msg['role'] === 'user' || msg['role'] === 'assistant') &&
      typeof msg['content'] === 'string',
  );
}

export function buildOriginQuestion(
  origin: Pick<OriginScore, 'origin' | 'tier' | 'baseScore'>,
): string {
  const host = formatDisplayOrigin(origin.origin);
  if (origin.tier === 'insecure') {
    return `Why is ${host} red (${origin.baseScore} / insecure), who owns it, and how much did it affect the score?`;
  }
  if (origin.tier === 'legacy') {
    return `Why is ${host} red (${origin.baseScore} / TLS 1.2), who owns it, and how much did it affect the score?`;
  }
  if (origin.tier === 'classical_modern') {
    return `Why is ${host} yellow (${origin.baseScore} / no MLKEM), who owns it, and how much did it affect the score?`;
  }
  return `What is ${host} doing here, and who owns it?`;
}

/**
 * Generates up to 2 concise, uncluttered starter questions for the empty Ask AI state.
 */
export function buildStarterQuestions(result: AuditResult): string[] {
  const nonPqcCount = result.origins.filter(
    (o) => o.tier !== 'pqc_ready',
  ).length;
  const questions = [`Why is the score ${result.overallScore}/100?`];
  if (nonPqcCount > 0) {
    questions.push('Which non-PQC origins actually matter most here?');
  }
  return questions;
}

/**
 * Formats a compact, privacy-preserving snapshot of the current AuditResult
 * (hostnames, TLS/KEX, weights, resource types, cert domains, and attribution—no URL paths/queries).
 */
export function buildAuditContextMessage(result: AuditResult): string {
  const host = formatDisplayHost(result.pageUrl);
  const sorted = sortOriginsForDisplay(result.origins);
  const summary = summarizeOrigins(sorted);
  const subset = sorted.slice(0, MAX_CHAT_CONTEXT_ORIGINS);

  const lines: string[] = [
    '=== CURRENT TAB AUDIT SNAPSHOT ===',
    `Site host: ${host}`,
    `Final score: ${result.overallScore}/100 (${result.statusColor}, mode: ${result.scoreMode ?? 'static'})`,
    `Origins: ${summary.total} total, ${summary.pqcReady} PQC-ready, ${summary.insecure} insecure`,
  ];

  if (result.capApplied) {
    lines.push(`Cap applied: ${result.capApplied}`);
  }
  if (result.scoreSummary) {
    lines.push(`Score summary: ${result.scoreSummary}`);
  }

  if (subset.length > 0) {
    lines.push(`Observed origins (showing ${subset.length} of ${sorted.length}, lowest score first):`);
    for (const origin of subset) {
      const parts = [
        origin.origin,
        `${origin.tier} (${origin.baseScore})`,
        origin.protocol || 'none',
        origin.keyExchangeGroup || 'none',
        `${origin.weight}x`,
        `${origin.requestCount} reqs`,
      ];
      if (origin.resourceTypes && origin.resourceTypes.length > 0) {
        parts.push(`types:${origin.resourceTypes.join(',')}`);
      }
      if (origin.certDomains && origin.certDomains.length > 0) {
        parts.push(`cert:${origin.certDomains.join(',')}`);
      }
      if (result.originMeta) {
        const attr = lookupOriginAttribution(result.originMeta, origin.origin);
        if (attr) {
          const label = formatOriginAttributionLabel(attr);
          if (label) {
            parts.push(`label:${label}`);
          }
        }
      }
      lines.push(`- ${parts.join(' | ')}`);
    }
  }

  return lines.join('\n');
}

function trimHistory(history: readonly ChatMessage[]): ChatMessage[] {
  if (history.length <= MAX_CHAT_HISTORY_MESSAGES) {
    return [...history];
  }
  return history.slice(-MAX_CHAT_HISTORY_MESSAGES);
}

export function buildOpenAiChatTurnPayload(
  result: AuditResult,
  history: readonly ChatMessage[],
  model: string,
): Record<string, unknown> {
  const recent = trimHistory(history);
  return {
    model,
    messages: [
      {
        role: 'system',
        content: `${CHAT_SYSTEM_PROMPT}\n\n${buildAuditContextMessage(result)}`,
      },
      ...recent.map((m) => ({ role: m.role, content: m.content })),
    ],
  };
}

export function supportsOpenAiWebSearch(baseUrl: string): boolean {
  try {
    return new URL(baseUrl).hostname.toLowerCase() === 'api.openai.com';
  } catch {
    return false;
  }
}

export function buildOpenAiResponsesUrl(baseUrl: string): string {
  return `${baseUrl.replace(/\/+$/, '')}/responses`;
}

export function buildOpenAiResponsesPayload(
  result: AuditResult,
  history: readonly ChatMessage[],
  model: string,
): Record<string, unknown> {
  const recent = trimHistory(history);
  return {
    model,
    instructions: `${CHAT_SYSTEM_PROMPT}\n\n${buildAuditContextMessage(result)}`,
    input: recent.map((m) => ({ role: m.role, content: m.content })),
    tools: [{ type: 'web_search' }],
  };
}

export function extractOpenAiResponsesContent(data: unknown): string | null {
  if (!isRecord(data)) {
    return null;
  }
  if (
    typeof data['output_text'] === 'string' &&
    data['output_text'].trim().length > 0
  ) {
    return data['output_text'].trim();
  }
  if (!Array.isArray(data['output'])) {
    return null;
  }

  const parts: string[] = [];
  for (const item of data['output']) {
    if (!isRecord(item) || item['type'] !== 'message') {
      continue;
    }
    const content = item['content'];
    if (!Array.isArray(content)) {
      continue;
    }
    for (const block of content) {
      if (
        isRecord(block) &&
        block['type'] === 'output_text' &&
        typeof block['text'] === 'string'
      ) {
        parts.push(block['text']);
      }
    }
  }

  return parts.length > 0 ? parts.join('\n').trim() : null;
}

export function buildAnthropicChatTurnPayload(
  result: AuditResult,
  history: readonly ChatMessage[],
  model: string,
  enableWebSearch = false,
): Record<string, unknown> {
  const recent = trimHistory(history);
  const payload: Record<string, unknown> = {
    model,
    max_tokens: 512,
    temperature: 0.2,
    system: `${CHAT_SYSTEM_PROMPT}\n\n${buildAuditContextMessage(result)}`,
    messages: recent.map((m) => ({ role: m.role, content: m.content })),
  };
  if (enableWebSearch) {
    payload['tools'] = [
      { type: 'web_search_20250305', name: 'web_search', max_uses: 3 },
    ];
  }
  return payload;
}
