import type {
  AuditResult,
  CryptoTier,
  OriginScore,
  StatusColor,
} from './types.js';

export interface OriginSummary {
  total: number;
  pqcReady: number;
  insecure: number;
}

export interface OriginCryptoDisplay {
  protocolText: string;
  kexText: string;
}

const VALID_STATUSES = new Set(['idle', 'auditing', 'complete', 'error']);
const VALID_COLORS = new Set(['green', 'yellow', 'red']);
const VALID_TIERS = new Set([
  'pqc_ready',
  'classical_modern',
  'legacy',
  'insecure',
]);
const VALID_SCORE_MODES = new Set(['static', 'dynamic']);

export function formatStatusPill(
  statusColor: StatusColor,
  overallScore: number,
): string {
  switch (statusColor) {
    case 'green':
      return `PQC Ready · ${overallScore} / 100`;
    case 'yellow':
      return `Classical · ${overallScore} / 100`;
    case 'red':
      return `Legacy / Insecure · ${overallScore} / 100`;
  }
}

export function formatTierLabel(tier: CryptoTier): string {
  switch (tier) {
    case 'pqc_ready':
      return 'PQC Ready';
    case 'classical_modern':
      return 'Classical Modern';
    case 'legacy':
      return 'Legacy';
    case 'insecure':
      return 'Insecure';
  }
}

export function sortOriginsForDisplay(
  origins: readonly OriginScore[],
): OriginScore[] {
  return [...origins].sort((a, b) => {
    if (a.baseScore !== b.baseScore) {
      return a.baseScore - b.baseScore;
    }
    if (a.weight !== b.weight) {
      return b.weight - a.weight;
    }
    return a.origin.localeCompare(b.origin);
  });
}

export function formatDisplayOrigin(origin: string): string {
  return origin.endsWith(':443') ? origin.slice(0, -4) : origin;
}

export function formatCryptoSummary(
  origin: Pick<OriginScore, 'origin' | 'protocol' | 'keyExchangeGroup' | 'tier'>,
): OriginCryptoDisplay {
  const protocol = origin.protocol.trim();
  const kex = origin.keyExchangeGroup.trim();

  let protocolText: string;
  if (protocol.length > 0) {
    protocolText = protocol;
  } else if (origin.origin.endsWith(':80')) {
    protocolText = 'Plaintext (HTTP)';
  } else if (origin.tier === 'insecure') {
    protocolText = 'No TLS metadata';
  } else {
    protocolText = 'Unknown';
  }

  return {
    protocolText,
    kexText: kex.length > 0 ? kex : '—',
  };
}

export function summarizeOrigins(
  origins: readonly OriginScore[],
): OriginSummary {
  let pqcReady = 0;
  let insecure = 0;

  for (const origin of origins) {
    if (origin.tier === 'pqc_ready') {
      pqcReady += 1;
    } else if (origin.tier === 'insecure') {
      insecure += 1;
    }
  }

  return {
    total: origins.length,
    pqcReady,
    insecure,
  };
}

export function formatDisplayHost(pageUrl: string): string {
  if (!pageUrl) {
    return 'Active tab';
  }
  try {
    const parsed = new URL(pageUrl);
    if (parsed.hostname) {
      return parsed.port
        ? `${parsed.hostname}:${parsed.port}`
        : parsed.hostname;
    }
    return pageUrl;
  } catch {
    return pageUrl;
  }
}

/**
 * Fail-closed hostname extractor for outbound cloud prompts.
 * Never returns raw unparsed strings, paths, or hostless URLs.
 */
export function formatCloudHost(pageUrl: string): string {
  try {
    const parsed = new URL(pageUrl);
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      !parsed.hostname
    ) {
      return 'unknown-host';
    }
    return parsed.port
      ? `${parsed.hostname.toLowerCase()}:${parsed.port}`
      : parsed.hostname.toLowerCase();
  } catch {
    return 'unknown-host';
  }
}

function isOriginScoreLike(value: unknown): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const o = value as Record<string, unknown>;
  return (
    typeof o['origin'] === 'string' &&
    typeof o['tier'] === 'string' &&
    VALID_TIERS.has(o['tier']) &&
    typeof o['baseScore'] === 'number' &&
    Number.isFinite(o['baseScore']) &&
    o['baseScore'] >= 0 &&
    o['baseScore'] <= 100 &&
    typeof o['weight'] === 'number' &&
    Number.isFinite(o['weight']) &&
    o['weight'] >= 1 &&
    typeof o['protocol'] === 'string' &&
    typeof o['keyExchangeGroup'] === 'string' &&
    typeof o['cipher'] === 'string' &&
    typeof o['requestCount'] === 'number' &&
    Number.isFinite(o['requestCount']) &&
    o['requestCount'] >= 1
  );
}

export function isAuditResult(value: unknown): value is AuditResult {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    obj['scoreMode'] !== undefined &&
    (typeof obj['scoreMode'] !== 'string' ||
      !VALID_SCORE_MODES.has(obj['scoreMode']))
  ) {
    return false;
  }
  if (
    obj['scoreSummary'] !== undefined &&
    typeof obj['scoreSummary'] !== 'string'
  ) {
    return false;
  }
  if (
    obj['capApplied'] !== undefined &&
    typeof obj['capApplied'] !== 'string'
  ) {
    return false;
  }
  if (
    obj['errorMessage'] !== undefined &&
    typeof obj['errorMessage'] !== 'string'
  ) {
    return false;
  }
  return (
    typeof obj['tabId'] === 'number' &&
    Number.isInteger(obj['tabId']) &&
    typeof obj['pageUrl'] === 'string' &&
    typeof obj['auditedAt'] === 'number' &&
    Number.isFinite(obj['auditedAt']) &&
    typeof obj['status'] === 'string' &&
    VALID_STATUSES.has(obj['status']) &&
    typeof obj['overallScore'] === 'number' &&
    Number.isFinite(obj['overallScore']) &&
    obj['overallScore'] >= 0 &&
    obj['overallScore'] <= 100 &&
    typeof obj['statusColor'] === 'string' &&
    VALID_COLORS.has(obj['statusColor']) &&
    Array.isArray(obj['origins']) &&
    obj['origins'].every(isOriginScoreLike)
  );
}
