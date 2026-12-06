import type {
  AuditResult,
  CryptoTier,
  OriginScore,
  RawConnectionEvent,
  StatusColor,
} from './types.js';

export interface ScoreAuditContext {
  tabId: number;
  pageUrl: string;
  auditedAt: number;
}

export interface EventClassification {
  tier: CryptoTier;
  baseScore: number;
  protocol: string;
  keyExchangeGroup: string;
  cipher: string;
}

export interface OriginAggregate {
  score: OriginScore;
  hasPrimaryOrApi: boolean;
  hasDocument: boolean;
}

export interface OriginAggregateState {
  byOrigin: Record<string, OriginAggregate>;
  documentOrigins: string[];
  truncated: boolean;
}

const NETWORK_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:']);
const PLAINTEXT_SCHEMES = new Set(['http:', 'ws:']);

const HIGH_WEIGHT_TYPES = new Set(['document', 'xhr', 'fetch', 'websocket']);
const MEDIUM_WEIGHT_TYPES = new Set(['script', 'subdocument']);
const PRIMARY_OR_API_TYPES = new Set(['document', 'xhr', 'fetch']);

export const MAX_AGGREGATED_ORIGINS = 200;
const MAX_RESOURCE_TYPES_PER_ORIGIN = 8;

export const CAP_INSECURE_PRIMARY_API =
  'Plaintext or insecure primary/API origin';
export const CAP_MAIN_DOCUMENT_LEGACY = 'Main document uses legacy TLS 1.2';
export const CAP_MAIN_DOCUMENT_NO_PQC =
  'Main document lacks PQC key exchange';
export const CAP_MAIN_DOCUMENT_MISSING = 'Main document TLS was not verified';

/**
 * Normalizes a network URL to `hostname:port`, returning null for non-network or invalid URLs.
 */
export function normalizeOrigin(url: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }

  if (!NETWORK_SCHEMES.has(parsed.protocol)) {
    return null;
  }

  const defaultPort = PLAINTEXT_SCHEMES.has(parsed.protocol) ? '80' : '443';
  const port = parsed.port || defaultPort;
  return `${parsed.hostname}:${port}`;
}

/**
 * Returns the full `scheme://host[:port]` origin for http(s) URLs so navigation
 * comparisons distinguish `http://` from `https://` even on matching ports.
 */
export function getFullUrlOrigin(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function getResourceWeight(resourceType: string): number {
  const normalized = resourceType.trim().toLowerCase();
  if (HIGH_WEIGHT_TYPES.has(normalized)) {
    return 3;
  }
  if (MEDIUM_WEIGHT_TYPES.has(normalized)) {
    return 2;
  }
  return 1;
}

export function isModernProtocol(protocol: string): boolean {
  const normalized = protocol.trim().toLowerCase();
  return (
    normalized === 'tls 1.3' ||
    normalized === 'quic' ||
    normalized.startsWith('quic ') ||
    normalized.startsWith('quic/')
  );
}

export function classifyEvent(event: RawConnectionEvent): EventClassification {
  let scheme = '';
  try {
    scheme = new URL(event.url).protocol;
  } catch {
    scheme = '';
  }

  const protocol = event.protocol?.trim() ?? '';
  const keyExchangeGroup = event.keyExchangeGroup?.trim() ?? '';
  const cipher = event.cipher?.trim() ?? '';

  if (PLAINTEXT_SCHEMES.has(scheme) || protocol === '') {
    return {
      tier: 'insecure',
      baseScore: 0,
      protocol,
      keyExchangeGroup,
      cipher,
    };
  }

  const normalizedProtocol = protocol.toLowerCase();
  if (normalizedProtocol === 'tls 1.0' || normalizedProtocol === 'tls 1.1') {
    return {
      tier: 'insecure',
      baseScore: 0,
      protocol,
      keyExchangeGroup,
      cipher,
    };
  }

  if (normalizedProtocol === 'tls 1.2') {
    return {
      tier: 'legacy',
      baseScore: 30,
      protocol,
      keyExchangeGroup,
      cipher,
    };
  }

  if (isModernProtocol(protocol)) {
    if (keyExchangeGroup.toUpperCase().includes('MLKEM')) {
      return {
        tier: 'pqc_ready',
        baseScore: 100,
        protocol,
        keyExchangeGroup,
        cipher,
      };
    }

    return {
      tier: 'classical_modern',
      baseScore: 65,
      protocol,
      keyExchangeGroup,
      cipher,
    };
  }

  return {
    tier: 'insecure',
    baseScore: 0,
    protocol,
    keyExchangeGroup,
    cipher,
  };
}

export function scoreToStatusColor(score: number): StatusColor {
  if (score >= 80) {
    return 'green';
  }
  if (score >= 50) {
    return 'yellow';
  }
  return 'red';
}

export function createOriginAggregateState(): OriginAggregateState {
  return {
    byOrigin: {},
    documentOrigins: [],
    truncated: false,
  };
}

/**
 * Incrementally merges a connection event into a bounded per-origin aggregate map.
 * Existing origins ALWAYS accept worse classifications, higher weights, and critical
 * resource types even when the distinct-origin limit has been reached.
 */
export function mergeEventIntoAggregateState(
  state: OriginAggregateState,
  event: RawConnectionEvent,
  maxOrigins = MAX_AGGREGATED_ORIGINS,
): boolean {
  const origin = normalizeOrigin(event.url);
  if (origin === null) {
    return false;
  }

  const trimmedProtocol = event.protocol?.trim() ?? '';
  if (event.fromCache && trimmedProtocol === '') {
    return false;
  }

  const classification = classifyEvent(event);
  const weight = getResourceWeight(event.resourceType);
  const normalizedResourceType = event.resourceType.trim().toLowerCase();
  const isPrimaryOrApi = PRIMARY_OR_API_TYPES.has(normalizedResourceType);
  const isDocument = normalizedResourceType === 'document';
  const displayResourceType = event.resourceType.trim() || 'Other';

  const existing = Object.prototype.hasOwnProperty.call(state.byOrigin, origin)
    ? state.byOrigin[origin]
    : undefined;

  if (!existing) {
    if (Object.keys(state.byOrigin).length >= maxOrigins) {
      state.truncated = true;
      return false;
    }

    const score: OriginScore = {
      origin,
      tier: classification.tier,
      baseScore: classification.baseScore,
      weight,
      protocol: classification.protocol,
      keyExchangeGroup: classification.keyExchangeGroup,
      cipher: classification.cipher,
      requestCount: 1,
      resourceTypes: [displayResourceType],
    };
    if (event.certSubject) {
      score.certSubject = event.certSubject;
    }
    if (event.certDomains && event.certDomains.length > 0) {
      score.certDomains = [...event.certDomains];
    }

    state.byOrigin[origin] = {
      score,
      hasPrimaryOrApi: isPrimaryOrApi,
      hasDocument: isDocument,
    };
  } else {
    existing.score.requestCount += 1;
    existing.score.weight = Math.max(existing.score.weight, weight);
    existing.hasPrimaryOrApi = existing.hasPrimaryOrApi || isPrimaryOrApi;
    existing.hasDocument = existing.hasDocument || isDocument;

    const types = existing.score.resourceTypes ?? [];
    if (
      !types.includes(displayResourceType) &&
      types.length < MAX_RESOURCE_TYPES_PER_ORIGIN
    ) {
      existing.score.resourceTypes = [...types, displayResourceType];
    }

    if (!existing.score.certSubject && event.certSubject) {
      existing.score.certSubject = event.certSubject;
    }
    if (
      (!existing.score.certDomains || existing.score.certDomains.length === 0) &&
      event.certDomains &&
      event.certDomains.length > 0
    ) {
      existing.score.certDomains = [...event.certDomains];
    }

    if (classification.baseScore < existing.score.baseScore) {
      existing.score.tier = classification.tier;
      existing.score.baseScore = classification.baseScore;
      existing.score.protocol = classification.protocol;
      existing.score.keyExchangeGroup = classification.keyExchangeGroup;
      existing.score.cipher = classification.cipher;
      if (event.certSubject) {
        existing.score.certSubject = event.certSubject;
      }
      if (event.certDomains && event.certDomains.length > 0) {
        existing.score.certDomains = [...event.certDomains];
      }
    }
  }

  if (isDocument && !state.documentOrigins.includes(origin)) {
    state.documentOrigins.push(origin);
  } else if (isDocument) {
    // Keep the most recent document origin at the end (for redirect chains).
    state.documentOrigins = [
      ...state.documentOrigins.filter((o) => o !== origin),
      origin,
    ];
  }

  return true;
}

/**
 * Promotes any observed origins that also opened a `wss://` WebSocket to at least 3x weight
 * and records `WebSocket` in their resourceTypes without altering Document/XHR/Fetch flags.
 */
export function applyWebSocketWeightToAggregates(
  state: OriginAggregateState,
  wsOrigins: readonly string[],
): void {
  for (const origin of wsOrigins) {
    if (!Object.prototype.hasOwnProperty.call(state.byOrigin, origin)) {
      continue;
    }
    const agg = state.byOrigin[origin];
    if (!agg) {
      continue;
    }
    agg.score.weight = Math.max(agg.score.weight, 3);
    const types = agg.score.resourceTypes ?? [];
    if (
      !types.some((t) => t.toLowerCase() === 'websocket') &&
      types.length < MAX_RESOURCE_TYPES_PER_ORIGIN
    ) {
      agg.score.resourceTypes = [...types, 'WebSocket'];
    }
  }
}

export function scoreAggregateState(
  state: OriginAggregateState,
  context: ScoreAuditContext,
): AuditResult {
  const entries = Object.values(state.byOrigin);
  if (entries.length === 0) {
    return {
      tabId: context.tabId,
      pageUrl: context.pageUrl,
      auditedAt: context.auditedAt,
      status: 'complete',
      overallScore: 0,
      statusColor: 'red',
      origins: [],
    };
  }

  let weightedScoreSum = 0;
  let totalWeight = 0;
  let hasInsecurePrimaryOrApi = false;

  for (const acc of entries) {
    weightedScoreSum += acc.score.baseScore * acc.score.weight;
    totalWeight += acc.score.weight;
    if (acc.hasPrimaryOrApi && acc.score.tier === 'insecure') {
      hasInsecurePrimaryOrApi = true;
    }
  }

  let overallScore = Math.round(weightedScoreSum / totalWeight);
  let capApplied: string | undefined;

  const pageOrigin = normalizeOrigin(context.pageUrl);
  let mainDocumentOrigin: string | undefined;
  if (pageOrigin !== null && state.documentOrigins.includes(pageOrigin)) {
    mainDocumentOrigin = pageOrigin;
  } else if (state.documentOrigins.length > 0) {
    mainDocumentOrigin =
      state.documentOrigins[state.documentOrigins.length - 1];
  }

  const mainDocumentTier =
    mainDocumentOrigin !== undefined &&
    Object.prototype.hasOwnProperty.call(state.byOrigin, mainDocumentOrigin)
      ? state.byOrigin[mainDocumentOrigin]?.score.tier
      : undefined;

  if (hasInsecurePrimaryOrApi) {
    if (overallScore > 0) {
      overallScore = 0;
      capApplied = CAP_INSECURE_PRIMARY_API;
    }
  } else if (mainDocumentTier === 'legacy') {
    if (overallScore > 49) {
      overallScore = 49;
      capApplied = CAP_MAIN_DOCUMENT_LEGACY;
    }
  } else if (mainDocumentTier === 'classical_modern') {
    if (overallScore > 79) {
      overallScore = 79;
      capApplied = CAP_MAIN_DOCUMENT_NO_PQC;
    }
  } else if (mainDocumentTier === undefined) {
    if (overallScore > 79) {
      overallScore = 79;
      capApplied = CAP_MAIN_DOCUMENT_MISSING;
    }
  }

  const origins = entries
    .map((acc) => ({
      ...acc.score,
      ...(acc.score.resourceTypes
        ? { resourceTypes: [...acc.score.resourceTypes] }
        : {}),
      ...(acc.score.certDomains
        ? { certDomains: [...acc.score.certDomains] }
        : {}),
    }))
    .sort((a, b) => {
      if (a.baseScore !== b.baseScore) {
        return a.baseScore - b.baseScore;
      }
      if (a.weight !== b.weight) {
        return b.weight - a.weight;
      }
      return a.origin.localeCompare(b.origin);
    });

  const result: AuditResult = {
    tabId: context.tabId,
    pageUrl: context.pageUrl,
    auditedAt: context.auditedAt,
    status: 'complete',
    overallScore,
    statusColor: scoreToStatusColor(overallScore),
    origins,
  };

  if (capApplied !== undefined) {
    result.capApplied = capApplied;
  }

  return result;
}

export function scoreConnections(
  events: readonly RawConnectionEvent[],
  context: ScoreAuditContext,
): AuditResult {
  const state = createOriginAggregateState();
  for (const event of events) {
    mergeEventIntoAggregateState(state, event, Number.POSITIVE_INFINITY);
  }
  return scoreAggregateState(state, context);
}
