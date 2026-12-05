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

const NETWORK_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:']);
const PLAINTEXT_SCHEMES = new Set(['http:', 'ws:']);

const HIGH_WEIGHT_TYPES = new Set(['document', 'xhr', 'fetch', 'websocket']);
const MEDIUM_WEIGHT_TYPES = new Set(['script', 'subdocument']);
const PRIMARY_OR_API_TYPES = new Set(['document', 'xhr', 'fetch']);

const CAP_INSECURE_PRIMARY_API = 'Plaintext or insecure primary/API origin';
const CAP_MAIN_DOCUMENT_NO_PQC = 'Main document lacks PQC key exchange';

interface OriginAccumulator {
  score: OriginScore;
  resourceTypes: Set<string>;
  hasPrimaryOrApi: boolean;
}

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

export function scoreConnections(
  events: readonly RawConnectionEvent[],
  context: ScoreAuditContext,
): AuditResult {
  const byOrigin = new Map<string, OriginAccumulator>();
  const documentOrigins: string[] = [];

  for (const event of events) {
    const origin = normalizeOrigin(event.url);
    if (origin === null) {
      continue;
    }

    const trimmedProtocol = event.protocol?.trim() ?? '';
    if (event.fromCache && trimmedProtocol === '') {
      continue;
    }

    const classification = classifyEvent(event);
    const weight = getResourceWeight(event.resourceType);
    const normalizedResourceType = event.resourceType.trim().toLowerCase();
    const isPrimaryOrApi = PRIMARY_OR_API_TYPES.has(normalizedResourceType);

    if (normalizedResourceType === 'document') {
      documentOrigins.push(origin);
    }

    const existing = byOrigin.get(origin);
    const displayResourceType = event.resourceType.trim() || 'Other';
    if (!existing) {
      const resourceTypes = new Set<string>([displayResourceType]);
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
      byOrigin.set(origin, {
        score,
        resourceTypes,
        hasPrimaryOrApi: isPrimaryOrApi,
      });
    } else {
      existing.score.requestCount += 1;
      existing.score.weight = Math.max(existing.score.weight, weight);
      existing.hasPrimaryOrApi = existing.hasPrimaryOrApi || isPrimaryOrApi;
      if (!existing.resourceTypes.has(displayResourceType)) {
        existing.resourceTypes.add(displayResourceType);
        existing.score.resourceTypes = Array.from(existing.resourceTypes);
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
  }

  if (byOrigin.size === 0) {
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

  for (const acc of byOrigin.values()) {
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
  if (pageOrigin !== null && documentOrigins.includes(pageOrigin)) {
    mainDocumentOrigin = pageOrigin;
  } else if (documentOrigins.length > 0) {
    mainDocumentOrigin = documentOrigins[documentOrigins.length - 1];
  }

  const mainDocumentTier =
    mainDocumentOrigin !== undefined
      ? byOrigin.get(mainDocumentOrigin)?.score.tier
      : undefined;

  if (hasInsecurePrimaryOrApi) {
    if (overallScore > 0) {
      overallScore = 0;
      capApplied = CAP_INSECURE_PRIMARY_API;
    }
  } else if (mainDocumentTier === 'classical_modern') {
    if (overallScore > 79) {
      overallScore = 79;
      capApplied = CAP_MAIN_DOCUMENT_NO_PQC;
    }
  }

  const origins = Array.from(byOrigin.values(), (acc) => acc.score).sort(
    (a, b) => {
      if (a.baseScore !== b.baseScore) {
        return a.baseScore - b.baseScore;
      }
      if (a.weight !== b.weight) {
        return b.weight - a.weight;
      }
      return a.origin.localeCompare(b.origin);
    },
  );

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
