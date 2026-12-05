export type CryptoTier =
  | 'pqc_ready'
  | 'classical_modern'
  | 'legacy'
  | 'insecure';

export type StatusColor = 'green' | 'yellow' | 'red';

export type ScoreMode = 'static' | 'dynamic';

export type OriginRole =
  | 'primary'
  | 'auth_payment'
  | 'api'
  | 'telemetry'
  | 'tracker_ads'
  | 'cdn_static'
  | 'other';

export interface OriginAttribution {
  owner: string;
  role: OriginRole;
}

export interface RawConnectionEvent {
  url: string;
  resourceType: string;
  fromCache: boolean;
  protocol?: string;
  keyExchangeGroup?: string;
  cipher?: string;
  certSubject?: string;
  certDomains?: string[];
}

export interface OriginScore {
  origin: string;
  tier: CryptoTier;
  baseScore: number;
  weight: number;
  protocol: string;
  keyExchangeGroup: string;
  cipher: string;
  requestCount: number;
  resourceTypes?: string[];
  certSubject?: string;
  certDomains?: string[];
}

export interface AuditResult {
  tabId: number;
  pageUrl: string;
  auditedAt: number;
  status: 'idle' | 'auditing' | 'complete' | 'error';
  errorMessage?: string;
  overallScore: number;
  statusColor: StatusColor;
  capApplied?: string;
  scoreMode?: ScoreMode;
  scoreSummary?: string;
  originMeta?: Record<string, OriginAttribution>;
  origins: OriginScore[];
}

export type AuditMessage =
  | { type: 'START_AUDIT'; tabId: number }
  | { type: 'STOP_AUDIT'; tabId: number };
