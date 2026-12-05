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
  | 'tracker_ads'
  | 'cdn_static'
  | 'other';

export interface RawConnectionEvent {
  url: string;
  resourceType: string;
  fromCache: boolean;
  protocol?: string;
  keyExchangeGroup?: string;
  cipher?: string;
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
  originRoles?: Record<string, OriginRole>;
  origins: OriginScore[];
}

export type AuditMessage =
  | { type: 'START_AUDIT'; tabId: number }
  | { type: 'STOP_AUDIT'; tabId: number };
