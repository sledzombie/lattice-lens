import { normalizeOrigin } from './scoring.js';
import type {
  AuditMessage,
  RawConnectionEvent,
  StatusColor,
} from './types.js';

export interface TargetAttachedInfo {
  sessionId: string;
  targetType: string;
  waitingForDebugger: boolean;
}

export interface WebSocketCreatedInfo {
  origin: string;
  isSecure: boolean;
  sanitizedUrl: string;
  probeUrl: string | null;
}

export interface ParseNetworkEventOptions {
  isChildSession?: boolean;
}

export const QUIET_TIMEOUT_MS = 3_000;
export const HARD_TIMEOUT_MS = 15_000;
export const WS_PROBE_TIMEOUT_MS = 2_000;
export const MAX_WS_PROBES = 5;
export const MAX_CERT_DOMAINS = 3;

const TWO_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'co.in',
  'co.nz',
  'co.kr',
  'com.cn',
  'com.mx',
  'com.sg',
  'com.tw',
  'com.hk',
]);

function extractRootDomain(rawName: string): string | null {
  const cleaned = rawName
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/\.$/, '');
  if (!cleaned || cleaned.includes(' ') || !cleaned.includes('.')) {
    return null;
  }
  // Ignore IPv4 literals
  if (/^\d+(?:\.\d+){3}$/.test(cleaned)) {
    return null;
  }
  const labels = cleaned.split('.').filter((l) => l.length > 0);
  if (labels.length < 2) {
    return null;
  }
  const lastTwo = labels.slice(-2).join('.');
  if (labels.length >= 3 && TWO_PART_TLDS.has(lastTwo)) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * Extracts up to MAX_CERT_DOMAINS unique root domains from TLS certificate subjectName + sanList
 * as compact ownership signals (e.g., `wal.co` + `walmart.com`).
 */
export function extractCertDomains(
  subjectName: string | undefined,
  sanList: unknown,
): string[] {
  const seen = new Set<string>();
  const add = (candidate: string | undefined) => {
    if (!candidate || seen.size >= MAX_CERT_DOMAINS) {
      return;
    }
    const root = extractRootDomain(candidate);
    if (root !== null) {
      seen.add(root);
    }
  };

  add(subjectName);
  if (Array.isArray(sanList)) {
    for (const entry of sanList) {
      if (typeof entry === 'string') {
        add(entry);
      }
      if (seen.size >= MAX_CERT_DOMAINS) {
        break;
      }
    }
  }

  return Array.from(seen);
}

export const BADGE_COLORS: Readonly<Record<StatusColor, string>> = {
  green: '#16a34a',
  yellow: '#d97706',
  red: '#dc2626',
};

const AUDITABLE_SCHEMES = new Set(['http:', 'https:']);
const SECURE_SCHEMES = new Set(['https:', 'wss:']);
const INSECURE_SECURITY_STATES = new Set(['insecure', 'insecure-broken']);

const RESTRICTED_HOSTS = new Set([
  'chrome.google.com',
  'chromewebstore.google.com',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function getAuditStorageKey(tabId: number): string {
  return `audit_${tabId}`;
}

export function getSessionStorageKey(tabId: number): string {
  return `audit_session_${tabId}`;
}

export function getBadgeColor(statusColor: StatusColor): string {
  return BADGE_COLORS[statusColor];
}

export function isAuditMessage(value: unknown): value is AuditMessage {
  if (!isRecord(value)) {
    return false;
  }
  const { type, tabId } = value;
  return (
    (type === 'START_AUDIT' || type === 'STOP_AUDIT') &&
    typeof tabId === 'number' &&
    Number.isInteger(tabId) &&
    tabId >= 0
  );
}

/**
 * Validates whether Chrome allows `chrome.debugger` to audit the given tab URL.
 * Returns a user-facing error message if not auditable, or `null` if auditable.
 */
export function validateAuditableUrl(url: string | undefined): string | null {
  if (!url) {
    return 'Cannot audit this tab because its URL is unavailable.';
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return 'Cannot audit this tab because its URL is invalid.';
  }

  if (!AUDITABLE_SCHEMES.has(parsed.protocol)) {
    return `Cannot audit ${parsed.protocol}// pages. Open an http:// or https:// site and try again.`;
  }

  if (
    parsed.hostname === 'chrome.google.com' &&
    parsed.pathname.startsWith('/webstore')
  ) {
    return 'Chrome does not allow auditing Chrome Web Store pages.';
  }

  if (
    RESTRICTED_HOSTS.has(parsed.hostname) &&
    parsed.hostname === 'chromewebstore.google.com'
  ) {
    return 'Chrome does not allow auditing Chrome Web Store pages.';
  }

  return null;
}

/**
 * Parses a CDP `Network.responseReceived` event payload into a `RawConnectionEvent`.
 * For child sessions (OOPIFs / workers), maps `Document` to `Subdocument` so iframe HTML
 * receives Subdocument weighting and does not masquerade as the tab's top-level Document.
 */
export function parseNetworkResponseEvent(
  params: unknown,
  options: ParseNetworkEventOptions = {},
): RawConnectionEvent | null {
  if (!isRecord(params)) {
    return null;
  }

  const response = params['response'];
  if (!isRecord(response)) {
    return null;
  }

  const url = asNonEmptyString(response['url']);
  if (!url) {
    return null;
  }

  let resourceType = asNonEmptyString(params['type']) ?? 'Other';
  if (options.isChildSession && resourceType.toLowerCase() === 'document') {
    resourceType = 'Subdocument';
  }

  const fromDiskCache = response['fromDiskCache'] === true;
  const fromMemoryCache = response['fromMemoryCache'] === true;
  const fromPrefetchCache = response['fromPrefetchCache'] === true;
  const fromServiceWorker = response['fromServiceWorker'] === true;
  let fromCache =
    fromDiskCache ||
    fromMemoryCache ||
    fromPrefetchCache ||
    fromServiceWorker;

  let protocol: string | undefined;
  let keyExchangeGroup: string | undefined;
  let cipher: string | undefined;
  let certSubject: string | undefined;
  let certDomains: string[] = [];

  const securityDetails = response['securityDetails'];
  if (isRecord(securityDetails)) {
    protocol = asNonEmptyString(securityDetails['protocol']);
    keyExchangeGroup = asNonEmptyString(securityDetails['keyExchangeGroup']);
    cipher = asNonEmptyString(securityDetails['cipher']);
    certSubject = asNonEmptyString(securityDetails['subjectName']);
    certDomains = extractCertDomains(certSubject, securityDetails['sanList']);
  }

  // Chrome CDP occasionally omits securityDetails on valid https:/wss: responses
  // (e.g., streaming SSE/EventSource, internal/reused streams, or Blink memory cache)
  // without marking securityState as insecure. Treat those uninspectable events as
  // cached so they do not falsely overwrite real TLS 1.3/QUIC details as plaintext.
  if (protocol === undefined) {
    let scheme = '';
    try {
      scheme = new URL(url).protocol;
    } catch {
      scheme = '';
    }
    const securityState = asNonEmptyString(
      response['securityState'],
    )?.toLowerCase();
    if (
      SECURE_SCHEMES.has(scheme) &&
      (securityState === undefined ||
        !INSECURE_SECURITY_STATES.has(securityState))
    ) {
      fromCache = true;
    }
  }

  const event: RawConnectionEvent = {
    url,
    resourceType,
    fromCache,
  };

  if (protocol !== undefined) {
    event.protocol = protocol;
  }
  if (keyExchangeGroup !== undefined) {
    event.keyExchangeGroup = keyExchangeGroup;
  }
  if (cipher !== undefined) {
    event.cipher = cipher;
  }
  if (certSubject !== undefined) {
    event.certSubject = certSubject;
  }
  if (certDomains.length > 0) {
    event.certDomains = certDomains;
  }

  return event;
}

/**
 * Parses a CDP `Target.attachedToTarget` event payload.
 */
export function parseTargetAttachedEvent(
  params: unknown,
): TargetAttachedInfo | null {
  if (!isRecord(params)) {
    return null;
  }

  const sessionId = asNonEmptyString(params['sessionId']);
  if (!sessionId) {
    return null;
  }

  const targetInfo = params['targetInfo'];
  const targetType = isRecord(targetInfo)
    ? (asNonEmptyString(targetInfo['type']) ?? 'other')
    : 'other';

  return {
    sessionId,
    targetType,
    waitingForDebugger: params['waitingForDebugger'] === true,
  };
}

const NETWORK_ACTIVITY_METHODS = new Set([
  'Network.requestWillBeSent',
  'Network.responseReceived',
  'Network.loadingFinished',
  'Network.loadingFailed',
  'Network.webSocketCreated',
  'Network.webSocketHandshakeResponseReceived',
]);

export function isNetworkActivityMethod(method: string): boolean {
  return NETWORK_ACTIVITY_METHODS.has(method);
}

/**
 * Parses a CDP `Network.webSocketCreated` event payload.
 * Strips path and query parameters so auth tokens in WebSocket URLs are never probed or stored.
 */
export function parseWebSocketCreatedEvent(
  params: unknown,
): WebSocketCreatedInfo | null {
  if (!isRecord(params)) {
    return null;
  }
  const rawUrl = asNonEmptyString(params['url']);
  if (!rawUrl) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
    return null;
  }

  const origin = normalizeOrigin(rawUrl);
  if (origin === null) {
    return null;
  }

  const isSecure = parsed.protocol === 'wss:';
  return {
    origin,
    isSecure,
    sanitizedUrl: `${parsed.protocol}//${parsed.host}/`,
    probeUrl: isSecure ? `https://${parsed.host}/` : null,
  };
}

/**
 * Returns up to MAX_WS_PROBES `https://host/` URLs for `wss://` origins that have not yet
 * produced a valid TLS/QUIC response event during the audit.
 */
export function findUnprobedWebSocketUrls(
  events: readonly RawConnectionEvent[],
  wsProbes: Readonly<Record<string, string>>,
): string[] {
  const seenWithProtocol = new Set<string>();
  for (const event of events) {
    if (event.protocol && event.protocol.trim().length > 0) {
      const origin = normalizeOrigin(event.url);
      if (origin !== null) {
        seenWithProtocol.add(origin);
      }
    }
  }

  const urls: string[] = [];
  for (const [origin, probeUrl] of Object.entries(wsProbes)) {
    if (!seenWithProtocol.has(origin)) {
      urls.push(probeUrl);
      if (urls.length >= MAX_WS_PROBES) {
        break;
      }
    }
  }
  return urls;
}

/**
 * Ensures origins observed via `wss://` receive WebSocket (3x) weight without overriding
 * real Document/XHR/Fetch resource types (preserving weakest-link cap semantics).
 */
export function applyWebSocketResourceType(
  events: readonly RawConnectionEvent[],
  wsProbes: Readonly<Record<string, string>>,
  probedUrls: readonly string[] = [],
): RawConnectionEvent[] {
  const wsOrigins = new Set(Object.keys(wsProbes));
  if (wsOrigins.size === 0) {
    return [...events];
  }

  const probedUrlSet = new Set(probedUrls);

  return events.map((event) => {
    const origin = normalizeOrigin(event.url);
    if (origin === null || !wsOrigins.has(origin)) {
      return event;
    }

    const lowerType = event.resourceType.trim().toLowerCase();
    if (lowerType === 'document') {
      return event;
    }

    // Re-tag our own GET TLS probe responses strictly as WebSocket so they get
    // 3x WebSocket weight without falsely acting as a page Fetch API call.
    if (probedUrlSet.has(event.url) && lowerType === 'fetch') {
      return { ...event, resourceType: 'WebSocket' };
    }

    // If a same-host WebSocket origin only saw lower-weight assets (e.g., Image/Script),
    // promote to WebSocket weight while leaving XHR/Fetch/WebSocket intact.
    if (
      lowerType !== 'xhr' &&
      lowerType !== 'fetch' &&
      lowerType !== 'websocket'
    ) {
      return { ...event, resourceType: 'WebSocket' };
    }

    return event;
  });
}

export function formatDetachReason(reason: string): string {
  if (reason === 'canceled_by_user') {
    return 'Audit canceled because debugging was dismissed.';
  }
  if (reason === 'replaced_with_devtools') {
    return 'Audit interrupted because Chrome DevTools was opened on this tab.';
  }
  return `Audit interrupted (debugger detached: ${reason}).`;
}
