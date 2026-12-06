import { normalizeOrigin } from './scoring.js';
import type { OriginAggregate } from './scoring.js';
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
  rootFrameId?: string;
  isWebSocketProbe?: boolean;
}

export const QUIET_TIMEOUT_MS = 3_000;
export const HARD_TIMEOUT_MS = 15_000;
export const WS_PROBE_TIMEOUT_MS = 2_000;
export const MAX_WS_PROBES = 5;
export const MAX_WS_PROBES_RECORDED = 20;
export const MAX_SESSION_EVENTS = 400;
export const MAX_CERT_DOMAINS = 3;
export const MAX_CERT_SUBJECT_LEN = 128;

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

function sanitizeText(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const cleaned = value
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .trim()
    .replace(/\s+/g, ' ');
  if (cleaned.length === 0) {
    return undefined;
  }
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

/**
 * Strips path, query string, and fragment from an http(s)/ws(s) URL so sensitive
 * tokens are never persisted in chrome.storage.session.
 */
export function sanitizeNetworkUrl(rawUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== 'http:' &&
    parsed.protocol !== 'https:' &&
    parsed.protocol !== 'ws:' &&
    parsed.protocol !== 'wss:'
  ) {
    return null;
  }
  return `${parsed.protocol}//${parsed.host}/`;
}

export function isPrivateOrLocalHostname(hostname: string): boolean {
  const lower = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (!lower) {
    return true;
  }
  // Single-label hostnames (e.g. intranet, router) without IPv6 colons are local-only.
  if (!lower.includes('.') && !lower.includes(':')) {
    return true;
  }
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.lan') ||
    lower.endsWith('.home.arpa') ||
    lower === '::' ||
    lower === '::1' ||
    lower === '0.0.0.0' ||
    lower.startsWith('127.') ||
    lower.startsWith('10.') ||
    lower.startsWith('192.168.') ||
    lower.startsWith('169.254.') ||
    lower.startsWith('::ffff:') ||
    /^f[cd][0-9a-f]{2}:/.test(lower) ||
    /^fe[89ab][0-9a-f]:/.test(lower)
  ) {
    return true;
  }
  const match172 = /^172\.(\d+)\./.exec(lower);
  if (match172 && match172[1] !== undefined) {
    const second = Number(match172[1]);
    if (second >= 16 && second <= 31) {
      return true;
    }
  }
  const match100 = /^100\.(\d+)\./.exec(lower);
  if (match100 && match100[1] !== undefined) {
    const second = Number(match100[1]);
    if (second >= 64 && second <= 127) {
      return true;
    }
  }
  return false;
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

function parseResponseObject(
  response: Record<string, unknown>,
  rawResourceType: unknown,
  frameId: unknown,
  options: ParseNetworkEventOptions,
): RawConnectionEvent | null {
  const rawUrl = asNonEmptyString(response['url']);
  if (!rawUrl) {
    return null;
  }

  const sanitizedUrl = sanitizeNetworkUrl(rawUrl);
  if (sanitizedUrl === null) {
    return null;
  }

  let resourceType = options.isWebSocketProbe
    ? 'WebSocket'
    : (asNonEmptyString(rawResourceType) ?? 'Other');

  if (!options.isWebSocketProbe && resourceType.toLowerCase() === 'document') {
    const parsedFrameId = asNonEmptyString(frameId);
    const isSubframe =
      options.isChildSession === true ||
      (options.rootFrameId !== undefined &&
        parsedFrameId !== undefined &&
        parsedFrameId !== options.rootFrameId);
    if (isSubframe) {
      resourceType = 'Subdocument';
    }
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
    protocol = sanitizeText(securityDetails['protocol'], 40);
    keyExchangeGroup = sanitizeText(securityDetails['keyExchangeGroup'], 64);
    cipher = sanitizeText(securityDetails['cipher'], 64);
    certSubject = sanitizeText(
      securityDetails['subjectName'],
      MAX_CERT_SUBJECT_LEN,
    );
    certDomains = extractCertDomains(certSubject, securityDetails['sanList']);
  }

  // Chrome CDP occasionally omits securityDetails on valid https:/wss: responses
  // (e.g., streaming SSE/EventSource, internal/reused streams, or Blink memory cache)
  // without marking securityState as insecure. Treat those uninspectable events as
  // cached so they do not falsely overwrite real TLS 1.3/QUIC details as plaintext.
  if (protocol === undefined) {
    const scheme = new URL(sanitizedUrl).protocol;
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
    url: sanitizedUrl,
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
 * Parses a CDP `Network.responseReceived` event payload into a `RawConnectionEvent`.
 * For child sessions (OOPIFs / workers) or non-root frames, maps `Document` to `Subdocument`
 * so iframe HTML receives Subdocument weighting and does not masquerade as the main Document.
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

  return parseResponseObject(
    response,
    params['type'],
    params['frameId'],
    options,
  );
}

/**
 * Parses an intermediate `redirectResponse` carried on CDP `Network.requestWillBeSent`
 * so redirect hops' TLS metadata is captured before the final destination response.
 */
export function parseRedirectResponseEvent(
  params: unknown,
  options: ParseNetworkEventOptions = {},
): RawConnectionEvent | null {
  if (!isRecord(params)) {
    return null;
  }

  const redirectResponse = params['redirectResponse'];
  if (!isRecord(redirectResponse)) {
    return null;
  }

  return parseResponseObject(
    redirectResponse,
    params['type'],
    params['frameId'],
    options,
  );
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
  const canProbe = isSecure && !isPrivateOrLocalHostname(parsed.hostname);
  return {
    origin,
    isSecure,
    sanitizedUrl: `${parsed.protocol}//${parsed.host}/`,
    probeUrl: canProbe ? `https://${parsed.host}/` : null,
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
 * Returns up to MAX_WS_PROBES `https://host/` URLs for `wss://` origins that have not yet
 * produced a valid TLS/QUIC observation in the incremental origin aggregates.
 */
export function findUnprobedWebSocketUrlsFromAggregates(
  byOrigin: Readonly<Record<string, OriginAggregate>>,
  wsProbes: Readonly<Record<string, string>>,
): string[] {
  const urls: string[] = [];
  for (const [origin, probeUrl] of Object.entries(wsProbes)) {
    const existing = Object.prototype.hasOwnProperty.call(byOrigin, origin)
      ? byOrigin[origin]
      : undefined;
    const hasProtocol =
      existing !== undefined && existing.score.protocol.trim().length > 0;
    if (!hasProtocol) {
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
 * Synthetic probe requests must be tagged as `WebSocket` at capture time via `requestId`,
 * never matched by sanitized URL, so genuine page `Fetch` requests cannot lose the 0 cap.
 */
export function applyWebSocketResourceType(
  events: readonly RawConnectionEvent[],
  wsProbes: Readonly<Record<string, string>>,
): RawConnectionEvent[] {
  const wsOrigins = new Set(Object.keys(wsProbes));
  if (wsOrigins.size === 0) {
    return [...events];
  }

  return events.map((event) => {
    const origin = normalizeOrigin(event.url);
    if (origin === null || !wsOrigins.has(origin)) {
      return event;
    }

    const lowerType = event.resourceType.trim().toLowerCase();
    // Never downgrade Document, XHR, or Fetch to WebSocket.
    if (
      lowerType === 'document' ||
      lowerType === 'xhr' ||
      lowerType === 'fetch' ||
      lowerType === 'websocket'
    ) {
      return event;
    }

    return { ...event, resourceType: 'WebSocket' };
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
