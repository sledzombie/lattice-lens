import { describe, expect, it } from 'vitest';
import {
  applyWebSocketResourceType,
  extractCertDomains,
  findUnprobedWebSocketUrls,
  formatDetachReason,
  getAuditStorageKey,
  getBadgeColor,
  getSessionStorageKey,
  isAuditMessage,
  isNetworkActivityMethod,
  parseNetworkResponseEvent,
  parseTargetAttachedEvent,
  parseWebSocketCreatedEvent,
  validateAuditableUrl,
} from './cdp.js';
import { scoreConnections } from './scoring.js';

describe('storage keys and badge colors', () => {
  it('formats per-tab storage keys', () => {
    expect(getAuditStorageKey(12)).toBe('audit_12');
    expect(getSessionStorageKey(12)).toBe('audit_session_12');
  });

  it('maps status colors to SPEC.md hex colors', () => {
    expect(getBadgeColor('green')).toBe('#16a34a');
    expect(getBadgeColor('yellow')).toBe('#d97706');
    expect(getBadgeColor('red')).toBe('#dc2626');
  });
});

describe('isAuditMessage', () => {
  it('accepts valid START_AUDIT and STOP_AUDIT messages', () => {
    expect(isAuditMessage({ type: 'START_AUDIT', tabId: 1 })).toBe(true);
    expect(isAuditMessage({ type: 'STOP_AUDIT', tabId: 0 })).toBe(true);
  });

  it('rejects malformed or unknown messages', () => {
    expect(isAuditMessage(null)).toBe(false);
    expect(isAuditMessage('START_AUDIT')).toBe(false);
    expect(isAuditMessage({ type: 'OTHER', tabId: 1 })).toBe(false);
    expect(isAuditMessage({ type: 'START_AUDIT', tabId: -1 })).toBe(false);
    expect(isAuditMessage({ type: 'START_AUDIT', tabId: 1.5 })).toBe(false);
    expect(isAuditMessage({ type: 'START_AUDIT', tabId: '1' })).toBe(false);
  });
});

describe('validateAuditableUrl', () => {
  it('allows standard http and https URLs', () => {
    expect(validateAuditableUrl('https://amazon.com/')).toBeNull();
    expect(validateAuditableUrl('http://localhost:3000/app')).toBeNull();
  });

  it('rejects missing, invalid, non-http, and Chrome Web Store URLs', () => {
    expect(validateAuditableUrl(undefined)).toContain('unavailable');
    expect(validateAuditableUrl('not-a-url')).toContain('invalid');
    expect(validateAuditableUrl('chrome://extensions')).toContain('chrome:');
    expect(validateAuditableUrl('chrome-extension://abc/popup.html')).toContain(
      'chrome-extension:',
    );
    expect(validateAuditableUrl('about:blank')).toContain('about:');
    expect(
      validateAuditableUrl('https://chromewebstore.google.com/detail/xyz'),
    ).toContain('Chrome Web Store');
    expect(
      validateAuditableUrl('https://chrome.google.com/webstore/category/ext'),
    ).toContain('Chrome Web Store');
  });
});

describe('parseNetworkResponseEvent', () => {
  it('maps a full CDP Network.responseReceived payload with securityDetails and cert domains', () => {
    const event = parseNetworkResponseEvent({
      type: 'Document',
      response: {
        url: 'https://b.wal.co/beacon',
        fromDiskCache: false,
        fromMemoryCache: false,
        securityDetails: {
          protocol: 'TLS 1.2',
          keyExchangeGroup: 'P-256',
          cipher: 'AES_128_GCM',
          subjectName: '*.wal.co',
          sanList: ['*.wal.co', '*.walmart.com', 'www.walmart.com', '1.2.3.4'],
        },
      },
    });

    expect(event).toEqual({
      url: 'https://b.wal.co/beacon',
      resourceType: 'Document',
      fromCache: false,
      protocol: 'TLS 1.2',
      keyExchangeGroup: 'P-256',
      cipher: 'AES_128_GCM',
      certSubject: '*.wal.co',
      certDomains: ['wal.co', 'walmart.com'],
    });
  });

  it('extracts deduplicated root domains with two-part TLD support capped at 3', () => {
    expect(
      extractCertDomains('*.shop.co.uk', [
        'api.shop.co.uk',
        '*.cdn.example.com',
        'static.other.org',
        'fourth.ignored.net',
      ]),
    ).toEqual(['shop.co.uk', 'example.com', 'other.org']);
  });

  it('combines disk, memory, prefetch, and service worker cache flags into fromCache', () => {
    expect(
      parseNetworkResponseEvent({
        type: 'Script',
        response: {
          url: 'https://cdn.example.com/a.js',
          fromDiskCache: true,
        },
      }),
    ).toMatchObject({ fromCache: true });

    expect(
      parseNetworkResponseEvent({
        type: 'Image',
        response: {
          url: 'https://cdn.example.com/a.png',
          fromMemoryCache: true,
        },
      }),
    ).toMatchObject({ fromCache: true });

    expect(
      parseNetworkResponseEvent({
        type: 'Script',
        response: {
          url: 'https://cdn.example.com/prefetch.js',
          fromPrefetchCache: true,
        },
      }),
    ).toMatchObject({ fromCache: true });

    expect(
      parseNetworkResponseEvent({
        type: 'Fetch',
        response: {
          url: 'https://cdn.example.com/sw-cached.json',
          fromServiceWorker: true,
        },
      }),
    ).toMatchObject({ fromCache: true });
  });

  it('maps child-session Document events to Subdocument while keeping other resource types intact', () => {
    const iframeDoc = parseNetworkResponseEvent(
      {
        type: 'Document',
        response: {
          url: 'https://ads.tracker.example/frame.html',
          securityDetails: {
            protocol: 'TLS 1.2',
            cipher: 'AES_128_GCM',
          },
        },
      },
      { isChildSession: true },
    );
    expect(iframeDoc?.resourceType).toBe('Subdocument');

    const iframeFetch = parseNetworkResponseEvent(
      {
        type: 'Fetch',
        response: {
          url: 'https://ads.tracker.example/beacon',
          securityDetails: {
            protocol: 'TLS 1.3',
            keyExchangeGroup: 'X25519',
          },
        },
      },
      { isChildSession: true },
    );
    expect(iframeFetch?.resourceType).toBe('Fetch');
  });

  it('defaults missing resourceType to Other and returns null for malformed payloads', () => {
    expect(
      parseNetworkResponseEvent({
        response: {
          url: 'https://example.com/ping',
          securityDetails: { protocol: 'TLS 1.3' },
        },
      }),
    ).toEqual({
      url: 'https://example.com/ping',
      resourceType: 'Other',
      fromCache: false,
      protocol: 'TLS 1.3',
    });

    expect(parseNetworkResponseEvent(null)).toBeNull();
    expect(parseNetworkResponseEvent({})).toBeNull();
    expect(parseNetworkResponseEvent({ response: {} })).toBeNull();
  });

  it('ignores uninspectable https responses missing securityDetails unless securityState is insecure', () => {
    const secureMissingDetails = parseNetworkResponseEvent({
      type: 'Fetch',
      response: {
        url: 'https://chatgpt.com/backend-api/conversation',
        securityState: 'secure',
      },
    });
    expect(secureMissingDetails?.fromCache).toBe(true);

    const brokenTls = parseNetworkResponseEvent({
      type: 'Document',
      response: {
        url: 'https://broken.example.com/',
        securityState: 'insecure-broken',
      },
    });
    expect(brokenTls?.fromCache).toBe(false);

    const plaintextHttp = parseNetworkResponseEvent({
      type: 'Fetch',
      response: {
        url: 'http://plain.example.com/api',
        securityState: 'insecure',
      },
    });
    expect(plaintextHttp?.fromCache).toBe(false);

    // End-to-end check: a single https event without securityDetails does not
    // overwrite real TLS 1.3 MLKEM responses on the same origin or zero the tab.
    const docEvent = parseNetworkResponseEvent({
      type: 'Document',
      response: {
        url: 'https://chatgpt.com/',
        securityState: 'secure',
        securityDetails: {
          protocol: 'TLS 1.3',
          keyExchangeGroup: 'X25519MLKEM768',
          cipher: 'AES_128_GCM',
        },
      },
    });
    const events = [docEvent, secureMissingDetails].filter(
      (e): e is NonNullable<typeof e> => e !== null,
    );
    const result = scoreConnections(events, {
      tabId: 1,
      pageUrl: 'https://chatgpt.com/',
      auditedAt: 1700000000000,
    });
    expect(result.overallScore).toBe(100);
    expect(result.statusColor).toBe('green');
    expect(result.capApplied).toBeUndefined();
  });
});

describe('parseTargetAttachedEvent', () => {
  it('parses iframe and worker Target.attachedToTarget events', () => {
    expect(
      parseTargetAttachedEvent({
        sessionId: 'SESSION-1',
        targetInfo: { type: 'iframe', url: 'https://ads.example.com/' },
        waitingForDebugger: true,
      }),
    ).toEqual({
      sessionId: 'SESSION-1',
      targetType: 'iframe',
      waitingForDebugger: true,
    });

    expect(
      parseTargetAttachedEvent({
        sessionId: 'SESSION-2',
        targetInfo: { type: 'worker' },
        waitingForDebugger: false,
      }),
    ).toEqual({
      sessionId: 'SESSION-2',
      targetType: 'worker',
      waitingForDebugger: false,
    });
  });

  it('returns null when sessionId is missing', () => {
    expect(parseTargetAttachedEvent(null)).toBeNull();
    expect(parseTargetAttachedEvent({ targetInfo: { type: 'iframe' } })).toBeNull();
  });
});

describe('isNetworkActivityMethod', () => {
  it('matches request, response, loading, and WebSocket CDP events', () => {
    expect(isNetworkActivityMethod('Network.requestWillBeSent')).toBe(true);
    expect(isNetworkActivityMethod('Network.responseReceived')).toBe(true);
    expect(isNetworkActivityMethod('Network.loadingFinished')).toBe(true);
    expect(isNetworkActivityMethod('Network.loadingFailed')).toBe(true);
    expect(isNetworkActivityMethod('Network.webSocketCreated')).toBe(true);
    expect(
      isNetworkActivityMethod('Network.webSocketHandshakeResponseReceived'),
    ).toBe(true);
    expect(isNetworkActivityMethod('Page.loadEventFired')).toBe(false);
    expect(isNetworkActivityMethod('Target.attachedToTarget')).toBe(false);
  });
});

describe('WebSocket CDP helpers', () => {
  it('parses ws:// and wss:// URLs while stripping paths and query tokens', () => {
    expect(
      parseWebSocketCreatedEvent({
        requestId: '1',
        url: 'wss://gateway.discord.gg/v10?token=secret-token',
      }),
    ).toEqual({
      origin: 'gateway.discord.gg:443',
      isSecure: true,
      sanitizedUrl: 'wss://gateway.discord.gg/',
      probeUrl: 'https://gateway.discord.gg/',
    });

    expect(
      parseWebSocketCreatedEvent({
        requestId: '2',
        url: 'ws://realtime.example.com:8080/live?auth=abc',
      }),
    ).toEqual({
      origin: 'realtime.example.com:8080',
      isSecure: false,
      sanitizedUrl: 'ws://realtime.example.com:8080/',
      probeUrl: null,
    });

    expect(parseWebSocketCreatedEvent({ url: 'https://example.com/' })).toBeNull();
    expect(parseWebSocketCreatedEvent(null)).toBeNull();
  });

  it('finds only wss:// origins missing TLS metadata for probing', () => {
    const wsProbes = {
      'discord.com:443': 'https://discord.com/',
      'gateway.discord.gg:443': 'https://gateway.discord.gg/',
    };

    const events = [
      {
        url: 'https://discord.com/channels',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
    ];

    expect(findUnprobedWebSocketUrls(events, wsProbes)).toEqual([
      'https://gateway.discord.gg/',
    ]);
  });

  it('re-tags probed responses and low-weight same-host events as WebSocket without touching Document', () => {
    const wsProbes = {
      'gateway.discord.gg:443': 'https://gateway.discord.gg/',
      'app.example.com:443': 'https://app.example.com/',
    };

    const events = [
      {
        url: 'https://gateway.discord.gg/',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
      },
      {
        url: 'https://app.example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://app.example.com/icon.png',
        resourceType: 'Image',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
    ];

    const tagged = applyWebSocketResourceType(events, wsProbes, [
      'https://gateway.discord.gg/',
    ]);
    expect(tagged[0]?.resourceType).toBe('WebSocket');
    expect(tagged[1]?.resourceType).toBe('Document');
    expect(tagged[2]?.resourceType).toBe('WebSocket');
  });
});

describe('formatDetachReason', () => {
  it('returns clear messages for known and unknown detach reasons', () => {
    expect(formatDetachReason('canceled_by_user')).toContain('dismissed');
    expect(formatDetachReason('replaced_with_devtools')).toContain('DevTools');
    expect(formatDetachReason('other_reason')).toContain('other_reason');
  });
});
