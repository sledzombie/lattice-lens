import { describe, expect, it } from 'vitest';
import {
  applyWebSocketWeightToAggregates,
  classifyEvent,
  createOriginAggregateState,
  getFullUrlOrigin,
  getResourceWeight,
  mergeEventIntoAggregateState,
  normalizeOrigin,
  scoreAggregateState,
  scoreConnections,
  scoreToStatusColor,
} from './scoring.js';
import type { RawConnectionEvent } from './types.js';

const BASE_CONTEXT = {
  tabId: 42,
  pageUrl: 'https://example.com/',
  auditedAt: 1700000000000,
};

describe('normalizeOrigin', () => {
  it('normalizes default ports for https, http, wss, and ws', () => {
    expect(normalizeOrigin('https://cloudflare.com/path')).toBe(
      'cloudflare.com:443',
    );
    expect(normalizeOrigin('http://example.com/test')).toBe('example.com:80');
    expect(normalizeOrigin('wss://ws.example.com/socket')).toBe(
      'ws.example.com:443',
    );
    expect(normalizeOrigin('ws://ws.example.com/socket')).toBe(
      'ws.example.com:80',
    );
  });

  it('preserves explicit non-default ports', () => {
    expect(normalizeOrigin('https://api.example.com:8443/v1')).toBe(
      'api.example.com:8443',
    );
    expect(normalizeOrigin('http://localhost:3000/')).toBe('localhost:3000');
  });

  it('returns null for non-network and malformed URLs', () => {
    expect(normalizeOrigin('chrome://extensions')).toBeNull();
    expect(normalizeOrigin('chrome-extension://abcdef/popup.html')).toBeNull();
    expect(normalizeOrigin('data:image/png;base64,AAAA')).toBeNull();
    expect(normalizeOrigin('blob:https://example.com/1234')).toBeNull();
    expect(normalizeOrigin('about:blank')).toBeNull();
    expect(normalizeOrigin('not a url')).toBeNull();
  });

  it('getFullUrlOrigin distinguishes http:// from https:// on matching ports', () => {
    expect(getFullUrlOrigin('http://example.com:8080/a')).toBe(
      'http://example.com:8080',
    );
    expect(getFullUrlOrigin('https://example.com:8080/a')).toBe(
      'https://example.com:8080',
    );
    expect(getFullUrlOrigin('chrome://settings')).toBeNull();
  });
});

describe('getResourceWeight', () => {
  it('assigns 3x, 2x, and 1x weights according to SPEC.md', () => {
    expect(getResourceWeight('Document')).toBe(3);
    expect(getResourceWeight('XHR')).toBe(3);
    expect(getResourceWeight('Fetch')).toBe(3);
    expect(getResourceWeight('WebSocket')).toBe(3);
    expect(getResourceWeight('Script')).toBe(2);
    expect(getResourceWeight('Subdocument')).toBe(2);
    expect(getResourceWeight('Image')).toBe(1);
    expect(getResourceWeight('Stylesheet')).toBe(1);
    expect(getResourceWeight('Font')).toBe(1);
    expect(getResourceWeight('Media')).toBe(1);
    expect(getResourceWeight('Other')).toBe(1);
  });
});

describe('classifyEvent', () => {
  it('classifies TLS 1.3 and QUIC with MLKEM (case-insensitive) as pqc_ready (100)', () => {
    const tlsPqc = classifyEvent({
      url: 'https://cloudflare.com/',
      resourceType: 'Document',
      fromCache: false,
      protocol: 'TLS 1.3',
      keyExchangeGroup: 'X25519MLKEM768',
      cipher: 'AES_128_GCM',
    });
    expect(tlsPqc.tier).toBe('pqc_ready');
    expect(tlsPqc.baseScore).toBe(100);

    const quicPqc = classifyEvent({
      url: 'https://google.com/',
      resourceType: 'Document',
      fromCache: false,
      protocol: 'QUIC',
      keyExchangeGroup: 'SecP384r1mlkem1024',
      cipher: 'CHACHA20_POLY1305',
    });
    expect(quicPqc.tier).toBe('pqc_ready');
    expect(quicPqc.baseScore).toBe(100);
  });

  it('classifies TLS 1.3 and QUIC without MLKEM as classical_modern (65)', () => {
    const tlsClassical = classifyEvent({
      url: 'https://example.com/',
      resourceType: 'Document',
      fromCache: false,
      protocol: 'TLS 1.3',
      keyExchangeGroup: 'X25519',
      cipher: 'AES_256_GCM',
    });
    expect(tlsClassical.tier).toBe('classical_modern');
    expect(tlsClassical.baseScore).toBe(65);

    const quicClassical = classifyEvent({
      url: 'https://cdn.example.com/app.js',
      resourceType: 'Script',
      fromCache: false,
      protocol: 'QUIC',
      keyExchangeGroup: 'P-256',
    });
    expect(quicClassical.tier).toBe('classical_modern');
    expect(quicClassical.baseScore).toBe(65);
  });

  it('classifies TLS 1.2 as legacy (30)', () => {
    const legacy = classifyEvent({
      url: 'https://legacy.example.com/',
      resourceType: 'Script',
      fromCache: false,
      protocol: 'TLS 1.2',
      keyExchangeGroup: 'P-256',
      cipher: 'AES_128_GCM',
    });
    expect(legacy.tier).toBe('legacy');
    expect(legacy.baseScore).toBe(30);
  });

  it('classifies plaintext, TLS 1.0, TLS 1.1, and missing protocol as insecure (0)', () => {
    expect(
      classifyEvent({
        url: 'http://example.com/',
        resourceType: 'Document',
        fromCache: false,
      }),
    ).toMatchObject({ tier: 'insecure', baseScore: 0 });

    expect(
      classifyEvent({
        url: 'ws://socket.example.com/live',
        resourceType: 'WebSocket',
        fromCache: false,
      }),
    ).toMatchObject({ tier: 'insecure', baseScore: 0 });

    expect(
      classifyEvent({
        url: 'https://old.example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.0',
      }),
    ).toMatchObject({ tier: 'insecure', baseScore: 0 });

    expect(
      classifyEvent({
        url: 'https://old.example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.1',
      }),
    ).toMatchObject({ tier: 'insecure', baseScore: 0 });

    expect(
      classifyEvent({
        url: 'https://missing-proto.example.com/',
        resourceType: 'Fetch',
        fromCache: false,
      }),
    ).toMatchObject({ tier: 'insecure', baseScore: 0 });
  });
});

describe('scoreToStatusColor', () => {
  it('maps boundary scores to green, yellow, and red', () => {
    expect(scoreToStatusColor(100)).toBe('green');
    expect(scoreToStatusColor(80)).toBe('green');
    expect(scoreToStatusColor(79)).toBe('yellow');
    expect(scoreToStatusColor(50)).toBe('yellow');
    expect(scoreToStatusColor(49)).toBe('red');
    expect(scoreToStatusColor(0)).toBe('red');
  });
});

describe('scoreConnections', () => {
  it('returns score 0, red, and empty origins when no valid network origins exist', () => {
    const events: RawConnectionEvent[] = [
      { url: 'chrome://settings', resourceType: 'Document', fromCache: false },
      { url: 'data:text/plain,hi', resourceType: 'Other', fromCache: false },
      { url: 'blob:https://example.com/id', resourceType: 'Image', fromCache: false },
      { url: 'about:blank', resourceType: 'Document', fromCache: false },
      {
        url: 'https://cached.example.com/a.js',
        resourceType: 'Script',
        fromCache: true,
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result).toEqual({
      tabId: 42,
      pageUrl: 'https://example.com/',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 0,
      statusColor: 'red',
      origins: [],
    });
  });

  it('includes cached responses when protocol metadata is present', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: true,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(100);
    expect(result.statusColor).toBe('green');
    expect(result.origins).toHaveLength(1);
  });

  it('deduplicates by origin, tracking requestCount, max weight, and worst-case score', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/logo.png',
        resourceType: 'Image',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
      },
      {
        url: 'https://example.com/app.js',
        resourceType: 'Script',
        fromCache: false,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_256_GCM',
      },
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.origins).toEqual([
      {
        origin: 'example.com:443',
        tier: 'legacy',
        baseScore: 30,
        weight: 3,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_256_GCM',
        requestCount: 3,
        resourceTypes: ['Image', 'Script', 'Document'],
      },
    ]);
    expect(result.overallScore).toBe(30);
    expect(result.statusColor).toBe('red');
  });

  it('computes rounded weighted average across multiple origins and sorts lowest baseScore then highest weight', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
      },
      {
        url: 'https://cdn.example.com/bundle.js',
        resourceType: 'Script',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
        cipher: 'AES_128_GCM',
      },
      {
        url: 'https://img.example.com/hero.jpg',
        resourceType: 'Image',
        fromCache: false,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_128_GCM',
      },
      {
        url: 'https://api-legacy.example.com/data',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_128_GCM',
      },
    ];

    // Weighted avg = (100*3 + 65*2 + 30*1 + 30*3) / (3 + 2 + 1 + 3) = 550 / 9 = 61.11 -> 61
    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(61);
    expect(result.statusColor).toBe('yellow');
    expect(result.capApplied).toBeUndefined();
    expect(result.origins.map((o) => `${o.origin}:${o.baseScore}:${o.weight}`)).toEqual([
      'api-legacy.example.com:443:30:3',
      'img.example.com:443:30:1',
      'cdn.example.com:443:65:2',
      'example.com:443:100:3',
    ]);
  });

  it('caps overallScore at 0 when any Document, XHR, or Fetch origin is insecure', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://cdn.example.com/a.js',
        resourceType: 'Script',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'http://insecure-api.example.com/events',
        resourceType: 'XHR',
        fromCache: false,
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(0);
    expect(result.statusColor).toBe('red');
    expect(result.capApplied).toBe('Plaintext or insecure primary/API origin');
  });

  it('does not apply the 0 cap when only an Image origin is insecure', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'http://pixel.example.com/track.gif',
        resourceType: 'Image',
        fromCache: false,
      },
    ];

    // Weighted avg = (100*3 + 0*1) / 4 = 75
    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(75);
    expect(result.statusColor).toBe('yellow');
    expect(result.capApplied).toBeUndefined();
  });

  it('caps overallScore at 49 (red) when the main Document origin uses legacy TLS 1.2 even with many PQC assets', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://legacy-main.example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
      },
      ...Array.from({ length: 9 }, (_, i) => ({
        url: `https://img-${i}.cdn.example.com/pic.png`,
        resourceType: 'Image',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      })),
    ];

    // Weighted avg = (30*3 + 9*100*1) / 12 = 990 / 12 = 82.5 -> 83, capped at 49
    const result = scoreConnections(events, {
      ...BASE_CONTEXT,
      pageUrl: 'https://legacy-main.example.com/',
    });
    expect(result.overallScore).toBe(49);
    expect(result.statusColor).toBe('red');
    expect(result.capApplied).toBe('Main document uses legacy TLS 1.2');
  });

  it('caps overallScore at 79 when the main Document origin is classical_modern and weighted avg exceeds 79', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
      },
      {
        url: 'https://api1.example.com/v1',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://api2.example.com/v2',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'QUIC',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://cdn.example.com/a.js',
        resourceType: 'Script',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
    ];

    // Weighted avg = (65*3 + 100*3 + 100*3 + 100*2) / 11 = 995 / 11 = 90.45 -> capped at 79
    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(79);
    expect(result.statusColor).toBe('yellow');
    expect(result.capApplied).toBe('Main document lacks PQC key exchange');
  });

  it('does not set capApplied when main Document is classical_modern and weighted avg is already <= 79', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(65);
    expect(result.statusColor).toBe('yellow');
    expect(result.capApplied).toBeUndefined();
  });

  it('identifies the main Document origin matching pageUrl after a redirect', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://short.example.com/go',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://dest.example.com/',
        resourceType: 'Document',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
      },
      {
        url: 'https://api1.example.com/data',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
      {
        url: 'https://api2.example.com/data',
        resourceType: 'Fetch',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
    ];

    // Weighted avg = (100*3 + 65*3 + 100*3 + 100*3) / 12 = 1095 / 12 = 91 -> capped at 79 because dest.example.com is main doc
    const result = scoreConnections(events, {
      ...BASE_CONTEXT,
      pageUrl: 'https://dest.example.com/',
    });
    expect(result.overallScore).toBe(79);
    expect(result.capApplied).toBe('Main document lacks PQC key exchange');
  });

  it('caps overallScore at 79 when no Document response was observed (even with a same-origin PQC Image)', () => {
    const events: RawConnectionEvent[] = [
      {
        url: 'https://example.com/',
        resourceType: 'Image',
        fromCache: false,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      },
    ];

    const result = scoreConnections(events, BASE_CONTEXT);
    expect(result.overallScore).toBe(79);
    expect(result.statusColor).toBe('yellow');
    expect(result.capApplied).toBe('Main document TLS was not verified');
  });

  it('incrementally aggregates origins while accepting worse evidence on known origins even after maxOrigins limit', () => {
    const state = createOriginAggregateState();
    expect(
      mergeEventIntoAggregateState(
        state,
        {
          url: 'https://example.com/',
          resourceType: 'Document',
          fromCache: false,
          protocol: 'TLS 1.3',
          keyExchangeGroup: 'X25519MLKEM768',
        },
        2,
      ),
    ).toBe(true);
    expect(
      mergeEventIntoAggregateState(
        state,
        {
          url: 'https://cdn.example.com/',
          resourceType: 'Image',
          fromCache: false,
          protocol: 'TLS 1.3',
          keyExchangeGroup: 'X25519MLKEM768',
        },
        2,
      ),
    ).toBe(true);
    // 3rd distinct origin is omitted and marks truncated
    expect(
      mergeEventIntoAggregateState(
        state,
        {
          url: 'https://extra.example.com/',
          resourceType: 'Image',
          fromCache: false,
          protocol: 'TLS 1.3',
          keyExchangeGroup: 'X25519MLKEM768',
        },
        2,
      ),
    ).toBe(false);
    expect(state.truncated).toBe(true);

    // Worse connection on an ALREADY KNOWN origin MUST still be merged!
    expect(
      mergeEventIntoAggregateState(
        state,
        {
          url: 'https://example.com/',
          resourceType: 'Fetch',
          fromCache: false,
          protocol: 'TLS 1.2',
          keyExchangeGroup: 'P-256',
        },
        2,
      ),
    ).toBe(true);

    applyWebSocketWeightToAggregates(state, ['cdn.example.com:443']);
    const result = scoreAggregateState(state, BASE_CONTEXT);
    expect(result.origins).toHaveLength(2);
    expect(result.overallScore).toBe(49);
    expect(result.capApplied).toBe('Main document uses legacy TLS 1.2');
    const cdn = result.origins.find((o) => o.origin === 'cdn.example.com:443');
    expect(cdn?.weight).toBe(3);
    expect(cdn?.resourceTypes).toContain('WebSocket');
  });
});
