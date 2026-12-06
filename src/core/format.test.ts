import { describe, expect, it } from 'vitest';
import {
  formatCloudHost,
  formatCryptoSummary,
  formatDisplayHost,
  formatDisplayOrigin,
  formatStatusPill,
  formatTierLabel,
  isAuditResult,
  sortOriginsForDisplay,
  summarizeOrigins,
} from './format.js';
import type { OriginScore } from './types.js';

describe('formatStatusPill', () => {
  it('formats status labels for green, yellow, and red', () => {
    expect(formatStatusPill('green', 96)).toBe('PQC Ready · 96 / 100');
    expect(formatStatusPill('yellow', 65)).toBe('Classical · 65 / 100');
    expect(formatStatusPill('red', 30)).toBe('Legacy / Insecure · 30 / 100');
  });
});

describe('formatTierLabel', () => {
  it('maps each CryptoTier to a human-readable label', () => {
    expect(formatTierLabel('pqc_ready')).toBe('PQC Ready');
    expect(formatTierLabel('classical_modern')).toBe('Classical Modern');
    expect(formatTierLabel('legacy')).toBe('Legacy');
    expect(formatTierLabel('insecure')).toBe('Insecure');
  });
});

describe('sortOriginsForDisplay', () => {
  it('sorts by lowest baseScore first, then highest weight, without mutating input', () => {
    const origins: OriginScore[] = [
      {
        origin: 'pqc.example.com:443',
        tier: 'pqc_ready',
        baseScore: 100,
        weight: 3,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
        requestCount: 1,
      },
      {
        origin: 'img-legacy.example.com:443',
        tier: 'legacy',
        baseScore: 30,
        weight: 1,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_128_GCM',
        requestCount: 2,
      },
      {
        origin: 'api-legacy.example.com:443',
        tier: 'legacy',
        baseScore: 30,
        weight: 3,
        protocol: 'TLS 1.2',
        keyExchangeGroup: 'P-256',
        cipher: 'AES_128_GCM',
        requestCount: 4,
      },
    ];

    const sorted = sortOriginsForDisplay(origins);
    expect(sorted.map((o) => o.origin)).toEqual([
      'api-legacy.example.com:443',
      'img-legacy.example.com:443',
      'pqc.example.com:443',
    ]);
    // Input array was not mutated
    expect(origins[0]?.origin).toBe('pqc.example.com:443');
  });
});

describe('formatDisplayOrigin', () => {
  it('omits default :443 port while keeping :80 and custom ports visible', () => {
    expect(formatDisplayOrigin('images-na.ssl-images-amazon.com:443')).toBe(
      'images-na.ssl-images-amazon.com',
    );
    expect(formatDisplayOrigin('cdn.example.com:80')).toBe('cdn.example.com:80');
    expect(formatDisplayOrigin('api.example.com:8443')).toBe(
      'api.example.com:8443',
    );
  });
});

describe('formatCryptoSummary', () => {
  it('formats populated protocol and key exchange group', () => {
    expect(
      formatCryptoSummary({
        origin: 'cloudflare.com:443',
        tier: 'pqc_ready',
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
      }),
    ).toEqual({
      protocolText: 'TLS 1.3',
      kexText: 'X25519MLKEM768',
    });
  });

  it('distinguishes plaintext HTTP (:80) from missing TLS metadata on HTTPS (:443)', () => {
    expect(
      formatCryptoSummary({
        origin: 'cdn.example.com:80',
        tier: 'insecure',
        protocol: '',
        keyExchangeGroup: '',
      }),
    ).toEqual({
      protocolText: 'Plaintext (HTTP)',
      kexText: '—',
    });

    expect(
      formatCryptoSummary({
        origin: 'cdn.example.com:443',
        tier: 'insecure',
        protocol: '',
        keyExchangeGroup: '',
      }),
    ).toEqual({
      protocolText: 'No TLS metadata',
      kexText: '—',
    });

    expect(
      formatCryptoSummary({
        origin: 'legacy.example.com:443',
        tier: 'legacy',
        protocol: 'TLS 1.2',
        keyExchangeGroup: '',
      }),
    ).toEqual({
      protocolText: 'TLS 1.2',
      kexText: '—',
    });
  });
});

describe('summarizeOrigins', () => {
  it('counts total, pqc_ready, and insecure origins', () => {
    const origins: OriginScore[] = [
      {
        origin: 'a.com:443',
        tier: 'pqc_ready',
        baseScore: 100,
        weight: 3,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519MLKEM768',
        cipher: 'AES_128_GCM',
        requestCount: 1,
      },
      {
        origin: 'b.com:443',
        tier: 'classical_modern',
        baseScore: 65,
        weight: 2,
        protocol: 'TLS 1.3',
        keyExchangeGroup: 'X25519',
        cipher: 'AES_128_GCM',
        requestCount: 1,
      },
      {
        origin: 'c.com:80',
        tier: 'insecure',
        baseScore: 0,
        weight: 1,
        protocol: '',
        keyExchangeGroup: '',
        cipher: '',
        requestCount: 1,
      },
    ];

    expect(summarizeOrigins(origins)).toEqual({
      total: 3,
      pqcReady: 1,
      insecure: 1,
    });
  });
});

describe('formatDisplayHost', () => {
  it('extracts hostname and optional port cleanly', () => {
    expect(formatDisplayHost('https://www.amazon.com/dp/B000')).toBe(
      'www.amazon.com',
    );
    expect(formatDisplayHost('http://localhost:8080/test')).toBe(
      'localhost:8080',
    );
    expect(formatDisplayHost('chrome://extensions')).toBe('extensions');
    expect(formatDisplayHost('')).toBe('Active tab');
  });
});

describe('formatCloudHost', () => {
  it('fails closed to unknown-host for non-http(s) and invalid URLs', () => {
    expect(formatCloudHost('https://WWW.Amazon.com/dp/B000?token=secret')).toBe(
      'www.amazon.com',
    );
    expect(formatCloudHost('http://localhost:8080/test')).toBe('localhost:8080');
    expect(formatCloudHost('chrome://extensions')).toBe('unknown-host');
    expect(formatCloudHost('about:blank')).toBe('unknown-host');
    expect(formatCloudHost('not-a-url/secret-token')).toBe('unknown-host');
    expect(formatCloudHost('')).toBe('unknown-host');
  });
});

describe('isAuditResult', () => {
  it('validates well-formed AuditResult objects and rejects invalid values', () => {
    expect(
      isAuditResult({
        tabId: 1,
        pageUrl: 'https://example.com/',
        auditedAt: 1700000000000,
        status: 'complete',
        overallScore: 100,
        statusColor: 'green',
        origins: [
          {
            origin: 'example.com:443',
            tier: 'pqc_ready',
            baseScore: 100,
            weight: 3,
            protocol: 'TLS 1.3',
            keyExchangeGroup: 'X25519MLKEM768',
            cipher: 'AES_128_GCM',
            requestCount: 1,
          },
        ],
      }),
    ).toBe(true);

    expect(isAuditResult(null)).toBe(false);
    expect(isAuditResult({ status: 'unknown' })).toBe(false);
    expect(
      isAuditResult({
        tabId: 1,
        pageUrl: 'https://example.com/',
        auditedAt: Number.NaN,
        status: 'complete',
        overallScore: 100,
        statusColor: 'green',
        origins: [],
      }),
    ).toBe(false);
    expect(
      isAuditResult({
        tabId: 1,
        pageUrl: 'https://example.com/',
        auditedAt: 1700000000000,
        status: 'complete',
        overallScore: 100,
        statusColor: 'green',
        origins: [{ origin: 'broken' }],
      }),
    ).toBe(false);
    expect(
      isAuditResult({
        tabId: 1,
        pageUrl: 'https://example.com/',
        auditedAt: 1700000000000,
        status: 'complete',
        overallScore: 150,
        statusColor: 'green',
        origins: [],
      }),
    ).toBe(false);
    expect(
      isAuditResult({
        tabId: 1,
        pageUrl: 'https://example.com/',
        auditedAt: 1700000000000,
        status: 'complete',
        overallScore: 80,
        statusColor: 'green',
        scoreMode: 'bogus',
        origins: [],
      }),
    ).toBe(false);
  });
});
