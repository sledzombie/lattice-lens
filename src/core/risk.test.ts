import { describe, expect, it } from 'vitest';
import {
  MAX_PROMPT_ORIGINS,
  applyDynamicScore,
  buildAnthropicPayload,
  buildDynamicScorePrompt,
  buildEndpointUrl,
  buildOpenAiChatPayload,
  extractAnthropicContent,
  extractApiErrorMessage,
  extractOpenAiChatContent,
  formatOriginAttributionLabel,
  formatOriginRoleLabel,
  isCloudAiConfig,
  lookupOriginAttribution,
  normalizeBackendBaseUrl,
  parseDynamicScore,
} from './risk.js';
import type { AuditResult, OriginScore } from './types.js';

function makeOrigin(
  origin: string,
  baseScore = 65,
  weight = 2,
  extra?: Partial<OriginScore>,
): OriginScore {
  return {
    origin,
    tier:
      baseScore === 100
        ? 'pqc_ready'
        : baseScore === 65
          ? 'classical_modern'
          : baseScore === 30
            ? 'legacy'
            : 'insecure',
    baseScore,
    weight,
    protocol: baseScore === 0 ? '' : 'TLS 1.3',
    keyExchangeGroup: baseScore === 100 ? 'X25519MLKEM768' : 'X25519',
    cipher: 'AES_128_GCM',
    requestCount: 1,
    ...extra,
  };
}

describe('origin role and attribution labels', () => {
  it('formats each OriginRole cleanly', () => {
    expect(formatOriginRoleLabel('primary')).toBe('Primary');
    expect(formatOriginRoleLabel('auth_payment')).toBe('Auth / Pay');
    expect(formatOriginRoleLabel('api')).toBe('API');
    expect(formatOriginRoleLabel('telemetry')).toBe('Telemetry');
    expect(formatOriginRoleLabel('tracker_ads')).toBe('Tracker / Ads');
    expect(formatOriginRoleLabel('cdn_static')).toBe('Static CDN');
    expect(formatOriginRoleLabel('other')).toBe('Other');
  });

  it('formats combined owner and purpose labels cleanly', () => {
    expect(
      formatOriginAttributionLabel({ owner: 'Walmart', role: 'telemetry' }),
    ).toBe('Walmart · Telemetry');
    expect(
      formatOriginAttributionLabel({ owner: 'Unknown', role: 'tracker_ads' }),
    ).toBe('Tracker / Ads');
    expect(
      formatOriginAttributionLabel({ owner: 'Cloudflare', role: 'other' }),
    ).toBe('Cloudflare');
    expect(
      formatOriginAttributionLabel({ owner: 'Unknown', role: 'other' }),
    ).toBeNull();
  });
});

describe('normalizeBackendBaseUrl and buildEndpointUrl', () => {
  it('normalizes https URLs and strips trailing /chat/completions or /messages', () => {
    expect(
      normalizeBackendBaseUrl('https://api.openai.com/v1/chat/completions/'),
    ).toEqual({
      baseUrl: 'https://api.openai.com/v1',
      originPattern: 'https://api.openai.com/*',
    });

    expect(
      normalizeBackendBaseUrl('https://api.anthropic.com/v1/messages'),
    ).toEqual({
      baseUrl: 'https://api.anthropic.com/v1',
      originPattern: 'https://api.anthropic.com/*',
    });
  });

  it('allows http:// on localhost/127.0.0.1 and rejects remote plaintext http://', () => {
    expect(normalizeBackendBaseUrl('http://localhost:11434/v1')).toEqual({
      baseUrl: 'http://localhost:11434/v1',
      originPattern: 'http://localhost:11434/*',
    });
    expect('error' in normalizeBackendBaseUrl('http://api.example.com/v1')).toBe(
      true,
    );
    expect('error' in normalizeBackendBaseUrl('not-a-url')).toBe(true);
  });

  it('builds OpenAI and Anthropic endpoint URLs', () => {
    expect(buildEndpointUrl('https://api.openai.com/v1', 'openai')).toBe(
      'https://api.openai.com/v1/chat/completions',
    );
    expect(buildEndpointUrl('https://api.anthropic.com/v1', 'anthropic')).toBe(
      'https://api.anthropic.com/v1/messages',
    );
  });
});

describe('buildDynamicScorePrompt and API payloads', () => {
  it('includes resourceTypes and certDomains while stripping URL paths/queries and capping origins', () => {
    const origins = Array.from({ length: MAX_PROMPT_ORIGINS + 5 }, (_, i) =>
      makeOrigin(
        i === 0 ? 'b.wal.co:443' : `host-${i}.example.com:443`,
        i === 0 ? 30 : 100,
        i === 0 ? 3 : 2,
        i === 0
          ? {
              protocol: 'TLS 1.2',
              keyExchangeGroup: 'P-256',
              resourceTypes: ['Fetch', 'Ping'],
              certDomains: ['wal.co', 'walmart.com'],
            }
          : undefined,
      ),
    );
    const result: AuditResult = {
      tabId: 1,
      pageUrl: 'https://www.walmart.com/cart?token=secret-value',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 79,
      statusColor: 'yellow',
      origins,
    };

    const prompt = buildDynamicScorePrompt(result);
    expect(prompt).toContain('Site host: www.walmart.com');
    expect(prompt).not.toContain('/cart');
    expect(prompt).not.toContain('secret-value');
    expect(prompt).toContain('types:Fetch,Ping');
    expect(prompt).toContain('cert:wal.co,walmart.com');
    expect(prompt).toContain(`Top ${MAX_PROMPT_ORIGINS} origins`);
    const originLines = prompt
      .split('\n')
      .filter((line) => line.startsWith('- '));
    expect(originLines).toHaveLength(MAX_PROMPT_ORIGINS);

    const openAiPayload = buildOpenAiChatPayload(result, 'gemini-flash-latest');
    expect(openAiPayload['model']).toBe('gemini-flash-latest');
    expect(openAiPayload['temperature']).toBeUndefined();
    expect(openAiPayload['response_format']).toEqual({ type: 'json_object' });

    const anthropicPayload = buildAnthropicPayload(result, 'claude-haiku-4-5');
    expect(anthropicPayload['model']).toBe('claude-haiku-4-5');
    expect(anthropicPayload['max_tokens']).toBe(1500);
  });
});

describe('API response extractors', () => {
  it('extracts text from OpenAI-compatible and Anthropic responses', () => {
    expect(
      extractOpenAiChatContent({
        choices: [{ message: { content: '{"dynamicScore":72}' } }],
      }),
    ).toBe('{"dynamicScore":72}');

    expect(
      extractAnthropicContent({
        content: [{ type: 'text', text: '{"dynamicScore":55}' }],
      }),
    ).toBe('{"dynamicScore":55}');

    expect(extractOpenAiChatContent({})).toBeNull();
    expect(extractAnthropicContent({})).toBeNull();
  });

  it('extracts clean API error messages from object and array error payloads', () => {
    expect(
      extractApiErrorMessage({ error: { message: 'Invalid API key' } }, 401),
    ).toBe('API 401: Invalid API key');
    expect(
      extractApiErrorMessage([{ error: { message: 'Model not found' } }], 404),
    ).toBe('API 404: Model not found');
    expect(extractApiErrorMessage(null, 500)).toBe(
      'Model API request failed (HTTP 500).',
    );
  });
});

describe('parseDynamicScore', () => {
  it('parses structured JSON with owner and role attribution', () => {
    const raw = JSON.stringify({
      dynamicScore: 71.4,
      summary:
        'Walmart main store uses MLKEM, while first-party telemetry endpoint b.wal.co still uses TLS 1.2.',
      origins: [
        { origin: 'www.walmart.com:443', owner: 'Walmart', role: 'primary' },
        { origin: 'b.wal.co:443', owner: 'Walmart', role: 'telemetry' },
        { origin: 'bad.example.com:443', owner: 'Bad', role: 'invalid_role' },
      ],
    });

    expect(parseDynamicScore(raw)).toEqual({
      dynamicScore: 71,
      summary:
        'Walmart main store uses MLKEM, while first-party telemetry endpoint b.wal.co still uses TLS 1.2.',
      originMeta: {
        'www.walmart.com:443': { owner: 'Walmart', role: 'primary' },
        'b.wal.co:443': { owner: 'Walmart', role: 'telemetry' },
      },
    });
  });

  it('handles code fences and returns null on malformed output', () => {
    const fenced = [
      '```json',
      '{"dynamicScore":120,"summary":"All primary origins use MLKEM.","originRoles":{"a.com":"primary"}}',
      '```',
    ].join('\n');
    expect(parseDynamicScore(fenced)).toEqual({
      dynamicScore: 100,
      summary: 'All primary origins use MLKEM.',
      originMeta: { 'a.com': { owner: 'Unknown', role: 'primary' } },
    });

    expect(parseDynamicScore('not json')).toBeNull();
    expect(parseDynamicScore('{"dynamicScore":"high","summary":"x"}')).toBeNull();
    expect(parseDynamicScore('{"dynamicScore":50,"summary":""}')).toBeNull();
  });
});

describe('applyDynamicScore guardrails', () => {
  it('applies valid dynamic score adjustment and updates statusColor', () => {
    const staticResult: AuditResult = {
      tabId: 1,
      pageUrl: 'https://bank.example.com/',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 65,
      statusColor: 'yellow',
      origins: [makeOrigin('bank.example.com:443', 65, 3)],
    };

    const dynamic = applyDynamicScore(staticResult, {
      dynamicScore: 45,
      summary: 'High-sensitivity banking portal lacks MLKEM key exchange.',
      originMeta: {
        'bank.example.com:443': { owner: 'Example Bank', role: 'primary' },
      },
    });

    expect(dynamic.overallScore).toBe(45);
    expect(dynamic.statusColor).toBe('red');
    expect(dynamic.scoreMode).toBe('dynamic');
    expect(dynamic.originMeta).toEqual({
      'bank.example.com:443': { owner: 'Example Bank', role: 'primary' },
    });
  });

  it('never allows dynamic score to exceed 79 when main document lacks PQC', () => {
    const staticResult: AuditResult = {
      tabId: 1,
      pageUrl: 'https://temu.com/',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 79,
      statusColor: 'yellow',
      capApplied: 'Main document lacks PQC key exchange',
      origins: [
        makeOrigin('temu.com:443', 65, 3),
        makeOrigin('cdn.temu.com:443', 100, 2),
      ],
    };

    const dynamic = applyDynamicScore(staticResult, {
      dynamicScore: 92,
      summary: 'Most CDN traffic uses MLKEM.',
      originMeta: { 'temu.com:443': { owner: 'Temu', role: 'primary' } },
    });

    expect(dynamic.overallScore).toBe(79);
    expect(dynamic.statusColor).toBe('yellow');
    expect(dynamic.scoreMode).toBe('dynamic');
  });

  it('locks dynamic score to 0 when static audit hit the insecure primary/API cap', () => {
    const staticResult: AuditResult = {
      tabId: 1,
      pageUrl: 'https://shop.example.com/',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 0,
      statusColor: 'red',
      capApplied: 'Plaintext or insecure primary/API origin',
      origins: [
        makeOrigin('api.shop.example.com:80', 0, 3),
        makeOrigin('shop.example.com:443', 100, 3),
      ],
    };

    const dynamic = applyDynamicScore(staticResult, {
      dynamicScore: 60,
      summary: 'Insecure API endpoint detected.',
      originMeta: {
        'api.shop.example.com:80': { owner: 'Shop', role: 'api' },
      },
    });

    expect(dynamic.overallScore).toBe(0);
    expect(dynamic.statusColor).toBe('red');
    expect(dynamic.scoreMode).toBe('dynamic');
  });
});

describe('lookupOriginAttribution and isCloudAiConfig', () => {
  it('matches case-insensitively and handles bare hostnames or https:// prefixes', () => {
    const parsed = parseDynamicScore(
      JSON.stringify({
        dynamicScore: 75,
        summary: 'Test summary.',
        origins: [
          { origin: 'https://B.WAL.CO/', owner: 'Walmart', role: 'telemetry' },
          { origin: 'api.example.com', owner: 'Example', role: 'api' },
        ],
      }),
    );

    expect(parsed).not.toBeNull();
    const meta = parsed?.originMeta ?? {};
    expect(lookupOriginAttribution(meta, 'b.wal.co:443')).toEqual({
      owner: 'Walmart',
      role: 'telemetry',
    });
    expect(lookupOriginAttribution(meta, 'api.example.com:443')).toEqual({
      owner: 'Example',
      role: 'api',
    });
    expect(lookupOriginAttribution(meta, 'other.example.com:443')).toBeUndefined();
  });

  it('validates CloudAiConfig objects', () => {
    expect(
      isCloudAiConfig({
        enabled: true,
        apiFormat: 'openai',
        baseUrl: 'https://api.openai.com/v1',
        model: 'gpt-4o-mini',
        apiKey: 'sk-test',
      }),
    ).toBe(true);
    expect(isCloudAiConfig({ enabled: true, apiFormat: 'invalid' })).toBe(false);
  });
});
