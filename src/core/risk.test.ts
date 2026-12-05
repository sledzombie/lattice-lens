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
  formatOriginRoleLabel,
  isCloudAiConfig,
  lookupOriginRole,
  normalizeBackendBaseUrl,
  parseDynamicScore,
} from './risk.js';
import type { AuditResult, OriginScore } from './types.js';

function makeOrigin(
  origin: string,
  baseScore = 65,
  weight = 2,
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
  };
}

describe('origin role labels', () => {
  it('formats each OriginRole cleanly', () => {
    expect(formatOriginRoleLabel('primary')).toBe('Primary');
    expect(formatOriginRoleLabel('auth_payment')).toBe('Auth / Pay');
    expect(formatOriginRoleLabel('api')).toBe('API');
    expect(formatOriginRoleLabel('tracker_ads')).toBe('Tracker / Ads');
    expect(formatOriginRoleLabel('cdn_static')).toBe('Static CDN');
    expect(formatOriginRoleLabel('other')).toBe('Other');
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

    expect(
      normalizeBackendBaseUrl(
        'https://generativelanguage.googleapis.com/v1beta/openai/',
      ),
    ).toEqual({
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
      originPattern: 'https://generativelanguage.googleapis.com/*',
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
  it('strips URL paths and query strings for privacy and caps listed origins', () => {
    const origins = Array.from({ length: 20 }, (_, i) =>
      makeOrigin(`host-${i}.example.com:443`, i === 0 ? 30 : 100),
    );
    const result: AuditResult = {
      tabId: 1,
      pageUrl: 'https://bank.example.com/account/12345?token=secret-value',
      auditedAt: 1700000000000,
      status: 'complete',
      overallScore: 79,
      statusColor: 'yellow',
      capApplied: 'Main document lacks PQC key exchange',
      origins,
    };

    const prompt = buildDynamicScorePrompt(result);
    expect(prompt).toContain('Site host: bank.example.com');
    expect(prompt).not.toContain('account/12345');
    expect(prompt).not.toContain('secret-value');
    expect(prompt).toContain(`Top ${MAX_PROMPT_ORIGINS} origins`);
    const originLines = prompt
      .split('\n')
      .filter((line) => line.startsWith('- '));
    expect(originLines).toHaveLength(MAX_PROMPT_ORIGINS);

    const openAiPayload = buildOpenAiChatPayload(result, 'gemini-flash-latest');
    expect(openAiPayload['model']).toBe('gemini-flash-latest');
    expect(openAiPayload['response_format']).toEqual({ type: 'json_object' });

    const anthropicPayload = buildAnthropicPayload(result, 'claude-haiku-4-5');
    expect(anthropicPayload['model']).toBe('claude-haiku-4-5');
    expect(anthropicPayload['max_tokens']).toBe(512);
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
  it('parses structured JSON and clamps score to 0-100', () => {
    const raw = JSON.stringify({
      dynamicScore: 54.6,
      summary:
        'Banking portal lacks MLKEM on its primary login origin, increasing HNDL exposure.',
      originRoles: [
        { origin: 'bank.example.com:443', role: 'primary' },
        { origin: 'cdn.example.com:443', role: 'cdn_static' },
        { origin: 'bad.example.com:443', role: 'invalid_role' },
      ],
    });

    expect(parseDynamicScore(raw)).toEqual({
      dynamicScore: 55,
      summary:
        'Banking portal lacks MLKEM on its primary login origin, increasing HNDL exposure.',
      originRoles: {
        'bank.example.com:443': 'primary',
        'cdn.example.com:443': 'cdn_static',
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
      originRoles: { 'a.com': 'primary' },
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
      originRoles: { 'bank.example.com:443': 'primary' },
    });

    expect(dynamic.overallScore).toBe(45);
    expect(dynamic.statusColor).toBe('red');
    expect(dynamic.scoreMode).toBe('dynamic');
    expect(dynamic.scoreSummary).toContain('banking');
    expect(dynamic.originRoles).toEqual({ 'bank.example.com:443': 'primary' });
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
      originRoles: { 'temu.com:443': 'primary' },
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
      originRoles: { 'api.shop.example.com:80': 'api' },
    });

    expect(dynamic.overallScore).toBe(0);
    expect(dynamic.statusColor).toBe('red');
    expect(dynamic.scoreMode).toBe('dynamic');
  });
});

describe('lookupOriginRole and isCloudAiConfig', () => {
  it('matches both exact host:port and bare hostname for :443', () => {
    const roles = {
      'shop.example.com': 'primary' as const,
      'api.example.com:443': 'api' as const,
    };

    expect(lookupOriginRole(roles, 'shop.example.com:443')).toBe('primary');
    expect(lookupOriginRole(roles, 'api.example.com:443')).toBe('api');
    expect(lookupOriginRole(roles, 'other.example.com:443')).toBeUndefined();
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
