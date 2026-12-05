import { describe, expect, it } from 'vitest';
import {
  CHAT_SYSTEM_PROMPT,
  MAX_CHAT_HISTORY_MESSAGES,
  SCORING_RULES_SECTIONS,
  buildAnthropicChatTurnPayload,
  buildAuditContextMessage,
  buildOpenAiChatTurnPayload,
  buildOpenAiResponsesPayload,
  buildOpenAiResponsesUrl,
  buildOriginQuestion,
  buildStarterQuestions,
  extractOpenAiResponsesContent,
  formatScoringRulesForPrompt,
  getChatStorageKey,
  isTabChatState,
  supportsOpenAiWebSearch,
} from './chat.js';
import type { ChatMessage } from './chat.js';
import type { AuditResult } from './types.js';

const SAMPLE_RESULT: AuditResult = {
  tabId: 5,
  pageUrl: 'https://www.amazon.com/dp/B000?secret=123',
  auditedAt: 1700000000000,
  status: 'complete',
  overallScore: 68,
  statusColor: 'yellow',
  scoreMode: 'dynamic',
  scoreSummary: 'Main Amazon storefront uses MLKEM, while an advertising API subdomain lacks it.',
  originMeta: {
    'api.stores.us-east-1.prod.mt.paets.advertising.amazon.dev:443': {
      owner: 'Amazon',
      role: 'api',
    },
  },
  origins: [
    {
      origin: 'api.stores.us-east-1.prod.mt.paets.advertising.amazon.dev:443',
      tier: 'legacy',
      baseScore: 30,
      weight: 3,
      protocol: 'TLS 1.2',
      keyExchangeGroup: 'P-256',
      cipher: 'AES_128_GCM',
      requestCount: 2,
      resourceTypes: ['Fetch'],
      certDomains: ['amazon.dev'],
    },
    {
      origin: 'www.amazon.com:443',
      tier: 'pqc_ready',
      baseScore: 100,
      weight: 3,
      protocol: 'TLS 1.3',
      keyExchangeGroup: 'X25519MLKEM768',
      cipher: 'AES_128_GCM',
      requestCount: 4,
      resourceTypes: ['Document', 'Fetch'],
      certDomains: ['amazon.com'],
    },
  ],
};

describe('chat helpers', () => {
  it('formats chat storage keys, tier-aware origin questions, and dynamic starter chips', () => {
    expect(getChatStorageKey(9)).toBe('chat_9');
    expect(
      buildOriginQuestion({
        origin: 'api.stores.us-east-1.prod.mt.paets.advertising.amazon.dev:443',
        tier: 'legacy',
        baseScore: 30,
      }),
    ).toBe(
      'Why is api.stores.us-east-1.prod.mt.paets.advertising.amazon.dev red (30 / TLS 1.2), who owns it, and how much did it affect the score?',
    );
    expect(
      buildOriginQuestion({
        origin: 'temu.com:443',
        tier: 'classical_modern',
        baseScore: 65,
      }),
    ).toContain('Why is temu.com yellow (65 / no MLKEM)');
    expect(
      buildOriginQuestion({
        origin: 'plain.example.com:80',
        tier: 'insecure',
        baseScore: 0,
      }),
    ).toContain('Why is plain.example.com:80 red (0 / insecure)');

    const starters = buildStarterQuestions(SAMPLE_RESULT);
    expect(starters).toEqual([
      'Why is the score 68/100?',
      'Which non-PQC origins actually matter most here?',
    ]);
  });

  it('validates TabChatState objects', () => {
    expect(
      isTabChatState({
        auditedAt: 100,
        messages: [{ role: 'user', content: 'Why?' }],
      }),
    ).toBe(true);
    expect(isTabChatState(null)).toBe(false);
    expect(
      isTabChatState({
        auditedAt: 100,
        messages: [{ role: 'system', content: 'invalid' }],
      }),
    ).toBe(false);
  });

  it('builds privacy-preserving audit context with labels, cert domains, and resource types', () => {
    const context = buildAuditContextMessage(SAMPLE_RESULT);
    expect(context).toContain('Site host: www.amazon.com');
    expect(context).not.toContain('/dp/B000');
    expect(context).not.toContain('secret=123');
    expect(context).toContain('types:Fetch');
    expect(context).toContain('cert:amazon.dev');
    expect(context).toContain('label:Amazon · API');
    expect(SCORING_RULES_SECTIONS.length).toBeGreaterThanOrEqual(4);
    expect(CHAT_SYSTEM_PROMPT).toContain(formatScoringRulesForPrompt());
    expect(CHAT_SYSTEM_PROMPT).toContain('Weakest-Link Caps');
    expect(CHAT_SYSTEM_PROMPT).toContain('PQC Ready (100)');
  });

  it('builds OpenAI and Anthropic payloads with full rubric context and capped history', () => {
    const history: ChatMessage[] = Array.from({ length: 14 }, (_, i) => ({
      role: i % 2 === 0 ? 'user' : 'assistant',
      content: `msg-${i}`,
    }));

    const openAi = buildOpenAiChatTurnPayload(
      SAMPLE_RESULT,
      history,
      'gemini-flash-latest',
    );
    expect(openAi['temperature']).toBeUndefined();
    const openAiMessages = openAi['messages'] as Array<{
      role: string;
      content: string;
    }>;
    expect(openAiMessages).toHaveLength(1 + MAX_CHAT_HISTORY_MESSAGES);
    expect(openAiMessages[0]?.role).toBe('system');
    expect(openAiMessages[0]?.content).toContain(
      '=== LATTICE LENS SCORING RULES ===',
    );
    expect(openAiMessages[0]?.content).toContain('=== CURRENT TAB AUDIT SNAPSHOT ===');
    expect(openAiMessages[1]?.content).toBe('msg-4');

    const anthropic = buildAnthropicChatTurnPayload(
      SAMPLE_RESULT,
      history,
      'claude-haiku-4-5',
      true,
    );
    expect(anthropic['system']).toContain('=== LATTICE LENS SCORING RULES ===');
    expect(anthropic['tools']).toBeDefined();
    const anthropicMessages = anthropic['messages'] as Array<{
      role: string;
      content: string;
    }>;
    expect(anthropicMessages).toHaveLength(MAX_CHAT_HISTORY_MESSAGES);
    expect(anthropicMessages[0]?.content).toBe('msg-4');
  });

  it('builds OpenAI Responses API payload with web_search tool and extracts output text', () => {
    expect(supportsOpenAiWebSearch('https://api.openai.com/v1')).toBe(true);
    expect(supportsOpenAiWebSearch('https://openrouter.ai/api/v1')).toBe(false);
    expect(buildOpenAiResponsesUrl('https://api.openai.com/v1/')).toBe(
      'https://api.openai.com/v1/responses',
    );

    const payload = buildOpenAiResponsesPayload(
      SAMPLE_RESULT,
      [{ role: 'user', content: 'What is unagi.amazon.com?' }],
      'gpt-6.2-astra',
    );
    expect(payload['model']).toBe('gpt-6.2-astra');
    expect(payload['tools']).toEqual([{ type: 'web_search' }]);
    expect(payload['instructions']).toContain(
      '=== LATTICE LENS SCORING RULES ===',
    );

    expect(
      extractOpenAiResponsesContent({
        output: [
          { type: 'web_search_call', status: 'completed' },
          {
            type: 'message',
            role: 'assistant',
            content: [
              {
                type: 'output_text',
                text: 'unagi.amazon.com is an Amazon telemetry/metrics endpoint.',
              },
            ],
          },
        ],
      }),
    ).toBe('unagi.amazon.com is an Amazon telemetry/metrics endpoint.');

    expect(extractOpenAiResponsesContent({})).toBeNull();
  });
});
