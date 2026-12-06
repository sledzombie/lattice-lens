import { describe, expect, it } from 'vitest';
import {
  CHAT_SYSTEM_PROMPT,
  MAX_CHAT_HISTORY_MESSAGES,
  MAX_CHAT_MESSAGE_LEN,
  MAX_CHAT_STORED_MESSAGES,
  SCORING_RULES_SECTIONS,
  buildAuditContextMessage,
  buildOpenRouterChatTurnPayload,
  buildOriginQuestion,
  buildStarterQuestions,
  clampChatMessage,
  formatScoringRulesForPrompt,
  getChatStorageKey,
  isTabChatState,
  parseChatTextSegments,
  trimStoredChatHistory,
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
  scoreSummary:
    'Main Amazon storefront uses MLKEM, while an advertising API subdomain lacks it.',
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

  it('validates TabChatState objects and clamps/trims stored messages', () => {
    expect(
      isTabChatState({
        auditedAt: 100,
        messages: [{ role: 'user', content: 'Why?' }],
      }),
    ).toBe(true);
    expect(isTabChatState(null)).toBe(false);
    expect(
      isTabChatState({
        auditedAt: Number.NaN,
        messages: [],
      }),
    ).toBe(false);
    expect(
      isTabChatState({
        auditedAt: 100,
        messages: [{ role: 'system', content: 'invalid' }],
      }),
    ).toBe(false);

    const longText = 'x'.repeat(MAX_CHAT_MESSAGE_LEN + 50);
    expect(clampChatMessage(longText).length).toBe(MAX_CHAT_MESSAGE_LEN);

    const many: ChatMessage[] = Array.from(
      { length: MAX_CHAT_STORED_MESSAGES + 5 },
      (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant', content: `m-${i}` }),
    );
    const trimmed = trimStoredChatHistory(many);
    expect(trimmed).toHaveLength(MAX_CHAT_STORED_MESSAGES);
    expect(trimmed[0]?.content).toBe('m-5');
  });

  it('builds privacy-preserving <audit_data> context separate from the static system prompt', () => {
    const context = buildAuditContextMessage(SAMPLE_RESULT);
    expect(context).toContain('<audit_data>');
    expect(context).toContain('</audit_data>');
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
    expect(CHAT_SYSTEM_PROMPT).toContain(
      "Do NOT assume the user knows Lattice Lens's internal scoring formula",
    );
    expect(CHAT_SYSTEM_PROMPT).not.toContain('www.amazon.com');
  });

  it('builds OpenRouter chat payload with static system message, isolated audit context, capped history, and optional web plugin', () => {
    const history: ChatMessage[] = Array.from({ length: 14 }, (_, i) => ({
      role: i % 2 === 0 ? 'user' : 'assistant',
      content: `msg-${i}`,
    }));

    const withoutWeb = buildOpenRouterChatTurnPayload(
      SAMPLE_RESULT,
      history,
      'google/gemini-2.5-flash',
      false,
    );
    expect(withoutWeb['model']).toBe('google/gemini-2.5-flash');
    expect(withoutWeb['temperature']).toBeUndefined();
    expect(withoutWeb['max_tokens']).toBe(2048);
    expect(withoutWeb['reasoning']).toEqual({ effort: 'low', exclude: true });
    expect(withoutWeb['plugins']).toBeUndefined();

    const messages = withoutWeb['messages'] as Array<{
      role: string;
      content: string;
    }>;
    // system + user(audit_data) + assistant(ack) + MAX_CHAT_HISTORY_MESSAGES
    expect(messages).toHaveLength(3 + MAX_CHAT_HISTORY_MESSAGES);
    expect(messages[0]?.role).toBe('system');
    expect(messages[0]?.content).toBe(CHAT_SYSTEM_PROMPT);
    expect(messages[0]?.content).not.toContain('www.amazon.com');
    expect(messages[1]?.role).toBe('user');
    expect(messages[1]?.content).toContain('<audit_data>');
    expect(messages[1]?.content).toContain('Site host: www.amazon.com');
    expect(messages[2]?.role).toBe('assistant');
    expect(messages[3]?.content).toBe('msg-4');

    const withWeb = buildOpenRouterChatTurnPayload(
      SAMPLE_RESULT,
      history.slice(0, 1),
      'openai/gpt-4o-mini',
      true,
    );
    expect(withWeb['plugins']).toEqual([{ id: 'web', max_results: 3 }]);
  });

  it('parses inline **bold** and `code` segments safely while preserving wildcards and raw HTML text', () => {
    expect(
      parseChatTextSegments(
        '### Summary\n- Score is **78** because `b.wal.co` (*.wal.co) uses TLS 1.2 <tag>.',
      ),
    ).toEqual([
      { kind: 'text', text: 'Summary\n• Score is ' },
      { kind: 'bold', text: '78' },
      { kind: 'text', text: ' because ' },
      { kind: 'code', text: 'b.wal.co' },
      { kind: 'text', text: ' (*.wal.co) uses TLS 1.2 <tag>.' },
    ]);
  });
});
