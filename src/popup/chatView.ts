import {
  buildStarterQuestions,
  clampChatMessage,
  getChatStorageKey,
  parseChatTextSegments,
  trimStoredChatHistory,
} from '../core/chat.js';
import type { ChatMessage, TabChatState } from '../core/chat.js';
import type { OpenRouterConfig } from '../core/risk.js';
import type { AuditResult } from '../core/types.js';
import { el } from './dom.js';

export interface ChatViewState {
  messages: readonly ChatMessage[];
  draft: string;
  pending: boolean;
  error: string;
  shouldFocusInput: boolean;
  config: OpenRouterConfig | null;
}

export interface ChatViewCallbacks {
  onDraftChange: (draft: string) => void;
  onFocusedInput: () => void;
  onSubmitQuestion: (question: string) => void;
  onClearChat: () => void;
}

export async function persistTabChat(
  tabId: number,
  auditedAt: number,
  messages: readonly ChatMessage[],
): Promise<void> {
  const key = getChatStorageKey(tabId);
  const state: TabChatState = {
    auditedAt,
    messages: trimStoredChatHistory(messages),
  };
  await chrome.storage.session.set({ [key]: state });
}

export function buildChatPanel(
  result: AuditResult,
  state: ChatViewState,
  callbacks: ChatViewCallbacks,
): HTMLElement {
  const panel = el('div', 'chat-panel');
  const messagesBox = el('div', 'chat-messages');

  if (state.messages.length === 0 && !state.pending) {
    const empty = el('div', 'chat-empty');
    if (state.draft.trim().length > 0) {
      empty.append(
        el(
          'p',
          'chat-empty-note',
          'Review or edit your question below and press Enter (or click Ask) to send.',
        ),
      );
    } else {
      empty.append(
        el(
          'p',
          'chat-empty-note',
          'Ask a question below, or click any row in Origins to ask about that host:',
        ),
      );
      const starters = el('div', 'chat-starters');
      for (const q of buildStarterQuestions(result)) {
        const btn = el('button', 'chat-starter-btn', q);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          callbacks.onSubmitQuestion(q);
        });
        starters.append(btn);
      }
      empty.append(starters);
    }
    messagesBox.append(empty);
  } else {
    for (const msg of state.messages) {
      if (msg.role === 'assistant') {
        const bubble = el('div', 'chat-bubble chat-bubble--assistant');
        for (const seg of parseChatTextSegments(msg.content)) {
          if (seg.kind === 'bold') {
            bubble.append(el('strong', 'chat-strong', seg.text));
          } else if (seg.kind === 'code') {
            bubble.append(el('code', 'chat-code', seg.text));
          } else {
            bubble.append(document.createTextNode(seg.text));
          }
        }
        messagesBox.append(bubble);
      } else {
        messagesBox.append(
          el('div', 'chat-bubble chat-bubble--user', msg.content),
        );
      }
    }
    if (state.pending) {
      messagesBox.append(
        el(
          'div',
          'chat-bubble chat-bubble--assistant chat-bubble--thinking',
          'Thinking…',
        ),
      );
    }
  }

  panel.append(messagesBox);

  const form = el('form', 'chat-form');
  const input = el('textarea', 'chat-input');
  input.rows = 2;
  input.placeholder = 'Ask why an origin affected the score…';
  input.value = state.draft;
  input.disabled = state.pending;

  const autoResize = (): void => {
    input.style.height = 'auto';
    input.style.height = `${Math.min(110, Math.max(44, input.scrollHeight))}px`;
  };

  input.addEventListener('input', () => {
    callbacks.onDraftChange(input.value);
    autoResize();
  });

  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  if (state.error) {
    panel.append(el('p', 'chat-error', state.error));
  }

  const sendBtn = el('button', 'btn btn-primary btn-compact', 'Ask');
  sendBtn.type = 'submit';
  sendBtn.disabled = state.pending;

  form.append(input, sendBtn);
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const q = clampChatMessage(input.value);
    if (q) {
      input.value = '';
      callbacks.onDraftChange('');
      callbacks.onSubmitQuestion(q);
    }
  });

  panel.append(form);

  const footer = el('div', 'chat-footer');
  const modelName = state.config?.model ?? 'OpenRouter';
  const webNote = state.config?.webSearch ? ' · Web Search' : '';
  footer.append(el('span', undefined, `${modelName}${webNote}`));

  if (state.messages.length > 0 && !state.pending) {
    const clearBtn = el('button', 'chat-clear-btn', 'Clear chat');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', callbacks.onClearChat);
    footer.append(clearBtn);
  }

  panel.append(footer);

  requestAnimationFrame(() => {
    messagesBox.scrollTop = messagesBox.scrollHeight;
    autoResize();
    if (state.shouldFocusInput && !input.disabled) {
      callbacks.onFocusedInput();
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
  });

  return panel;
}
