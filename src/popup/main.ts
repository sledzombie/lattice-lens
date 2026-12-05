import {
  clearCloudAiConfig,
  hasOriginPermission,
  isCloudConfigActive,
  loadCloudAiConfig,
  requestOriginPermission,
  runCloudChatTurn,
  saveCloudAiConfig,
} from '../background/ai.js';
import { getAuditStorageKey } from '../core/cdp.js';
import {
  SCORING_RULES_SECTIONS,
  buildOriginQuestion,
  buildStarterQuestions,
  getChatStorageKey,
  isTabChatState,
} from '../core/chat.js';
import type { ChatMessage, TabChatState } from '../core/chat.js';
import {
  formatCryptoSummary,
  formatDisplayHost,
  formatDisplayOrigin,
  formatStatusPill,
  formatTierLabel,
  isAuditResult,
  sortOriginsForDisplay,
  summarizeOrigins,
} from '../core/format.js';
import {
  CLOUD_PRESETS,
  formatOriginAttributionLabel,
  lookupOriginAttribution,
  normalizeBackendBaseUrl,
} from '../core/risk.js';
import type { AiApiFormat, CloudAiConfig } from '../core/risk.js';
import type {
  AuditMessage,
  AuditResult,
  OriginAttribution,
  OriginScore,
} from '../core/types.js';

type CompleteTab = 'origins' | 'chat';

const contentEl = document.getElementById('content');
const hostLabelEl = document.getElementById('host-label');
const rulesBtnEl = document.getElementById('rules-btn');
const rulesPanelEl = document.getElementById('rules-panel');
const settingsBtnEl = document.getElementById('ai-settings-btn');
const aiStatusDotEl = document.getElementById('ai-status-dot');
const settingsPanelEl = document.getElementById('ai-settings-panel');

let activeTabId: number | null = null;
let activeTabUrl = '';
let cloudConfig: CloudAiConfig | null = null;
let rulesOpen = false;
let settingsOpen = false;
let currentAudit: AuditResult | null = null;
let activeCompleteTab: CompleteTab = 'origins';
let chatMessages: ChatMessage[] = [];
let chatDraft = '';
let focusChatInputOnRender = false;
let chatPending = false;
let chatError = '';
let activeChatAbort: AbortController | null = null;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function cancelPendingChat(): void {
  if (activeChatAbort !== null) {
    activeChatAbort.abort();
    activeChatAbort = null;
  }
  chatPending = false;
}

function updateAiIndicator(): void {
  if (!aiStatusDotEl) {
    return;
  }
  const active = isCloudConfigActive(cloudConfig);
  aiStatusDotEl.className = active ? 'ai-dot ai-dot--active' : 'ai-dot';
}

function setHostLabel(pageUrl: string): void {
  if (!hostLabelEl) {
    return;
  }
  const label = formatDisplayHost(pageUrl);
  hostLabelEl.textContent = label;
  hostLabelEl.title = pageUrl || label;
}

async function sendAuditMessage(
  message: AuditMessage,
  triggerBtn?: HTMLButtonElement,
): Promise<void> {
  if (triggerBtn) {
    triggerBtn.disabled = true;
  }
  try {
    await chrome.runtime.sendMessage(message);
  } catch (error) {
    const msg =
      error instanceof Error && error.message
        ? error.message
        : 'Could not communicate with the background service worker.';
    renderError(msg);
  }
}

async function persistChatMessages(
  tabId: number,
  auditedAt: number,
  messages: ChatMessage[],
): Promise<void> {
  const key = getChatStorageKey(tabId);
  const state: TabChatState = { auditedAt, messages };
  await chrome.storage.session.set({ [key]: state });
}

async function loadChatMessagesForAudit(result: AuditResult): Promise<void> {
  const key = getChatStorageKey(result.tabId);
  const stored = await chrome.storage.session.get(key);
  const candidate = stored[key];

  if (!currentAudit || currentAudit.auditedAt !== result.auditedAt) {
    return;
  }

  if (isTabChatState(candidate) && candidate.auditedAt === result.auditedAt) {
    chatMessages = [...candidate.messages];
    if (activeCompleteTab === 'chat') {
      drawCompleteView(currentAudit);
    }
  }
}

function prefillChatForOrigin(origin: OriginScore): void {
  if (!currentAudit || !isCloudConfigActive(cloudConfig)) {
    return;
  }
  chatDraft = buildOriginQuestion(origin);
  activeCompleteTab = 'chat';
  focusChatInputOnRender = true;
  drawCompleteView(currentAudit);
}

async function submitChatQuestion(question: string): Promise<void> {
  const trimmed = question.trim();
  if (
    !trimmed ||
    chatPending ||
    !currentAudit ||
    !isCloudConfigActive(cloudConfig)
  ) {
    return;
  }

  const auditSnapshot = currentAudit;
  const configSnapshot = cloudConfig;

  cancelPendingChat();
  chatError = '';
  chatDraft = '';
  chatMessages = [...chatMessages, { role: 'user', content: trimmed }];
  chatPending = true;
  activeCompleteTab = 'chat';
  drawCompleteView(auditSnapshot);

  await persistChatMessages(
    auditSnapshot.tabId,
    auditSnapshot.auditedAt,
    chatMessages,
  );

  const controller = new AbortController();
  activeChatAbort = controller;

  try {
    const reply = await runCloudChatTurn(
      auditSnapshot,
      chatMessages,
      configSnapshot,
      controller.signal,
    );

    if (
      controller.signal.aborted ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }

    chatMessages = [...chatMessages, { role: 'assistant', content: reply }];
    chatPending = false;
    await persistChatMessages(
      auditSnapshot.tabId,
      auditSnapshot.auditedAt,
      chatMessages,
    );
    drawCompleteView(auditSnapshot);
  } catch (error) {
    if (
      controller.signal.aborted ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }
    chatPending = false;
    chatError =
      error instanceof Error && error.message.trim().length > 0
        ? error.message.trim()
        : 'Could not reach the configured model.';
    drawCompleteView(auditSnapshot);
  } finally {
    if (activeChatAbort === controller) {
      activeChatAbort = null;
    }
  }
}

function renderRulesPanel(): void {
  if (!rulesPanelEl) {
    return;
  }
  rulesPanelEl.replaceChildren();

  const header = el('div', 'rules-header');
  header.append(el('h2', 'rules-title', 'How Scoring Works'));
  const closeBtn = el('button', 'btn btn-secondary btn-compact', 'Close');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => {
    setRulesOpen(false);
  });
  header.append(closeBtn);

  const body = el('div', 'rules-body');
  for (const section of SCORING_RULES_SECTIONS) {
    const block = el('div');
    block.append(el('h3', 'rules-section-title', section.title));
    const list = el('ul', 'rules-list');
    for (const item of section.items) {
      list.append(el('li', undefined, item));
    }
    block.append(list);
    body.append(block);
  }

  const footnote = el(
    'p',
    'rules-footnote',
    'These exact rules are also sent as system context to the AI backend.',
  );

  rulesPanelEl.append(header, body, footnote);
}

function setRulesOpen(open: boolean): void {
  rulesOpen = open;
  if (open && settingsOpen) {
    setSettingsOpen(false);
  }
  if (rulesBtnEl) {
    rulesBtnEl.setAttribute('aria-expanded', String(open));
  }
  if (!rulesPanelEl) {
    return;
  }
  rulesPanelEl.hidden = !open;
  if (open) {
    renderRulesPanel();
  }
}

function setSettingsOpen(open: boolean): void {
  settingsOpen = open;
  if (open && rulesOpen) {
    setRulesOpen(false);
  }
  if (settingsBtnEl) {
    settingsBtnEl.setAttribute('aria-expanded', String(open));
  }
  if (!settingsPanelEl) {
    return;
  }
  settingsPanelEl.hidden = !open;
  if (open) {
    renderSettingsPanel();
  }
}

function renderSettingsPanel(errorText?: string): void {
  if (!settingsPanelEl) {
    return;
  }
  settingsPanelEl.replaceChildren();

  const defaultPreset = CLOUD_PRESETS[0];
  const initial: CloudAiConfig = cloudConfig ?? {
    enabled: true,
    apiFormat: defaultPreset?.apiFormat ?? 'openai',
    baseUrl: defaultPreset?.baseUrl ?? 'https://api.openai.com/v1',
    model: defaultPreset?.defaultModel ?? 'gemini-flash-latest',
    apiKey: '',
  };

  const form = el('form', 'settings-form');

  const header = el('div', 'settings-header');
  header.append(el('h2', 'settings-title', 'Dynamic Scoring (Cloud AI)'));

  const toggleLabel = el('label', 'toggle-label');
  const enabledInput = el('input');
  enabledInput.type = 'checkbox';
  enabledInput.checked = initial.enabled;
  toggleLabel.append(enabledInput, document.createTextNode('Enabled'));
  header.append(toggleLabel);

  const presetRow = el('div', 'preset-row');

  const formatGroup = el('div', 'field-group');
  formatGroup.append(el('label', 'field-label', 'API Format'));
  const formatSelect = el('select', 'field-input');
  const openAiOpt = el(
    'option',
    undefined,
    'OpenAI-compatible (/chat/completions)',
  );
  openAiOpt.value = 'openai';
  const anthropicOpt = el('option', undefined, 'Anthropic (/messages)');
  anthropicOpt.value = 'anthropic';
  formatSelect.append(openAiOpt, anthropicOpt);
  formatSelect.value = initial.apiFormat;
  formatGroup.append(formatSelect);

  const urlGroup = el('div', 'field-group');
  urlGroup.append(el('label', 'field-label', 'Base URL'));
  const urlInput = el('input', 'field-input');
  urlInput.type = 'url';
  urlInput.placeholder = 'https://api.openai.com/v1';
  urlInput.value = initial.baseUrl;
  urlGroup.append(urlInput);

  const modelGroup = el('div', 'field-group');
  modelGroup.append(el('label', 'field-label', 'Model'));
  const modelInput = el('input', 'field-input');
  modelInput.type = 'text';
  modelInput.placeholder = 'gemini-flash-latest';
  modelInput.value = initial.model;
  modelGroup.append(modelInput);

  const keyGroup = el('div', 'field-group');
  keyGroup.append(el('label', 'field-label', 'API Key'));
  const keyInput = el('input', 'field-input');
  keyInput.type = 'password';
  keyInput.placeholder = defaultPreset?.keyPlaceholder ?? 'API key';
  keyInput.autocomplete = 'off';
  keyInput.value = initial.apiKey;
  keyGroup.append(keyInput);

  for (const preset of CLOUD_PRESETS) {
    const presetBtn = el('button', 'preset-btn', preset.label);
    presetBtn.type = 'button';
    presetBtn.addEventListener('click', () => {
      formatSelect.value = preset.apiFormat;
      urlInput.value = preset.baseUrl;
      modelInput.value = preset.defaultModel;
      keyInput.placeholder = preset.keyPlaceholder;
      enabledInput.checked = true;
    });
    presetRow.append(presetBtn);
  }

  const errorEl = el('p', 'settings-error', errorText ?? '');
  errorEl.hidden = !errorText;

  const privacyNote = el(
    'p',
    'settings-note',
    'Off = Static score. On = Dynamic score + Ask AI tab (sends hostnames & TLS metadata only).',
  );

  const actions = el('div', 'settings-actions');
  const clearBtn = el('button', 'btn btn-secondary btn-compact', 'Clear');
  clearBtn.type = 'button';
  clearBtn.addEventListener('click', () => {
    void (async () => {
      await clearCloudAiConfig();
      cloudConfig = null;
      activeCompleteTab = 'origins';
      updateAiIndicator();
      setSettingsOpen(false);
      if (currentAudit) {
        drawCompleteView(currentAudit);
      }
    })();
  });

  const closeBtn = el('button', 'btn btn-secondary btn-compact', 'Cancel');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => {
    setSettingsOpen(false);
  });

  const saveBtn = el('button', 'btn btn-primary btn-compact', 'Save');
  saveBtn.type = 'submit';

  actions.append(clearBtn, closeBtn, saveBtn);

  form.append(
    header,
    presetRow,
    formatGroup,
    urlGroup,
    modelGroup,
    keyGroup,
    errorEl,
    privacyNote,
    actions,
  );

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    void (async () => {
      const enabled = enabledInput.checked;
      const apiFormat: AiApiFormat =
        formatSelect.value === 'anthropic' ? 'anthropic' : 'openai';
      const model = modelInput.value.trim();
      const apiKey = keyInput.value.trim();

      if (!enabled) {
        const disabledConfig: CloudAiConfig = {
          enabled: false,
          apiFormat,
          baseUrl: urlInput.value.trim(),
          model,
          apiKey,
        };
        await saveCloudAiConfig(disabledConfig);
        cloudConfig = disabledConfig;
        activeCompleteTab = 'origins';
        updateAiIndicator();
        setSettingsOpen(false);
        if (currentAudit) {
          drawCompleteView(currentAudit);
        }
        return;
      }

      const normalized = normalizeBackendBaseUrl(urlInput.value);
      if ('error' in normalized) {
        errorEl.textContent = normalized.error;
        errorEl.hidden = false;
        return;
      }

      if (!model) {
        errorEl.textContent = 'Enter a model name (e.g., gemini-flash-latest).';
        errorEl.hidden = false;
        return;
      }

      const nextConfig: CloudAiConfig = {
        enabled: true,
        apiFormat,
        baseUrl: normalized.baseUrl,
        model,
        apiKey,
      };

      // Persist before requesting permission because Chrome may close the popup
      // when displaying the native host-permission dialog on macOS.
      await saveCloudAiConfig(nextConfig);
      cloudConfig = nextConfig;
      updateAiIndicator();

      const alreadyGranted = await hasOriginPermission(normalized.originPattern);
      if (!alreadyGranted) {
        const granted = await requestOriginPermission(normalized.originPattern);
        if (!granted) {
          errorEl.textContent = `Host permission was denied for ${normalized.originPattern}.`;
          errorEl.hidden = false;
          return;
        }
      }

      setSettingsOpen(false);
      if (currentAudit) {
        drawCompleteView(currentAudit);
      }
    })();
  });

  settingsPanelEl.append(form);
}

function renderIdle(): void {
  if (!contentEl) {
    return;
  }
  cancelPendingChat();
  currentAudit = null;
  chatMessages = [];
  chatError = '';
  activeCompleteTab = 'origins';
  setHostLabel(activeTabUrl);
  contentEl.replaceChildren();

  const card = el('div', 'state-card');
  const btn = el('button', 'btn btn-primary', 'Audit Tab');
  btn.type = 'button';
  btn.addEventListener('click', () => {
    if (activeTabId !== null) {
      void sendAuditMessage({ type: 'START_AUDIT', tabId: activeTabId }, btn);
    }
  });

  const note = el(
    'p',
    'state-note',
    'This tab will reload with cache bypassed to inspect TLS/QUIC key exchange across the page and its iframes.',
  );

  card.append(btn, note);
  contentEl.append(card);
}

function renderAuditing(pageUrl: string): void {
  if (!contentEl) {
    return;
  }
  cancelPendingChat();
  currentAudit = null;
  chatMessages = [];
  chatError = '';
  activeCompleteTab = 'origins';
  setHostLabel(pageUrl || activeTabUrl);
  contentEl.replaceChildren();

  const card = el('div', 'state-card');
  const spinner = el('div', 'spinner');
  spinner.setAttribute('role', 'status');
  spinner.setAttribute('aria-label', 'Auditing connections');

  const title = el('p', 'state-title', 'Auditing connections…');
  const note = el(
    'p',
    'state-note',
    isCloudConfigActive(cloudConfig)
      ? 'Capturing TLS/QUIC connections and computing dynamic score…'
      : 'Finishes automatically after 3 seconds of network quiet (15s max).',
  );

  const stopBtn = el('button', 'btn btn-secondary', 'Stop');
  stopBtn.type = 'button';
  stopBtn.addEventListener('click', () => {
    if (activeTabId !== null) {
      void sendAuditMessage(
        { type: 'STOP_AUDIT', tabId: activeTabId },
        stopBtn,
      );
    }
  });

  card.append(spinner, title, note, stopBtn);
  contentEl.append(card);
}

function renderError(errorMessage: string, pageUrl?: string): void {
  if (!contentEl) {
    return;
  }
  cancelPendingChat();
  currentAudit = null;
  chatMessages = [];
  chatError = '';
  activeCompleteTab = 'origins';
  setHostLabel(pageUrl || activeTabUrl);
  contentEl.replaceChildren();

  const card = el('div', 'state-card');
  const banner = el(
    'div',
    'error-banner',
    errorMessage || 'An unexpected error occurred while auditing this tab.',
  );

  const retryBtn = el('button', 'btn btn-primary', 'Retry');
  retryBtn.type = 'button';
  retryBtn.addEventListener('click', () => {
    if (activeTabId !== null) {
      void sendAuditMessage(
        { type: 'START_AUDIT', tabId: activeTabId },
        retryBtn,
      );
    }
  });

  card.append(banner);
  if (activeTabId !== null) {
    card.append(retryBtn);
  }
  contentEl.append(card);
}

function buildOriginRow(
  origin: OriginScore,
  attribution: OriginAttribution | undefined,
  aiEnabled: boolean,
): HTMLLIElement {
  const li = el(
    'li',
    aiEnabled ? 'origin-row origin-row--interactive' : 'origin-row',
  );
  const tierLabel = formatTierLabel(origin.tier);
  const crypto = formatCryptoSummary(origin);
  const displayOrigin = formatDisplayOrigin(origin.origin);

  if (aiEnabled) {
    li.tabIndex = 0;
    li.title = `Click to ask AI about ${displayOrigin}`;
    li.addEventListener('click', () => {
      prefillChatForOrigin(origin);
    });
    li.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        prefillChatForOrigin(origin);
      }
    });
  }

  const topRow = el('div', 'origin-top');
  const hostWrap = el('div', 'origin-host-wrap');

  const dot = el('span', `tier-dot tier-dot--${origin.tier}`);
  dot.title = tierLabel;
  dot.setAttribute('aria-label', tierLabel);

  const nameSpan = el('span', 'origin-name', displayOrigin);
  nameSpan.title = origin.cipher
    ? `${origin.origin} (${tierLabel} · ${origin.cipher})`
    : `${origin.origin} (${tierLabel})`;

  hostWrap.append(dot, nameSpan);

  const rightWrap = el('div', 'origin-right');
  if (aiEnabled) {
    rightWrap.append(el('span', 'origin-ask-cue', 'Ask ›'));
  }

  const scoreBadge = el(
    'span',
    `origin-score origin-score--${origin.tier}`,
    String(origin.baseScore),
  );
  scoreBadge.title = `${tierLabel}: ${origin.baseScore} / 100`;
  rightWrap.append(scoreBadge);

  topRow.append(hostWrap, rightWrap);

  const metaRow = el('div', 'origin-meta');
  const cryptoWrap = el('div', 'origin-crypto');
  if (attribution !== undefined) {
    const label = formatOriginAttributionLabel(attribution);
    if (label !== null) {
      cryptoWrap.append(
        el('span', `role-tag role-tag--${attribution.role}`, label),
      );
    }
  }
  cryptoWrap.append(el('span', 'crypto-proto', crypto.protocolText));
  if (crypto.kexText !== '—') {
    cryptoWrap.append(
      el('span', 'crypto-sep', '·'),
      el('span', 'crypto-kex', crypto.kexText),
    );
  }

  const reqLabel =
    origin.requestCount === 1 ? '1 req' : `${origin.requestCount} reqs`;
  const statsSpan = el(
    'span',
    'origin-stats',
    `${origin.weight}x · ${reqLabel}`,
  );

  metaRow.append(cryptoWrap, statsSpan);

  li.append(topRow, metaRow);
  return li;
}

function buildChatPanel(result: AuditResult): HTMLElement {
  const panel = el('div', 'chat-panel');
  const messagesBox = el('div', 'chat-messages');

  if (chatMessages.length === 0 && !chatPending) {
    const empty = el('div', 'chat-empty');
    if (chatDraft.trim().length > 0) {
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
          void submitChatQuestion(q);
        });
        starters.append(btn);
      }
      empty.append(starters);
    }
    messagesBox.append(empty);
  } else {
    for (const msg of chatMessages) {
      messagesBox.append(
        el('div', `chat-bubble chat-bubble--${msg.role}`, msg.content),
      );
    }
    if (chatPending) {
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
  input.value = chatDraft;
  input.disabled = chatPending;

  const autoResize = (): void => {
    input.style.height = 'auto';
    input.style.height = `${Math.min(110, Math.max(44, input.scrollHeight))}px`;
  };

  input.addEventListener('input', () => {
    chatDraft = input.value;
    autoResize();
  });

  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  if (chatError) {
    panel.append(el('p', 'chat-error', chatError));
  }

  const sendBtn = el('button', 'btn btn-primary btn-compact', 'Ask');
  sendBtn.type = 'submit';
  sendBtn.disabled = chatPending;

  form.append(input, sendBtn);
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const q = input.value.trim();
    if (q) {
      input.value = '';
      chatDraft = '';
      void submitChatQuestion(q);
    }
  });

  panel.append(form);

  const footer = el('div', 'chat-footer');
  const modelName = isCloudConfigActive(cloudConfig)
    ? cloudConfig.model
    : 'Cloud AI';
  footer.append(el('span', undefined, `Grounded in audit data · ${modelName}`));

  if (chatMessages.length > 0 && !chatPending) {
    const clearBtn = el('button', 'chat-clear-btn', 'Clear chat');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', () => {
      chatMessages = [];
      chatDraft = '';
      chatError = '';
      void chrome.storage.session.remove(getChatStorageKey(result.tabId));
      drawCompleteView(result);
    });
    footer.append(clearBtn);
  }

  panel.append(footer);

  requestAnimationFrame(() => {
    messagesBox.scrollTop = messagesBox.scrollHeight;
    autoResize();
    if (focusChatInputOnRender && !input.disabled) {
      focusChatInputOnRender = false;
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
  });

  return panel;
}

function drawCompleteView(result: AuditResult): void {
  if (!contentEl) {
    return;
  }
  setHostLabel(result.pageUrl || activeTabUrl);
  contentEl.replaceChildren();

  const isDynamic = result.scoreMode === 'dynamic';
  const aiEnabled = isCloudConfigActive(cloudConfig);
  if (!aiEnabled) {
    activeCompleteTab = 'origins';
  }

  const resultBar = el('div', 'result-bar');
  const scoreGroup = el('div', 'result-score-group');

  const pill = el('div', `status-pill status-pill--${result.statusColor}`);
  const pillDot = el('span', 'status-pill-dot');
  const pillText = el(
    'span',
    undefined,
    formatStatusPill(result.statusColor, result.overallScore),
  );
  pill.append(pillDot, pillText);

  const modeTag = el(
    'span',
    isDynamic ? 'mode-tag mode-tag--dynamic' : 'mode-tag',
    isDynamic ? 'Dynamic' : 'Static',
  );
  modeTag.title = isDynamic
    ? 'Dynamic score adjusted for site sensitivity, owner, and origin purpose'
    : 'Deterministic cryptographic readiness score';

  scoreGroup.append(pill, modeTag);

  const reAuditBtn = el(
    'button',
    'btn btn-secondary btn-compact',
    'Re-Audit',
  );
  reAuditBtn.type = 'button';
  reAuditBtn.addEventListener('click', () => {
    if (activeTabId !== null) {
      void sendAuditMessage(
        { type: 'START_AUDIT', tabId: activeTabId },
        reAuditBtn,
      );
    }
  });

  resultBar.append(scoreGroup, reAuditBtn);
  contentEl.append(resultBar);

  if (result.scoreSummary) {
    contentEl.append(
      el(
        'p',
        isDynamic ? 'score-summary' : 'score-summary score-summary--fallback',
        result.scoreSummary,
      ),
    );
  }

  if (result.capApplied) {
    const capClass =
      result.statusColor === 'red'
        ? 'cap-warning cap-warning--red'
        : 'cap-warning';
    const warning = el('div', capClass, `Score capped: ${result.capApplied}`);
    contentEl.append(warning);
  }

  const sortedOrigins = sortOriginsForDisplay(result.origins);
  const summary = summarizeOrigins(sortedOrigins);

  if (aiEnabled && sortedOrigins.length > 0) {
    const tabBar = el('div', 'tab-bar');
    tabBar.setAttribute('role', 'tablist');

    const originsTabBtn = el(
      'button',
      activeCompleteTab === 'origins' ? 'tab-btn tab-btn--active' : 'tab-btn',
      `Origins (${summary.total})`,
    );
    originsTabBtn.type = 'button';
    originsTabBtn.setAttribute('role', 'tab');
    originsTabBtn.setAttribute(
      'aria-selected',
      String(activeCompleteTab === 'origins'),
    );
    originsTabBtn.addEventListener('click', () => {
      if (activeCompleteTab !== 'origins') {
        activeCompleteTab = 'origins';
        drawCompleteView(result);
      }
    });

    const chatTabBtn = el(
      'button',
      activeCompleteTab === 'chat' ? 'tab-btn tab-btn--active' : 'tab-btn',
      'Ask AI',
    );
    chatTabBtn.type = 'button';
    chatTabBtn.setAttribute('role', 'tab');
    chatTabBtn.setAttribute(
      'aria-selected',
      String(activeCompleteTab === 'chat'),
    );
    chatTabBtn.addEventListener('click', () => {
      if (activeCompleteTab !== 'chat') {
        activeCompleteTab = 'chat';
        drawCompleteView(result);
      }
    });

    tabBar.append(originsTabBtn, chatTabBtn);
    contentEl.append(tabBar);
  }

  if (aiEnabled && activeCompleteTab === 'chat' && sortedOrigins.length > 0) {
    contentEl.append(buildChatPanel(result));
    return;
  }

  const summaryText =
    summary.total === 0
      ? 'No network origins captured.'
      : `${summary.pqcReady} of ${summary.total} ${summary.total === 1 ? 'origin' : 'origins'} PQC-ready`;
  contentEl.append(el('p', 'summary-line', summaryText));

  const scrollBox = el('div', 'list-scroll');
  if (sortedOrigins.length === 0) {
    scrollBox.append(
      el(
        'div',
        'empty-origins',
        'No network connections were observed during the audit.',
      ),
    );
  } else {
    const list = el('ul', 'origins-list');
    for (const origin of sortedOrigins) {
      const attribution = result.originMeta
        ? lookupOriginAttribution(result.originMeta, origin.origin)
        : undefined;
      list.append(buildOriginRow(origin, attribution, aiEnabled));
    }
    scrollBox.append(list);
  }

  contentEl.append(scrollBox);
}

function renderComplete(result: AuditResult): void {
  const isNewAudit =
    currentAudit === null || currentAudit.auditedAt !== result.auditedAt;

  if (isNewAudit) {
    cancelPendingChat();
    currentAudit = result;
    chatMessages = [];
    chatDraft = '';
    chatError = '';
    activeCompleteTab = 'origins';
    drawCompleteView(result);
    void loadChatMessagesForAudit(result);
  } else {
    currentAudit = result;
    drawCompleteView(result);
  }
}

function renderAuditResult(result: AuditResult | null): void {
  if (!result || result.status === 'idle') {
    renderIdle();
    return;
  }

  switch (result.status) {
    case 'auditing':
      renderAuditing(result.pageUrl);
      break;
    case 'complete':
      renderComplete(result);
      break;
    case 'error':
      renderError(
        result.errorMessage ?? 'Unable to audit this tab.',
        result.pageUrl,
      );
      break;
  }
}

async function init(): Promise<void> {
  rulesBtnEl?.addEventListener('click', () => {
    setRulesOpen(!rulesOpen);
  });

  settingsBtnEl?.addEventListener('click', () => {
    setSettingsOpen(!settingsOpen);
  });

  cloudConfig = await loadCloudAiConfig();
  updateAiIndicator();

  const [tab] = await chrome.tabs.query({
    active: true,
    currentWindow: true,
  });

  if (!tab || tab.id === undefined) {
    renderError('No active tab found.');
    return;
  }

  activeTabId = tab.id;
  activeTabUrl = tab.url ?? '';
  const storageKey = getAuditStorageKey(activeTabId);

  const stored = await chrome.storage.session.get(storageKey);
  const initial = stored[storageKey];
  renderAuditResult(isAuditResult(initial) ? initial : null);

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'session') {
      return;
    }
    const change = changes[storageKey];
    if (!change) {
      return;
    }
    const next = change.newValue;
    renderAuditResult(isAuditResult(next) ? next : null);
  });
}

void init();
