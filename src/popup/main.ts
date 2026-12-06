import { getAuditStorageKey } from '../core/cdp.js';
import {
  buildOriginQuestion,
  clampChatMessage,
  getChatStorageKey,
  isTabChatState,
  trimStoredChatHistory,
} from '../core/chat.js';
import type { ChatMessage } from '../core/chat.js';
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
  AI_CONFIG_STORAGE_KEY,
  OPENROUTER_ORIGIN_PATTERN,
  formatOriginAttributionLabel,
  isOpenRouterConfig,
  lookupOriginAttribution,
} from '../core/risk.js';
import type { OpenRouterConfig } from '../core/risk.js';
import type {
  AuditMessage,
  AuditResult,
  OriginAttribution,
  OriginScore,
} from '../core/types.js';
import {
  hasOpenRouterPermission,
  isOpenRouterActive,
  loadOpenRouterConfig,
  runOpenRouterChatTurn,
} from '../shared/openrouter.js';
import { buildChatPanel, persistTabChat } from './chatView.js';
import { el } from './dom.js';
import { renderRulesPanel } from './rulesView.js';
import { renderSettingsPanel } from './settingsView.js';

type CompleteTab = 'origins' | 'chat';

interface BackgroundAck {
  ok?: boolean;
  error?: string;
}

const contentEl = document.getElementById('content');
const hostLabelEl = document.getElementById('host-label');
const rulesBtnEl = document.getElementById('rules-btn');
const rulesPanelEl = document.getElementById('rules-panel');
const settingsBtnEl = document.getElementById('ai-settings-btn');
const aiStatusDotEl = document.getElementById('ai-status-dot');
const settingsPanelEl = document.getElementById('ai-settings-panel');

let activeTabId: number | null = null;
let activeTabUrl = '';
let openRouterConfig: OpenRouterConfig | null = null;
let openRouterPermitted = false;
let rulesOpen = false;
let settingsOpen = false;
let currentAudit: AuditResult | null = null;
let activeCompleteTab: CompleteTab = 'origins';
let chatMessages: ChatMessage[] = [];
let chatDraft = '';
let focusChatInputOnRender = false;
let chatPending = false;
let chatError = '';
let chatRevision = 0;
let activeChatAbort: AbortController | null = null;

function isAiEffectivelyActive(): boolean {
  return isOpenRouterActive(openRouterConfig) && openRouterPermitted;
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
  aiStatusDotEl.className = isAiEffectivelyActive()
    ? 'ai-dot ai-dot--active'
    : 'ai-dot';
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
    const response: unknown = await chrome.runtime.sendMessage(message);
    if (
      typeof response === 'object' &&
      response !== null &&
      (response as BackgroundAck).ok === false
    ) {
      const ackError = (response as BackgroundAck).error;
      renderError(ackError || 'Background audit command failed.');
    }
  } catch (error) {
    const msg =
      error instanceof Error && error.message
        ? error.message
        : 'Could not communicate with the background service worker.';
    renderError(msg);
  }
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
    renderRulesPanel(rulesPanelEl, () => setRulesOpen(false));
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
    renderSettingsPanel(settingsPanelEl, {
      getConfig: () => openRouterConfig,
      hasPermission: () => openRouterPermitted,
      onConfigChanged: (next, permitted) => {
        openRouterConfig = next;
        openRouterPermitted = permitted;
        updateAiIndicator();
        if (!isAiEffectivelyActive()) {
          cancelPendingChat();
          activeCompleteTab = 'origins';
        }
        if (currentAudit) {
          drawCompleteView(currentAudit);
        }
      },
      onClose: () => setSettingsOpen(false),
    });
  }
}

async function loadChatMessagesForAudit(
  result: AuditResult,
  expectedRevision: number,
): Promise<void> {
  try {
    const key = getChatStorageKey(result.tabId);
    const stored = await chrome.storage.session.get(key);
    const candidate = stored[key];

    if (
      chatRevision !== expectedRevision ||
      !currentAudit ||
      currentAudit.auditedAt !== result.auditedAt
    ) {
      return;
    }

    if (isTabChatState(candidate) && candidate.auditedAt === result.auditedAt) {
      chatMessages = trimStoredChatHistory(candidate.messages);
      if (activeCompleteTab === 'chat') {
        drawCompleteView(currentAudit);
      }
    }
  } catch {
    // Ignore storage read errors when hydrating optional chat history.
  }
}

function prefillChatForOrigin(origin: OriginScore): void {
  if (!currentAudit || !isAiEffectivelyActive()) {
    return;
  }
  chatDraft = buildOriginQuestion(origin);
  activeCompleteTab = 'chat';
  focusChatInputOnRender = true;
  drawCompleteView(currentAudit);
}

async function submitChatQuestion(question: string): Promise<void> {
  const trimmed = clampChatMessage(question);
  if (
    !trimmed ||
    chatPending ||
    !currentAudit ||
    !isOpenRouterActive(openRouterConfig) ||
    !openRouterPermitted
  ) {
    return;
  }

  const auditSnapshot = currentAudit;
  const configSnapshot = openRouterConfig;

  cancelPendingChat();
  chatRevision += 1;
  const turnRevision = chatRevision;

  chatError = '';
  chatDraft = '';
  chatMessages = trimStoredChatHistory([
    ...chatMessages,
    { role: 'user', content: trimmed },
  ]);
  chatPending = true;
  activeCompleteTab = 'chat';
  drawCompleteView(auditSnapshot);

  const controller = new AbortController();
  activeChatAbort = controller;

  try {
    await persistTabChat(
      auditSnapshot.tabId,
      auditSnapshot.auditedAt,
      chatMessages,
    ).catch(() => undefined);

    if (
      controller.signal.aborted ||
      chatRevision !== turnRevision ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }

    const reply = await runOpenRouterChatTurn(
      auditSnapshot,
      chatMessages,
      configSnapshot,
      controller.signal,
    );

    if (
      controller.signal.aborted ||
      chatRevision !== turnRevision ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }

    chatMessages = trimStoredChatHistory([
      ...chatMessages,
      { role: 'assistant', content: reply },
    ]);
    chatPending = false;
    await persistTabChat(
      auditSnapshot.tabId,
      auditSnapshot.auditedAt,
      chatMessages,
    ).catch(() => undefined);

    if (
      chatRevision !== turnRevision ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }
    drawCompleteView(currentAudit);
  } catch (error) {
    if (
      controller.signal.aborted ||
      chatRevision !== turnRevision ||
      !currentAudit ||
      currentAudit.auditedAt !== auditSnapshot.auditedAt
    ) {
      return;
    }
    chatPending = false;
    chatError =
      error instanceof Error && error.message.trim().length > 0
        ? error.message.trim()
        : 'Could not reach OpenRouter.';
    drawCompleteView(currentAudit);
  } finally {
    if (activeChatAbort === controller) {
      activeChatAbort = null;
    }
  }
}

function renderIdle(): void {
  if (!contentEl) {
    return;
  }
  cancelPendingChat();
  currentAudit = null;
  chatMessages = [];
  chatDraft = '';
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
  chatDraft = '';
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
    isAiEffectivelyActive()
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
  chatDraft = '';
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

function drawCompleteView(result: AuditResult): void {
  if (!contentEl) {
    return;
  }
  setHostLabel(result.pageUrl || activeTabUrl);
  contentEl.replaceChildren();

  const isDynamic = result.scoreMode === 'dynamic';
  const aiEnabled = isAiEffectivelyActive();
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
    contentEl.append(
      buildChatPanel(
        result,
        {
          messages: chatMessages,
          draft: chatDraft,
          pending: chatPending,
          error: chatError,
          shouldFocusInput: focusChatInputOnRender,
          config: openRouterConfig,
        },
        {
          onDraftChange: (draft) => {
            chatDraft = draft;
          },
          onFocusedInput: () => {
            focusChatInputOnRender = false;
          },
          onSubmitQuestion: (q) => {
            void submitChatQuestion(q);
          },
          onClearChat: () => {
            chatRevision += 1;
            chatMessages = [];
            chatDraft = '';
            chatError = '';
            void chrome.storage.session
              .remove(getChatStorageKey(result.tabId))
              .catch(() => undefined);
            drawCompleteView(result);
          },
        },
      ),
    );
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
    chatRevision += 1;
    const hydrationRevision = chatRevision;
    currentAudit = result;
    chatMessages = [];
    chatDraft = '';
    chatError = '';
    activeCompleteTab = 'origins';
    drawCompleteView(result);
    void loadChatMessagesForAudit(result, hydrationRevision);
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

function handleExternalConfigOrPermissionChange(): void {
  updateAiIndicator();
  if (!isAiEffectivelyActive()) {
    cancelPendingChat();
    activeCompleteTab = 'origins';
  }
  if (currentAudit) {
    drawCompleteView(currentAudit);
  }
}

async function init(): Promise<void> {
  rulesBtnEl?.addEventListener('click', () => {
    setRulesOpen(!rulesOpen);
  });

  settingsBtnEl?.addEventListener('click', () => {
    setSettingsOpen(!settingsOpen);
  });

  // Subscribe to config, permission, and session updates BEFORE initial reads
  // so no updates are missed during startup hydration.
  let activeStorageKey: string | null = null;
  let receivedLiveAuditEvent = false;

  chrome.storage.onChanged.addListener((changes, areaName) => {
    const configChange = changes[AI_CONFIG_STORAGE_KEY];
    if (areaName === 'local' && configChange) {
      const next = configChange.newValue;
      openRouterConfig = isOpenRouterConfig(next) ? next : null;
      handleExternalConfigOrPermissionChange();
      return;
    }
    const auditChange = activeStorageKey ? changes[activeStorageKey] : undefined;
    if (areaName === 'session' && auditChange) {
      receivedLiveAuditEvent = true;
      const next = auditChange.newValue;
      renderAuditResult(isAuditResult(next) ? next : null);
    }
  });

  chrome.permissions.onAdded.addListener((permissions) => {
    if (permissions.origins?.includes(OPENROUTER_ORIGIN_PATTERN)) {
      openRouterPermitted = true;
      handleExternalConfigOrPermissionChange();
    }
  });

  chrome.permissions.onRemoved.addListener((permissions) => {
    if (permissions.origins?.includes(OPENROUTER_ORIGIN_PATTERN)) {
      openRouterPermitted = false;
      handleExternalConfigOrPermissionChange();
    }
  });

  const [loadedConfig, permitted, tabs] = await Promise.all([
    loadOpenRouterConfig(),
    hasOpenRouterPermission(),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);
  openRouterConfig = loadedConfig;
  openRouterPermitted = permitted;
  updateAiIndicator();

  const tab = tabs[0];
  if (!tab || tab.id === undefined) {
    renderError('No active tab found.');
    return;
  }

  activeTabId = tab.id;
  activeTabUrl = tab.url ?? '';
  activeStorageKey = getAuditStorageKey(activeTabId);

  const stored = await chrome.storage.session.get(activeStorageKey);
  if (!receivedLiveAuditEvent) {
    const initial = stored[activeStorageKey];
    renderAuditResult(isAuditResult(initial) ? initial : null);
  }
}

void init();
