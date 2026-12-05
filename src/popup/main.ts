import {
  clearCloudAiConfig,
  hasOriginPermission,
  isCloudConfigActive,
  loadCloudAiConfig,
  requestOriginPermission,
  saveCloudAiConfig,
} from '../background/ai.js';
import { getAuditStorageKey } from '../core/cdp.js';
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
  formatOriginRoleLabel,
  lookupOriginRole,
  normalizeBackendBaseUrl,
} from '../core/risk.js';
import type { AiApiFormat, CloudAiConfig } from '../core/risk.js';
import type {
  AuditMessage,
  AuditResult,
  OriginRole,
  OriginScore,
} from '../core/types.js';

const contentEl = document.getElementById('content');
const hostLabelEl = document.getElementById('host-label');
const settingsBtnEl = document.getElementById('ai-settings-btn');
const aiStatusDotEl = document.getElementById('ai-status-dot');
const settingsPanelEl = document.getElementById('ai-settings-panel');

let activeTabId: number | null = null;
let activeTabUrl = '';
let cloudConfig: CloudAiConfig | null = null;
let settingsOpen = false;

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

function setSettingsOpen(open: boolean): void {
  settingsOpen = open;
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
  const openAiOpt = el('option', undefined, 'OpenAI-compatible (/chat/completions)');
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
    'Off = Static score. On = Dynamic score during audits (sends hostnames & TLS metadata only).',
  );

  const actions = el('div', 'settings-actions');
  const clearBtn = el('button', 'btn btn-secondary btn-compact', 'Clear');
  clearBtn.type = 'button';
  clearBtn.addEventListener('click', () => {
    void (async () => {
      await clearCloudAiConfig();
      cloudConfig = null;
      updateAiIndicator();
      setSettingsOpen(false);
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
        updateAiIndicator();
        setSettingsOpen(false);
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
    })();
  });

  settingsPanelEl.append(form);
}

function renderIdle(): void {
  if (!contentEl) {
    return;
  }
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
  role?: OriginRole,
): HTMLLIElement {
  const li = el('li', 'origin-row');
  const tierLabel = formatTierLabel(origin.tier);
  const crypto = formatCryptoSummary(origin);
  const displayOrigin = formatDisplayOrigin(origin.origin);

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

  const scoreBadge = el(
    'span',
    `origin-score origin-score--${origin.tier}`,
    String(origin.baseScore),
  );
  scoreBadge.title = `${tierLabel}: ${origin.baseScore} / 100`;

  topRow.append(hostWrap, scoreBadge);

  const metaRow = el('div', 'origin-meta');
  const cryptoWrap = el('div', 'origin-crypto');
  if (role !== undefined && role !== 'other') {
    cryptoWrap.append(
      el('span', `role-tag role-tag--${role}`, formatOriginRoleLabel(role)),
    );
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

function renderComplete(result: AuditResult): void {
  if (!contentEl) {
    return;
  }
  setHostLabel(result.pageUrl || activeTabUrl);
  contentEl.replaceChildren();

  const isDynamic = result.scoreMode === 'dynamic';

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
    ? 'Dynamic score adjusted for site sensitivity and origin roles'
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
      const role = result.originRoles
        ? lookupOriginRole(result.originRoles, origin.origin)
        : undefined;
      list.append(buildOriginRow(origin, role));
    }
    scrollBox.append(list);
  }

  contentEl.append(scrollBox);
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
