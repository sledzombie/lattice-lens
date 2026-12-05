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
import type { AuditMessage, AuditResult, OriginScore } from '../core/types.js';

const contentEl = document.getElementById('content');
const hostLabelEl = document.getElementById('host-label');

let activeTabId: number | null = null;
let activeTabUrl = '';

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
    'Finishes automatically after 3 seconds of network quiet (15s max).',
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

function buildOriginRow(origin: OriginScore): HTMLLIElement {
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

  const resultBar = el('div', 'result-bar');

  const pill = el('div', `status-pill status-pill--${result.statusColor}`);
  const pillDot = el('span', 'status-pill-dot');
  const pillText = el(
    'span',
    undefined,
    formatStatusPill(result.statusColor, result.overallScore),
  );
  pill.append(pillDot, pillText);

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

  resultBar.append(pill, reAuditBtn);
  contentEl.append(resultBar);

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
      list.append(buildOriginRow(origin));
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
