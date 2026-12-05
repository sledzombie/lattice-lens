import {
  HARD_TIMEOUT_MS,
  QUIET_TIMEOUT_MS,
  formatDetachReason,
  getBadgeColor,
  isAuditMessage,
  isNetworkActivityMethod,
  parseNetworkResponseEvent,
  parseTargetAttachedEvent,
  validateAuditableUrl,
} from '../core/cdp.js';
import type { TargetAttachedInfo } from '../core/cdp.js';
import { scoreConnections } from '../core/scoring.js';
import type { AuditResult, RawConnectionEvent } from '../core/types.js';
import {
  appendAuditEvent,
  clearTabAuditData,
  consumeAuditSession,
  initAuditSession,
  isAuditPageLoaded,
  markAuditPageLoaded,
  saveAuditResult,
} from './storage.js';

interface TabTimers {
  quiet?: ReturnType<typeof setTimeout>;
  hard?: ReturnType<typeof setTimeout>;
}

const CDP_PROTOCOL_VERSION = '1.3';

const AUTO_ATTACH_PARAMS = {
  autoAttach: true,
  waitForDebuggerOnStart: true,
  flatten: true,
  filter: [
    { type: 'iframe', exclude: false },
    { type: 'worker', exclude: false },
    { exclude: true },
  ],
};

// Ephemeral timer handles for currently active (<= 15s) audits; all audit data
// is persisted in chrome.storage.session.
const tabTimers = new Map<number, TabTimers>();

function clearTabTimers(tabId: number): void {
  const timers = tabTimers.get(tabId);
  if (!timers) {
    return;
  }
  if (timers.quiet !== undefined) {
    clearTimeout(timers.quiet);
  }
  if (timers.hard !== undefined) {
    clearTimeout(timers.hard);
  }
  tabTimers.delete(tabId);
}

function resetQuietTimer(tabId: number): void {
  const existing = tabTimers.get(tabId) ?? {};
  if (existing.quiet !== undefined) {
    clearTimeout(existing.quiet);
  }
  existing.quiet = setTimeout(() => {
    void finishAudit(tabId);
  }, QUIET_TIMEOUT_MS);
  tabTimers.set(tabId, existing);
}

function startHardTimer(tabId: number): void {
  clearTabTimers(tabId);
  const timers: TabTimers = {
    hard: setTimeout(() => {
      void finishAudit(tabId);
    }, HARD_TIMEOUT_MS),
  };
  tabTimers.set(tabId, timers);
}

async function safeDetach(tabId: number): Promise<void> {
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Ignore when already detached or tab closed.
  }
}

async function clearBadge(tabId: number): Promise<void> {
  try {
    await chrome.action.setBadgeText({ tabId, text: '' });
  } catch {
    // Tab may have closed.
  }
}

async function updateBadge(result: AuditResult): Promise<void> {
  try {
    await chrome.action.setBadgeText({
      tabId: result.tabId,
      text: String(result.overallScore),
    });
    await chrome.action.setBadgeBackgroundColor({
      tabId: result.tabId,
      color: getBadgeColor(result.statusColor),
    });
    await chrome.action.setBadgeTextColor({
      tabId: result.tabId,
      color: '#ffffff',
    });
  } catch {
    // Tab may have closed before badge update.
  }
}

async function persistError(
  tabId: number,
  pageUrl: string,
  errorMessage: string,
): Promise<void> {
  const errorResult: AuditResult = {
    tabId,
    pageUrl,
    auditedAt: Date.now(),
    status: 'error',
    errorMessage,
    overallScore: 0,
    statusColor: 'red',
    origins: [],
  };
  await saveAuditResult(errorResult);
  await clearBadge(tabId);
}

function extractErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message.trim();
  }
  return 'Failed to audit this tab.';
}

async function startAudit(tabId: number): Promise<void> {
  clearTabTimers(tabId);
  await consumeAuditSession(tabId);
  await safeDetach(tabId);

  let pageUrl = '';
  try {
    const tab = await chrome.tabs.get(tabId);
    pageUrl = tab.url ?? '';
  } catch {
    await persistError(tabId, '', 'Could not find the active tab.');
    return;
  }

  const validationError = validateAuditableUrl(pageUrl);
  if (validationError !== null) {
    await persistError(tabId, pageUrl, validationError);
    return;
  }

  const startedAt = Date.now();
  const auditingState: AuditResult = {
    tabId,
    pageUrl,
    auditedAt: startedAt,
    status: 'auditing',
    overallScore: 0,
    statusColor: 'red',
    origins: [],
  };

  await saveAuditResult(auditingState);
  await initAuditSession(tabId, pageUrl, startedAt);
  await clearBadge(tabId);

  try {
    await chrome.debugger.attach({ tabId }, CDP_PROTOCOL_VERSION);
    await chrome.debugger.sendCommand({ tabId }, 'Page.enable');
    await chrome.debugger.sendCommand({ tabId }, 'Network.enable');
    await chrome.debugger.sendCommand({ tabId }, 'Network.setCacheDisabled', {
      cacheDisabled: true,
    });
    try {
      await chrome.debugger.sendCommand(
        { tabId },
        'Network.setBypassServiceWorker',
        { bypass: true },
      );
    } catch {
      // Optional on targets without Service Worker support.
    }
    await chrome.debugger.sendCommand(
      { tabId },
      'Target.setAutoAttach',
      AUTO_ATTACH_PARAMS,
    );
    startHardTimer(tabId);
    await chrome.debugger.sendCommand({ tabId }, 'Page.reload', {
      ignoreCache: true,
    });
  } catch (error) {
    clearTabTimers(tabId);
    await consumeAuditSession(tabId);
    await safeDetach(tabId);
    await persistError(tabId, pageUrl, extractErrorMessage(error));
  }
}

async function finishAudit(tabId: number): Promise<void> {
  clearTabTimers(tabId);
  const session = await consumeAuditSession(tabId);
  if (session === null) {
    return;
  }

  await safeDetach(tabId);

  let pageUrl = session.pageUrl;
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.url) {
      pageUrl = tab.url;
    }
  } catch {
    // Tab may have closed right as audit finished; fall back to session.pageUrl.
  }

  const result = scoreConnections(session.events, {
    tabId,
    pageUrl,
    auditedAt: Date.now(),
  });

  await saveAuditResult(result);
  await updateBadge(result);
}

async function handleChildTargetAttached(
  tabId: number,
  target: TargetAttachedInfo,
): Promise<void> {
  const childSession: chrome.debugger.DebuggerSession = {
    tabId,
    sessionId: target.sessionId,
  };

  try {
    if (target.targetType === 'iframe' || target.targetType === 'worker') {
      await chrome.debugger.sendCommand(childSession, 'Network.enable');
      await chrome.debugger.sendCommand(
        childSession,
        'Network.setCacheDisabled',
        { cacheDisabled: true },
      );
    }
    if (target.targetType === 'iframe') {
      try {
        await chrome.debugger.sendCommand(
          childSession,
          'Network.setBypassServiceWorker',
          { bypass: true },
        );
      } catch {
        // Not all iframe targets support setBypassServiceWorker.
      }
      await chrome.debugger.sendCommand(
        childSession,
        'Target.setAutoAttach',
        AUTO_ATTACH_PARAMS,
      );
    }
  } catch {
    // Child target may have navigated or closed before commands completed.
  } finally {
    if (target.waitingForDebugger) {
      try {
        await chrome.debugger.sendCommand(
          childSession,
          'Runtime.runIfWaitingForDebugger',
        );
      } catch {
        // Target already closed or detached.
      }
    }
  }
}

async function handleNetworkResponse(
  tabId: number,
  event: RawConnectionEvent,
): Promise<void> {
  const { appended, pageLoaded } = await appendAuditEvent(tabId, event);
  if (appended && pageLoaded) {
    resetQuietTimer(tabId);
  }
}

async function handlePageLoaded(tabId: number): Promise<void> {
  const active = await markAuditPageLoaded(tabId);
  if (active) {
    resetQuietTimer(tabId);
  }
}

async function handleNetworkActivity(tabId: number): Promise<void> {
  const pageLoaded = await isAuditPageLoaded(tabId);
  if (pageLoaded) {
    resetQuietTimer(tabId);
  }
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId;
  if (tabId === undefined) {
    return;
  }

  if (method === 'Target.attachedToTarget') {
    const target = parseTargetAttachedEvent(params);
    if (target !== null) {
      void handleChildTargetAttached(tabId, target);
    }
    return;
  }

  if (method === 'Page.loadEventFired' && source.sessionId === undefined) {
    void handlePageLoaded(tabId);
    return;
  }

  if (method === 'Network.responseReceived') {
    const event = parseNetworkResponseEvent(params, {
      isChildSession: source.sessionId !== undefined,
    });
    if (event !== null) {
      void handleNetworkResponse(tabId, event);
      return;
    }
  }

  if (isNetworkActivityMethod(method)) {
    void handleNetworkActivity(tabId);
  }
});

chrome.debugger.onDetach.addListener((source, reason) => {
  const tabId = source.tabId;
  if (tabId === undefined) {
    return;
  }

  clearTabTimers(tabId);
  void (async () => {
    const session = await consumeAuditSession(tabId);
    if (session === null) {
      // Expected detach initiated by finishAudit or error cleanup.
      return;
    }

    if (reason === 'target_closed') {
      await clearTabAuditData(tabId);
      return;
    }

    await persistError(tabId, session.pageUrl, formatDetachReason(reason));
  })();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTabTimers(tabId);
  void (async () => {
    await safeDetach(tabId);
    await clearTabAuditData(tabId);
  })();
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!isAuditMessage(message)) {
    return false;
  }

  const task =
    message.type === 'START_AUDIT'
      ? startAudit(message.tabId)
      : finishAudit(message.tabId);

  void task
    .then(() => {
      sendResponse({ ok: true });
    })
    .catch((error: unknown) => {
      sendResponse({ ok: false, error: extractErrorMessage(error) });
    });

  return true;
});
