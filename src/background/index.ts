import {
  HARD_TIMEOUT_MS,
  QUIET_TIMEOUT_MS,
  WS_PROBE_TIMEOUT_MS,
  formatDetachReason,
  getBadgeColor,
  isAuditMessage,
  isNetworkActivityMethod,
  parseNetworkResponseEvent,
  parseRedirectResponseEvent,
  parseTargetAttachedEvent,
  parseWebSocketCreatedEvent,
  sanitizeNetworkUrl,
  validateAuditableUrl,
} from '../core/cdp.js';
import type { TargetAttachedInfo } from '../core/cdp.js';
import {
  AI_CONFIG_STORAGE_KEY,
  OPENROUTER_ORIGIN_PATTERN,
  isOpenRouterConfig,
} from '../core/risk.js';
import {
  applyWebSocketWeightToAggregates,
  getFullUrlOrigin,
  scoreAggregateState,
} from '../core/scoring.js';
import type { AuditResult, RawConnectionEvent } from '../core/types.js';
import {
  isOpenRouterActive,
  maybeApplyDynamicScore,
} from '../shared/openrouter.js';
import {
  appendAuditEvent,
  beginAuditFinalization,
  clearOrphanedAudits,
  clearTabAuditData,
  clearTabChatData,
  consumeAuditSession,
  getStoredAuditResult,
  hasActiveAuditSession,
  initAuditSession,
  isAuditPageLoaded,
  markAuditPageLoaded,
  recordWebSocketProbe,
  saveAuditResult,
} from './storage.js';

interface TabTimers {
  generation: string;
  quiet?: ReturnType<typeof setTimeout>;
  hard?: ReturnType<typeof setTimeout>;
}

interface ActiveProbeContext {
  urls: Set<string>;
  requestIds: Set<string>;
}

interface PendingStaticAudit {
  generation: string;
  result: AuditResult;
  truncated: boolean;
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

// Ephemeral handles for active audits (<= 15s + AI scoring); captured state is
// persisted in chrome.storage.session and isolated by generation ID.
const tabTimers = new Map<number, TabTimers>();
const activeGenerations = new Map<number, string>();
const activeAiAborts = new Map<number, AbortController>();
const pendingStaticAudits = new Map<number, PendingStaticAudit>();
const rootFrameIds = new Map<number, string>();
const activeProbeContexts = new Map<number, ActiveProbeContext>();
const stopRequestedGenerations = new Set<string>();

async function reconcileStartup(): Promise<void> {
  const attachedTabIds = new Set<number>();
  try {
    const targets = await chrome.debugger.getTargets();
    for (const target of targets) {
      if (target.attached && typeof target.tabId === 'number') {
        attachedTabIds.add(target.tabId);
      }
    }
  } catch {
    // Ignore if debugger target enumeration fails.
  }
  await clearOrphanedAudits(attachedTabIds);
}

const startupReady: Promise<void> = reconcileStartup().catch(() => undefined);

function makeGenerationId(): string {
  return `${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

function clearTabTimers(tabId: number, expectedGeneration?: string): void {
  const timers = tabTimers.get(tabId);
  if (!timers) {
    return;
  }
  if (
    expectedGeneration !== undefined &&
    timers.generation !== expectedGeneration
  ) {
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

function cancelActiveAi(tabId: number): void {
  const controller = activeAiAborts.get(tabId);
  if (controller) {
    controller.abort();
    activeAiAborts.delete(tabId);
  }
  pendingStaticAudits.delete(tabId);
}

function resetQuietTimer(tabId: number): void {
  const generation = activeGenerations.get(tabId);
  if (!generation) {
    return;
  }
  const existing = tabTimers.get(tabId) ?? { generation };
  if (existing.quiet !== undefined) {
    clearTimeout(existing.quiet);
  }
  existing.generation = generation;
  existing.quiet = setTimeout(() => {
    void finishAudit(tabId, generation).catch(() => undefined);
  }, QUIET_TIMEOUT_MS);
  tabTimers.set(tabId, existing);
}

function startHardTimer(tabId: number, generation: string): void {
  clearTabTimers(tabId);
  const timers: TabTimers = {
    generation,
    hard: setTimeout(() => {
      void finishAudit(tabId, generation).catch(() => undefined);
    }, HARD_TIMEOUT_MS),
  };
  tabTimers.set(tabId, timers);
}

async function safeDetach(tabId: number): Promise<void> {
  try {
    await chrome.debugger.sendCommand({ tabId }, 'Network.setCacheDisabled', {
      cacheDisabled: false,
    });
  } catch {
    // Best-effort restore before detaching.
  }
  try {
    await chrome.debugger.sendCommand(
      { tabId },
      'Network.setBypassServiceWorker',
      { bypass: false },
    );
  } catch {
    // Best-effort restore before detaching.
  }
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
  expectedGeneration?: string,
): Promise<void> {
  const safeUrl = sanitizeNetworkUrl(pageUrl) ?? '';
  const errorResult: AuditResult = {
    tabId,
    pageUrl: safeUrl,
    auditedAt: Date.now(),
    status: 'error',
    errorMessage,
    overallScore: 0,
    statusColor: 'red',
    origins: [],
  };
  const saved = await saveAuditResult(
    errorResult,
    expectedGeneration !== undefined
      ? () => activeGenerations.get(tabId) === expectedGeneration
      : undefined,
  );
  if (saved) {
    await clearBadge(tabId);
  }
}

function extractErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message.trim();
  }
  return 'Failed to audit this tab.';
}

function appendTruncationNote(
  result: AuditResult,
  truncated: boolean,
): AuditResult {
  if (!truncated) {
    return result;
  }
  const note = 'Capture limit reached; some additional origins were omitted.';
  const existing = result.scoreSummary?.trim();
  return {
    ...result,
    scoreSummary: existing ? `${existing} (${note})` : note,
  };
}

async function publishCompletedResult(
  tabId: number,
  generation: string,
  result: AuditResult,
  truncated: boolean,
): Promise<void> {
  if (activeGenerations.get(tabId) !== generation) {
    return;
  }

  try {
    const liveTab = await chrome.tabs.get(tabId);
    const liveFullOrigin = liveTab.url ? getFullUrlOrigin(liveTab.url) : null;
    const auditedFullOrigin = getFullUrlOrigin(result.pageUrl);
    if (
      liveFullOrigin === null ||
      auditedFullOrigin === null ||
      liveFullOrigin !== auditedFullOrigin
    ) {
      return;
    }
  } catch {
    return;
  }

  const annotated = appendTruncationNote(result, truncated);
  const saved = await saveAuditResult(
    annotated,
    () => activeGenerations.get(tabId) === generation,
  );
  if (saved && activeGenerations.get(tabId) === generation) {
    await updateBadge(annotated);
  }
}

async function getRootFrameId(tabId: number): Promise<string | null> {
  try {
    const tree = (await chrome.debugger.sendCommand(
      { tabId },
      'Page.getFrameTree',
    )) as { frameTree?: { frame?: { id?: string } } } | undefined;
    const frameId = tree?.frameTree?.frame?.id;
    return typeof frameId === 'string' && frameId.length > 0 ? frameId : null;
  } catch {
    return null;
  }
}

async function startAudit(tabId: number): Promise<void> {
  await startupReady;

  const generation = makeGenerationId();
  activeGenerations.set(tabId, generation);
  clearTabTimers(tabId);
  cancelActiveAi(tabId);
  activeProbeContexts.delete(tabId);
  rootFrameIds.delete(tabId);
  await consumeAuditSession(tabId).catch(() => null);
  await safeDetach(tabId);

  if (activeGenerations.get(tabId) !== generation) {
    return;
  }

  let rawUrl = '';
  try {
    const tab = await chrome.tabs.get(tabId);
    rawUrl = tab.url ?? '';
  } catch {
    await persistError(
      tabId,
      '',
      'Could not find the active tab.',
      generation,
    );
    return;
  }

  if (activeGenerations.get(tabId) !== generation) {
    return;
  }

  const validationError = validateAuditableUrl(rawUrl);
  if (validationError !== null) {
    await persistError(tabId, rawUrl, validationError, generation);
    return;
  }

  const safePageUrl = sanitizeNetworkUrl(rawUrl) ?? '';
  const startedAt = Date.now();
  const auditingState: AuditResult = {
    tabId,
    pageUrl: safePageUrl,
    auditedAt: startedAt,
    status: 'auditing',
    overallScore: 0,
    statusColor: 'red',
    origins: [],
  };

  const savedAuditing = await saveAuditResult(
    auditingState,
    () => activeGenerations.get(tabId) === generation,
  );
  if (!savedAuditing) {
    return;
  }
  await clearTabChatData(tabId);
  await initAuditSession(tabId, generation, safePageUrl, startedAt);
  await clearBadge(tabId);

  if (activeGenerations.get(tabId) !== generation) {
    await consumeAuditSession(tabId, generation).catch(() => null);
    return;
  }

  try {
    startHardTimer(tabId, generation);
    await chrome.debugger.attach({ tabId }, CDP_PROTOCOL_VERSION);
    if (activeGenerations.get(tabId) !== generation) {
      await safeDetach(tabId);
      return;
    }

    await chrome.debugger.sendCommand({ tabId }, 'Page.enable');
    const rootFrameId = await getRootFrameId(tabId);
    if (rootFrameId !== null && activeGenerations.get(tabId) === generation) {
      rootFrameIds.set(tabId, rootFrameId);
    }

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

    if (activeGenerations.get(tabId) !== generation) {
      await safeDetach(tabId);
      return;
    }

    await chrome.debugger.sendCommand({ tabId }, 'Page.reload', {
      ignoreCache: true,
    });
  } catch (error) {
    clearTabTimers(tabId, generation);
    rootFrameIds.delete(tabId);
    await consumeAuditSession(tabId, generation).catch(() => null);
    await safeDetach(tabId);
    await persistError(
      tabId,
      safePageUrl,
      extractErrorMessage(error),
      generation,
    );
  }
}

async function getIsolatedContextId(tabId: number): Promise<number | null> {
  try {
    const frameId = rootFrameIds.get(tabId) ?? (await getRootFrameId(tabId));
    if (!frameId) {
      return null;
    }
    const world = (await chrome.debugger.sendCommand(
      { tabId },
      'Page.createIsolatedWorld',
      { frameId, worldName: 'lattice_lens_probe', grantUniveralAccess: false },
    )) as { executionContextId?: number } | undefined;
    return typeof world?.executionContextId === 'number'
      ? world.executionContextId
      : null;
  } catch {
    return null;
  }
}

async function probeWebSocketOrigins(
  tabId: number,
  probeUrls: readonly string[],
): Promise<void> {
  if (probeUrls.length === 0) {
    return;
  }

  // Run inside an isolated world so untrusted page scripts cannot tamper with
  // Promise, fetch, AbortController, or timers.
  const contextId = await getIsolatedContextId(tabId);
  if (contextId === null) {
    return;
  }

  activeProbeContexts.set(tabId, {
    urls: new Set(probeUrls),
    requestIds: new Set(),
  });

  // Cancel response bodies immediately after headers arrive so slow bodies
  // never outlive the probe timeout.
  const expression = `Promise.allSettled(${JSON.stringify(probeUrls)}.map((u) => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), ${WS_PROBE_TIMEOUT_MS});
    return fetch(u, {
      method: 'GET',
      mode: 'no-cors',
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: c.signal
    }).then((res) => {
      try { res.body?.cancel?.(); } catch {}
    }).finally(() => clearTimeout(t));
  }))`;

  try {
    await Promise.race([
      chrome.debugger.sendCommand({ tabId }, 'Runtime.evaluate', {
        contextId,
        expression,
        awaitPromise: true,
        silent: true,
      }),
      new Promise<void>((resolve) => {
        setTimeout(resolve, WS_PROBE_TIMEOUT_MS + 250);
      }),
    ]);
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 150);
    });
  } catch {
    // Best-effort probe; ignore if page/CSP/debugger rejects evaluation.
  } finally {
    activeProbeContexts.delete(tabId);
  }
}

async function finishAudit(
  tabId: number,
  expectedGeneration?: string,
  options: { skipProbesAndAi?: boolean } = {},
): Promise<boolean> {
  await startupReady;

  if (
    expectedGeneration !== undefined &&
    activeGenerations.get(tabId) !== expectedGeneration
  ) {
    return false;
  }

  let session = null;
  let acquiredSession = false;

  try {
    const begin = await beginAuditFinalization(tabId, expectedGeneration);
    if (begin === null) {
      return false;
    }
    acquiredSession = true;
    clearTabTimers(tabId, begin.generation);

    const stopRequested =
      options.skipProbesAndAi === true ||
      stopRequestedGenerations.has(begin.generation);

    if (!stopRequested && begin.probeUrls.length > 0) {
      await probeWebSocketOrigins(tabId, begin.probeUrls);
    }

    session = await consumeAuditSession(tabId, begin.generation);
  } finally {
    activeProbeContexts.delete(tabId);
    // Only the finalizer that acquired session ownership may detach the debugger.
    if (acquiredSession) {
      rootFrameIds.delete(tabId);
      await safeDetach(tabId);
    }
  }

  if (session === null) {
    return false;
  }
  if (activeGenerations.get(tabId) !== session.generation) {
    return false;
  }

  const userStopped =
    options.skipProbesAndAi === true ||
    stopRequestedGenerations.delete(session.generation);

  let safePageUrl = session.pageUrl;
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab.url) {
      return false;
    }
    const sanitized = sanitizeNetworkUrl(tab.url);
    if (sanitized === null) {
      return false;
    }
    safePageUrl = sanitized;
  } catch {
    // Tab was closed while finalizing; abort without recreating cleared state.
    return false;
  }

  applyWebSocketWeightToAggregates(
    session.aggregates,
    Object.keys(session.wsProbes),
  );

  const staticResult = scoreAggregateState(session.aggregates, {
    tabId,
    pageUrl: safePageUrl,
    auditedAt: Date.now(),
  });
  const truncated = session.aggregates.truncated || session.wsTruncated;

  if (userStopped) {
    if (staticResult.origins.length === 0) {
      activeGenerations.delete(tabId);
      await clearTabAuditData(tabId);
      await clearBadge(tabId);
      return true;
    }
    await publishCompletedResult(
      tabId,
      session.generation,
      {
        ...staticResult,
        scoreMode: 'static',
        scoreSummary: 'Stopped early; showing deterministic static score.',
      },
      truncated,
    );
    return true;
  }

  const aiController = new AbortController();
  activeAiAborts.set(tabId, aiController);
  pendingStaticAudits.set(tabId, {
    generation: session.generation,
    result: staticResult,
    truncated,
  });

  let finalResult: AuditResult;
  try {
    finalResult = await maybeApplyDynamicScore(
      staticResult,
      aiController.signal,
    );
  } catch {
    return true;
  } finally {
    if (activeAiAborts.get(tabId) === aiController) {
      activeAiAborts.delete(tabId);
    }
    if (pendingStaticAudits.get(tabId)?.generation === session.generation) {
      pendingStaticAudits.delete(tabId);
    }
  }

  await publishCompletedResult(tabId, session.generation, finalResult, truncated);
  return true;
}

/**
 * Stops an in-progress audit immediately at any stage:
 * - Capturing: detaches immediately and publishes the static score (or returns to idle if empty).
 * - Probing WS: marks stop requested and detaches debugger to unblock evaluation.
 * - AI scoring: aborts OpenRouter fetch and publishes the already-computed static score.
 * - Pre-session / orphaned auditing state: cancels generation and resets cleanly to idle.
 */
async function stopAudit(tabId: number): Promise<void> {
  await startupReady;

  const currentGen = activeGenerations.get(tabId);
  if (currentGen) {
    stopRequestedGenerations.add(currentGen);
  }
  clearTabTimers(tabId);

  // Case 1: Active AI scoring in flight -> abort OpenRouter and publish static score immediately.
  const pending = pendingStaticAudits.get(tabId);
  if (pending && activeAiAborts.has(tabId)) {
    stopRequestedGenerations.delete(pending.generation);
    cancelActiveAi(tabId);
    const staticFallback: AuditResult = {
      ...pending.result,
      scoreMode: 'static',
      scoreSummary: 'Stopped AI scoring; showing deterministic static score.',
    };
    await publishCompletedResult(
      tabId,
      pending.generation,
      staticFallback,
      pending.truncated,
    );
    return;
  }

  // Case 2: Active capture session -> finalize immediately without WS probes or AI wait.
  if (await hasActiveAuditSession(tabId)) {
    const finalized = await finishAudit(tabId, undefined, {
      skipProbesAndAi: true,
    });
    if (finalized) {
      return;
    }
    // Session was already finalizing (e.g. inside WS probe): detach debugger to unblock it now.
    await safeDetach(tabId);
    return;
  }

  // Case 3: Pre-session attach or orphaned 'auditing' state -> reset cleanly to idle.
  if (currentGen) {
    stopRequestedGenerations.delete(currentGen);
  }
  activeGenerations.delete(tabId);
  cancelActiveAi(tabId);
  activeProbeContexts.delete(tabId);
  rootFrameIds.delete(tabId);
  await safeDetach(tabId);
  const existing = await getStoredAuditResult(tabId);
  if (existing && existing.status === 'auditing') {
    await clearTabAuditData(tabId);
    await clearBadge(tabId);
  }
}

function abortAllPendingAiWithStaticFallback(reason: string): void {
  const pendingList = Array.from(pendingStaticAudits.entries());
  for (const [tabId, pending] of pendingList) {
    cancelActiveAi(tabId);
    const fallback: AuditResult = {
      ...pending.result,
      scoreMode: 'static',
      scoreSummary: reason,
    };
    void publishCompletedResult(
      tabId,
      pending.generation,
      fallback,
      pending.truncated,
    ).catch(() => undefined);
  }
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
      try {
        await chrome.debugger.sendCommand(
          childSession,
          'Target.setAutoAttach',
          AUTO_ATTACH_PARAMS,
        );
      } catch {
        // Not all child targets (e.g., some workers) support recursive auto-attach.
      }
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
  const { appended, pageLoaded, finalizing } = await appendAuditEvent(
    tabId,
    event,
  );
  if (appended && pageLoaded && !finalizing) {
    resetQuietTimer(tabId);
  }
}

async function handleWebSocketCreated(
  tabId: number,
  params: unknown,
): Promise<void> {
  const ws = parseWebSocketCreatedEvent(params);
  if (ws === null) {
    return;
  }

  if (!ws.isSecure) {
    await handleNetworkResponse(tabId, {
      url: ws.sanitizedUrl,
      resourceType: 'WebSocket',
      fromCache: false,
    });
    return;
  }

  if (ws.probeUrl !== null) {
    const { recorded, pageLoaded, finalizing } = await recordWebSocketProbe(
      tabId,
      ws.origin,
      ws.probeUrl,
    );
    if (recorded && pageLoaded && !finalizing) {
      resetQuietTimer(tabId);
    }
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

function isTrustedExtensionSender(
  sender: chrome.runtime.MessageSender,
): boolean {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  if (sender.url && !sender.url.startsWith(chrome.runtime.getURL(''))) {
    return false;
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function trackSyntheticProbeRequest(
  tabId: number,
  params: unknown,
  isChildSession: boolean,
): void {
  if (isChildSession || !isRecord(params)) {
    return;
  }
  const probeCtx = activeProbeContexts.get(tabId);
  if (!probeCtx) {
    return;
  }
  const requestId = params['requestId'];
  const type = params['type'];
  const request = params['request'];
  if (
    typeof requestId !== 'string' ||
    typeof type !== 'string' ||
    type.toLowerCase() !== 'fetch' ||
    !isRecord(request) ||
    typeof request['url'] !== 'string'
  ) {
    return;
  }
  const sanitized = sanitizeNetworkUrl(request['url']);
  if (sanitized !== null && probeCtx.urls.has(sanitized)) {
    probeCtx.requestIds.add(requestId);
  }
}

function consumeSyntheticProbeRequestId(
  tabId: number,
  params: unknown,
  isChildSession: boolean,
): boolean {
  if (isChildSession || !isRecord(params)) {
    return false;
  }
  const probeCtx = activeProbeContexts.get(tabId);
  if (!probeCtx) {
    return false;
  }
  const requestId = params['requestId'];
  if (typeof requestId !== 'string') {
    return false;
  }
  return probeCtx.requestIds.delete(requestId);
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId;
  if (tabId === undefined) {
    return;
  }

  const isChildSession = source.sessionId !== undefined;

  if (method === 'Target.attachedToTarget') {
    const target = parseTargetAttachedEvent(params);
    if (target !== null) {
      void handleChildTargetAttached(tabId, target).catch(() => undefined);
    }
    return;
  }

  if (method === 'Page.frameNavigated' && !isChildSession && isRecord(params)) {
    const frame = params['frame'];
    if (
      isRecord(frame) &&
      typeof frame['id'] === 'string' &&
      frame['parentId'] === undefined
    ) {
      rootFrameIds.set(tabId, frame['id']);
    }
    return;
  }

  if (method === 'Page.loadEventFired' && !isChildSession) {
    void handlePageLoaded(tabId).catch(() => undefined);
    return;
  }

  if (method === 'Network.webSocketCreated') {
    void handleWebSocketCreated(tabId, params).catch(() => undefined);
    return;
  }

  if (method === 'Network.requestWillBeSent') {
    trackSyntheticProbeRequest(tabId, params, isChildSession);
    const redirectEvent = parseRedirectResponseEvent(params, {
      isChildSession,
      rootFrameId: rootFrameIds.get(tabId),
    });
    if (redirectEvent !== null) {
      void handleNetworkResponse(tabId, redirectEvent).catch(() => undefined);
      return;
    }
  }

  if (method === 'Network.responseReceived') {
    const isWebSocketProbe = consumeSyntheticProbeRequestId(
      tabId,
      params,
      isChildSession,
    );
    const event = parseNetworkResponseEvent(params, {
      isChildSession,
      rootFrameId: rootFrameIds.get(tabId),
      isWebSocketProbe,
    });
    if (event !== null) {
      void handleNetworkResponse(tabId, event).catch(() => undefined);
      return;
    }
  }

  if (isNetworkActivityMethod(method)) {
    void handleNetworkActivity(tabId).catch(() => undefined);
  }
});

chrome.debugger.onDetach.addListener((source, reason) => {
  const tabId = source.tabId;
  if (tabId === undefined) {
    return;
  }

  void (async () => {
    await startupReady;
    const currentGen = activeGenerations.get(tabId);
    if (currentGen && stopRequestedGenerations.has(currentGen)) {
      return;
    }
    const session = await consumeAuditSession(tabId);
    if (session === null) {
      return;
    }

    clearTabTimers(tabId, session.generation);
    activeProbeContexts.delete(tabId);
    rootFrameIds.delete(tabId);

    if (reason === 'target_closed') {
      if (activeGenerations.get(tabId) === session.generation) {
        activeGenerations.delete(tabId);
      }
      await clearTabAuditData(tabId);
      return;
    }

    await persistError(
      tabId,
      session.pageUrl,
      formatDetachReason(reason),
      session.generation,
    );
    if (activeGenerations.get(tabId) === session.generation) {
      activeGenerations.delete(tabId);
    }
  })().catch(() => undefined);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo.url && changeInfo.status !== 'loading') {
    return;
  }
  const nextUrl = changeInfo.url;
  const isLoading = changeInfo.status === 'loading';

  void (async () => {
    await startupReady;
    if (await hasActiveAuditSession(tabId)) {
      return;
    }
    const existing = await getStoredAuditResult(tabId);
    if (!existing) {
      return;
    }

    const originChanged =
      nextUrl !== undefined &&
      getFullUrlOrigin(existing.pageUrl) !== getFullUrlOrigin(nextUrl);
    const fullNavigationReload =
      isLoading && existing.status === 'complete';

    if (originChanged || fullNavigationReload) {
      activeGenerations.delete(tabId);
      cancelActiveAi(tabId);
      await clearTabAuditData(tabId);
      await clearBadge(tabId);
    }
  })().catch(() => undefined);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  activeGenerations.delete(tabId);
  clearTabTimers(tabId);
  cancelActiveAi(tabId);
  activeProbeContexts.delete(tabId);
  rootFrameIds.delete(tabId);
  void (async () => {
    await startupReady;
    await safeDetach(tabId);
    await clearTabAuditData(tabId);
  })().catch(() => undefined);
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') {
    return;
  }
  const change = changes[AI_CONFIG_STORAGE_KEY];
  if (!change) {
    return;
  }
  const next = isOpenRouterConfig(change.newValue) ? change.newValue : null;
  if (!isOpenRouterActive(next)) {
    abortAllPendingAiWithStaticFallback(
      'OpenRouter AI was disabled; showing static score.',
    );
  }
});

chrome.permissions.onRemoved.addListener((permissions) => {
  if (permissions.origins?.includes(OPENROUTER_ORIGIN_PATTERN)) {
    abortAllPendingAiWithStaticFallback(
      'OpenRouter host permission was revoked; showing static score.',
    );
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isTrustedExtensionSender(sender) || !isAuditMessage(message)) {
    return false;
  }

  const task =
    message.type === 'START_AUDIT'
      ? startAudit(message.tabId)
      : stopAudit(message.tabId);

  void task
    .then(() => {
      sendResponse({ ok: true });
    })
    .catch((error: unknown) => {
      sendResponse({ ok: false, error: extractErrorMessage(error) });
    });

  return true;
});
