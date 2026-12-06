import {
  MAX_WS_PROBES_RECORDED,
  findUnprobedWebSocketUrlsFromAggregates,
  getAuditStorageKey,
  getSessionStorageKey,
} from '../core/cdp.js';
import { getChatStorageKey } from '../core/chat.js';
import { isAuditResult } from '../core/format.js';
import {
  MAX_AGGREGATED_ORIGINS,
  createOriginAggregateState,
  mergeEventIntoAggregateState,
} from '../core/scoring.js';
import type { OriginAggregateState } from '../core/scoring.js';
import type { AuditResult, RawConnectionEvent } from '../core/types.js';

export interface AuditSessionState {
  tabId: number;
  generation: string;
  pageUrl: string;
  startedAt: number;
  pageLoaded: boolean;
  finalizing: boolean;
  wsTruncated: boolean;
  wsProbes: Record<string, string>;
  aggregates: OriginAggregateState;
}

// Per-tab Promise queue for serializing concurrent storage read-modify-writes
// within an active turn (holds no audit state itself).
const tabQueues = new Map<number, Promise<void>>();

export function enqueueTabOp<T>(
  tabId: number,
  op: () => Promise<T>,
): Promise<T> {
  const previous = tabQueues.get(tabId) ?? Promise.resolve();
  const next = previous.catch(() => undefined).then(op);

  const tail = next.then(
    () => undefined,
    () => undefined,
  );
  tabQueues.set(tabId, tail);

  void tail.finally(() => {
    if (tabQueues.get(tabId) === tail) {
      tabQueues.delete(tabId);
    }
  });

  return next;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isOriginAggregateState(value: unknown): value is OriginAggregateState {
  if (!isRecord(value)) {
    return false;
  }
  return (
    isRecord(value['byOrigin']) &&
    Array.isArray(value['documentOrigins']) &&
    typeof value['truncated'] === 'boolean'
  );
}

function isAuditSessionState(value: unknown): value is AuditSessionState {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value['tabId'] === 'number' &&
    typeof value['generation'] === 'string' &&
    typeof value['pageUrl'] === 'string' &&
    typeof value['startedAt'] === 'number' &&
    typeof value['pageLoaded'] === 'boolean' &&
    typeof value['finalizing'] === 'boolean' &&
    typeof value['wsTruncated'] === 'boolean' &&
    isRecord(value['wsProbes']) &&
    isOriginAggregateState(value['aggregates'])
  );
}

export async function getStoredAuditResult(
  tabId: number,
): Promise<AuditResult | null> {
  const key = getAuditStorageKey(tabId);
  const stored = await chrome.storage.session.get(key);
  const candidate = stored[key];
  return isAuditResult(candidate) ? candidate : null;
}

/**
 * Persists an AuditResult inside the per-tab serialized queue, optionally gating
 * the write on a synchronous ownership check so stale async tasks cannot overwrite newer audits.
 */
export async function saveAuditResult(
  result: AuditResult,
  shouldWrite?: () => boolean,
): Promise<boolean> {
  return enqueueTabOp(result.tabId, async () => {
    if (shouldWrite && !shouldWrite()) {
      return false;
    }
    const key = getAuditStorageKey(result.tabId);
    await chrome.storage.session.set({ [key]: result });
    return true;
  });
}

export async function initAuditSession(
  tabId: number,
  generation: string,
  pageUrl: string,
  startedAt: number,
): Promise<void> {
  await enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const session: AuditSessionState = {
      tabId,
      generation,
      pageUrl,
      startedAt,
      pageLoaded: false,
      finalizing: false,
      wsTruncated: false,
      wsProbes: {},
      aggregates: createOriginAggregateState(),
    };
    await chrome.storage.session.set({ [key]: session });
  });
}

export async function hasActiveAuditSession(tabId: number): Promise<boolean> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    return isAuditSessionState(stored[key]);
  });
}

export async function markAuditPageLoaded(tabId: number): Promise<boolean> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current) || current.finalizing) {
      return false;
    }

    if (!current.pageLoaded) {
      await chrome.storage.session.set({
        [key]: { ...current, pageLoaded: true },
      });
    }
    return true;
  });
}

export async function isAuditPageLoaded(tabId: number): Promise<boolean> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    return (
      isAuditSessionState(current) &&
      current.pageLoaded &&
      !current.finalizing
    );
  });
}

/**
 * Incrementally aggregates a network response into the tab's persisted session state.
 * Existing origins always accept worse classifications or higher resource weights.
 */
export async function appendAuditEvent(
  tabId: number,
  event: RawConnectionEvent,
): Promise<{ appended: boolean; pageLoaded: boolean; finalizing: boolean }> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current)) {
      return { appended: false, pageLoaded: false, finalizing: false };
    }

    const prevTruncated = current.aggregates.truncated;
    const merged = mergeEventIntoAggregateState(
      current.aggregates,
      event,
      MAX_AGGREGATED_ORIGINS,
    );

    if (merged || current.aggregates.truncated !== prevTruncated) {
      await chrome.storage.session.set({ [key]: current });
    }

    return {
      appended: merged,
      pageLoaded: current.pageLoaded,
      finalizing: current.finalizing,
    };
  });
}

export async function recordWebSocketProbe(
  tabId: number,
  origin: string,
  probeUrl: string,
): Promise<{ recorded: boolean; pageLoaded: boolean; finalizing: boolean }> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current) || current.finalizing) {
      return { recorded: false, pageLoaded: false, finalizing: false };
    }

    if (Object.prototype.hasOwnProperty.call(current.wsProbes, origin)) {
      return {
        recorded: true,
        pageLoaded: current.pageLoaded,
        finalizing: current.finalizing,
      };
    }

    if (Object.keys(current.wsProbes).length >= MAX_WS_PROBES_RECORDED) {
      if (!current.wsTruncated) {
        await chrome.storage.session.set({
          [key]: { ...current, wsTruncated: true },
        });
      }
      return {
        recorded: false,
        pageLoaded: current.pageLoaded,
        finalizing: current.finalizing,
      };
    }

    const updated: AuditSessionState = {
      ...current,
      wsProbes: { ...current.wsProbes, [origin]: probeUrl },
    };
    await chrome.storage.session.set({ [key]: updated });

    return {
      recorded: true,
      pageLoaded: current.pageLoaded,
      finalizing: current.finalizing,
    };
  });
}

/**
 * Atomically marks the active audit session as finalizing so concurrent triggers
 * finalize at most once, returning its generation ID and unprobed `wss://` URLs.
 */
export async function beginAuditFinalization(
  tabId: number,
  expectedGeneration?: string,
): Promise<{ generation: string; probeUrls: string[] } | null> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current) || current.finalizing) {
      return null;
    }
    if (
      expectedGeneration !== undefined &&
      current.generation !== expectedGeneration
    ) {
      return null;
    }

    await chrome.storage.session.set({
      [key]: { ...current, finalizing: true },
    });

    return {
      generation: current.generation,
      probeUrls: findUnprobedWebSocketUrlsFromAggregates(
        current.aggregates.byOrigin,
        current.wsProbes,
      ),
    };
  });
}

/**
 * Atomically reads and deletes the in-flight audit session for a tab, optionally
 * requiring a matching generation ID so stale finalizers never consume newer audits.
 */
export async function consumeAuditSession(
  tabId: number,
  expectedGeneration?: string,
): Promise<AuditSessionState | null> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current)) {
      return null;
    }
    if (
      expectedGeneration !== undefined &&
      current.generation !== expectedGeneration
    ) {
      return null;
    }

    await chrome.storage.session.remove(key);
    return current;
  });
}

export async function clearTabChatData(tabId: number): Promise<void> {
  await enqueueTabOp(tabId, async () => {
    await chrome.storage.session.remove(getChatStorageKey(tabId));
  });
}

export async function clearTabAuditData(tabId: number): Promise<void> {
  await enqueueTabOp(tabId, async () => {
    await chrome.storage.session.remove([
      getAuditStorageKey(tabId),
      getSessionStorageKey(tabId),
      getChatStorageKey(tabId),
    ]);
  });
}

/**
 * Reconciles orphaned auditing sessions on service worker startup using the per-tab
 * queue and skipping any tabs that still have active debugger attachments.
 */
export async function clearOrphanedAudits(
  attachedTabIds: ReadonlySet<number>,
): Promise<void> {
  const all = await chrome.storage.session.get(null);
  const candidateTabs = new Set<number>();

  for (const [key, value] of Object.entries(all)) {
    const sessionMatch = /^audit_session_(\d+)$/.exec(key);
    if (sessionMatch && sessionMatch[1] !== undefined) {
      candidateTabs.add(Number(sessionMatch[1]));
      continue;
    }
    const auditMatch = /^audit_(\d+)$/.exec(key);
    if (
      auditMatch &&
      auditMatch[1] !== undefined &&
      isAuditResult(value) &&
      value.status === 'auditing'
    ) {
      candidateTabs.add(Number(auditMatch[1]));
    }
  }

  for (const tabId of candidateTabs) {
    if (attachedTabIds.has(tabId)) {
      continue;
    }
    await enqueueTabOp(tabId, async () => {
      const sessionKey = getSessionStorageKey(tabId);
      const auditKey = getAuditStorageKey(tabId);
      const fresh = await chrome.storage.session.get([sessionKey, auditKey]);
      const keysToRemove: string[] = [];
      if (fresh[sessionKey] !== undefined) {
        keysToRemove.push(sessionKey);
      }
      const audit = fresh[auditKey];
      if (isAuditResult(audit) && audit.status === 'auditing') {
        keysToRemove.push(auditKey);
      }
      if (keysToRemove.length > 0) {
        await chrome.storage.session.remove(keysToRemove);
      }
    });
  }
}
