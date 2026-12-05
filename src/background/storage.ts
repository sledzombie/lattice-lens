import {
  findUnprobedWebSocketUrls,
  getAuditStorageKey,
  getSessionStorageKey,
} from '../core/cdp.js';
import { getChatStorageKey } from '../core/chat.js';
import type { AuditResult, RawConnectionEvent } from '../core/types.js';

export interface AuditSessionState {
  tabId: number;
  pageUrl: string;
  startedAt: number;
  pageLoaded: boolean;
  finalizing: boolean;
  wsProbes: Record<string, string>;
  events: RawConnectionEvent[];
}

// Per-tab Promise queue strictly for serializing concurrent storage read-modify-writes
// within an active turn (holds no audit state itself).
const tabQueues = new Map<number, Promise<void>>();

function enqueueTabOp<T>(tabId: number, op: () => Promise<T>): Promise<T> {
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

function isAuditSessionState(value: unknown): value is AuditSessionState {
  if (!isRecord(value)) {
    return false;
  }
  return (
    typeof value['tabId'] === 'number' &&
    typeof value['pageUrl'] === 'string' &&
    typeof value['startedAt'] === 'number' &&
    typeof value['pageLoaded'] === 'boolean' &&
    typeof value['finalizing'] === 'boolean' &&
    isRecord(value['wsProbes']) &&
    Array.isArray(value['events'])
  );
}

export async function saveAuditResult(result: AuditResult): Promise<void> {
  const key = getAuditStorageKey(result.tabId);
  await chrome.storage.session.set({ [key]: result });
}

export async function initAuditSession(
  tabId: number,
  pageUrl: string,
  startedAt: number,
): Promise<void> {
  await enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const session: AuditSessionState = {
      tabId,
      pageUrl,
      startedAt,
      pageLoaded: false,
      finalizing: false,
      wsProbes: {},
      events: [],
    };
    await chrome.storage.session.set({ [key]: session });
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
    return isAuditSessionState(current) && current.pageLoaded && !current.finalizing;
  });
}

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

    const updated: AuditSessionState = {
      ...current,
      events: [...current.events, event],
    };
    await chrome.storage.session.set({ [key]: updated });
    return {
      appended: true,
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
    if (!isAuditSessionState(current)) {
      return { recorded: false, pageLoaded: false, finalizing: false };
    }

    if (current.wsProbes[origin] !== probeUrl) {
      const updated: AuditSessionState = {
        ...current,
        wsProbes: { ...current.wsProbes, [origin]: probeUrl },
      };
      await chrome.storage.session.set({ [key]: updated });
    }

    return {
      recorded: true,
      pageLoaded: current.pageLoaded,
      finalizing: current.finalizing,
    };
  });
}

/**
 * Atomically marks the active audit session as finalizing so concurrent triggers
 * (quiet timer, hard timeout, STOP_AUDIT) finalize at most once, and returns any
 * `wss://`-only origins that still need a GET TLS probe before detaching.
 */
export async function beginAuditFinalization(
  tabId: number,
): Promise<string[] | null> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current) || current.finalizing) {
      return null;
    }

    await chrome.storage.session.set({
      [key]: { ...current, finalizing: true },
    });

    return findUnprobedWebSocketUrls(current.events, current.wsProbes);
  });
}

/**
 * Atomically reads and deletes the in-flight audit session for a tab, draining
 * all previously queued event writes first.
 */
export async function consumeAuditSession(
  tabId: number,
): Promise<AuditSessionState | null> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current)) {
      return null;
    }

    await chrome.storage.session.remove(key);
    return current;
  });
}

export async function clearTabChatData(tabId: number): Promise<void> {
  await chrome.storage.session.remove(getChatStorageKey(tabId));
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
