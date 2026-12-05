import {
  getAuditStorageKey,
  getSessionStorageKey,
} from '../core/cdp.js';
import type { AuditResult, RawConnectionEvent } from '../core/types.js';

export interface AuditSessionState {
  tabId: number;
  pageUrl: string;
  startedAt: number;
  pageLoaded: boolean;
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

function isAuditSessionState(value: unknown): value is AuditSessionState {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate['tabId'] === 'number' &&
    typeof candidate['pageUrl'] === 'string' &&
    typeof candidate['startedAt'] === 'number' &&
    typeof candidate['pageLoaded'] === 'boolean' &&
    Array.isArray(candidate['events'])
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
    if (!isAuditSessionState(current)) {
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
    return isAuditSessionState(current) && current.pageLoaded;
  });
}

export async function appendAuditEvent(
  tabId: number,
  event: RawConnectionEvent,
): Promise<{ appended: boolean; pageLoaded: boolean }> {
  return enqueueTabOp(tabId, async () => {
    const key = getSessionStorageKey(tabId);
    const stored = await chrome.storage.session.get(key);
    const current = stored[key];
    if (!isAuditSessionState(current)) {
      return { appended: false, pageLoaded: false };
    }

    const updated: AuditSessionState = {
      ...current,
      events: [...current.events, event],
    };
    await chrome.storage.session.set({ [key]: updated });
    return { appended: true, pageLoaded: current.pageLoaded };
  });
}

/**
 * Atomically reads and deletes the in-flight audit session for a tab so concurrent
 * triggers (quiet timer, hard timeout, STOP_AUDIT, onDetach) finalize at most once.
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

export async function clearTabAuditData(tabId: number): Promise<void> {
  await enqueueTabOp(tabId, async () => {
    await chrome.storage.session.remove([
      getAuditStorageKey(tabId),
      getSessionStorageKey(tabId),
    ]);
  });
}
