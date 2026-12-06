import { buildOpenRouterChatTurnPayload } from '../core/chat.js';
import type { ChatMessage } from '../core/chat.js';
import {
  AI_CONFIG_STORAGE_KEY,
  DEFAULT_OPENROUTER_MODELS,
  OPENROUTER_API_URL,
  OPENROUTER_MODELS_CACHE_KEY,
  OPENROUTER_MODELS_CACHE_TTL_MS,
  OPENROUTER_MODELS_URL,
  OPENROUTER_ORIGIN_PATTERN,
  OPENROUTER_USER_MODELS_URL,
  applyDynamicScore,
  buildOpenRouterScorePayload,
  extractApiErrorMessage,
  extractOpenRouterContent,
  extractOpenRouterRefusal,
  isOpenRouterConfig,
  parseDynamicScore,
  parseOpenRouterModelsResponse,
} from '../core/risk.js';
import type { OpenRouterConfig, OpenRouterModelOption } from '../core/risk.js';
import type { AuditResult } from '../core/types.js';

const AI_REQUEST_TIMEOUT_MS = 45_000;
const MODELS_FETCH_TIMEOUT_MS = 10_000;
const MAX_API_RESPONSE_BYTES = 256 * 1024;
const MAX_MODELS_RESPONSE_BYTES = 2 * 1024 * 1024;

export function isOpenRouterActive(
  config: OpenRouterConfig | null,
): config is OpenRouterConfig {
  return (
    config !== null &&
    config.enabled &&
    config.model.trim().length > 0 &&
    config.apiKey.trim().length > 0
  );
}

export async function loadOpenRouterConfig(): Promise<OpenRouterConfig | null> {
  const stored = await chrome.storage.local.get(AI_CONFIG_STORAGE_KEY);
  const candidate = stored[AI_CONFIG_STORAGE_KEY];
  return isOpenRouterConfig(candidate) ? candidate : null;
}

export async function saveOpenRouterConfig(
  config: OpenRouterConfig,
): Promise<void> {
  const prev = await loadOpenRouterConfig().catch(() => null);
  await chrome.storage.local.set({ [AI_CONFIG_STORAGE_KEY]: config });
  if (prev?.apiKey !== config.apiKey) {
    await chrome.storage.session
      .remove(OPENROUTER_MODELS_CACHE_KEY)
      .catch(() => undefined);
  }
}

export async function clearOpenRouterConfig(): Promise<{
  permissionRemoved: boolean;
}> {
  await chrome.storage.local.remove(AI_CONFIG_STORAGE_KEY);
  await chrome.storage.session
    .remove(OPENROUTER_MODELS_CACHE_KEY)
    .catch(() => undefined);
  try {
    const hadPermission = await hasOpenRouterPermission();
    if (!hadPermission) {
      return { permissionRemoved: true };
    }
    const removed = await chrome.permissions.remove({
      origins: [OPENROUTER_ORIGIN_PATTERN],
    });
    return { permissionRemoved: removed };
  } catch {
    return { permissionRemoved: false };
  }
}

export async function requestOpenRouterPermission(): Promise<boolean> {
  return chrome.permissions.request({ origins: [OPENROUTER_ORIGIN_PATTERN] });
}

export async function hasOpenRouterPermission(): Promise<boolean> {
  return chrome.permissions.contains({ origins: [OPENROUTER_ORIGIN_PATTERN] });
}

async function cancelBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation errors on already-consumed streams.
  }
}

/**
 * Streams a fetch Response with a strict byte budget so oversized payloads are
 * cancelled during download rather than buffered in full.
 */
async function readBoundedJson(
  response: Response,
  maxBytes = MAX_API_RESPONSE_BYTES,
): Promise<unknown> {
  const reader = response.body?.getReader();
  let text: string;

  if (!reader) {
    const buf = await response.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      throw new Error('OpenRouter response exceeded size limit.');
    }
    text = new TextDecoder().decode(buf);
  } else {
    const decoder = new TextDecoder();
    const chunks: string[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new Error('OpenRouter response exceeded size limit.');
          }
          chunks.push(decoder.decode(value, { stream: true }));
        }
      }
      chunks.push(decoder.decode());
      text = chunks.join('');
    } finally {
      reader.releaseLock();
    }
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

interface ModelsCacheEntry {
  fetchedAt: number;
  scopedToUser: boolean;
  models: OpenRouterModelOption[];
}

function isModelsCacheEntry(value: unknown): value is ModelsCacheEntry {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    typeof obj['fetchedAt'] !== 'number' ||
    !Number.isFinite(obj['fetchedAt']) ||
    typeof obj['scopedToUser'] !== 'boolean' ||
    !Array.isArray(obj['models'])
  ) {
    return false;
  }
  return obj['models'].every(
    (m) =>
      typeof m === 'object' &&
      m !== null &&
      typeof (m as Record<string, unknown>)['id'] === 'string' &&
      typeof (m as Record<string, unknown>)['name'] === 'string',
  );
}

async function fetchModelsFromUrl(
  url: string,
  signal: AbortSignal,
  apiKey?: string,
): Promise<OpenRouterModelOption[] | null> {
  const headers: Record<string, string> = {};
  if (apiKey) {
    headers['Authorization'] = `Bearer ${apiKey}`;
  }
  const response = await fetch(url, {
    method: 'GET',
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers,
    signal,
  });
  if (!response.ok) {
    await cancelBody(response);
    return null;
  }
  const data = await readBoundedJson(response, MAX_MODELS_RESPONSE_BYTES);
  const models = parseOpenRouterModelsResponse(data);
  return models.length > 0 ? models : null;
}

/**
 * Fetches and caches the live OpenRouter model catalog when OpenRouter host permission
 * is granted. When an API key is available, queries `GET /api/v1/models/user` so the list
 * only includes models accessible to the user's account/tier, falling back to `/models`.
 */
export async function fetchOpenRouterModels(
  forceRefresh = false,
  apiKeyOverride?: string,
): Promise<{
  models: OpenRouterModelOption[];
  isLive: boolean;
  scopedToUser: boolean;
}> {
  const permitted = await hasOpenRouterPermission();
  if (!permitted) {
    return {
      models: [...DEFAULT_OPENROUTER_MODELS],
      isLive: false,
      scopedToUser: false,
    };
  }

  const storedConfig =
    apiKeyOverride === undefined
      ? await loadOpenRouterConfig().catch(() => null)
      : null;
  const apiKey = (apiKeyOverride ?? storedConfig?.apiKey ?? '').trim();
  const wantUserScoped = apiKey.length > 0;

  if (!forceRefresh) {
    try {
      const stored = await chrome.storage.session.get(
        OPENROUTER_MODELS_CACHE_KEY,
      );
      const cached = stored[OPENROUTER_MODELS_CACHE_KEY];
      if (
        isModelsCacheEntry(cached) &&
        cached.models.length > 0 &&
        (!wantUserScoped || cached.scopedToUser) &&
        Date.now() - cached.fetchedAt < OPENROUTER_MODELS_CACHE_TTL_MS
      ) {
        return {
          models: cached.models,
          isLive: true,
          scopedToUser: cached.scopedToUser,
        };
      }
    } catch {
      // Ignore cache read failures and proceed to fetch.
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), MODELS_FETCH_TIMEOUT_MS);

  try {
    let models: OpenRouterModelOption[] | null = null;
    let scopedToUser = false;

    if (wantUserScoped) {
      models = await fetchModelsFromUrl(
        OPENROUTER_USER_MODELS_URL,
        controller.signal,
        apiKey,
      );
      if (models !== null) {
        scopedToUser = true;
      }
    }

    if (models === null) {
      models = await fetchModelsFromUrl(
        OPENROUTER_MODELS_URL,
        controller.signal,
      );
    }

    if (models === null) {
      return {
        models: [...DEFAULT_OPENROUTER_MODELS],
        isLive: false,
        scopedToUser: false,
      };
    }

    const cacheEntry: ModelsCacheEntry = {
      fetchedAt: Date.now(),
      scopedToUser,
      models,
    };
    await chrome.storage.session
      .set({ [OPENROUTER_MODELS_CACHE_KEY]: cacheEntry })
      .catch(() => undefined);
    return { models, isLive: true, scopedToUser };
  } catch {
    return {
      models: [...DEFAULT_OPENROUTER_MODELS],
      isLive: false,
      scopedToUser: false,
    };
  } finally {
    clearTimeout(timer);
  }
}

function extractErrorSearchText(errorData: unknown): string {
  const parts = [extractApiErrorMessage(errorData, 400)];
  const payload = Array.isArray(errorData) ? errorData[0] : errorData;
  if (typeof payload === 'object' && payload !== null && !Array.isArray(payload)) {
    const err = (payload as Record<string, unknown>)['error'];
    if (typeof err === 'object' && err !== null && !Array.isArray(err)) {
      const meta = (err as Record<string, unknown>)['metadata'];
      if (typeof meta === 'object' && meta !== null && !Array.isArray(meta)) {
        const raw = (meta as Record<string, unknown>)['raw'];
        if (typeof raw === 'string') {
          parts.push(raw);
        }
      }
    }
  }
  return parts.join(' ').toLowerCase();
}

function shouldRetryWithoutFeature(
  errorData: unknown,
  featureKeywords: readonly string[],
): boolean {
  const message = extractErrorSearchText(errorData);
  // Never retry auth, billing, or unknown-model/no-endpoint errors.
  if (
    message.includes('api key') ||
    message.includes('unauthorized') ||
    message.includes('credits') ||
    message.includes('not a valid model') ||
    message.includes('no endpoints found')
  ) {
    return false;
  }
  return (
    message.includes('provider returned error') ||
    featureKeywords.some((kw) => message.includes(kw))
  );
}

async function postOpenRouter(
  apiKey: string,
  payload: Record<string, unknown>,
  signal: AbortSignal,
): Promise<Response> {
  return fetch(OPENROUTER_API_URL, {
    method: 'POST',
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey.trim()}`,
      'X-Title': 'Lattice Lens',
    },
    body: JSON.stringify(payload),
    signal,
  });
}

function createDeadlineSignal(externalSignal?: AbortSignal): {
  signal: AbortSignal;
  cleanup: () => void;
  didTimeout: () => boolean;
} {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, AI_REQUEST_TIMEOUT_MS);

  const onExternalAbort = () => {
    controller.abort();
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    },
  };
}

/**
 * If OpenRouter is enabled and permitted, computes a dynamic score with deterministic
 * safety guardrails. On any error or timeout, falls back cleanly to the static result.
 */
export async function maybeApplyDynamicScore(
  staticResult: AuditResult,
  externalSignal?: AbortSignal,
): Promise<AuditResult> {
  if (staticResult.origins.length === 0) {
    return { ...staticResult, scoreMode: 'static' };
  }

  const config = await loadOpenRouterConfig();
  if (!isOpenRouterActive(config)) {
    return { ...staticResult, scoreMode: 'static' };
  }

  const permitted = await hasOpenRouterPermission();
  if (!permitted) {
    return {
      ...staticResult,
      scoreMode: 'static',
      scoreSummary:
        'Used static score (grant OpenRouter access in AI settings for dynamic scoring).',
    };
  }

  const deadline = createDeadlineSignal(externalSignal);

  try {
    let response = await postOpenRouter(
      config.apiKey,
      buildOpenRouterScorePayload(staticResult, config.model, true, true),
      deadline.signal,
    );
    let data = await readBoundedJson(response);

    if (
      response.status === 400 &&
      shouldRetryWithoutFeature(data, [
        'response_format',
        'json_schema',
        'json_object',
        'json mode',
        'structured',
        'reasoning',
        'effort',
        'unsupported',
        'parameter',
      ])
    ) {
      const retry = await postOpenRouter(
        config.apiKey,
        buildOpenRouterScorePayload(staticResult, config.model, false, false),
        deadline.signal,
      );
      const retryData = await readBoundedJson(retry);
      response = retry;
      data = retryData;
    }

    if (!response.ok) {
      throw new Error(extractApiErrorMessage(data, response.status));
    }

    const rawContent = extractOpenRouterContent(data);
    if (rawContent === null || rawContent.trim().length === 0) {
      const refusal = extractOpenRouterRefusal(data);
      if (refusal !== null) {
        throw new Error(refusal);
      }
      throw new Error('Model response did not include message content.');
    }

    const parsed = parseDynamicScore(rawContent);
    if (parsed === null) {
      const refusal = extractOpenRouterRefusal(data);
      return {
        ...staticResult,
        scoreMode: 'static',
        scoreSummary: refusal
          ? `Used static score (${refusal}).`
          : 'Used static score (model returned unreadable JSON).',
      };
    }

    return applyDynamicScore(staticResult, parsed);
  } catch (error) {
    if (externalSignal?.aborted) {
      throw error;
    }
    const reason = deadline.didTimeout()
      ? 'OpenRouter request timed out'
      : error instanceof Error && error.message.trim().length > 0
        ? error.message.trim()
        : 'OpenRouter request failed';
    return {
      ...staticResult,
      scoreMode: 'static',
      scoreSummary: `Used static score (${reason}).`,
    };
  } finally {
    deadline.cleanup();
  }
}

export async function runOpenRouterChatTurn(
  result: AuditResult,
  history: readonly ChatMessage[],
  config: OpenRouterConfig,
  externalSignal?: AbortSignal,
): Promise<string> {
  const permitted = await hasOpenRouterPermission();
  if (!permitted) {
    throw new Error(
      'Host permission not granted for OpenRouter. Open AI settings and click Save.',
    );
  }

  const deadline = createDeadlineSignal(externalSignal);

  try {
    let response = await postOpenRouter(
      config.apiKey,
      buildOpenRouterChatTurnPayload(
        result,
        history,
        config.model,
        config.webSearch,
        true,
      ),
      deadline.signal,
    );
    let data = await readBoundedJson(response);

    if (
      response.status === 400 &&
      shouldRetryWithoutFeature(data, [
        'plugin',
        'web',
        'search',
        'reasoning',
        'effort',
        'unsupported',
        'parameter',
      ])
    ) {
      const retry = await postOpenRouter(
        config.apiKey,
        buildOpenRouterChatTurnPayload(
          result,
          history,
          config.model,
          false,
          false,
        ),
        deadline.signal,
      );
      const retryData = await readBoundedJson(retry);
      response = retry;
      data = retryData;
    } else if (!response.ok) {
      await cancelBody(response);
    }

    if (!response.ok) {
      throw new Error(extractApiErrorMessage(data, response.status));
    }

    const content = extractOpenRouterContent(data);
    if (content === null || content.trim().length === 0) {
      const refusal = extractOpenRouterRefusal(data);
      if (refusal !== null) {
        throw new Error(refusal);
      }
      throw new Error('Model returned an empty reply.');
    }
    return content.trim();
  } catch (error) {
    if (deadline.didTimeout()) {
      throw new Error('OpenRouter request timed out.');
    }
    throw error;
  } finally {
    deadline.cleanup();
  }
}
