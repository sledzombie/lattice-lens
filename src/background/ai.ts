import {
  buildAnthropicChatTurnPayload,
  buildOpenAiChatTurnPayload,
  buildOpenAiResponsesPayload,
  buildOpenAiResponsesUrl,
  extractOpenAiResponsesContent,
  supportsOpenAiWebSearch,
} from '../core/chat.js';
import type { ChatMessage } from '../core/chat.js';
import {
  AI_CONFIG_STORAGE_KEY,
  applyDynamicScore,
  buildAnthropicPayload,
  buildEndpointUrl,
  buildOpenAiChatPayload,
  extractAnthropicContent,
  extractApiErrorMessage,
  extractOpenAiChatContent,
  isCloudAiConfig,
  normalizeBackendBaseUrl,
  parseDynamicScore,
} from '../core/risk.js';
import type { CloudAiConfig } from '../core/risk.js';
import type { AuditResult } from '../core/types.js';

const AI_REQUEST_TIMEOUT_MS = 25_000;

export function isCloudConfigActive(
  config: CloudAiConfig | null,
): config is CloudAiConfig {
  return (
    config !== null &&
    config.enabled &&
    config.baseUrl.trim().length > 0 &&
    config.model.trim().length > 0
  );
}

export async function loadCloudAiConfig(): Promise<CloudAiConfig | null> {
  const stored = await chrome.storage.local.get(AI_CONFIG_STORAGE_KEY);
  const candidate = stored[AI_CONFIG_STORAGE_KEY];
  return isCloudAiConfig(candidate) ? candidate : null;
}

export async function saveCloudAiConfig(config: CloudAiConfig): Promise<void> {
  await chrome.storage.local.set({ [AI_CONFIG_STORAGE_KEY]: config });
}

export async function clearCloudAiConfig(): Promise<void> {
  await chrome.storage.local.remove(AI_CONFIG_STORAGE_KEY);
}

export async function requestOriginPermission(
  originPattern: string,
): Promise<boolean> {
  return chrome.permissions.request({ origins: [originPattern] });
}

export async function hasOriginPermission(
  originPattern: string,
): Promise<boolean> {
  return chrome.permissions.contains({ origins: [originPattern] });
}

async function readJsonSafe(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function callOpenAiCompatible(
  endpointUrl: string,
  result: AuditResult,
  config: CloudAiConfig,
  signal: AbortSignal,
): Promise<string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (config.apiKey.trim().length > 0) {
    headers['Authorization'] = `Bearer ${config.apiKey.trim()}`;
  }

  let response = await fetch(endpointUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(buildOpenAiChatPayload(result, config.model, true)),
    signal,
  });

  if (response.status === 400) {
    const retryResponse = await fetch(endpointUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(buildOpenAiChatPayload(result, config.model, false)),
      signal,
    });
    if (retryResponse.ok) {
      response = retryResponse;
    }
  }

  const data = await readJsonSafe(response);
  if (!response.ok) {
    throw new Error(extractApiErrorMessage(data, response.status));
  }

  const content = extractOpenAiChatContent(data);
  if (content === null) {
    throw new Error('Model response did not include message content.');
  }
  return content;
}

async function callAnthropic(
  endpointUrl: string,
  result: AuditResult,
  config: CloudAiConfig,
  signal: AbortSignal,
): Promise<string> {
  const apiKey = config.apiKey.trim();
  if (!apiKey) {
    throw new Error('Anthropic requires an API key.');
  }

  const response = await fetch(endpointUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
      'anthropic-dangerous-direct-browser-access': 'true',
    },
    body: JSON.stringify(buildAnthropicPayload(result, config.model)),
    signal,
  });

  const data = await readJsonSafe(response);
  if (!response.ok) {
    throw new Error(extractApiErrorMessage(data, response.status));
  }

  const content = extractAnthropicContent(data);
  if (content === null) {
    throw new Error('Anthropic response did not include text content.');
  }
  return content;
}

/**
 * If a cloud AI backend is enabled, computes a dynamic score with deterministic
 * safety guardrails. On any error or timeout, falls back cleanly to the static result.
 */
export async function maybeApplyDynamicScore(
  staticResult: AuditResult,
): Promise<AuditResult> {
  if (staticResult.origins.length === 0) {
    return { ...staticResult, scoreMode: 'static' };
  }

  const config = await loadCloudAiConfig();
  if (!isCloudConfigActive(config)) {
    return { ...staticResult, scoreMode: 'static' };
  }

  const normalized = normalizeBackendBaseUrl(config.baseUrl);
  if ('error' in normalized) {
    return {
      ...staticResult,
      scoreMode: 'static',
      scoreSummary: `Used static score (${normalized.error})`,
    };
  }

  const permitted = await hasOriginPermission(normalized.originPattern);
  if (!permitted) {
    return {
      ...staticResult,
      scoreMode: 'static',
      scoreSummary:
        'Used static score (grant host permission in AI settings to enable dynamic scoring).',
    };
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => {
    controller.abort();
  }, AI_REQUEST_TIMEOUT_MS);

  try {
    const endpointUrl = buildEndpointUrl(normalized.baseUrl, config.apiFormat);
    const rawContent =
      config.apiFormat === 'anthropic'
        ? await callAnthropic(endpointUrl, staticResult, config, controller.signal)
        : await callOpenAiCompatible(
            endpointUrl,
            staticResult,
            config,
            controller.signal,
          );

    const parsed = parseDynamicScore(rawContent);
    if (parsed === null) {
      return {
        ...staticResult,
        scoreMode: 'static',
        scoreSummary: 'Used static score (model returned unreadable JSON).',
      };
    }

    return applyDynamicScore(staticResult, parsed);
  } catch (error) {
    const reason =
      controller.signal.aborted
        ? 'model request timed out'
        : error instanceof Error && error.message.trim().length > 0
          ? error.message.trim()
          : 'model request failed';
    return {
      ...staticResult,
      scoreMode: 'static',
      scoreSummary: `Used static score (${reason}).`,
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

export async function runCloudChatTurn(
  result: AuditResult,
  history: readonly ChatMessage[],
  config: CloudAiConfig,
  signal?: AbortSignal,
): Promise<string> {
  const normalized = normalizeBackendBaseUrl(config.baseUrl);
  if ('error' in normalized) {
    throw new Error(normalized.error);
  }

  const permitted = await hasOriginPermission(normalized.originPattern);
  if (!permitted) {
    throw new Error(
      'Host permission not granted for this API endpoint. Open AI settings and click Save.',
    );
  }

  if (config.apiFormat === 'anthropic') {
    const apiKey = config.apiKey.trim();
    if (!apiKey) {
      throw new Error('Anthropic requires an API key.');
    }
    const endpointUrl = buildEndpointUrl(normalized.baseUrl, 'anthropic');
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
      'anthropic-dangerous-direct-browser-access': 'true',
    };

    let response = await fetch(endpointUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(
        buildAnthropicChatTurnPayload(result, history, config.model, true),
      ),
      signal,
    });

    if (response.status === 400) {
      const retry = await fetch(endpointUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(
          buildAnthropicChatTurnPayload(result, history, config.model, false),
        ),
        signal,
      });
      if (retry.ok) {
        response = retry;
      }
    }

    const data = await readJsonSafe(response);
    if (!response.ok) {
      throw new Error(extractApiErrorMessage(data, response.status));
    }

    const content = extractAnthropicContent(data);
    if (content === null || content.trim().length === 0) {
      throw new Error('Model returned an empty reply.');
    }
    return content.trim();
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (config.apiKey.trim().length > 0) {
    headers['Authorization'] = `Bearer ${config.apiKey.trim()}`;
  }

  // On OpenAI, prefer the Responses API with the web_search tool so Ask AI
  // can look up unfamiliar hostnames/services live, falling back to /chat/completions.
  if (supportsOpenAiWebSearch(normalized.baseUrl)) {
    const responsesUrl = buildOpenAiResponsesUrl(normalized.baseUrl);
    const wsResponse = await fetch(responsesUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(
        buildOpenAiResponsesPayload(result, history, config.model),
      ),
      signal,
    });

    if (wsResponse.ok) {
      const wsData = await readJsonSafe(wsResponse);
      const wsContent = extractOpenAiResponsesContent(wsData);
      if (wsContent !== null && wsContent.length > 0) {
        return wsContent;
      }
    } else if (wsResponse.status !== 400 && wsResponse.status !== 404) {
      const wsErrorData = await readJsonSafe(wsResponse);
      throw new Error(extractApiErrorMessage(wsErrorData, wsResponse.status));
    }
  }

  const endpointUrl = buildEndpointUrl(normalized.baseUrl, 'openai');
  const response = await fetch(endpointUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify(
      buildOpenAiChatTurnPayload(result, history, config.model),
    ),
    signal,
  });

  const data = await readJsonSafe(response);
  if (!response.ok) {
    throw new Error(extractApiErrorMessage(data, response.status));
  }

  const content = extractOpenAiChatContent(data);
  if (content === null || content.trim().length === 0) {
    throw new Error('Model returned an empty reply.');
  }

  return content.trim();
}
