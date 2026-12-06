import {
  DEFAULT_OPENROUTER_MODELS,
  OPENROUTER_ORIGIN_PATTERN,
  filterOpenRouterModels,
} from '../core/risk.js';
import type { OpenRouterConfig, OpenRouterModelOption } from '../core/risk.js';
import {
  clearOpenRouterConfig,
  fetchOpenRouterModels,
  requestOpenRouterPermission,
  saveOpenRouterConfig,
} from '../shared/openrouter.js';
import { el } from './dom.js';

export interface SettingsViewCallbacks {
  getConfig: () => OpenRouterConfig | null;
  hasPermission: () => boolean;
  onConfigChanged: (config: OpenRouterConfig | null, permitted: boolean) => void;
  onClose: () => void;
}

export function renderSettingsPanel(
  container: HTMLElement,
  callbacks: SettingsViewCallbacks,
): void {
  container.replaceChildren();

  const defaultModel =
    DEFAULT_OPENROUTER_MODELS[0]?.id ?? 'google/gemini-2.5-flash';
  const initial: OpenRouterConfig = callbacks.getConfig() ?? {
    enabled: true,
    model: defaultModel,
    apiKey: '',
    webSearch: false,
  };

  let busy = false;
  let allModels: OpenRouterModelOption[] = [...DEFAULT_OPENROUTER_MODELS];
  let filteredModels: OpenRouterModelOption[] = [];
  let dropdownOpen = false;
  let activeIndex = -1;
  let disposed = false;

  const form = el('form', 'settings-form');

  const header = el('div', 'settings-header');
  header.append(el('h2', 'settings-title', 'OpenRouter AI'));

  const toggleLabel = el('label', 'toggle-label');
  const enabledInput = el('input');
  enabledInput.type = 'checkbox';
  enabledInput.checked = initial.enabled;
  toggleLabel.append(enabledInput, document.createTextNode('Enabled'));
  header.append(toggleLabel);

  // Searchable OpenRouter model combobox
  const modelGroup = el('div', 'field-group');
  const modelLabelRow = el('div', 'model-label-row');
  modelLabelRow.append(el('label', 'field-label', 'OpenRouter Model'));
  const modelStatusEl = el('span', 'model-catalog-status', '');
  modelLabelRow.append(modelStatusEl);

  const combobox = el('div', 'combobox');
  const modelInput = el('input', 'field-input combobox-input');
  modelInput.type = 'text';
  modelInput.placeholder = 'Search or type model ID (e.g., google/gemini-2.5-flash)';
  modelInput.autocomplete = 'off';
  modelInput.spellcheck = false;
  modelInput.value = initial.model;
  modelInput.setAttribute('role', 'combobox');
  modelInput.setAttribute('aria-autocomplete', 'list');
  modelInput.setAttribute('aria-expanded', 'false');

  const toggleBtn = el('button', 'combobox-toggle', '▾');
  toggleBtn.type = 'button';
  toggleBtn.title = 'Browse OpenRouter models';
  toggleBtn.setAttribute('aria-label', 'Browse OpenRouter models');

  const dropdown = el('ul', 'combobox-list');
  dropdown.setAttribute('role', 'listbox');
  dropdown.hidden = true;

  const closeDropdown = (): void => {
    dropdownOpen = false;
    activeIndex = -1;
    dropdown.hidden = true;
    modelInput.setAttribute('aria-expanded', 'false');
  };

  const selectModel = (modelId: string): void => {
    modelInput.value = modelId;
    closeDropdown();
  };

  const renderDropdown = (queryOverride?: string): void => {
    const query = queryOverride ?? modelInput.value;
    filteredModels = filterOpenRouterModels(allModels, query, 80);
    activeIndex = filteredModels.length > 0 ? 0 : -1;
    dropdown.replaceChildren();

    if (filteredModels.length === 0) {
      dropdown.append(
        el(
          'li',
          'combobox-empty',
          'No matching models in list — press Save to use custom ID.',
        ),
      );
    } else {
      filteredModels.forEach((opt, idx) => {
        const item = el(
          'li',
          idx === activeIndex
            ? 'combobox-option combobox-option--active'
            : 'combobox-option',
        );
        item.setAttribute('role', 'option');
        item.setAttribute('aria-selected', String(idx === activeIndex));
        item.append(el('span', 'combobox-option-id', opt.id));
        if (opt.name && opt.name !== opt.id) {
          item.append(el('span', 'combobox-option-name', opt.name));
        }
        item.addEventListener('mousedown', (e) => {
          e.preventDefault();
          selectModel(opt.id);
        });
        dropdown.append(item);
      });
    }

    dropdownOpen = true;
    dropdown.hidden = false;
    modelInput.setAttribute('aria-expanded', 'true');
  };

  const updateActiveOption = (): void => {
    const items = dropdown.querySelectorAll('.combobox-option');
    items.forEach((node, idx) => {
      const isActive = idx === activeIndex;
      node.className = isActive
        ? 'combobox-option combobox-option--active'
        : 'combobox-option';
      node.setAttribute('aria-selected', String(isActive));
      if (isActive && node instanceof HTMLElement) {
        node.scrollIntoView({ block: 'nearest' });
      }
    });
  };

  modelInput.addEventListener('focus', () => {
    // On focus, show full list if current value is an exact match so browsing is effortless.
    const exactMatch = allModels.some((m) => m.id === modelInput.value.trim());
    renderDropdown(exactMatch ? '' : modelInput.value);
  });

  modelInput.addEventListener('input', () => {
    renderDropdown(modelInput.value);
  });

  modelInput.addEventListener('blur', () => {
    closeDropdown();
  });

  modelInput.addEventListener('keydown', (e) => {
    if (!dropdownOpen) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        renderDropdown('');
      }
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeDropdown();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filteredModels.length > 0) {
        activeIndex = (activeIndex + 1) % filteredModels.length;
        updateActiveOption();
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filteredModels.length > 0) {
        activeIndex =
          (activeIndex - 1 + filteredModels.length) % filteredModels.length;
        updateActiveOption();
      }
      return;
    }
    if (e.key === 'Enter' && activeIndex >= 0) {
      const chosen = filteredModels[activeIndex];
      if (chosen) {
        e.preventDefault();
        selectModel(chosen.id);
      }
    }
  });

  toggleBtn.addEventListener('mousedown', (e) => {
    e.preventDefault();
    if (dropdownOpen) {
      closeDropdown();
    } else {
      modelInput.focus();
      renderDropdown('');
    }
  });

  combobox.append(modelInput, toggleBtn, dropdown);
  modelGroup.append(modelLabelRow, combobox);

  const loadModelCatalog = (forceRefresh = false): void => {
    if (!callbacks.hasPermission()) {
      modelStatusEl.textContent = 'Popular defaults';
      return;
    }
    modelStatusEl.textContent = 'Loading models…';
    const currentKey = keyInput.value.trim();
    void fetchOpenRouterModels(forceRefresh, currentKey || undefined).then(
      ({ models, isLive, scopedToUser }) => {
        if (disposed || !container.isConnected) {
          return;
        }
        allModels = models;
        modelStatusEl.replaceChildren();
        if (isLive) {
          const label = scopedToUser
            ? `${models.length} accessible · `
            : `${models.length} models · `;
          modelStatusEl.append(document.createTextNode(label));
          const refreshBtn = el('button', 'model-refresh-btn', 'Refresh');
          refreshBtn.type = 'button';
          refreshBtn.addEventListener('click', () => {
            loadModelCatalog(true);
          });
          modelStatusEl.append(refreshBtn);
        } else {
          modelStatusEl.textContent = 'Popular defaults';
        }
        if (dropdownOpen) {
          const exactMatch = allModels.some(
            (m) => m.id === modelInput.value.trim(),
          );
          renderDropdown(exactMatch ? '' : modelInput.value);
        }
      },
    );
  };

  const keyGroup = el('div', 'field-group');
  keyGroup.append(el('label', 'field-label', 'OpenRouter API Key'));
  const keyInput = el('input', 'field-input');
  keyInput.type = 'password';
  keyInput.placeholder = 'sk-or-v1-...';
  keyInput.autocomplete = 'off';
  keyInput.value = initial.apiKey;
  keyGroup.append(keyInput);

  loadModelCatalog(false);

  const webSearchLabel = el('label', 'toggle-label');
  const webSearchInput = el('input');
  webSearchInput.type = 'checkbox';
  webSearchInput.checked = initial.webSearch;
  webSearchLabel.append(
    webSearchInput,
    document.createTextNode('Enable web search in Ask AI (opt-in)'),
  );

  const errorEl = el('p', 'settings-error', '');
  errorEl.hidden = true;

  const showError = (msg: string): void => {
    errorEl.textContent = msg;
    errorEl.hidden = false;
  };

  const clearError = (): void => {
    errorEl.textContent = '';
    errorEl.hidden = true;
  };

  const privacyNote = el(
    'p',
    'settings-note',
    'Off = Static score. On = Dynamic score sends hostnames & TLS metadata only to openrouter.ai. Ask AI also sends your questions (and sends queries to web search providers only if web search is checked).',
  );

  const actions = el('div', 'settings-actions');
  const clearBtn = el('button', 'btn btn-secondary btn-compact', 'Clear');
  clearBtn.type = 'button';

  const closeBtn = el('button', 'btn btn-secondary btn-compact', 'Cancel');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => {
    disposed = true;
    callbacks.onClose();
  });

  const saveBtn = el('button', 'btn btn-primary btn-compact', 'Save');
  saveBtn.type = 'submit';

  const setBusy = (nextBusy: boolean): void => {
    busy = nextBusy;
    clearBtn.disabled = nextBusy;
    saveBtn.disabled = nextBusy;
    closeBtn.disabled = nextBusy;
  };

  clearBtn.addEventListener('click', () => {
    if (busy) {
      return;
    }
    clearError();
    setBusy(true);
    void (async () => {
      try {
        const { permissionRemoved } = await clearOpenRouterConfig();
        callbacks.onConfigChanged(null, !permissionRemoved);
        if (!permissionRemoved) {
          showError(
            'Settings cleared, but OpenRouter host permission could not be revoked automatically.',
          );
          return;
        }
        disposed = true;
        callbacks.onClose();
      } catch {
        showError('Could not clear OpenRouter settings.');
      } finally {
        setBusy(false);
      }
    })();
  });

  actions.append(clearBtn, closeBtn, saveBtn);

  form.append(
    header,
    modelGroup,
    keyGroup,
    webSearchLabel,
    errorEl,
    privacyNote,
    actions,
  );

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (busy) {
      return;
    }
    clearError();
    closeDropdown();

    const enabled = enabledInput.checked;
    const model = modelInput.value.trim();
    const apiKey = keyInput.value.trim();
    const webSearch = webSearchInput.checked;

    if (!enabled) {
      setBusy(true);
      void (async () => {
        try {
          const disabledConfig: OpenRouterConfig = {
            enabled: false,
            model,
            apiKey,
            webSearch,
          };
          await saveOpenRouterConfig(disabledConfig);
          callbacks.onConfigChanged(disabledConfig, callbacks.hasPermission());
          disposed = true;
          callbacks.onClose();
        } catch {
          showError('Could not save settings.');
        } finally {
          setBusy(false);
        }
      })();
      return;
    }

    if (!model) {
      showError('Enter an OpenRouter model ID (e.g., google/gemini-2.5-flash).');
      return;
    }

    if (!apiKey) {
      showError('Enter your OpenRouter API key.');
      return;
    }

    const nextConfig: OpenRouterConfig = {
      enabled: true,
      model,
      apiKey,
      webSearch,
    };

    setBusy(true);
    // Invoke permissions.request synchronously within the submit user gesture while
    // dispatching config persistence in parallel so settings survive macOS popup dismissal.
    const savePromise = saveOpenRouterConfig(nextConfig);
    const permPromise = callbacks.hasPermission()
      ? Promise.resolve(true)
      : requestOpenRouterPermission();

    void (async () => {
      try {
        const [, granted] = await Promise.all([savePromise, permPromise]);
        callbacks.onConfigChanged(nextConfig, granted);
        if (!granted) {
          showError(
            `Host permission was denied for ${OPENROUTER_ORIGIN_PATTERN}.`,
          );
          return;
        }
        disposed = true;
        callbacks.onClose();
      } catch {
        showError('Failed to save settings or request OpenRouter permission.');
      } finally {
        setBusy(false);
      }
    })();
  });

  container.append(form);
}
