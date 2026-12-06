import { SCORING_RULES_SECTIONS } from '../core/chat.js';
import { el } from './dom.js';

export function renderRulesPanel(
  container: HTMLElement,
  onClose: () => void,
): void {
  container.replaceChildren();

  const header = el('div', 'rules-header');
  header.append(el('h2', 'rules-title', 'How Scoring Works'));
  const closeBtn = el('button', 'btn btn-secondary btn-compact', 'Close');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', onClose);
  header.append(closeBtn);

  const body = el('div', 'rules-body');
  for (const section of SCORING_RULES_SECTIONS) {
    const block = el('div');
    block.append(el('h3', 'rules-section-title', section.title));
    const list = el('ul', 'rules-list');
    for (const item of section.items) {
      list.append(el('li', undefined, item));
    }
    block.append(list);
    body.append(block);
  }

  const footnote = el(
    'p',
    'rules-footnote',
    'These exact rules are also sent as static system context to OpenRouter.',
  );

  container.append(header, body, footnote);
}
