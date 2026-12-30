/* 여러 탭이 함께 쓰는 부품 */
import { $, el, fill, icon, setAttr, setText } from './dom.js';
import { SEVERITY, STATUS, count, excerpt, hangul, pieces, shownStatus } from './format.js';

/* ───── 표시 ───── */
/* 판정 표시. 점검 중이면 이전 판정을 도움말에 남김 */
export function statusBadge(value) {
  const status = typeof value === 'string' ? value : shownStatus(value);
  const before = typeof value === 'string' || status === value.state.status ? null : `이전 판정 ${STATUS[value.state.status] || value.state.status}`;
  return el('span', { class: ['v', status], title: before }, STATUS[status] || status);
}

export const severityLabel = (severity, long = false) => el('span', { class: ['sev', severity === 'high' && 's0'] }, `${long ? '심각도 ' : ''}${SEVERITY[severity] || severity}`);
export const dot = (kind = '') => el('i', { class: ['dot', kind], 'aria-hidden': 'true' });
export const tag = (text, tip = null) => el('span', { class: 'tag', 'data-tip': tip }, text);
export const manualTag = () => el('span', { class: 'man' }, '[수동]');

/* 값의 원문. 서버가 알려 준 노출 구간만 노란색으로 표시하고 글자는 바꾸지 않음 */
export const marked = (text, spans) => pieces(text, spans).map((part) => (part.hit ? el('mark', null, part.text) : part.text));
export const markedValue = ({ value, exposed }) => (exposed ? el('mark', null, value) : String(value ?? ''));

/* 글꼴 선택: 한글 문장은 본문 글꼴, 코드와 값은 고정폭 글꼴 */
export const fontOf = (text) => (hangul(String(text ?? '').slice(0, 1)) ? 'k' : 'm');

/* ───── 알림 ───── */
/* 화면 읽기 프로그램에만 전하는 알림 */
export function announce(text) {
  const live = $('#live');
  if (!live) return;
  live.textContent = '';
  setTimeout(() => { live.textContent = text; }, 30);
}

let toastTimer = 0, undoAction = null;
const TOAST_MS = 5000;

function hideToast() {
  clearTimeout(toastTimer);
  undoAction = null;
  $('#toast').hidden = true;
}

/* 화면 아래 알림. undo 를 주면 되돌리기 단추와 Ctrl+Z 사용 가능. 마우스나 초점이 있는 동안에는 사라지지 않음 */
export function toast(text, undo = null) {
  const node = $('#toast');
  undoAction = undo;
  fill(node, el('span', null, text), undo && el('button', { type: 'button', 'data-tip': 'Ctrl+Z', on: { click: undoToast } }, '되돌리기'));
  node.hidden = false;
  announce(undo ? `${text}. 되돌리기 가능` : text);
  const wait = () => { clearTimeout(toastTimer); toastTimer = setTimeout(hideToast, TOAST_MS); };
  node.onmouseenter = node.onfocusin = () => clearTimeout(toastTimer);
  node.onmouseleave = node.onfocusout = wait;
  wait();
}

/* 되돌릴 것이 있으면 되돌리고 true */
export function undoToast() {
  const action = undoAction;
  if (!action) return false;
  hideToast();
  action();
  return true;
}

/* 창을 연 단추로 초점을 되돌리는 함수. 창이 열린 동안 새 자료가 와서 단추를 다시 그렸으면 같은 자리의 같은 단추(data-key)를 찾음 */
export function focusReturn() {
  const from = document.activeElement, keyed = from && from.closest('[data-key]'), host = keyed && keyed.parentElement.closest('[id]');
  return () => {
    const next = from && from.isConnected ? from : keyed && host && [...((document.getElementById(host.id) || document).querySelectorAll('[data-key]'))].find((node) => node.dataset.key === keyed.dataset.key);
    if (next) next.focus({ preventScroll: true });
  };
}

/* ───── 확인 창 ───── */
function openDialog(title, body, buttons) {
  return new Promise((resolve) => {
    const back = focusReturn();
    const node = el('dialog', { class: 'dialog', 'aria-labelledby': 'dialog-title' },
      el('h2', { id: 'dialog-title' }, title),
      el('div', { class: 'dialog-b' }, (Array.isArray(body) ? body : [body]).map((part) => (typeof part === 'string' ? el('p', null, part) : part))),
      el('div', { class: 'dialog-f' }, buttons.map(([label, value, cls]) => el('button', { type: 'button', class: ['btn', cls], on: { click: () => node.close(value) } }, label))));
    node.addEventListener('close', () => { node.remove(); back(); resolve(node.returnValue === 'yes'); });
    document.body.append(node);
    node.showModal();
    node.querySelector('.dialog-f .btn').focus();
  });
}

/* 값을 입력받아 실행하는 창. submit 이 실패하면 창을 닫지 않고 까닭을 보임. 실행했으면 submit 의 결과, 닫았으면 null 을 돌려줌 */
export function formDialog({ title, body, yes = '실행', danger = false, submit }) {
  return new Promise((resolve) => {
    const back = focusReturn(), trouble = el('div', { class: 'dialog-e', role: 'alert', hidden: true });
    let result = null, busy = false;
    const done = el('button', { type: 'submit', class: ['btn', danger ? 'bad' : 'pri'] }, yes);
    const form = el('form', { on: { submit: async (event) => {
      event.preventDefault();
      if (busy) return;
      busy = done.disabled = true;
      trouble.hidden = true;
      try { result = { value: await submit(form) }; node.close(); } catch (error) {
        fill(trouble, el('p', null, error.message), (error.issues || []).slice(0, 20).map((issue) => el('p', { class: 'dim' }, [issue.line && `${issue.line}번째 줄: `, issue.message])));
        trouble.hidden = false;
        trouble.scrollIntoView({ block: 'nearest' });
      } finally { busy = done.disabled = false; }
    } } },
    el('h2', { id: 'dialog-title' }, title),
    el('div', { class: 'dialog-b' }, (Array.isArray(body) ? body : [body]).map((part) => (typeof part === 'string' ? el('p', null, part) : part)), trouble),
    el('div', { class: 'dialog-f' }, el('button', { type: 'button', class: 'btn', on: { click: () => node.close() } }, '취소'), done));
    const node = el('dialog', { class: 'dialog', 'aria-labelledby': 'dialog-title' }, form);
    node.addEventListener('close', () => { node.remove(); back(); resolve(result && result.value); });
    document.body.append(node);
    node.showModal();
    (node.querySelector('.dialog-b input:not([type=radio]), .dialog-b input:checked, .dialog-b select, .dialog-b textarea') || done).focus();
  });
}

/* 창의 입력 칸: 이름, 칸, 설명 */
export const field = (label, control, about = '') => el('label', { class: 'field' }, el('b', null, label), control, about && el('span', null, about));
export const choices = (name, options, value) => el('div', { class: 'choices', role: 'radiogroup' }, options.map(([key, label, about]) => el('label', { class: 'choice' },
  el('input', { type: 'radio', name, value: key, checked: key === value }), el('span', null, el('b', null, label), about && el('span', null, about)))));

/* 실행 전 확인. 취소가 처음 초점이라 Enter 를 잘못 눌러도 실행되지 않음 */
export const confirmDialog = ({ title, body, yes = '실행', danger = false }) => openDialog(title, body, [['취소', 'no', ''], [yes, 'yes', danger ? 'bad' : 'pri']]);
export const messageDialog = ({ title, body }) => openDialog(title, body, [['닫기', 'no', '']]);

/* ───── 도움말 ───── */
/* data-tip 이 있는 요소에 마우스나 초점이 오면 표시. 화면 읽기에는 aria-label 과 본문으로 같은 내용을 전함 */
export function setupTips() {
  const tip = $('#tip');
  const hide = () => { tip.hidden = true; };
  const show = (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-tip]') : null;
    if (!target) { hide(); return; }
    tip.textContent = target.dataset.tip;
    tip.hidden = false;
    const box = target.getBoundingClientRect(), below = box.bottom + 7 + tip.offsetHeight <= window.innerHeight;
    tip.style.setProperty('left', `${Math.max(6, Math.min(window.innerWidth - tip.offsetWidth - 6, box.left))}px`);
    tip.style.setProperty('top', `${below ? box.bottom + 7 : Math.max(6, box.top - tip.offsetHeight - 7)}px`);
  };
  document.addEventListener('mouseover', show);
  document.addEventListener('focusin', (event) => { if (event.target instanceof Element && event.target.matches(':focus-visible')) show(event); });
  document.addEventListener('focusout', hide);
  document.addEventListener('mousedown', hide);
  document.addEventListener('scroll', hide, true);
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') hide(); });
}

/* ───── 입력 ───── */
/* 여러 개 가운데 하나를 고르는 단추 묶음. options: [[값, 이름, 개수?]] */
/* line: 화면 안의 큰 갈래에 쓰는 밑줄 탭 */
export function segmented({ label, options, value, onChange, full = false, line = false }) {
  const node = el('div', { class: ['seg', full && 'full', line && 'line'], role: 'group', 'aria-label': label });
  let current = value;
  const buttons = new Map();
  const api = {
    node,
    get value() { return current; },
    set(next) { current = next; for (const [key, button] of buttons) setAttr(button, 'aria-pressed', String(key === current)); },
    counts(next) { for (const [key, button] of buttons) if (next[key] !== undefined) setText(button.lastElementChild, count(next[key])); },
  };
  for (const [key, name, amount] of options) {
    const button = el('button', { type: 'button', on: { click: () => { if (key !== current) { api.set(key); onChange(key); } } } }, name, amount !== undefined && el('span', { class: 'c' }, count(amount)));
    buttons.set(key, button);
    node.append(button);
  }
  api.set(current);
  return api;
}

/* 찾기 칸. '/' 키로 초점을 옮기는 칸은 main 을 true 로 둠 */
export function searchField({ label, value = '', onInput, main = true }) {
  const input = el('input', { type: 'text', placeholder: label, 'aria-label': label, value, autocomplete: 'off', spellcheck: 'false', 'data-search': main ? '' : null, on: { input: () => onInput(input.value) } });
  return { node: el('label', { class: 'find' }, icon('find', 14), input), input };
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* https 나 localhost 가 아닌 주소에서는 아래 방식 사용 */ }
  const area = el('textarea', { class: 'offscreen', readOnly: true, value: text, 'aria-hidden': 'true' });
  const back = document.activeElement;
  document.body.append(area);
  area.select();
  const done = document.execCommand('copy');
  area.remove();
  if (back) back.focus({ preventScroll: true });
  return done;
}

/* text 는 글자나 글자를 돌려주는 함수 */
export function copyButton(text, label = '복사') {
  let timer = 0;
  const button = el('button', { type: 'button', class: 'link', 'aria-label': typeof text === 'string' && text ? `${label}: ${excerpt(text, 60)}` : null, on: { click: async () => {      // 화면에 같은 이름의 단추가 여럿이라 무엇을 복사하는지 함께 읽어 줌
    const done = await copyText(typeof text === 'function' ? text() : text);
    setText(button, done ? '복사함' : '복사 실패');
    announce(button.textContent);
    clearTimeout(timer);
    timer = setTimeout(() => setText(button, label), 1200);
  } } }, label);
  return button;
}

/* 긴 값: 앞부분만 보이고 펼칠 수 있으며 복사는 항상 전체 */
export function valueField({ value, spans = [], limit = 2000, all = '전체 보기' }) {
  const text = String(value ?? ''), long = text.length > limit;
  const body = el('div', { class: 'big' });
  const show = (whole) => fill(body, marked(whole ? text : text.slice(0, limit), spans), !whole && '…');
  show(!long);
  const more = long && el('button', { type: 'button', class: 'link', 'aria-expanded': 'false', on: { click: () => {
    const open = more.getAttribute('aria-expanded') !== 'true';
    setAttr(more, 'aria-expanded', String(open));
    setText(more, open ? '줄여 보기' : `${all}, ${count(text.length)}자`);
    show(open);
  } } }, `${all}, ${count(text.length)}자`);
  return el('div', { class: 'value' }, body, el('div', { class: 'value-f' }, more, copyButton(text)));
}

/* 명령 상자. 줄이 바뀌어도 옵션과 그 값이 갈라지지 않게 묶음 */
export const command = (text) => el('div', { class: 'cmd' }, el('span', null, String(text).split(/ (?=-)/).flatMap((part, i) => [i ? ' ' : '', el('span', { class: 'op' }, part)])), copyButton(text));

/* ───── 빈 화면, 읽는 중, 오류 ───── */
const button = (action) => action && el('button', { type: 'button', class: 'btn', on: { click: action.run } }, action.label);
export const emptyState = (title, text = '', action = null) => el('div', { class: 'none' }, el('b', null, title), text && el('p', null, text), button(action));
export const loadingState = (text = '읽는 중') => el('div', { class: 'none load', role: 'status' }, el('i', { class: 'spin', 'aria-hidden': 'true' }), text);
export const errorState = (title, detail, retry = null) => el('div', { class: 'none err', role: 'alert' }, el('b', null, title), el('p', { title: detail }, excerpt(detail, 300)), button(retry && { label: '다시 읽기', run: retry }));

/* ───── 화면 나누기 ───── */
const saved = (key) => { try { return Number(localStorage.getItem(key)) || 0; } catch { return 0; } };
const save = (key, value) => { try { if (value) localStorage.setItem(key, String(value)); else localStorage.removeItem(key); } catch { /* 저장이 막힌 브라우저에서는 이번 화면에만 적용 */ } };

/* 칸 경계를 끌거나 방향키로 옮김. 두 번 누르면 처음 폭. 폭은 브라우저에 기억 */
function handle(split, name, side, first, label) {
  const key = `xraygun-width-${name}-${side}`, min = 180, variable = `--${side}`;
  let width = saved(key) || first;
  const limit = () => Math.max(min, Math.round(split.clientWidth * 0.45) || 700);
  const node = el('div', { class: ['grip', side], role: 'separator', 'aria-orientation': 'vertical', 'aria-label': label, tabIndex: 0 });
  const apply = (next, keep = true) => {
    width = Math.round(Math.min(limit(), Math.max(min, next)));
    split.style.setProperty(variable, `${width}px`);
    setAttr(node, 'aria-valuenow', width); setAttr(node, 'aria-valuemin', min); setAttr(node, 'aria-valuemax', limit());
    if (keep) save(key, width === first ? 0 : width);
  };
  const toward = side === 'left' ? 1 : -1;
  node.addEventListener('pointerdown', (event) => {
    const start = event.clientX, from = width;
    node.setPointerCapture(event.pointerId);
    const move = (e) => apply(from + (e.clientX - start) * toward);
    node.addEventListener('pointermove', move);
    node.addEventListener('lostpointercapture', () => node.removeEventListener('pointermove', move), { once: true });
  });
  node.addEventListener('dblclick', () => apply(first));
  node.addEventListener('keydown', (event) => {
    const step = { ArrowLeft: -16, ArrowRight: 16 }[event.key];
    if (step) { event.preventDefault(); event.stopPropagation(); apply(width + step * toward); } else if (event.key === 'Home') { event.preventDefault(); apply(first); }
  });
  if (saved(key)) split.style.setProperty(variable, `${width}px`);
  setAttr(node, 'aria-valuenow', width); setAttr(node, 'aria-valuemin', min);
  return node;
}

/* 왼쪽 목록, 가운데, 오른쪽 자세히. 왼쪽이나 오른쪽은 없어도 됨.
   closable 이면 오른쪽은 닫힌 채 시작하고 node.showRight(true) 로 엶. 닫기 단추로 닫으면 onClose 를 부름 */
export function splitPanes({ name, left = null, main, right = null, leftWidth = 296, rightWidth = 340, leftLabel = '목록', rightLabel = '자세히', closable = false, onClose = null }) {
  const node = el('div', { class: ['split', left && 'has-left', right && 'has-right'], style: { '--left': `${leftWidth}px`, '--right': `${rightWidth}px` } });
  const pane = (cls, label, child, grip) => el('section', { class: ['pane', cls], 'aria-label': label }, grip, child);
  if (left) node.append(pane('pane-l', leftLabel, left, handle(node, name, 'left', leftWidth, `${leftLabel} 폭`)));
  node.append(el('div', { class: 'pane pane-m' }, main));
  if (right) node.append(pane('pane-r', rightLabel, right, handle(node, name, 'right', rightWidth, `${rightLabel} 폭`)));
  if (right && closable) {
    const shut = () => { node.showRight(false); if (onClose) onClose(); };
    node.lastChild.append(el('button', { type: 'button', class: 'shut', 'aria-label': `${rightLabel} 닫기`, 'data-tip': '닫기 (Esc)', on: { click: shut } }, icon('x', 16)));
    node.lastChild.addEventListener('keydown', (event) => { if (event.key === 'Escape' && !event.defaultPrevented) { event.preventDefault(); event.stopPropagation(); shut(); } });
    node.showRight = (on) => node.classList.toggle('right-off', !on);
    node.showRight(false);
  }
  return node;
}

/* ───── 방향키 이동 ───── */
/* 여러 단추 가운데 하나만 Tab 순서에 두고 방향키로 옮김. 줄이 바뀌면 화면에서 가장 가까운 칸으로 이동 */
export function roving(root, selector, { horizontal = true, vertical = true, onMove = null } = {}) {
  const all = () => [...root.querySelectorAll(selector)].filter((node) => node.offsetParent !== null);
  const set = (node) => { for (const item of all()) item.tabIndex = item === node ? 0 : -1; };
  root.addEventListener('focusin', (event) => { const node = event.target.closest(selector); if (node) set(node); });
  root.addEventListener('keydown', (event) => {
    const now = event.target.closest(selector);
    if (!now || event.ctrlKey || event.metaKey || event.altKey) return;
    const items = all(), at = items.indexOf(now);
    let next = null;
    if (horizontal && event.key === 'ArrowRight') next = items[at + 1];
    else if (horizontal && event.key === 'ArrowLeft') next = items[at - 1];
    else if (event.key === 'Home') [next] = items;
    else if (event.key === 'End') next = items[items.length - 1];
    else if (vertical && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      const box = now.getBoundingClientRect(), down = event.key === 'ArrowDown';
      let best = Infinity;
      for (const item of items) {
        const b = item.getBoundingClientRect(), dy = down ? b.top - box.top : box.top - b.top, score = dy * 1000 + Math.abs(b.left - box.left);
        if (dy > 2 && score < best) { best = score; next = item; }
      }
    } else return;
    event.preventDefault();
    event.stopPropagation();
    if (next) { set(next); next.focus(); next.scrollIntoView({ block: 'nearest', inline: 'nearest' }); if (onMove) onMove(next); }
  });
  return { reset() { const items = all(); if (items.length && !items.some((node) => node.tabIndex === 0)) set(items[0]); else if (items.length) set(items.find((node) => node.tabIndex === 0)); } };
}
