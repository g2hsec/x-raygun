/* 화면 요소를 만드는 도우미.
   점검 대상 앱의 값은 공격자가 고를 수 있으므로 문자열을 HTML 로 해석하는 경로(innerHTML 등)를 이 파일에도, 다른 파일에도 두지 않음. */
import { safeHref } from './format.js';

const SVG = 'http://www.w3.org/2000/svg';
const PROPERTIES = new Set(['value', 'checked', 'disabled', 'hidden', 'readOnly', 'open', 'selected', 'htmlFor', 'tabIndex', 'scrollTop']);

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/* 뒤의 글 순서를 뒤집는 글자는 코드로 적음. 그대로 두면 txt.exe 가 exe.txt 로 보여 값을 잘못 읽게 됨 */
const REVERSING = /[\u202b\u202d\u202e\u2067]/g;
export const inOrder = (text) => String(text).replace(REVERSING, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase()}]`);

const nodes = (children) => children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false && child !== true)
  .map((child) => (child instanceof Node ? child : document.createTextNode(inOrder(child))));

/* el('a', {class: ['link', on && 'on'], href, data: {id}, on: {click}, style: {width}}, 자식...) */
export function el(tag, props = null, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === 'class') node.className = Array.isArray(value) ? value.filter(Boolean).join(' ') : value;
    else if (name === 'text') node.textContent = inOrder(value);
    else if (name === 'data') { for (const [key, part] of Object.entries(value)) if (part !== null && part !== undefined) node.dataset[key] = part; }
    else if (name === 'on') { for (const [event, handler] of Object.entries(value)) node.addEventListener(event, handler); }
    else if (name === 'style') { for (const [key, part] of Object.entries(value)) node.style.setProperty(key, part); }
    else if (PROPERTIES.has(name)) node[name] = value;
    else if (/^on/i.test(name) || name === 'srcdoc') throw new Error(`허용하지 않는 속성: ${name}`);
    else if (name === 'href' || name === 'src') { const url = safeHref(value, document.baseURI); if (url) node.setAttribute(name, url); }
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...nodes(children));
  return node;
}

export function fill(node, ...children) {
  node.replaceChildren(...nodes(children));
  return node;
}

export const clear = (node) => fill(node);

/* 같은 값이면 쓰지 않아 선택 영역과 화면 읽기 위치가 풀리지 않음 */
export function setText(node, text) {
  const next = text === null || text === undefined ? '' : inOrder(text);
  if (node && node.textContent !== next) node.textContent = next;
}

export function setAttr(node, name, value) {
  if (value === null || value === undefined || value === false) { if (node.hasAttribute(name)) node.removeAttribute(name); return; }
  const next = value === true ? '' : String(value);
  if (node.getAttribute(name) !== next) node.setAttribute(name, next);
}

const drawn = new WeakMap();

/* 자료가 바뀐 구역만 다시 그림. 초점이 구역 안에 있으면 같은 data-key 를 가진 새 요소로 옮김 */
export function draw(host, data, build) {
  const mark = JSON.stringify(data);
  if (drawn.get(host) === mark) return false;
  drawn.set(host, mark);
  const active = host.contains(document.activeElement) ? document.activeElement.closest('[data-key]') : null;
  const key = active && host.contains(active) ? active.dataset.key : null;
  fill(host, build(data));
  if (key !== null) { const next = $$('[data-key]', host).find((node) => node.dataset.key === key); if (next) next.focus({ preventScroll: true }); }
  return true;
}

const kept = new WeakMap();

/* 목록을 다시 만들지 않고 같은 키의 노드를 재사용 (초점, 선택, 스크롤 유지) */
export function reconcile(parent, items, keyOf, make, patch = null) {
  const old = kept.get(parent) || new Map();
  const next = new Map();
  let at = parent.firstChild;
  for (const item of items) {
    const key = keyOf(item);
    if (next.has(key)) continue;
    const node = old.get(key) || make(item);
    if (patch) patch(node, item);
    next.set(key, node);
    if (node === at) at = at.nextSibling; else parent.insertBefore(node, at);
  }
  while (at) { const gone = at; at = at.nextSibling; gone.remove(); }
  kept.set(parent, next);
}

const ICONS = {
  find: 'M2.4 7a4.6 4.6 0 1 0 9.2 0a4.6 4.6 0 1 0-9.2 0m8.2 3.6 3.4 3.4',
  car: 'm6 3.6 4.4 4.4L6 12.4',
  x: 'm4.5 4.5 7 7M11.5 4.5l-7 7',
  up: 'M4 9.6 8 5.6l4 4',
  down: 'm4 6.4 4 4 4-4',
  vertical: 'M5 13V3M2.6 5.4 5 3l2.4 2.4M11 3v10m-2.4-2.4L11 13l2.4-2.4',
  horizontal: 'M13 5H3m2.4-2.4L3 5l2.4 2.4M3 11h10m-2.4-2.4L13 11l-2.4 2.4',
};

export function icon(name, size = 16, cls = '') {
  const svg = document.createElementNS(SVG, 'svg');
  const attrs = { class: cls || null, width: size, height: size, viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.4',
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false' };
  for (const [key, value] of Object.entries(attrs)) if (value !== null) svg.setAttribute(key, value);
  const path = document.createElementNS(SVG, 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}
