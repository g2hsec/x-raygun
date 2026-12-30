/* 표. 보이는 줄만 만들어 수천 줄에서도 느려지지 않고, 줄 높이가 서로 달라도 위치가 맞음.
   mode 'cell' 은 칸 단위(저장소), 'row' 는 줄 단위(호출, 요청) 선택 */
import { el, fill, icon, setAttr } from './dom.js';
import { hangul, pieces } from './format.js';
import { copyText, toast } from './ui.js';

const LINE = 44, HEAD = 42, OVER = 8, NARROW = 64, FIT = 320, WIDE = 440, WIDEST = 720;
let serial = 0;

const sizeOf = (text) => text.length + (hangul(text) ? text.length * 0.7 : 0);
const textOf = (column, row) => {
  const value = column.value ? column.value(row) : row[column.key];
  return value && typeof value === 'object' && !(value instanceof Node) ? value : { text: value };
};

function compare(a, b) {
  const x = String(a ?? ''), y = String(b ?? '');
  if (x === '' || y === '') return (x === '') - (y === '');
  return !Number.isNaN(Number(x)) && !Number.isNaN(Number(y)) ? Number(x) - Number(y) : x.localeCompare(y, 'ko');
}

/* columns: [{key, label, type?, num?, sans?, width?, grow?, wrap?, sortable?, value?(row) → 글자 또는 {text, spans, dim, cls}, render?(row) → 노드}]
   onSort 를 주면 줄 순서를 표가 바꾸지 않고, 머리글을 누를 때 고른 열과 방향({col, column, dir} 또는 null)만 알림 */
export function dataGrid({ label, columns = [], rows = [], mode = 'cell', numbers = false, rowKey = null, rowClass = null, onSelect = null, onOpen = null, onSort = null, empty = null }) {
  const id = `grid${serial += 1}`, cells = mode === 'cell';
  const colgroup = el('colgroup'), head = el('thead'), body = el('tbody');
  const table = el('table', { class: ['g', cells ? 'cells' : 'lines'], role: 'presentation' }, colgroup, head, body);
  const none = el('div', { class: 'grid-none', hidden: true });
  const node = el('div', { class: ['grid', 'scroll'], role: 'grid', 'aria-label': label, tabIndex: 0 }, table, none);
  const padTop = el('tr', { class: 'pad', 'aria-hidden': 'true' }, el('td')), padEnd = el('tr', { class: 'pad', 'aria-hidden': 'true' }, el('td'));
  let source = [], view = [], keys = [], place = new Map(), tops = new Float64Array(1), widths = [], sizes = [], shown = new Map(), range = [0, 0];
  let sort = null, picked = null, column = 0, hits = null, tall = 0;
  const heights = new Map();                 // 줄 키 → 실제 높이. 줄바꿈하는 열이 있을 때만 사용
  const wraps = () => columns.some((c, i) => c.wrap || (widths[i] || {}).wrap);
  const keyOf = (row, index) => (rowKey ? rowKey(row) : index);

  /* ───── 위치 계산 ───── */
  function layout() {
    tops = new Float64Array(view.length + 1);
    for (let i = 0; i < view.length; i += 1) tops[i + 1] = tops[i] + (heights.get(keys[i]) || LINE);
  }
  function at(y) {
    let low = 0, high = view.length;
    while (low < high) { const mid = (low + high) >> 1; if (tops[mid + 1] <= y) low = mid + 1; else high = mid; }
    return Math.min(low, Math.max(0, view.length - 1));
  }

  /* ───── 열 폭 ───── */
  /* 가장 긴 값 몇 개만 재서 폭을 정함. 줄이 화면에 드나들어도 폭이 흔들리지 않게 고정 */
  function measure() {
    const pen = document.createElement('canvas').getContext('2d');
    /* 글꼴과 여백은 실제 칸과 머리글에서 읽음. 숫자를 따로 적으면 CSS 를 바꿨을 때 값이 잘림 */
    const cell = el('td', { class: 'm' }), title = el('th', null, el('small')), probe = [el('tr', { hidden: true }, cell), el('tr', { hidden: true }, title)];
    body.append(probe[0]); head.append(probe[1]);
    const [body1, head1, type1] = [cell, title, title.firstChild].map((one) => { const s = getComputedStyle(one); return { font: `${s.fontWeight} ${s.fontSize} ${s.fontFamily}`, pad: (parseFloat(s.paddingLeft) || 0) + (parseFloat(s.paddingRight) || 0) }; });
    for (const row of probe) row.remove();
    const wideOf = (font, text) => { pen.font = font; return pen.measureText(text).width; };
    sizes = columns.map(() => Infinity);
    widths = columns.map((c, i) => {
      if (c.width || c.grow) return { width: c.width || null };
      const longest = [];
      for (const row of source) {
        const text = String(textOf(c, row).text ?? ''), size = sizeOf(text);
        if (longest.length < 3 || size > longest[0][0]) { longest.push([size, text]); longest.sort((a, b) => a[0] - b[0]); if (longest.length > 3) longest.shift(); }
      }
      sizes[i] = longest.length ? longest[longest.length - 1][0] : 0;
      const value = Math.max(0, ...longest.map(([, text]) => wideOf(body1.font, text.slice(0, 400)) * (text.length > 400 ? text.length / 400 : 1))) + body1.pad;
      const name = wideOf(c.type ? body1.font.replace(/^\S+/, '600') : head1.font, c.label) + (c.type ? wideOf(type1.font, c.type) + 10 : 0) + (c.sortable === false ? 0 : 16) + head1.pad;
      const width = Math.ceil(Math.max(value, name)) + 6;          // 6 은 칸 사이 선과 노출된 값 표시의 여백
      return width > WIDE ? { width: Math.min(width, WIDEST), wrap: width > WIDEST } : { width: Math.max(NARROW, width) };
    });
    /* 칸 단위 표가 화면보다 넓으면 긴 값이 있는 열을 줄바꿈해 좁힘. 12 는 세로 스크롤 막대 자리 */
    let over = cells && node.clientWidth ? widths.reduce((sum, w) => sum + (w.width || 0), numbers ? 52 : 0) - node.clientWidth + (source.length * LINE + HEAD > node.clientHeight ? 12 : 0) : 0;
    for (const w of widths.filter((one) => one.width > WIDE).sort((a, b) => b.width - a.width)) {
      if (over <= 0) break;
      const cut = Math.min(over, w.width - FIT);
      Object.assign(w, { width: w.width - cut, wrap: true });
      over -= cut;
    }
  }

  /* 폭을 정한 뒤에 더 긴 값이 들어왔는지. 실시간으로 바뀐 값이 잘려 보이지 않게 함 */
  const outgrown = () => columns.some((c, i) => sizes[i] < Infinity && source.some((row) => sizeOf(String(textOf(c, row).text ?? '')) > sizes[i]));

  const headAt = (i) => head.querySelector(`[data-key="sort${i}"]`);

  function drawHead() {
    const active = head.contains(document.activeElement) ? document.activeElement.dataset.key : '';
    const total = (numbers ? 52 : 0) + widths.reduce((sum, w) => sum + (w.width || 0), 0);
    fill(colgroup, numbers && el('col', { style: { width: '52px' } }), widths.map((w) => el('col', w.width ? { style: { width: `${w.width}px` } } : null)), cells && el('col'));
    table.style.setProperty('min-width', `${total}px`);
    const mark = (c, i) => (sort && sort.column === i ? icon(sort.dir > 0 ? 'up' : 'down', 12) : null);
    fill(head, columns.length > 0 && el('tr', { role: 'row', 'aria-rowindex': 1 },
      numbers && el('th', { class: 'rn', role: 'columnheader', 'aria-colindex': 1 }, el('span', { class: 'offscreen' }, '줄 번호')),
      columns.map((c, i) => {
        const inner = [c.type ? el('span', { class: 'm' }, c.label) : c.label, c.type && el('small', null, c.type), mark(c, i)];
        return el('th', { class: [c.num && 'num'], role: 'columnheader', 'aria-colindex': i + 1 + (numbers ? 1 : 0), 'aria-sort': sort && sort.column === i ? (sort.dir > 0 ? 'ascending' : 'descending') : null },
          c.sortable === false ? inner : el('button', { type: 'button', tabIndex: -1, 'data-key': `sort${i}`, on: { click: () => toggleSort(i) } }, inner));
      }), cells && el('th', { class: 'fill', 'aria-hidden': 'true' })));
    setAttr(node, 'aria-colcount', columns.length + (numbers ? 1 : 0));
    if (active) (head.querySelector(`[data-key="${active}"]`) || node).focus({ preventScroll: true });
  }

  /* ───── 줄 만들기 ───── */
  function drawCell(c, i, row, index) {
    const value = c.render ? null : textOf(c, row);
    const content = c.render ? c.render(row) : pieces(value.text, value.spans).map((part) => (part.hit ? el('mark', null, part.text) : part.text));
    const sans = c.sans || (!c.render && hangul(value.text));
    return el('td', { id: cells ? `${id}-${index}-${i}` : null, role: 'gridcell', 'aria-colindex': i + 1 + (numbers ? 1 : 0), 'data-c': i,
      class: [c.num && 'num', sans ? 'k' : 'm', (c.wrap || (widths[i] || {}).wrap) && 'wrap', value && value.dim && 'dim', value && value.cls, hits && hits(row, c) && 'hit'] }, content);
  }
  function drawRow(index) {
    const row = view[index];
    return el('tr', { id: `${id}-${index}`, role: 'row', 'aria-rowindex': index + 2, 'data-i': index, class: rowClass ? rowClass(row) : null },
      numbers && el('td', { class: 'rn', role: 'rowheader', 'aria-colindex': 1 }, typeof numbers === 'function' ? numbers(row, index) : index + 1),
      columns.map((c, i) => drawCell(c, i, row, index)), cells && el('td', { class: 'fill', 'aria-hidden': 'true' }));
  }

  function mark() {
    const now = picked === null ? -1 : place.get(picked);
    let active = null;
    for (const [index, tr] of shown) {
      const on = index === now;
      if (cells) {
        tr.classList.toggle('on', on);
        for (const td of tr.querySelectorAll('[data-c]')) { const chosen = on && Number(td.dataset.c) === column; setAttr(td, 'aria-selected', chosen ? 'true' : null); if (chosen) active = td.id; }
      } else { setAttr(tr, 'aria-selected', on ? 'true' : null); if (on) active = tr.id; }
    }
    setAttr(node, 'aria-activedescendant', active);
  }

  function render(force = false) {
    const height = node.clientHeight || 600, y = node.scrollTop;
    const from = view.length ? Math.max(0, at(y) - OVER) : 0, to = view.length ? Math.min(view.length, at(y + height) + OVER + 1) : 0;
    if (!force && from === range[0] && to === range[1]) return;
    range = [from, to];
    const next = new Map();
    for (let i = from; i < to; i += 1) next.set(i, (!force && shown.get(i)) || drawRow(i));
    shown = next;
    padTop.firstChild.style.setProperty('height', `${tops[from]}px`);
    padEnd.firstChild.style.setProperty('height', `${tops[view.length] - tops[to]}px`);
    for (const pad of [padTop, padEnd]) pad.firstChild.colSpan = columns.length + (numbers ? 1 : 0) + (cells ? 1 : 0);
    fill(body, tops[from] > 0 && padTop, [...shown.values()], tops[view.length] > tops[to] && padEnd);
    mark();
    if (wraps() && node.clientHeight) settle(y);
  }

  /* 줄바꿈으로 높아진 줄의 실제 높이를 반영하고, 화면에 보이던 줄이 밀리지 않게 스크롤 위치를 보정 */
  function settle(y) {
    const top = at(y);
    let moved = 0, changed = false;
    for (const [index, tr] of shown) {
      const real = tr.getBoundingClientRect().height, known = heights.get(keys[index]) || LINE;
      if (!real || Math.abs(real - known) < 0.05) continue;         // 소수점 차이도 수십 줄이면 한 줄만큼 어긋남
      heights.set(keys[index], real);
      changed = true;
      if (index < top) moved += real - known;
    }
    if (!changed) return;
    layout();
    padTop.firstChild.style.setProperty('height', `${tops[range[0]]}px`);
    padEnd.firstChild.style.setProperty('height', `${tops[view.length] - tops[range[1]]}px`);
    if (moved) node.scrollTop = y + moved;
  }

  /* ───── 자료 ───── */
  function arrange() {
    view = source.slice();
    if (sort && !onSort) { const c = columns[sort.column]; const value = new Map(view.map((row) => [row, c.sort ? c.sort(row) : textOf(c, row).text])); view.sort((a, b) => compare(value.get(a), value.get(b)) * sort.dir); }
    const base = rowKey ? null : new Map(source.map((row, i) => [row, i]));
    keys = view.map((row, i) => (rowKey ? keyOf(row, i) : base.get(row)));
    place = new Map(keys.map((key, i) => [key, i]));
    layout();
    setAttr(node, 'aria-rowcount', view.length + 1);
    none.hidden = view.length > 0;
    if (!view.length) fill(none, typeof empty === 'function' ? empty() : empty);
  }

  /* 고른 줄이 지금 보이는 범위에 있는지 */
  function inView(height = node.clientHeight) {
    const index = picked === null ? undefined : place.get(picked), y = node.scrollTop;
    return index !== undefined && tops[index + 1] > y && tops[index] < y + height - HEAD;
  }

  /* 새 자료로 바꿈. 위로 올려 둔 상태면 보고 있던 줄을 그대로 유지하고, 맨 위에 있으면 새 줄이 보이게 둠.
     hold 는 맨 위에 있어도 보이던 고른 줄이 새 줄에 밀려 화면 밖으로 나가지 않게 함 */
  function setRows(next, { columns: nextColumns = null, reset = false, hold = false } = {}) {
    const held = hold && !reset && inView(), y = node.scrollTop, top = y > 0 && view.length && !reset ? at(y) : -1, topKey = top >= 0 ? keys[top] : null, gap = top >= 0 ? y - tops[top] : 0;
    source = next;
    if (nextColumns) { columns = nextColumns; sort = null; heights.clear(); }
    if (reset) { picked = null; column = 0; heights.clear(); }
    if (nextColumns || reset || !widths.length) { measure(); drawHead(); } else if (outgrown()) { heights.clear(); measure(); drawHead(); }
    arrange();
    if (picked !== null && !place.has(picked)) picked = null;
    render(true);
    if (reset) { node.scrollTop = 0; node.scrollLeft = 0; } else if (topKey !== null && place.has(topKey)) node.scrollTop = tops[place.get(topKey)] + gap;
    render();
    if (held && place.has(picked)) reveal(place.get(picked));
  }

  /* 크기가 바뀌면 줄 높이를 다시 재고, 보던 줄과 고른 줄을 제자리에 둠 */
  function resized() {
    if (!wraps()) { render(); return; }
    const y = node.scrollTop, top = y > 0 && view.length ? at(y) : -1, gap = top >= 0 ? y - tops[top] : 0, seen = inView(Math.max(tall, node.clientHeight));
    tall = node.clientHeight;
    heights.clear();
    layout();
    render(true);
    if (top >= 0) { node.scrollTop = tops[top] + gap; render(); }
    if (seen) reveal(place.get(picked));
  }

  function toggleSort(index) {
    sort = !sort || sort.column !== index ? { column: index, dir: 1 } : sort.dir > 0 ? { column: index, dir: -1 } : null;
    drawHead();
    if (onSort) { onSort(sort && { col: sort.column, column: columns[sort.column], dir: sort.dir }); return; }
    arrange();
    render(true);
    if (picked !== null) reveal(place.get(picked));
  }

  /* ───── 선택 ───── */
  /* 처음 그리는 줄은 그린 뒤에야 높이를 알 수 있음. 위치가 더 바뀌지 않을 때까지 다시 맞춤 */
  function reveal(index) {
    const height = node.clientHeight - 1 - HEAD;          // clientHeight 는 반올림한 값이라 실제 높이보다 클 수 있음
    for (let turn = 0; turn < 6; turn += 1) {
      const top = tops[index], end = tops[index + 1];
      if (top < node.scrollTop) node.scrollTop = top; else if (end > node.scrollTop + height) node.scrollTop = Math.min(top, end - height);
      render();
      if (tops[index] === top && tops[index + 1] === end && shown.has(index)) break;
    }
    const tr = shown.get(index);
    if (!tr || !cells) return;
    const td = tr.querySelector(`[data-c="${column}"]`), left = numbers ? 52 : 0;
    if (!td) return;
    const seen = Math.min(td.offsetWidth, Math.max(NARROW, (node.clientWidth - left) / 2));      // 긴 칸은 앞부분만 보여도 됨. 왼쪽 열이 밀려나지 않게 함
    if (td.offsetLeft - left < node.scrollLeft) node.scrollLeft = td.offsetLeft - left;
    else if (td.offsetLeft + seen > node.scrollLeft + node.clientWidth) node.scrollLeft = Math.min(td.offsetLeft - left, td.offsetLeft + seen - node.clientWidth);
  }

  const selection = () => { const index = picked === null ? -1 : place.get(picked); return index >= 0 ? { row: view[index], index, key: picked, column: columns[column], col: column } : null; };

  function select(index, col = column, { quiet = false } = {}) {
    if (!view.length) return;
    const before = picked, beforeColumn = column;
    picked = keys[Math.max(0, Math.min(view.length - 1, index))];
    column = Math.max(0, Math.min(columns.length - 1, col));
    reveal(place.get(picked));
    mark();
    if (!quiet && onSelect && (before !== picked || beforeColumn !== column)) onSelect(selection());
  }

  function move(down, right = 0) {
    const now = selection();
    select(now ? now.index + down : 0, now ? column + right : column);
  }

  /* 첫 줄에서 위로 가면 머리글. 좌우로 열을 고르고 Enter 로 정렬 */
  function onHead(event, button) {
    const all = [...head.querySelectorAll('button')], next = all[all.indexOf(button) + ({ ArrowLeft: -1, ArrowRight: 1 }[event.key] || 0)];
    if (event.key === 'ArrowDown' || event.key === 'Escape') { node.focus({ preventScroll: true }); if (picked === null) select(0); } else if (['ArrowLeft', 'ArrowRight'].includes(event.key)) { if (next) next.focus(); } else if (event.key !== 'ArrowUp') return;
    event.preventDefault();
    event.stopPropagation();
  }

  async function copyCell({ row, column: c }) {
    const text = String(textOf(c, row).text ?? '');
    toast(await copyText(text) ? `${c.label} 값 복사함` : '복사 실패');
  }

  function onKey(event) {
    const button = event.target.closest('thead button');
    if (button) { onHead(event, button); return; }
    if (event.altKey || (event.key === 'Enter' && event.target.closest('a, button, input'))) return;
    const now = selection(), page = Math.max(1, Math.floor((node.clientHeight - HEAD) / LINE) - 1), command = event.ctrlKey || event.metaKey;
    if (command && event.key.toLowerCase() === 'c') { if (cells && now && !String(getSelection())) { event.preventDefault(); copyCell(now); } return; }
    if (event.key === 'ArrowDown') move(1); else if (event.key === 'ArrowUp' && (!now || !now.index)) (headAt(cells ? column : 0) || head.querySelector('button') || node).focus(); else if (event.key === 'ArrowUp') move(-1);
    else if (event.key === 'ArrowRight' && cells) move(0, 1); else if (event.key === 'ArrowLeft' && cells) move(0, -1);
    else if (event.key === 'PageDown') move(page); else if (event.key === 'PageUp') move(-page);
    else if (event.key === 'Home') { if (cells && !command) select(now ? now.index : 0, 0); else select(0); } else if (event.key === 'End') { if (cells && !command) select(now ? now.index : 0, columns.length - 1); else select(view.length - 1); }
    else if (event.key === 'Enter' && now && onOpen) onOpen(now); else return;
    event.preventDefault();
    event.stopPropagation();
  }

  node.addEventListener('keydown', onKey);
  node.addEventListener('scroll', () => render(), { passive: true });
  body.addEventListener('click', (event) => {
    if (event.target.closest('a, button, input')) return;
    const tr = event.target.closest('tr[data-i]'), td = event.target.closest('td[data-c]');
    if (tr) select(Number(tr.dataset.i), td ? Number(td.dataset.c) : column);
  });
  /* 누르는 사이에 새 자료가 와서 줄을 다시 그리면 브라우저가 그 누름을 버림. 같은 자료의 새 줄을 대신 누름 */
  body.addEventListener('mousedown', (event) => {
    const tr = event.target.closest('tr[data-i]'), td = event.target.closest('td[data-c]');
    if (!tr || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const key = keys[Number(tr.dataset.i)], link = Boolean(event.target.closest('a, button')), { clientX, clientY } = event;
    window.addEventListener('mouseup', (up) => {
      if (tr.isConnected || !place.has(key) || Math.hypot(up.clientX - clientX, up.clientY - clientY) > 6) return;
      const row = shown.get(place.get(key)), cell = row && td ? row.querySelector(`[data-c="${td.dataset.c}"]`) : row, spot = link ? cell && cell.querySelector('a, button') : cell;
      if (spot) spot.click();
    }, { once: true });
  });
  body.addEventListener('dblclick', () => { const now = selection(); if (now && onOpen) onOpen(now); });
  const watch = new ResizeObserver(resized);
  watch.observe(node);

  if (columns.length) requestAnimationFrame(() => { if (!widths.length) setRows(source.length ? source : rows); });
  return {
    node, setRows, select, move, selection,
    selectKey: (key, col = column, options) => { if (place.has(key)) { select(place.get(key), col, options); return true; } return false; },
    topKey: () => (view.length && node.scrollTop > 0 ? keys[at(node.scrollTop)] : null),      // 화면 맨 위에 걸친 줄의 열쇠
    clear: () => { picked = null; mark(); },
    setHits: (test) => { hits = test; render(true); },
    focus: () => node.focus({ preventScroll: true }),
    get rows() { return view; },
    destroy: () => watch.disconnect(),
  };
}
