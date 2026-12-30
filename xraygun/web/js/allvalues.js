/* 모든 값: 저장소 탭의 첫 화면. 모든 저장소의 값을 한 표에 이어 보이고, 로그는 맨 뒤에 둠. DB 기록은 '열 값' 을 이어 한 줄로 보임.
   찾기와 거르기는 서버가 하고 PAGE 줄씩 받음. 새 값이 와도 보던 줄과 고른 줄은 그대로 둠 */
import { get, withQuery } from './api.js';
import { draw, el } from './dom.js';
import { cellSpans } from './exposed.js';
import { count, excerpt, sentence } from './format.js';
import { dataGrid } from './grid.js';
import { refHash } from './links.js';
import { storedRows, store } from './state.js';
import { emptyState, errorState, fontOf, loadingState, marked, searchField } from './ui.js';

const PAGE = 500, WHOLE = 400, PART = 160;             // 한 쪽의 줄 수, 값이 하나인 줄과 여럿인 줄에서 값마다 보일 글자 수
const kept = { q: '', only: false, offset: 0, key: null, top: 0 };      // 다른 탭이나 표를 보고 와도 이어짐

/* 화면에 보일 칸. 줄 번호 열은 이름에 이미 있고, 빈 칸은 적지 않음 */
export const shownCells = (row) => { const cells = row.cells.filter((cell) => cell.v !== ''), some = cells.filter((cell) => cell.n !== '줄'); return some.length ? some : cells; };

function valueParts(row) {
  const cells = shownCells(row), one = cells.length === 1, cut = (cell) => { const text = excerpt(cell.v, one ? WHOLE : PART); return cell.cut && !text.endsWith('…') ? `${text}…` : text; };
  if (!cells.length) return el('span', { class: 'dim k' }, '빈 값');
  return cells.map((cell, i) => [i > 0 && el('span', { class: 'dim' }, ', '), !one && el('span', { class: 'dim' }, `${cell.n} `), marked(cut(cell), cellSpans(cut(cell), one ? row.name : cell.n, cell.x))]);
}

/* 긴 파일 이름과 키는 점, 밑줄, 빗금 뒤에서 줄을 바꿈 */
const words = (text) => String(text).split(/(?<=[._/-])/).map((part, i) => [i > 0 && el('wbr'), part]);
const nameOf = (row) => el('a', { class: ['link', fontOf(row.name)], href: refHash(row.ref), tabIndex: -1 }, row.name ? words(row.name) : '이름 없음');
const placeOf = (row) => words([row.file, row.table].filter(Boolean).join(' › '));

/* 창이 좁으면 저장소와 위치를 이름 아래에 적어 값이 보일 폭을 남김 */
const sizeOf = (width) => (width <= 620 ? 'small' : width >= 1600 ? 'wide' : 'middle');
function columnsOf(size) {
  const value = { key: 'value', label: '값', grow: true, sortable: false, wrap: true, render: valueParts };
  if (size === 'small') return [{ key: 'name', label: '이름과 위치', width: 150, sortable: false, wrap: true, render: (row) => [nameOf(row), el('span', { class: 'at' }, row.store_name, ', ', placeOf(row))] }, value];
  return [{ key: 'store_name', label: '저장소', width: 152, sans: true, sortable: false, wrap: true }, { key: 'place', label: '위치', width: size === 'wide' ? 260 : 170, sortable: false, wrap: true, render: placeOf },
    { key: 'name', label: '이름', width: size === 'wide' ? 200 : 160, sortable: false, wrap: true, render: nameOf }, value];
}

/* open(주소): 줄의 표를 그 자리에서 엶. mark(줄): 민감 표시. isLog(표 id): 줄이 앞에서 계속 느는 기록인지. read: 다시 읽기 */
export function allValues({ open, mark, isLog, read }) {
  let page = null, failed = null, turn = 0, busy = false, again = false, gone = false, delay = 0, size = sizeOf(window.innerWidth);
  const later = (run) => { clearTimeout(delay); delay = setTimeout(run, 200); };
  const find = searchField({ label: '모든 값에서 찾기', value: kept.q, onInput: (q) => later(() => { kept.q = q; kept.offset = 0; load({ reset: true }); }) });
  find.input.addEventListener('keydown', (event) => { if (['Enter', 'ArrowDown', 'Escape'].includes(event.key) && !event.isComposing) { event.preventDefault(); event.stopPropagation(); grid.focus(); } });
  const only = el('input', { type: 'checkbox', checked: kept.only, on: { change: () => { kept.only = only.checked; kept.offset = 0; load({ reset: true }); } } });
  const act = el('button', { type: 'button', class: 'btn', 'data-key': 'mark', 'aria-keyshortcuts': 'M', 'data-tip': '고른 줄의 값이나 이름을 민감하다고 표시 (M)', on: { click: () => markNow() } }, '민감 표시');
  const grid = dataGrid({ label: '모든 값', mode: 'row', rowKey: (row) => row.key, onOpen: ({ row }) => open(refHash(row.ref)), onSelect: () => drawAct(), empty });
  const note = el('div', { class: 'st-note', role: 'status' }), foot = el('div', { class: 'ft' });
  const node = el('div', { class: 'dbm all', hidden: true }, el('div', { class: 'tb' }, find.node, el('label', { class: 'chk' }, only, '표시된 값만'), el('div', { class: 'r' }, act)), note, grid.node, foot);
  grid.setRows([], { columns: columnsOf(size) });
  const fit = () => { const next = sizeOf(window.innerWidth); if (next !== size) { size = next; grid.setRows(page ? page.rows : [], { columns: columnsOf(size) }); } };
  window.addEventListener('resize', fit);

  function empty() {
    if (!page) return failed ? errorState('값을 읽지 못함', failed, () => load({ reset: true })) : loadingState();
    if (kept.q || kept.only) return emptyState('맞는 값 없음', kept.only && !kept.q ? '자동으로 표시한 값이 없음. 민감한 값이 없다는 뜻이 아니므로 저장된 값을 직접 확인' : '이름과 값에서 찾음. 암호화되거나 읽지 못한 파일은 찾지 못함', { label: '조건 지우기', run: clear });
    return emptyState('저장된 값 없음', '앱에서 로그인하거나 설정을 바꾸면 저장한 값이 여기에 표시', { label: '다시 읽기', run: read });
  }
  function clear() {
    Object.assign(kept, { q: '', only: false, offset: 0 });
    find.input.value = '';
    only.checked = false;
    load({ reset: true });
  }

  /* 앞에 다른 줄이 끼어도 같은 줄로 알아볼 열쇠. 로그와 같은 이름이 둘 이상인 줄은 번호로 구분 */
  function keyed(rows) {
    const seen = new Set();
    return rows.map((row) => { const { table, row: n } = row.ref, own = `${table}|${row.name}`, key = isLog(table) || !row.name || seen.has(own) ? `${table}|${n}|` : own; seen.add(own); return { ...row, key }; });
  }

  /* follow: 앞에서 새 줄이 늘어 보던 줄이 다음 쪽으로 밀려났으면 쪽의 시작을 그만큼 옮김 */
  async function load({ reset = false, live = false, follow = true } = {}) {
    if (live && busy) { again = true; return; }
    const mine = turn += 1, wait = setTimeout(() => { if (!gone && !page) { failed = null; grid.setRows([]); } }, 200);
    busy = true;
    try {
      const got = await get(withQuery('/api/stores/values', { limit: PAGE, offset: kept.offset || null, q: kept.q.trim(), marked: kept.only || null }));
      if (mine !== turn || gone) return;
      if (!got.rows.length && got.total && kept.offset) { kept.offset = Math.floor((got.total - 1) / PAGE) * PAGE; await load({ reset }); return; }
      const rows = keyed(got.rows), before = page, was = grid.selection(), top = grid.topKey();
      if (live && follow && kept.offset && before && got.total > before.total && top && !rows.some((row) => row.key === top)) { kept.offset += got.total - before.total; await load({ live, follow: false }); return; }
      page = { ...got, rows };
      failed = null;
      grid.setRows(rows, { reset, hold: true });
      if (!before && kept.key !== null && grid.selectKey(kept.key, 0, { quiet: true })) grid.node.scrollTop = kept.top;
      else if (rows.length && !grid.selection()) { const y = grid.node.scrollTop; grid.select(was && !reset ? was.index : 0, 0, { quiet: true }); grid.node.scrollTop = y; }      // 고른 줄이 사라져도 보던 자리는 그대로 둠
    } catch (error) {
      if (mine !== turn || gone) return;
      failed = sentence(error.message);
      if (!page) grid.setRows([]);
    } finally {
      clearTimeout(wait);
      if (mine === turn) busy = false;
    }
    if (gone || mine !== turn) return;
    drawFoot();
    drawAct();
    if (again) { again = false; load({ live: true }); }
  }

  const drawAct = () => { act.disabled = !grid.selection(); };

  function drawFoot() {
    const rev = page && page.rev, whole = storedRows();
    draw(note, [page && page.note, page && failed], ([told, bad]) => [told && el('div', null, el('span', null, sentence(told))), bad && el('div', null, el('span', null, `값을 다시 읽지 못함: ${bad}`), el('button', { type: 'button', class: 'link', on: { click: () => load() } }, '다시 시도'))]);
    const data = { total: page ? page.total : 0, offset: page ? page.offset : 0, narrowed: Boolean(kept.q.trim() || kept.only), whole, exposed: (store.stores || {}).exposed || 0, ready: rev !== null };
    draw(foot, data, (d) => !d.ready ? null : [
      el('span', null, d.narrowed && d.whole !== null ? `저장된 값 ${count(d.whole)}행 중 ${count(d.total)}행` : `저장된 값 ${count(d.total)}행`),
      d.total > PAGE && el('span', { class: 'pager' }, el('button', { type: 'button', class: 'btn', 'data-key': 'prev', disabled: !d.offset, on: { click: () => turnTo(d.offset - PAGE) } }, '이전'), el('span', { class: 'num' }, `${count(d.offset + 1)}–${count(Math.min(d.total, d.offset + PAGE))}`),
        el('button', { type: 'button', class: 'btn', 'data-key': 'next', disabled: d.offset + PAGE >= d.total, on: { click: () => turnTo(d.offset + PAGE) } }, '다음')),
      el('span', { class: 'r' }, d.exposed ? `표시된 값 ${count(d.exposed)}개, 나머지는 직접 확인` : '자동 표시 없음, 직접 확인')]);
  }

  function turnTo(offset) { kept.offset = Math.max(0, offset); load({ reset: true }); }
  function markNow() { const now = grid.selection(); if (now) mark(now.row, page.rev); }

  function remember() {
    const now = grid.selection();
    if (page && node.offsetParent) Object.assign(kept, { key: now ? now.key : null, top: grid.node.scrollTop });
  }

  return {
    node, input: find.input, markNow, remember, focus: () => grid.focus(),
    /* 보이거나 숨김. 보일 때 처음이면 읽고, 그 사이 바뀌었으면 다시 읽음 */
    show(on) {
      if (!on) { if (!node.hidden) remember(); node.hidden = true; return; }
      node.hidden = false;
      this.refresh();
    },
    refresh(force = false) {
      if (node.hidden) return;
      const rev = (store.stores || {}).rev;
      if (!page) { if (!busy && !failed) load({ reset: true }); } else if (force || (rev !== undefined && rev > page.rev)) load({ live: true }); else drawFoot();
    },
    destroy() { remember(); gone = true; turn += 1; clearTimeout(delay); window.removeEventListener('resize', fit); grid.destroy(); },
  };
}
