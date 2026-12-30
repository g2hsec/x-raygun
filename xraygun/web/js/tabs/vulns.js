/* 취약점 탭: 왼쪽은 판정별 목록, 오른쪽은 고른 항목(item.js). 사람이 확인해야만 하는 항목은 수동 점검표 탭에 있고 여기의 수에 넣지 않음 */
import { $, $$, draw, el, reconcile, setAttr, setText } from '../dom.js';
import { SEVERITY, STATUS, byOrder, count, headline, isManual, shownStatus, statusOf } from '../format.js';
import { RANKED, areaOf, closeItem, itemKeys, itemPane, listKeys, ownNote, searchText, showItem, unproven, updateItem, walkList } from '../item.js';
import { formatHash, go, parseHash, place } from '../router.js';
import { store } from '../state.js';
import { emptyState, searchField, segmented, splitPanes, statusBadge } from '../ui.js';

export const id = 'vulns', title = '취약점';

const VIEWS = ['fail', 'review', 'pass', 'na', 'all'], RARE = ['pending', 'error'], RANK = ['high', 'medium', 'low', 'info'];
const UNPROVEN = '의심 근거 없음, 직접 확인만 남음';

/* ───── 계산 ───── */
/* 목록에 보일 항목과 묶음. 수동 점검표의 항목은 뺌. kept 는 보는 동안 판정이 바뀐 항목의 이전 모습: 다른 항목을 고를 때까지 원래 자리에 남김 */
export function arrange(items, { status, words, group, severity }, kept = null) {
  const inside = (item) => !isManual(item) && (!group || item.group === group) && (!severity || item.severity === severity) && words.every((word) => searchText(item).includes(word));
  const same = (item) => !isManual(item) && (status === 'all' || statusOf(item) === status), ranked = RANKED.includes(status);
  const place = (item) => (kept && kept.id === item.id && !same(item) ? kept : item);
  const label = (item) => (!ranked ? areaOf(item) : unproven(item) ? UNPROVEN : `심각도 ${SEVERITY[item.severity] || item.severity}`);
  const found = items.filter(inside), counts = { all: found.length };
  for (const item of found) counts[statusOf(item)] = (counts[statusOf(item)] || 0) + 1;
  const shown = items.filter((item) => (same(item) && inside(item)) || (kept && kept.id === item.id));
  if (ranked) shown.sort((a, b) => unproven(place(a)) - unproven(place(b)) || byOrder(place(a), place(b)));
  const groups = [];
  for (const item of shown) {
    const name = label(place(item));
    if (!groups.length || groups.at(-1).name !== name) groups.push({ name, count: 0, items: [] });
    groups.at(-1).items.push(item);
    groups.at(-1).count += same(item) && inside(item) ? 1 : 0;
  }
  return { groups, counts, order: shown.map((item) => item.id) };
}

/* ───── 상태 ───── */
let root = null, seg = null, field = null;
let status = '', query = '', group = '', severity = '', selected = '', kept = null, shown = null;
let page = { groups: [], counts: {}, order: [] };
const rowOf = (key) => $(`#vl [data-id="${CSS.escape(key)}"]`, root);

/* ───── 목록 ───── */
const filters = () => ({ status, words: query.trim().toLowerCase().split(/\s+/).filter(Boolean), group, severity });

function drawList() {
  page = arrange([...store.items.values()], filters(), kept);
  const { groups, counts } = page, host = $('#vl', root);
  seg.counts(Object.fromEntries(VIEWS.map((view) => [view, counts[view] || 0])));
  drawNarrow();
  draw($('#vl-rare', root), [status, ...RARE.map((view) => counts[view] || 0)], () => RARE.filter((view) => counts[view] || status === view).map((view) =>
    el('button', { type: 'button', class: 'link', 'data-key': view, 'aria-pressed': String(status === view), on: { click: () => show(status === view ? 'all' : view) } }, `${STATUS[view]} ${count(counts[view])}`)));
  reconcile(host, groups.flatMap((one) => [one, ...one.items]), (one) => (one.items ? `g ${one.name}` : one.id), (one) => (one.items ? el('h3', { class: 'grp' }) : el('a', { class: 'li', href: formatHash(id, [one.id]), 'data-id': one.id, on: { click: opened } })), patchRow);
  draw($('#vl-none', root), page.order.length ? null : [status, filters(), counts], () => (page.order.length ? null : noMatch(counts)));
}

/* 분류와 심각도 조건은 쓸 때만 펼침 */
let narrow = false;
function drawNarrow() {
  const open = narrow || Boolean(group || severity), button = $('#vl-narrow', root);
  $('.sel', root).hidden = !open;
  setAttr(button, 'aria-expanded', String(open));
  button.hidden = Boolean(group || severity);
  setText(button, open ? '조건 접기' : '분류, 심각도로 좁히기');
}

function patchRow(node, one) {
  if (one.items) { draw(node, [one.name, one.count], () => [el('span', null, one.name), el('span', { class: 'num' }, count(one.count))]); return; }
  const on = one.id === selected, now = shownStatus(one), badge = status === 'all' || now !== status;
  setAttr(node, 'aria-current', on ? 'true' : null);
  node.tabIndex = on || (!page.order.includes(selected) && one.id === page.order[0]) ? 0 : -1;
  draw(node, [headline(one), badge ? now : one.finding_count, one.state.locked, Boolean(ownNote(one))], () => [el('b', null, headline(one)),
    badge && statusBadge(one),
    el('span', { class: 'sub' }, el('span', { class: 'm' }, one.id), one.finding_count > 0 && el('span', { class: 'num' }, `근거 ${count(one.finding_count)}`), one.state.locked && el('span', { class: 'mine' }, '직접 판정'), ownNote(one) && el('span', { class: 'mine' }, '비고'))]);
}

function noMatch(counts) {
  const total = store.items.size, narrowed = query.trim() || group || severity;
  if (!total) return emptyState('점검 항목 없음', '서버가 읽은 체크리스트에 항목이 없음');
  if (!narrowed) return emptyState(`${STATUS[status] || status} 항목 없음`, status === 'fail' && counts.pending ? `아직 점검하지 않은 항목 ${count(counts.pending)}개. 위쪽 전체 점검으로 시작` : '', { label: '전체에서 보기', run: () => show('all') });
  const words = filters().words, manual = words.length && !counts.all ? [...store.items.values()].filter((item) => isManual(item) && words.every((word) => searchText(item).includes(word))) : [];
  if (manual.length) return emptyState('맞는 항목 없음', `취약점에는 없고 수동 점검표에 ${count(manual.length)}개`, { label: '수동 점검표에서 보기', run: () => go('checklist', [manual[0].id]) });
  if (counts.all && status !== 'all') return emptyState('맞는 항목 없음', `${STATUS[status]}에는 없고 다른 판정에 ${count(counts.all)}개`, { label: '전체에서 보기', run: () => show('all') });
  return emptyState('맞는 항목 없음', '찾는 말이나 분류, 심각도 변경', { label: '조건 지우기', run: () => { resetFilters(); show(status); } });
}

function resetFilters() {
  query = group = severity = '';
  for (const node of [field.input, ...$$('select', root)]) node.value = '';
}

/* 판정별 목록 바꾸기. 보던 항목이 없으면 첫 항목을 고름. 주소가 이전 항목에 남으면 그 항목의 줄과 방향키가 듣지 않으므로 함께 바꿈 */
function show(next) {
  status = next;
  kept = null;
  seg.set(status);
  drawList();
  select(page.order.includes(selected) ? selected : page.order[0] || '');
  if (parseHash(window.location.hash).path.length) place('vulns', [selected]);
  const node = rowOf(selected);
  if (node) node.scrollIntoView({ block: 'nearest' }); else $('#vl-s', root).scrollTop = 0;
}

/* 항목 고르기. 주소는 부른 쪽이 정함 */
function select(next) {
  if (next !== selected) { kept = null; selected = next; }
  drawList();
  shown = store.items.get(selected) || null;
  showItem(selected);
}

/* 이미 고른 줄을 키보드로 다시 누르면 내용으로 초점 이동 */
function opened(event) {
  if (event.currentTarget.dataset.id !== selected || event.detail) return;
  event.preventDefault();
  $('.vd-m', root).focus();
}

const step = (to) => walkList({ tab: id, host: $('#vl', root), order: page.order, selected, to });

/* ───── 탭 ───── */
export const search = () => field && field.input;
export const keys = [
  { show: ['vertical'], label: '항목 이동', on: { ArrowDown: () => step(1), ArrowUp: () => step(-1) } },
  ...itemKeys,
  { show: ['/'], label: '찾기' },
];



function findKeys(event) {
  if (event.isComposing || !['Enter', 'ArrowDown'].includes(event.key) || !page.order.length) return;
  event.preventDefault();
  if (!page.order.includes(selected)) go('vulns', [page.order[0]], {}, { replace: true });
  const node = rowOf(selected);
  if (node) node.focus();
}

/* 이 탭의 항목. 수동 점검표에 있는 것은 뺌 */
const inTab = () => [...store.items.values()].filter((item) => !isManual(item));
const pick = (name, first, options, onChange) => el('select', { 'aria-label': name, on: { change: (event) => { onChange(event.target.value); show(status); } } }, el('option', { value: '' }, first), options.map(([value, text]) => el('option', { value }, text)));

function build() {
  const items = inTab(), areas = new Map(items.map((item) => [item.group, areaOf(item)])), small = window.innerWidth <= 1400;
  seg = segmented({ label: '판정', options: VIEWS.map((view) => [view, view === 'all' ? '전체' : STATUS[view], 0]), value: status, onChange: show, full: true });
  field = searchField({ label: '항목, 파일, 값 찾기', value: query, onInput: (text) => { query = text; drawList(); } });
  field.input.addEventListener('keydown', findKeys);
  const selects = [pick('분류', '모든 분류', [...areas], (value) => { group = value; }), pick('심각도', '모든 심각도', RANK.filter((key) => items.some((item) => item.severity === key)).map((key) => [key, `심각도 ${SEVERITY[key]}`]), (value) => { severity = value; })];
  [selects[0].value, selects[1].value] = [group, severity];
  const left = el('div', { class: 'side' }, el('div', { class: 'side-h' }, field.node, seg.node, el('div', { class: 'opt' }, el('button', { type: 'button', class: 'link', id: 'vl-narrow', on: { click: () => { narrow = !narrow; drawNarrow(); } } }), el('span', { class: 'rare', id: 'vl-rare' })), el('div', { class: 'sel', hidden: true }, selects)),
    el('div', { class: 'scroll', id: 'vl-s', 'data-scroll': 'list' }, el('div', { id: 'vl', role: 'group', 'aria-label': '항목', on: { keydown: (event) => listKeys(event, step) } }), el('div', { id: 'vl-none' })));
  return splitPanes({ name: 'vulns', left, main: itemPane(), leftWidth: small ? 336 : 376, leftLabel: '항목 목록' });
}

/* 처음 열 때의 목록: 취약이 있으면 취약, 없으면 확인필요, 아직 점검 전이면 미점검 */
const firstStatus = () => ['fail', 'review', 'pending'].find((view) => inTab().some((item) => statusOf(item) === view)) || 'all';

/* 주소에 적힌 항목이나 판정을 엶. 지금 목록에 없는 항목이면 그 항목이 있는 목록으로 바꿈 */
export function navigate({ path, query: asked }) {
  const [key] = path, item = key ? store.items.get(key) : null;
  if ([...VIEWS, ...RARE].includes(asked.status)) {
    resetFilters();
    group = $('.sel select', root).value = [...store.items.values()].some((one) => one.group === asked.group) ? asked.group : '';
    show(asked.status);
    return;
  }
  if (!key) { show(status); return; }
  if (item && !arrange([item], filters(), kept).order.length) {
    resetFilters();
    if (status !== 'all') status = statusOf(item);
    kept = null;
    seg.set(status);
  }
  select(key);
  const node = rowOf(key);
  if (node) node.scrollIntoView({ block: 'nearest' });
}

export function mount(node, params) {
  status = status || firstStatus();
  node.append(root = build());
  navigate(params);
}

export function update(changes) {
  if (changes.has('snapshot') || changes.has('items')) {
    const now = store.items.get(selected) || null;
    if (shown && now && (statusOf(shown) !== statusOf(now) || isManual(shown) !== isManual(now)) && !kept) kept = shown;
    shown = now;
    drawList();
  }
  updateItem(changes);
}

export function unmount() {
  closeItem();
  root = seg = field = null;
}
