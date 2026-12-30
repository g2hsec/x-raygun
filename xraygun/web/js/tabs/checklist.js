/* 수동 점검표 탭: 도구가 판단할 수 없어 사람이 확인해야만 하는 항목. 왼쪽은 분류별 표(번호, 확인할 것, 결과), 오른쪽은 취약점 탭과 같은 내용 칸(item.js).
   도구가 자동으로 찾은 단서가 있는 항목을 맨 앞에 모으고 나머지는 분류별로 묶음. 취약으로 판정하면 취약점 탭으로 옮겨지고, 양호와 해당없음은 여기에 확인한 것으로 남음 */
import { $, draw, el, reconcile, setAttr } from '../dom.js';
import { count, headline, isManual, leadsOf, list, statusOf } from '../format.js';
import { areaOf, closeItem, itemKeys, itemPane, listKeys, ownNote, resultOf, showItem, updateItem, walkList } from '../item.js';
import { formatHash } from '../router.js';
import { manualTally, store } from '../state.js';
import { emptyState, manualTag, splitPanes, statusBadge } from '../ui.js';

export const id = 'checklist', title = '수동 점검표';

const LEADS = '자동으로 찾은 단서 있음';

let root = null, selected = '', kept = '', order = [];      // kept: 보는 동안 취약점으로 옮겨진 항목. 다른 항목을 고를 때까지 제자리에 남김
const left = (item) => isManual(item) && !['pass', 'na'].includes(statusOf(item));

/* ───── 목록 ───── */
/* 단서가 있는 항목의 묶음과 나머지의 분류별 묶음. 묶음 안에서는 체크리스트의 차례를 따름 */
export function groupsOf(items, keep = '') {
  const groups = new Map([[LEADS, { key: LEADS, name: LEADS, left: 0, items: [] }]]);
  for (const item of items) {
    if (!isManual(item) && item.id !== keep) continue;
    const key = leadsOf(item) ? LEADS : item.group;
    if (!groups.has(key)) groups.set(key, { key, name: areaOf(item), left: 0, items: [] });
    const group = groups.get(key);
    group.items.push(item);
    group.left += left(item) ? 1 : 0;
  }
  return [...groups.values()].filter((group) => group.items.length);
}

/* 도구가 읽지 못하는 저장소. 이 앱과 기기에 해당하지 않는 곳은 뺌 */
const blindStores = () => list(store.stores && store.stores.manual).filter((one) => one.applies !== false);
const leftWord = (n) => (n ? `남음 ${count(n)}` : '모두 확인');

function drawList() {
  const groups = groupsOf(store.items.values(), kept), stores = blindStores();
  order = groups.flatMap((group) => group.items.map((item) => item.id));
  draw($('#cl-head', root), manualTally(), (sum) => [el('p', null, el('b', null, sum.left ? `${count(sum.left)}개 남음` : '모두 확인함'), el('span', { class: 'dim' }, `전체 ${count(sum.total)}개, 양호 ${count(sum.pass)}, 해당없음 ${count(sum.na)}${sum.leads ? `, 단서 있음 ${count(sum.leads)}` : ''}`)),
    el('p', { class: 'dim' }, '도구가 판단할 수 없어 사람이 확인하는 항목. 취약으로 판정하면 취약점 목록으로 옮김')]);
  reconcile($('#cl', root), groups.flatMap((group) => [group, ...group.items]), (one) => (one.items ? `g ${one.key}` : one.id), (one) => (one.items ? el('h3', { class: 'grp' }) : el('a', { class: 'li', href: formatHash(id, [one.id]), 'data-id': one.id, on: { click: opened } })), patchRow);
  draw($('#cl-stores', root), stores.map((one) => [one.id, one.name, one.result]), (rows) => rows.length > 0 && [el('h3', { class: 'grp' }, el('span', null, '도구가 읽지 못하는 저장소'), el('span', { class: 'num' }, leftWord(rows.filter(([, , result]) => !result).length))),
    rows.map(([key, name, result]) => el('a', { class: 'li', href: formatHash('stores', ['manual', key]), 'data-key': `store ${key}` }, manualTag(), el('b', null, name), result ? statusBadge(result) : el('span', { class: 'v left' }, '남음')))]);
  draw($('#cl-none', root), groups.length, () => (groups.length ? null : emptyState('수동 점검표 항목 없음', '이 체크리스트에는 사람이 확인해야만 하는 항목이 없음')));
}

function patchRow(node, one) {
  if (one.items) { draw(node, [one.name, one.left], () => [el('span', null, one.name), el('span', { class: 'num' }, leftWord(one.left))]); return; }
  setAttr(node, 'aria-current', one.id === selected ? 'true' : null);
  node.tabIndex = one.id === selected || (!order.includes(selected) && one.id === order[0]) ? 0 : -1;
  const mine = isManual(one) ? '' : '취약점으로 옮김', leads = leadsOf(one);
  draw(node, [headline(one), one.state.status, one.running, one.queued, one.device_wait, mine, leads, Boolean(ownNote(one))], () => [el('span', { class: 'm' }, one.id), el('b', null, headline(one), ownNote(one) && el('span', { class: 'mine' }, '비고 있음')), el('span', { class: 'res' }, resultOf(one), leads > 0 && el('span', { class: 'mine num' }, `단서 ${count(leads)}건`), mine && el('span', { class: 'mine' }, mine))]);
}

/* 이미 고른 줄을 키보드로 다시 누르면 내용으로 초점 이동 */
function opened(event) {
  if (event.currentTarget.dataset.id !== selected || event.detail) return;
  event.preventDefault();
  $('.vd-m', root).focus();
}

const step = (to) => walkList({ tab: id, host: $('#cl', root), order, selected, to });

/* ───── 탭 ───── */
export const keys = [{ show: ['vertical'], label: '항목 이동', on: { ArrowDown: () => step(1), ArrowUp: () => step(-1) } }, ...itemKeys];

/* 주소에 적힌 항목을 엶. 항목이 없으면 보던 항목, 목록에서 아직 확인하지 않은 첫 항목 순 */
export function navigate({ path: [key = ''] }) {
  const all = groupsOf(store.items.values()).flatMap((group) => group.items), next = key || (all.find((item) => item.id === selected) || all.find(left) || all[0] || { id: '' }).id;
  if (next !== selected) { selected = next; kept = ''; }
  drawList();
  showItem(selected);
  const node = $(`#cl [data-id="${CSS.escape(selected)}"]`, root);
  if (node && key) node.scrollIntoView({ block: 'nearest' });
}

export function mount(node, params) {
  const small = window.innerWidth <= 1400;
  const side = el('div', { class: 'side' }, el('div', { class: 'side-h', id: 'cl-head' }), el('div', { class: 'scroll', id: 'cl-s', 'data-scroll': 'list' }, el('div', { id: 'cl', role: 'group', 'aria-label': '직접 확인할 항목', on: { keydown: (event) => listKeys(event, step) } }), el('div', { id: 'cl-none' }), el('div', { id: 'cl-stores', role: 'group', 'aria-label': '도구가 읽지 못하는 저장소' })));
  node.append(root = splitPanes({ name: 'checklist', left: side, main: itemPane(), leftWidth: small ? 400 : 470, leftLabel: '수동 점검표' }));
  navigate(params);
}

export function update(changes) {
  if (changes.has('snapshot') || changes.has('items')) {
    const now = store.items.get(selected);
    if (now && !isManual(now) && order.includes(selected)) kept = selected; else if (now && isManual(now)) kept = '';
    drawList();
  } else if (changes.has('stores')) drawList();
  updateItem(changes);
}

export function unmount() {
  closeItem();
  root = null;
}
