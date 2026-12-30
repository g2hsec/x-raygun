/* 시작 지점: 위쪽 탭, 아래 상태 줄, 주소에 따른 탭 전환, 전체 키 처리 */
import { runAll } from './actions.js';
import { $, $$, clear, draw, el, icon, setAttr, setText } from './dom.js';
import { count, dateTime, deviceInfo, hookLine, latestCheck, shortTime, storesLine, trafficLine } from './format.js';
import { follow } from './load.js';
import { itemTab } from './links.js';
import { formatHash, go, parseHash, place } from './router.js';
import { manualTally, runningAll, store, storedRows, subscribe, tally } from './state.js';
import { dot, messageDialog, roving, setupTips, undoToast } from './ui.js';
import { connect, reconnectNow } from './ws.js';
import * as stores from './tabs/stores.js';
import * as overview from './tabs/overview.js';
import * as vulns from './tabs/vulns.js';
import * as checklist from './tabs/checklist.js';
import * as hooks from './tabs/hooks.js';
import * as traffic from './tabs/traffic.js';
import * as dump from './tabs/dump.js';
import * as report from './tabs/report.js';
import * as device from './tabs/device.js';

const TABS = [stores, overview, vulns, checklist, hooks, traffic, dump, report, device], [HOME] = TABS;
const PARTS = ['conn', 'snapshot', 'items', 'summary', 'device', 'hooks', 'events', 'flows', 'dumps', 'stores', 'values', 'logs'];
let active = null;

/* ───── 탭 ───── */
const badges = {
  vulns: () => { const { fail, review, pass } = tally(); return fail + review + pass ? { n: fail, cls: fail ? 'bad' : '', tip: `취약 ${count(fail)}건` } : null; },
  checklist: () => { const { total, left } = manualTally(); return total ? { n: left, cls: '', tip: `직접 확인할 항목 ${count(total)}개 중 ${count(left)}개 남음` } : null; },
  stores: () => { const rows = storedRows(); return rows === null ? null : { n: rows, cls: '', tip: `저장된 값 ${count(rows)}행, 이 중 표시된 값 ${count(store.storesStatus && store.storesStatus.exposed)}개` }; },
};

function buildTabs() {
  const host = $('#tabs');
  for (const [index, tab] of TABS.entries()) {
    host.append(el('a', { class: 'tab', role: 'tab', id: `tab-${tab.id}`, href: formatHash(tab.id), 'aria-controls': 'main', 'aria-selected': 'false', 'aria-keyshortcuts': String(index + 1), title: `${index + 1}번 키`, tabIndex: index ? -1 : 0 },
      tab.title, el('span', { class: 'n', hidden: true })));
  }
  roving(host, '.tab', { onMove: (node) => { window.location.hash = node.getAttribute('href'); } });
}

function drawTabs() {
  for (const tab of TABS) {
    const badge = badges[tab.id] && store.ready ? badges[tab.id]() : null, node = $(`#tab-${tab.id} .n`);
    node.hidden = !badge;
    if (!badge) continue;
    setText(node, count(badge.n));
    node.className = `n ${badge.cls}`;
    setAttr(node, 'title', badge.tip);
  }
}

const params = ({ path, query }) => ({ path, query });
const places = new Map();        // 탭 → 떠날 때의 주소와 스크롤 영역 이름별 위치. 돌아왔을 때 보던 곳에서 이어짐

function leave(address) {
  if (!active) return;
  places.set(active.id, { address, tops: new Map($$('[data-scroll]', $('#main')).map((node) => [node.dataset.scroll, node.scrollTop])) });
  active.unmount();
  active = null;
}

/* 주소에 맞는 탭을 엶. 같은 탭 안의 이동은 탭이 navigate 로 직접 처리할 수 있음 */
function route(event) {
  if (!store.ready) return;
  let target = parseHash(window.location.hash);
  /* 항목은 판정에 따라 취약점과 수동 점검표를 오감. 앞서 적어 둔 주소로 와도 지금 있는 탭에서 엶 */
  if (['vulns', 'checklist'].includes(target.tab) && store.items.has(target.path[0]) && itemTab(target.path[0]) !== target.tab) { place(itemTab(target.path[0]), target.path); target = parseHash(window.location.hash); }
  const tab = TABS.find((one) => one.id === target.tab) || HOME, main = $('#main');
  if (active === tab && tab.navigate) { tab.navigate(params(target)); drawPath(target); return; }
  const inside = main.contains(document.activeElement);
  leave(event && event.oldURL ? new URL(event.oldURL).hash : '');
  clear(main);
  active = tab;
  main.className = `t-${tab.id}`;         // css/<탭>.css 의 선택자가 이 클래스로 시작
  setAttr(main, 'aria-labelledby', `tab-${tab.id}`);
  for (const node of $$('#tabs .tab')) { const on = node.id === `tab-${tab.id}`; setAttr(node, 'aria-selected', String(on)); node.tabIndex = on ? 0 : -1; }
  tab.mount(main, params(target));
  // 다른 항목이나 호출을 여는 주소로 왔으면 처음부터 보임
  const saved = places.get(tab.id), bare = !target.path.length && !Object.keys(target.query).length;
  if (saved && (bare || saved.address === window.location.hash)) for (const node of $$('[data-scroll]', main)) node.scrollTop = saved.tops.get(node.dataset.scroll) || 0;
  if (inside) main.focus({ preventScroll: true });
  drawTitle();
  drawPath(target);
}

/* 현재 위치: 앱, 탭, 연 항목. 탭의 crumb(주소) 가 항목 이름을 줌 */
function drawPath(target = parseHash(window.location.hash)) {
  const app = (store.snapshot && store.snapshot.target) || {}, inside = active && active.crumb ? [active.crumb(params(target))].flat().filter(Boolean) : [];
  draw($('#path'), [app.package, active && active.id, inside], () => [
    active && el('li', null, inside.length ? el('a', { href: formatHash(active.id), 'data-key': 'tab' }, active.title) : active.title),
    inside.map((name) => el('li', null, name)),
  ]);
}

function drawTitle() {
  const target = (store.snapshot && store.snapshot.target) || {};
  document.title = [active && active.title, target.package, 'x-raygun'].filter(Boolean).join(', ');
}

/* ───── 위쪽 막대 ───── */
function drawTop() {
  const { target = {}, artifact } = store.snapshot || {}, info = deviceInfo(store), lost = info.state === 'disconnected';
  draw($('#project'), [target.package, store.snapshot && store.snapshot.project, artifact && artifact.version], ([name, project, version]) => [el('b', { title: project }, name || project || ''), version && el('span', { class: 'ver' }, version)]);
  draw($('#device'), info, () => [
    info.state === 'demo' && el('span', { class: 'tag sim', tabIndex: 0, 'data-tip': '실제 기기가 아닌 시뮬레이션 자료. 화면의 값은 모두 시험용' }, '시뮬레이션'),
    el('span', { class: 'dev', tabIndex: 0, 'data-tip': [info.detail, info.since && `${lost ? '끊긴' : '연결된'} 시각 ${dateTime(info.since, true)}`].filter(Boolean).join('\n') || '기기 상태 확인 전' },
      dot(lost ? 'red' : info.state === 'unknown' ? 'off' : ''),
      lost ? [el('b', null, '기기 연결 안 됨'), info.since && el('span', { class: 'ver' }, `${shortTime(info.since)}부터`)] : [el('b', null, info.name || (info.state === 'unknown' ? '기기 확인 중' : '기기 연결됨')), info.os && el('span', { class: 'ver' }, info.os)]),
  ]);
  drawRun();
}

/* 마지막 점검이 언제였는지 */
function drawChecked() {
  const at = store.ready && !runningAll() ? latestCheck([...store.items.values()]) : null;
  setText($('#checked'), at ? `마지막 점검 ${dateTime(at)}` : '');
}

function drawRun() {
  const button = $('#run-all'), busy = runningAll(), { left, total } = store.run, online = store.conn === 'connected';
  button.disabled = busy || store.asked || !online;
  draw(button, [busy, busy ? total - left : 0, total], () => (busy ? ['점검 중', el('span', { class: 'num' }, `${total - left}/${total}`)] : '전체 점검'));
}

/* ───── 연결 안내 ───── */
function drawConnection() {
  const band = $('#band'), lost = store.ready && store.conn !== 'connected';
  band.hidden = !lost;
  if (lost) {
    draw(band, store.syncedAt, () => [dot('red'), el('b', null, '서버 연결 끊김'), el('span', { id: 'retry', 'aria-hidden': 'true' }), el('span', null, `화면 내용은 ${dateTime(new Date(store.syncedAt), true)} 기준`),
      el('button', { type: 'button', class: 'btn', 'data-key': 'retry', on: { click: reconnectNow } }, '지금 다시 연결')]);
    const seconds = store.retryAt ? Math.max(0, Math.ceil((store.retryAt - Date.now()) / 1000)) : 0;
    setText($('#retry'), seconds ? `${seconds}초 뒤 다시 연결` : '다시 연결하는 중');
  }
  if (!store.ready) setText($('#boot'), store.conn === 'connecting' ? '서버에서 점검 상태를 읽는 중' : '서버에 연결할 수 없음, 자동으로 다시 시도 중');
}

/* ───── 아래 상태 줄 ───── */
function drawStates() {
  const online = store.conn === 'connected';
  const lines = !store.ready ? [] : [!online && { dot: 'red', text: '서버 연결 끊김', tip: '' }, hookLine(store.hooks), trafficLine(store.traffic), storesLine(store.storesStatus)].filter(Boolean);
  draw($('#states'), [online, lines], () => lines.map((line) => el('span', { class: 'st', 'data-tip': line.tip || null }, dot(online || line.dot === 'red' ? line.dot : 'off'), line.text)));
}

/* 단축키 창. 화살표는 글자 대신 그림으로 표시 */
const cap = (name) => el('kbd', { 'aria-label': { vertical: '위아래', horizontal: '왼쪽 오른쪽' }[name] || null }, name === 'vertical' || name === 'horizontal' ? icon(name, 12) : name);

function showKeys() {
  const hints = [...(active ? active.keys : []).filter((key) => key.show), { show: ['1', '–', String(TABS.length)], label: '탭 이동' }];
  messageDialog({ title: `${active ? `${active.title} 탭의 ` : ''}단축키`, body: el('dl', { class: 'keys-t' }, hints.map((key) => [el('dt', null, key.show.map((name) => (name === '–' ? name : cap(name)))), el('dd', null, key.label)])) });
}

/* ───── 화면 색 ───── */
const isLight = () => document.documentElement.dataset.theme === 'light';
const drawTheme = () => setText($('#theme'), isLight() ? '어두운 화면' : '밝은 화면');       // 누르면 바뀔 화면의 이름

function switchTheme() {
  const next = isLight() ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('xraygun-theme', next); } catch { /* 저장이 막힌 브라우저에서는 이번 화면에만 적용 */ }
  drawTheme();
}

/* ───── 키 ───── */
const typing = (node) => node.isContentEditable || node.matches('textarea, select, input:not([type=checkbox]):not([type=radio]):not([type=button])');

function onKey(event) {
  const node = event.target instanceof Element ? event.target : document.body;
  if (event.defaultPrevented || event.isComposing || $('dialog[open]')) return;
  if (typing(node)) {
    if (event.key !== 'Escape') return;
    if (node.value && node.matches('[data-search], .find input')) { node.value = ''; node.dispatchEvent(new Event('input', { bubbles: true })); } else node.blur();
    return;
  }
  if ((event.ctrlKey || event.metaKey) && !event.shiftKey && event.code === 'KeyZ') { if (undoToast()) event.preventDefault(); return; }
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const number = /^(?:Digit|Numpad)([1-9])$/.exec(event.code);
  if (number && !event.shiftKey && TABS[number[1] - 1]) { event.preventDefault(); go(TABS[number[1] - 1].id); return; }
  if (event.key === '?') { event.preventDefault(); showKeys(); return; }
  if (event.key === '/' || event.code === 'Slash') {
    const field = (active && active.search && active.search()) || $('#main [data-search]');
    if (field) { event.preventDefault(); field.focus(); field.select(); }
    return;
  }
  for (const key of active ? active.keys : []) if (key.on && key.on[event.code]) { event.preventDefault(); key.on[event.code](event); return; }
}

/* ───── 시작 ───── */
function onChange(changes) {
  if (changes.has('snapshot') && !active) route();
  drawTabs();
  if (changes.has('snapshot') || changes.has('device') || changes.has('hooks') || changes.has('summary') || changes.has('conn')) drawTop();
  if (changes.has('snapshot')) drawTitle();
  if (changes.has('conn') || changes.has('snapshot')) drawConnection();
  drawStates();
  drawChecked();
  if (active) active.update(changes);
  drawPath();
}

function start() {
  buildTabs();
  drawTheme();
  $('#theme').addEventListener('click', switchTheme);
  $('#keys button').addEventListener('click', showKeys);
  setupTips();
  $('#run-all').addEventListener('click', runAll);
  $('#raw-values button').addEventListener('click', () => messageDialog({ title: '원문 값 안내', body: $('#raw-values .full').textContent }));
  $('.skip').addEventListener('click', (event) => { event.preventDefault(); $('#main').focus(); });
  document.addEventListener('keydown', onKey);
  window.addEventListener('hashchange', route);
  setInterval(() => { if (store.conn !== 'connected') drawConnection(); }, 500);
  follow();
  subscribe(PARTS, onChange);
  connect();
  window.xraygun = { store, go };
}

start();
