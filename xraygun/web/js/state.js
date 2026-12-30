/* 화면 전체가 함께 쓰는 자료 하나. 서버가 보낸 이벤트는 모두 여기에 먼저 반영되고, 바뀐 부분을 구독한 화면만 다음 화면 갱신 때 한 번 그려짐.
   부분 이름: conn, snapshot, items, summary, device, hooks, events, flows, dumps, stores, logs */
import { eventRef, isManual, leadsOf, list, object, parseTs } from './format.js';

export const LIMIT = { logs: 1000, events: 2000, flows: 2000 };

export const store = {
  conn: 'connecting',        // connecting | connected | reconnecting
  retryAt: null,             // 다음 재연결 시각 (ms)
  ready: false,              // 첫 전체 상태를 받았는지
  syncedAt: null,            // 마지막으로 서버 자료를 받은 시각 (ms)
  snapshot: null,            // project, target, backend, checklist, standards, artifact, engine
  items: new Map(),          // id → 항목 (체크리스트 순서)
  summary: null,
  run: { left: 0, total: 0 },  // 진행 중인 점검의 남은 수와 시작할 때의 수
  asked: false,              // 전체 점검을 요청하고 진행 상태를 기다리는 중
  device: null,
  environment: null,
  hooks: null,
  hookEvents: [],            // 오래된 것 먼저
  traffic: null,
  flows: [],                 // 최신 먼저
  flowTotal: 0,
  sessions: null,            // GET /api/flows/sessions
  dumps: null,               // 덤프 기능 상태
  dumpList: null,            // 만든 덤프 목록
  dumpsError: null,          // 덤프 목록을 읽지 못한 이유
  stores: null,              // GET /api/stores
  storesStatus: null,        // {state, rev, watch, exposed, read_at, error, progress}
  storesError: null,
  logs: [],
};

/* ───── 구독 ───── */
const watchers = new Set();
let dirty = new Map();       // 부분 이름 → 바뀐 id 의 Set, 전체가 바뀌면 null
let frame = 0;

const later = (run) => (typeof requestAnimationFrame === 'function' ? requestAnimationFrame(run) : setTimeout(run, 0));

/* parts 가운데 하나라도 바뀌면 update(changes) 호출. 돌려받은 함수를 부르면 구독 해제 */
export function subscribe(parts, update) {
  const watcher = { parts: new Set(parts), update };
  watchers.add(watcher);
  return () => watchers.delete(watcher);
}

export function touch(part, id = null) {
  if (id === null) dirty.set(part, null);
  else if (!dirty.has(part)) dirty.set(part, new Set([id]));
  else if (dirty.get(part)) dirty.get(part).add(id);
  if (!frame) frame = later(flush);
}

/* 모아 둔 변경을 지금 알림. 한 화면의 오류가 다른 화면 갱신을 막지 않음 */
export function flush() {
  frame = 0;
  const changes = dirty;
  dirty = new Map();
  if (!changes.size) return;
  for (const watcher of [...watchers]) {
    if (![...changes.keys()].some((part) => watcher.parts.has(part))) continue;
    try { watcher.update(changes); } catch (error) { console.error(error); }
  }
}

/* ───── 서버 시각 ───── */
let clockGap = 0;

function noteServerTime(value) {
  const at = parseTs(value);
  store.syncedAt = Date.now();
  if (at) clockGap = at.getTime() - Date.now();
}

export const serverNow = () => new Date(Date.now() + clockGap);

/* ───── 이벤트 반영 ───── */
function setSummary(summary) {
  store.summary = summary;
  const left = (Number(summary.running) || 0) + (Number(summary.queued) || 0);
  store.run = left ? { left, total: Math.max(store.run.total, left) } : { left: 0, total: 0 };
  touch('summary');
}

const VERDICT = ['lane', 'headline', 'suspect', 'top', 'finding_count', 'exposed_count', 'order'];

/* 엔진은 다시 점검하는 동안 이전 판정을 유지하고, 판정이 없던 항목만 '점검 중'으로 바꿈. 그런 항목도 끝날 때까지 직전에 보이던 판정과 제목을 유지 */
function keepVerdict(item) {
  if (item.state.status !== 'running') return item;
  const before = store.items.get(item.id), last = list(item.state.history).at(-1);
  const kept = before ? Object.fromEntries(VERDICT.map((key) => [key, before[key]])) : {};
  return { ...item, ...kept, running: Boolean(item.running) || !item.queued, state: { ...item.state, status: before ? before.state.status : (last && last.status) || 'pending' } };
}

/* 판정별 항목 수. 수동 점검표의 항목은 빼고 따로 셈. 서버 요약은 점검 중인 항목을 판정에서 빼므로 항목에서 직접 셈 */
export function tally() {
  const counts = { fail: 0, review: 0, pass: 0, na: 0, pending: 0, error: 0 };
  for (const item of store.items.values()) if (!isManual(item)) counts[item.state.status] = (counts[item.state.status] || 0) + 1;
  return counts;
}

/* 수동 점검표의 항목 수: 전체, 남음, 양호, 해당없음, 남은 것 가운데 자동으로 찾은 단서가 있는 항목 */
export function manualTally() {
  const found = [...store.items.values()].filter(isManual), of = (status) => found.filter((item) => item.state.status === status).length, pass = of('pass'), na = of('na');
  return { total: found.length, left: found.length - pass - na, pass, na, leads: found.filter((item) => leadsOf(item) && !['pass', 'na'].includes(item.state.status)).length };
}

/* 저장소에 저장된 값의 행 수. 목록을 아직 받지 않았으면 null */
export const storedRows = () => (store.stores && store.stores.read_at ? list(store.stores.stores).reduce((sum, one) => sum + (Number(one.rows) || 0), 0) : null);

/* 자동으로 점검할 수 있는 항목 수: 전체 점검이 실행하는 항목과 같은 조건 (엔진 run_all) */
export const runnable = () => [...store.items.values()].filter((item) => list(item.checks).length && item.state.status !== 'na' && !item.state.locked);

/* 전체 점검이 진행 중인지. 몇 개씩 도는 주기 점검은 제외 */
export const runningAll = () => store.run.left > 0 && store.run.total * 2 >= runnable().length;

function setDevice(device, environment) {
  if (object(device)) store.device = device;
  if (object(environment)) store.environment = environment;
  touch('device');
}

const HOOK_STATE = { error: 'error', detached: 'warn' };

function setHooks(hooks) {
  const before = store.hooks;
  store.hooks = object(hooks);
  if (before && store.hooks) {
    if (before.state !== store.hooks.state) {
      notice(`후킹 상태 ${store.hooks.state_ko || store.hooks.state}: ${store.hooks.detail || store.hooks.message || '자세한 내용 없음'}`, HOOK_STATE[store.hooks.state] || 'info');
    }
    // 새 세션이 시작되면 이전 세션의 호출 기록은 비움 (서버 버퍼와 같은 기준)
    if (before.session_id && store.hooks.session_id && before.session_id !== store.hooks.session_id) { store.hookEvents = []; touch('events'); }
  }
  touch('hooks');
}

const seen = (event) => Number(event.last_ts) || Number(event.ts) || Infinity;       // 시각이 없는 생략 안내는 방금 온 것

export function addHookEvents(events) {
  const known = new Map(store.hookEvents.map((event) => [eventRef(event), event]));
  const session = (store.hooks && store.hooks.session_id) || '';
  for (const event of list(events)) {
    if (!object(event)) continue;
    const row = event.session ? event : { ...event, session };
    known.set(eventRef(row), row);
    touch('events', eventRef(row));
  }
  // 나중에 받은 지난 기록이 새 기록을 밀어내지 않도록 마지막으로 불린 시각 순서로 정리
  store.hookEvents = [...known.values()].sort((a, b) => seen(a) - seen(b) || (Number(a.seq) || 0) - (Number(b.seq) || 0)).slice(-LIMIT.events);
}

export function addFlows(flows, total = null) {
  const known = new Map(store.flows.map((flow) => [flow.id, flow]));
  for (const flow of list(flows)) if (object(flow) && flow.id) { known.set(flow.id, flow); touch('flows', flow.id); }
  store.flows = [...known.values()].sort((a, b) => (Number(b.ts) || 0) - (Number(a.ts) || 0)).slice(0, LIMIT.flows);
  if (total !== null) { store.flowTotal = Number(total) || 0; touch('flows'); }
}

export function setTraffic(stats) {
  if (!object(stats)) return;
  store.traffic = { ...(store.traffic || {}), ...stats };
  if (stats.flows !== undefined && stats.flows !== null) store.flowTotal = Number(stats.flows) || 0;
  touch('flows');
}

function addLog(entry) {
  store.logs.push(entry);
  if (store.logs.length > LIMIT.logs) store.logs.splice(0, store.logs.length - LIMIT.logs);
  touch('logs');
}

/* 화면이 스스로 남기는 기록 (연결 끊김, 요청 실패 등). 서버 기록과 구분되도록 local 표시 */
export function notice(message, level = 'info') {
  addLog({ ts: serverNow().toISOString(), level, msg: message, item: null, category: 'dashboard', local: true });
}

/* 다시 연결해 전체 상태를 받아도 화면 자체 기록은 시각 순서대로 유지 */
export function mergeLogs(server, local) {
  const at = (entry) => (parseTs(entry.ts) || new Date(0)).getTime();
  return (local.length ? [...server, ...local].sort((a, b) => at(a) - at(b)) : [...server]).slice(-LIMIT.logs);
}

function applySnapshot(snapshot) {
  const { items, summary, device, environment, hooks, traffic, dumps, stores, logs, ts, ...rest } = snapshot;
  noteServerTime(ts);
  store.snapshot = rest;
  store.items = new Map(list(items).filter((item) => object(item) && item.id && object(item.state)).map((item) => [item.id, keepVerdict(item)]));
  store.run = { left: 0, total: 0 };
  if (object(summary)) setSummary(summary);
  store.device = object(device);
  store.environment = object(environment);
  setHooks(hooks);
  store.traffic = null;
  setTraffic(traffic);
  store.dumps = object(dumps);
  store.storesStatus = object(stores);
  store.logs = mergeLogs(list(logs), store.logs.filter((entry) => entry.local));
  store.ready = true;
  for (const part of ['snapshot', 'items', 'device', 'flows', 'dumps', 'stores', 'logs']) touch(part);
}

/* 서버 이벤트 하나를 반영. 모르는 종류는 무시 */
export function applyEvent(event) {
  if (!object(event)) return;
  if (event.type === 'snapshot') { applySnapshot(event); return; }
  noteServerTime(event.ts || (event.log && event.log.ts));
  if (event.type === 'item' && object(event.item) && object(event.item.state)) {
    store.items.set(event.item.id, keepVerdict(event.item));
    touch('items', event.item.id);
    if (object(event.summary)) { setSummary(event.summary); if (object(event.summary.device)) setDevice(event.summary.device, null); }
  } else if (event.type === 'log' && object(event.log)) addLog(event.log);
  else if (event.type === 'device') setDevice(event.device, event.environment);
  else if (event.type === 'hook') setHooks(event.hook);
  else if (event.type === 'hook_events') addHookEvents(event.events);
  else if (event.type === 'flows') { addFlows(event.added); setTraffic({ ...object(event.stats), ...(list(event.added).length ? { received_any: true } : {}) }); }
  else if (event.type === 'dump' && object(event.dump)) { store.dumps = event.dump; touch('dumps'); }
  else if (event.type === 'stores') { const { type, ts, seq, ...status } = event; store.storesStatus = { ...(store.storesStatus || {}), ...status }; touch('stores'); }
  else if (event.type === 'values') touch('values');
}
