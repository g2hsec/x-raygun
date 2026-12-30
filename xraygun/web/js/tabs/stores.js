/* 저장소 탭: 앱이 저장한 값을 모두 이은 목록(allvalues.js)으로 시작해 저장소, 파일, 표 순서로 보고, 앱을 쓰는 동안 바뀐 곳을 표시 */
import { allValues } from '../allvalues.js';
import { get, post, withQuery } from '../api.js';
import { $, $$, draw, el, fill, icon, reconcile, setAttr, setText } from '../dom.js';
import { cellSpans } from '../exposed.js';
import { bytes, clock, count, dateTime, excerpt, headline, list, object, parseTs, sentence, shortTime, statusOf } from '../format.js';
import { dataGrid } from '../grid.js';
import { itemHash, refHash } from '../links.js';
import { loadStores } from '../load.js';
import { markAt, markWords, unmark } from '../marking.js';
import { formatHash, go, parseHash } from '../router.js';
import { notice, serverNow, store, storedRows, subscribe } from '../state.js';
import { announce, command, copyButton, copyText, dot, emptyState, errorState, fontOf, loadingState, manualTag, marked, roving, searchField, segmented, splitPanes, statusBadge, toast, valueField } from '../ui.js';

export const id = 'stores', title = '저장소';
export const keys = [
  { show: ['vertical', 'horizontal'], label: '칸 이동' },
  { show: ['Enter'], label: '고른 칸의 내용 열기' },
  { show: ['Esc'], label: '고른 칸의 내용 닫기' },
  { show: ['M'], label: '민감 표시, 표시한 칸이면 해제', on: { KeyM: () => markNow() } },
  { show: ['/'], label: '표에서 찾기' },
  { show: ['F'], label: '전체에서 찾기', on: { KeyF: () => { if (ui) { ui.find.input.focus(); ui.find.input.select(); } } } },
  { show: ['L'], label: '실시간', on: { KeyL: () => setWatch(!watching()) } },
  { show: ['R'], label: '다시 읽기', on: { KeyR: () => readAll() } },
];

const PAGE = 1000;                                      // 표 한 쪽의 행 수 (서버가 한 번에 주는 상한). 이보다 큰 표는 변경 비교를 하지 않음
const SHOWN = 400;                                      // 표의 칸에 보일 글자 수. 전체 값은 오른쪽 칸에서 표시
const TRACKED = 400, WORKERS = 4;                       // 변경을 비교할 표의 수, 동시에 보내는 요청 수
const FRESH = 60000;                                    // 서버가 새 행으로 표시해 두는 시간 (stores/service.py FRESH_SECONDS)
const ALL = 'all';                                      // 모든 값의 주소: #/stores/all
const OPEN_TABLES = 8, SAME_SHOWN = 8, NOTE_LIMIT = 4000, POLL_MS = 700;
const DECODED = 65536;                                  // 이보다 긴 값은 풀어 보지 않음
const READ = 65536;                                     // 서버가 칸 하나에서 읽는 글자 수. 더 긴 값이 있으면 파일의 설명에 적힘
const NAMED = ['이름', '계정', '별칭', '항목', 'name'];    // 첫 열이 값의 이름인 표 (service.py 의 _named 와 같은 기준)
export const groupNames = (platform) => ({ app: '앱 내부', external: platform === 'ios' ? '공유, 클라우드' : '외부 저장소', system: '시스템, 외부 SDK' });      // cli_views.STORE_GROUPS 와 같은 이름
const BLOCKED = { blocked: '구조상 볼 수 없는 곳', pending: '아직 자동으로 못 보는 곳' };
const CHANGE = { new: '추가', mod: '변경', fresh: '추가, 변경', del: '삭제' };
const STATE = { locked: '암호화된 파일', unread: '읽지 못한 파일', binary: '해석하지 못한 형식', empty: '빈 파일' };

let root = null, ui = null, timer = 0, opened = false, asking = false, started = false;
let place = { kind: 'none' };                           // 보고 있는 곳: all, table {id}, store {id}, file {path}, manual {id}, changes, lost {path, key}
let route = null, step = 0;                             // 자료가 없어 아직 열지 못한 주소, 가장 최근 이동의 번호
let sheet = { q: '', only: false, moved: false, sort: null, offset: 0, pane: 'data' };
let page = null, turn = 0, pending = null;              // 화면에 보이는 표 한 쪽, 요청 번호, 취소할 수 있는 요청
let broken = null;                                      // 표를 한 번도 받지 못한 이유 {text, run}
let tables = [], find = null, findOpen = false;
let stopped = null, mine = false;                       // 이 화면에서 끄지 않았는데 실시간 확인이 꺼진 이유, 이 화면에서 껐는지
let told = null;                                        // 방금 한 민감 표시와 같은 값이 있는 곳
const folded = new Map(), unfolded = new Set(), memo = new Map(), drafts = new Map(), findings = new Map();
let manual = null;

/* ───── 계산 ───── */
const view = () => store.stores;
const listed = new WeakMap();

/* 표 id → {store, file, table} */
function index(from = view()) {
  if (!from) return new Map();
  if (!listed.has(from)) listed.set(from, new Map(from.stores.flatMap((s) => s.files.flatMap((f) => f.tables.map((t) => [t.id, { store: s, file: f, table: t }])))));
  return listed.get(from);
}

/* 이벤트로 받은 상태와 목록과 함께 받은 상태 가운데 새것. 진행률은 목록에만 있음 */
function now() {
  const status = store.storesStatus, from = view();
  return !from || (status && status.rev > from.rev) ? status || {} : from;
}
const reading = () => asking || now().state === 'reading';
const watching = () => Boolean(now().watch);
const tableTitle = (at) => `${at.file.name}${at.table.name ? ` › ${at.table.name}` : ''}`;
const numbered = (cols) => cols.length > 1 && cols[0].name === '줄';       // 앞에 한 줄이 늘면 번호가 모두 밀리는 글 파일
export const signOf = (cells, from = 0) => JSON.stringify(cells.slice(from).map((cell) => cell.v));
const signIn = (cols) => { const from = numbered(cols) ? 1 : 0; return (row) => signOf(row.cells, from); };

/* 행을 구분할 수 있는 첫 열. 없으면 -1 */
export function keyColumn(cols, ...groups) {
  if (numbered(cols)) return -1;
  return cols.findIndex((_, i) => groups.every((rows) => new Set(rows.map((row) => (row.cells[i] || {}).v)).size === rows.length));
}

/* 두 시점의 행을 비교. 구분하는 열의 값이 같으면 변경, 아니면 추가와 삭제 */
export function compareRows(cols, before, after) {
  const sign = signIn(cols), left = new Map(), rest = [];
  before.forEach((row, at) => { const key = sign(row); if (!left.has(key)) left.set(key, []); left.get(key).push({ row, at }); });
  for (const row of after) { const found = left.get(sign(row)); if (found && found.length) found.shift(); else rest.push(row); }
  const key = keyColumn(cols, before, after), old = new Map([...left.values()].flat().map((gone) => [key < 0 ? gone : gone.row.cells[key].v, gone]));
  const added = [], changed = [];
  for (const row of rest) {
    const known = key < 0 ? null : old.get(row.cells[key].v);
    if (known) { old.delete(row.cells[key].v); changed.push([known.row, row]); } else added.push(row);
  }
  return { added, changed, gone: [...old.values()].sort((a, b) => a.at - b.at) };
}

/* 새 내용을 지난 표시에 더함. 여러 번 바뀐 행은 처음 값과 비교하고, 처음 값으로 돌아오면 표시를 지움 */
export function mergeChanges(entry, rows, order = 0) {
  const sign = signIn(entry.cols), { added, changed, gone } = compareRows(entry.cols, entry.rows, rows), marks = new Map(), lost = [...entry.gone];
  for (const row of rows) { const key = sign(row), known = entry.marks.get(key); if (known) marks.set(key, known); }
  for (const row of added) {
    const key = sign(row), back = lost.findIndex((item) => sign(item.row) === key);
    if (back >= 0) lost.splice(back, 1); else marks.set(key, { kind: 'new', order });
  }
  for (const [old, row] of changed) {
    const known = entry.marks.get(sign(old));
    if (known && known.kind !== 'mod') { marks.set(sign(row), { ...known, order }); continue; }
    const was = known ? { ...known.was } : {};
    row.cells.forEach((cell, i) => {
      const before = old.cells[i];
      if (before && !(i in was) && before.v !== cell.v) was[i] = before;
      if (i in was && was[i].v === cell.v) delete was[i];
    });
    if (Object.keys(was).length) marks.set(sign(row), { kind: 'mod', was, order });
  }
  return { ...entry, rows, marks, gone: [...lost, ...gone.map((item) => ({ ...item, order }))] };
}

/* ───── 근거의 위치 찾기 ───── */
/* 근거에 적힌 경로(/data/data/<앱>/…, /sdcard/…, 상대 경로)에 맞는 파일 */
export function findFile(from, path) {
  const files = from.stores.flatMap((s) => s.files.map((file) => ({ store: s, file })));
  const raw = String(path || '').replace(/\\/g, '/').replace(/^\.\//, ''), names = [String(path || ''), raw];
  const inside = /^\/data\/(?:data|user\/\d+)\/[^/]+\/(.+)$/.exec(raw), locked = /^\/data\/user_de\/\d+\/[^/]+\/(.+)$/.exec(raw);
  const shared = /^(?:\/sdcard|\/storage\/emulated\/\d+|\/storage\/[^/]+|\/data\/media\/\d+)\/(.+)$/.exec(raw), container = /\/Containers\/Data\/Application\/[^/]+\/(.+)$/.exec(raw);
  if (inside) names.push(inside[1]);
  if (locked) names.push(`user_de/${locked[1]}`);
  if (container) names.push(container[1]);
  if (shared) {
    const own = /^Android\/(data|media|obb)\/[^/]+\/(.+)$/.exec(shared[1]);
    if (own) names.push(`external/${own[1]}/${own[2]}`);
    else if (shared[1].startsWith(`${from.package}/`)) names.push(`external/root/${shared[1].slice(from.package.length + 1)}`);
    names.push(`public/${shared[1]}`);
  }
  const exact = files.find(({ file }) => names.includes(file.path));
  if (exact || !raw) return exact || null;
  const tail = files.filter(({ file }) => file.path.endsWith(`/${raw}`) || file.name === raw || raw.endsWith(`/${file.path}`));
  return tail.length === 1 ? tail[0] : null;
}

/* 폴더만 적힌 근거에 맞는 저장소 */
function findStore(from, path) {
  const name = String(path || '').replace(/^\/|\/$/g, '');
  return name ? from.stores.find((s) => s.id === name || s.name === name || `/${s.path.replace(/\/$/, '')}`.endsWith(`/${name}`)) || null : null;
}

/* 근거의 이름(auth_token, users.password)에 맞는 칸. 열 이름이면 그 열에서 드러난 첫 값 */
export function locate({ table = '', cols, rows }, key) {
  if (!key || !cols.length) return null;
  const own = Boolean(table) && key.startsWith(`${table}.`), name = own ? key.slice(table.length + 1) : key;
  const seen = (cell) => cell && cell.x;
  const col = cols.findIndex((c) => c.name === name);
  if (col >= 0) {
    const row = rows.find((r) => seen(r.cells[col])) || rows.find((r) => r.cells[col] && r.cells[col].v !== '');
    if (row) return { n: row.n, col };
  }
  for (const row of rows) {
    const at = row.cells.findIndex((cell) => cell.v === name);
    if (at < 0 || (at > 0 && NAMED.includes(cols[0].name))) continue;
    const value = cols.findIndex((c) => c.name === '값'), shown = row.cells.findIndex((cell, i) => i !== at && seen(cell));
    return { n: row.n, col: shown >= 0 ? shown : value >= 0 ? value : Math.min(at + 1, cols.length - 1) };
  }
  return null;
}

/* 기기에서 찾아갈 수 있는 전체 경로. 명령 출력으로 만든 표는 경로가 없음 */
export function devicePath(from, at) {
  const { path, kind } = at.file;
  if (kind === 'log' || kind === 'keystore') return at.store.path;
  if (from.platform !== 'android') return path.replace(/^group\//, '');
  const [, head, area, rest] = /^(external|public|user_de)\/([^/]+)\/?(.*)$/s.exec(path) || [];
  if (head === 'external') return area === 'root' ? `/sdcard/${from.package}/${rest}` : `/sdcard/Android/${area}/${from.package}/${rest}`;
  if (head === 'public') return `/sdcard/${path.slice(7)}`;
  return head === 'user_de' ? `/data/user_de/0/${from.package}/${path.slice(8)}` : `/data/data/${from.package}/${path}`;
}

/* ───── 값 풀어 보기 ───── */
const readable = (text) => text.length > 0 && !/[\u0000-\u0008\u000e-\u001f\ufffd]/.test(text);
const pretty = (text) => { try { const value = JSON.parse(text); return value && typeof value === 'object' ? JSON.stringify(value, null, 2) : null; } catch { return null; } };

function fromBase64(text) {
  try {
    const raw = atob(text.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''));
    const out = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(raw, (c) => c.charCodeAt(0)));
    return readable(out) ? out : null;
  } catch { return null; }
}

/* 제어 문자, 폭이 없는 글자, 글 방향을 뒤집는 글자: 화면의 글과 실제 값이 달라 보임 */
const UNSEEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff]/;

const HIDDEN = '보이지 않는 글자를 코드로 바꾼 값';

/* 사람이 바로 읽기 어려운 값을 푼 결과: [[제목, 내용]] */
export function decoded(value, at = new Date()) {
  const raw = String(value ?? ''), text = raw.trim(), out = [];
  if (!text || text.length > DECODED) return out;
  if (UNSEEN.test(raw)) out.push([HIDDEN, raw.replace(new RegExp(UNSEEN, 'g'), (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}]`)]);
  const token = /eyJ[\w-]+\.eyJ[\w-]+(?:\.[\w-]*)?/.exec(text);
  if (token) {
    const [head, body] = token[0].split('.').map(fromBase64);
    if (head && body) {
      out.push(['JWT 머리글', pretty(head) || head], ['JWT 내용', pretty(body) || body]);
      const claims = object(JSON.parse(pretty(body) || '{}')) || {}, made = parseTs(claims.iat), ends = parseTs(claims.exp);
      const times = [made && `발급 ${dateTime(made)}`, ends && `만료 ${dateTime(ends)}${ends < at ? ', 이미 지남' : ''}`].filter(Boolean);
      if (times.length) out.push(['JWT 시각', times.join('\n')]);
      return out;
    }
  }
  const json = /^[[{]/.test(text) ? pretty(text) : null;
  if (json) return json === text ? out : [['JSON 줄 맞춤', json]];
  if (/%[0-9A-Fa-f]{2}/.test(text)) {
    try { const plain = decodeURIComponent(text.replace(/\+/g, ' ')); if (plain !== text && readable(plain)) out.push(['URL 인코딩을 푼 값', pretty(plain) || plain]); } catch { /* URL 인코딩이 아닌 % 기호 */ }
  }
  if (/^[\w+/-]{16,}={0,2}$/.test(text) && !/^\d+$/.test(text)) { const plain = fromBase64(text); if (plain) out.push(['Base64를 푼 값', pretty(plain) || plain]); }
  if (/^(?:1[2-9]|2[01])\d{8}(?:\d{3})?$/.test(text)) out.push(['시각으로 읽은 값', dateTime(text, true)]);
  return out;
}

/* ───── 변경 비교 ───── */
/* 표마다 마지막에 본 내용을 기억하고, 저장소가 바뀔 때 그 표만 다시 받아 비교. 다른 탭을 보는 동안에도 계속 쌓임 */
const track = { from: '', tables: new Map(), since: null, based: false, compared: false, order: 0, busy: false, again: false };

const signature = ({ file, table }) => [file.size, file.mtime, file.state, table.rows, table.exposed, table.fresh].join('|');
/* some: 서버가 새 내용으로 표시했지만 그 전의 표를 보지 못해 추가인지 변경인지 모르는 행 */
const NONE = { add: 0, some: 0, mod: 0, del: 0 };
/* 지워지기 전의 행 수. 큰 표는 보고 있던 쪽의 행만 남아 있음 */
const lastCount = (entry) => entry.total || entry.rows.length;
const change = (entry) => {
  if (!entry) return NONE;
  if (entry.lost) return { ...NONE, del: lastCount(entry) + entry.gone.length };
  let mod = 0, some = 0;
  for (const mark of entry.marks.values()) if (mark.kind === 'mod') mod += 1; else if (mark.kind === 'fresh') some += 1;
  return { add: entry.marks.size - mod - some, some: some + (entry.bulk || 0), mod, del: entry.gone.length };
};
const plus = (a, b) => ({ add: a.add + b.add, some: a.some + b.some, mod: a.mod + b.mod, del: a.del + b.del });
const allChanges = () => [...track.tables.values()].map(change).reduce(plus, NONE);
const totalOf = ({ add, some, mod, del }) => add + some + mod + del;
const inWords = ({ add, some, mod, del }, log = false) => [add && `${log ? '표시된 값이 있는 새 기록' : '추가'} ${count(add)}`, some && `${log ? '새 기록' : '추가나 변경'} ${count(some)}`, mod && `변경 ${count(mod)}`, del && `삭제 ${count(del)}`].filter(Boolean).join(', ');

/* 표 하나의 새 내용을 반영. 로그처럼 계속 쌓이는 기록은 드러난 값이 있는 새 행만 남기고, 한 번에 받지 못하는 큰 표는 서버가 센 행 수만 남김 */
function absorb(at, got, rev) {
  const known = track.tables.get(at.table.id), log = at.file.kind === 'log', order = track.order += 1;
  const base = { id: at.table.id, store: at.store, file: at.file, title: tableTitle(at), cols: got.cols, sign: signature(at), rev, lost: false, log };
  const cols = JSON.stringify(got.cols), sign = signIn(got.cols), fresh = () => new Map(got.rows.filter((row) => row.fresh).map((row) => [sign(row), { kind: track.based && !known ? 'new' : 'fresh', order }]));
  if (log) {
    const marks = known ? known.marks : new Map(), seen = known ? known.seen : new Set();
    for (const row of got.rows) if (row.fresh && row.cells.some((cell) => cell.x) && !seen.has(sign(row))) { seen.add(sign(row)); marks.set(sign(row), { kind: 'new', order, row }); }
    track.tables.set(base.id, { ...base, rows: null, marks, seen, gone: [] });
  } else if (got.total > got.rows.length || at.table.rows > at.table.shown) track.tables.set(base.id, { ...base, rows: null, marks: new Map(), gone: [], bulk: at.table.fresh, total: at.table.rows, order });
  else if (!known || !known.rows || known.total || JSON.stringify(known.cols) !== cols) track.tables.set(base.id, { ...base, rows: got.rows, marks: fresh(), gone: [] });
  else track.tables.set(base.id, { ...mergeChanges(known, got.rows, order), ...base });
}

async function compareAll(from) {
  const mark = [from.platform, from.package, from.source.kind, from.source.dump].join('|'), all = index(from);
  if (track.from !== mark) Object.assign(track, { from: mark, based: false, since: serverNow() }).tables.clear();
  if (!from.error) {
    for (const [key, entry] of track.tables) {
      if (all.has(key)) continue;
      if (entry.log) { track.tables.delete(key); continue; }
      if (entry.lost) continue;
      Object.assign(entry, { lost: true, rows: entry.rows || (key === place.id && page ? page.got.rows : []), order: track.order += 1 });
      if (key === place.id) refresh();
    }
  }
  const due = [...all.values()].filter((at) => {
    const known = track.tables.get(at.table.id);
    if (!known) return track.tables.size < TRACKED || at.table.id === place.id;
    return known.lost || known.sign !== signature(at) || (at.table.fresh > 0 && known.rev !== from.rev);
  }).sort((a, b) => (b.table.id === place.id) - (a.table.id === place.id) || a.table.rows - b.table.rows).slice(0, TRACKED);
  const work = async () => {
    for (let at = due.shift(); at; at = due.shift()) {
      try {
        const got = await get(withQuery('/api/stores/table', { id: at.table.id, limit: PAGE }));
        if (track.from !== mark) return;
        absorb(at, got, from.rev);
        if (at.table.id === place.id) refresh();
      } catch { /* 그 사이 없어진 표. 다음 목록에서 빠지거나 다시 받음 */ }
    }
  };
  await Promise.all(Array.from({ length: WORKERS }, work));
  if (!track.based && totalOf(allChanges())) track.since = new Date(parseTs(from.read_at) - FRESH);      // 이 화면을 열기 전에 서버가 찾은 변경
  track.based = true;
}

/* 비교하는 동안 또 바뀌면 끝난 뒤 한 번 더 */
async function compare() {
  if (!opened && !watching()) return;
  if (track.busy) { track.again = true; return; }
  track.busy = true;
  do {
    track.again = false;
    const from = view();
    if (from && from.read_at && from.state !== 'reading') await compareAll(from);
  } while (track.again);
  track.busy = false;
  if (ui) { drawHead(); drawTree(); drawStrip(); drawMain(); }
}

/* 지금 내용을 새 기준으로 삼음 */
function resetChanges() {
  for (const [key, entry] of track.tables) {
    if (entry.lost) { track.tables.delete(key); continue; }
    entry.marks = new Map();
    entry.gone = [];
    entry.bulk = 0;
  }
  track.since = serverNow();
  track.compared = false;
}

/* 바뀐 값을 한 줄씩. 바뀐 행은 칸마다, 추가와 삭제는 행마다 */
export function changeRows(entries) {
  const out = [];
  const line = (entry, kind, row, order, name, cell, was = null, col = null) => out.push({ key: `${entry.id}|${kind}|${row ? row.n : ''}|${col}|${order}`, entry, kind, order, name, cell, was, n: kind === 'del' ? null : row && row.n, col });
  for (const entry of entries) {
    if (entry.lost) { line(entry, 'del', null, entry.order, '파일 삭제됨', { v: `행 ${count(lastCount(entry))}개`, x: false, dim: true }); continue; }
    if (entry.bulk) { line(entry, 'fresh', null, entry.order, '행이 많은 표', { v: `추가되거나 바뀐 행 ${count(entry.bulk)}개, 표를 열면 표시`, x: false, dim: true }); continue; }
    if (!totalOf(change(entry))) continue;
    const named = NAMED.includes(entry.cols[0].name), value = entry.log ? entry.cols.length - 1 : entry.cols.findIndex((c) => c.name === '값');
    /* 이름과 값으로 된 표는 이름, 로그는 태그, 그 밖의 표는 행을 구분하는 열의 값 */
    const key = entry.log ? 1 : Math.max(0, keyColumn(entry.cols, entry.rows || []));
    const called = (row) => (named || entry.log ? row.cells[entry.log ? key : 0].v : `${entry.cols[key].name} ${excerpt(row.cells[key].v, 60)}`);
    /* 여러 열이 있는 행은 '열 값' 을 이어 붙이고, 드러난 값의 자리만 표시 */
    const whole = (row) => {
      if ((named || entry.log) && value > 0) return row.cells[value];
      let text = '';
      const spans = [];
      row.cells.forEach((cell, i) => {
        if (i === key || cell.v === '') return;
        const part = excerpt(cell.v, 120);
        text += `${text ? ', ' : ''}${entry.cols[i].name} `;
        const size = Array.from(text).length;          // 구간은 글자 단위
        for (const [from, to] of cellSpans(part, entry.cols[i].name, cell.x)) spans.push([size + from, size + to]);
        text += part;
      });
      return { v: text, spans, x: spans.length > 0 };
    };
    const at = (row) => { const seen = row.cells.findIndex((cell) => cell.x); return seen >= 0 ? seen : Math.max(0, value); };
    if (entry.marks.size) {
      const sign = signIn(entry.cols);
      for (const row of entry.rows || [...entry.marks.values()].map((mark) => mark.row)) {
        const mark = entry.marks.get(sign(row));
        if (!mark) continue;
        if (mark.kind !== 'mod') { line(entry, mark.kind, row, mark.order, called(row), whole(row), null, at(row)); continue; }
        for (const [i, was] of Object.entries(mark.was)) line(entry, 'mod', row, mark.order, named && entry.cols[i].name === '값' ? row.cells[0].v : `${called(row)}, ${entry.cols[i].name}`, row.cells[i], was, Number(i));
      }
    }
    for (const { row, order } of entry.gone) line(entry, 'del', row, order, called(row), whole(row));
  }
  return out.sort((a, b) => b.order - a.order);
}

/* ───── 읽기와 실시간 ───── */
async function readAll() {
  if (reading()) return;
  resetChanges();
  asking = true;
  if (ui) { drawHead(); drawMain(); }
  try {
    await post('/api/stores/refresh');
    track.compared = track.based;
    await loadStores();
  } catch (error) {
    notice(`저장소 읽기 요청 실패: ${error.message}`, 'error');
    toast(`저장소를 읽지 못함: ${error.message}`);
  }
  asking = false;
  if (ui) { drawHead(); drawMain(); retry(); }
}

async function cancelRead() {
  try { await post('/api/stores/cancel'); toast('읽기를 멈춤, 읽은 저장소는 그대로 표시'); } catch (error) { toast(`읽기를 멈추지 못함: ${error.message}`); }
}

async function setWatch(on) {
  mine = true;
  stopped = null;
  if (on) resetChanges();
  try {
    const status = await post('/api/stores/watch', { on });
    if (store.storesStatus && status.rev >= store.storesStatus.rev) store.storesStatus = { ...store.storesStatus, ...status };
    announce(on ? '실시간 확인 켬' : '실시간 확인 끔');
  } catch (error) {
    mine = false;
    toast(`실시간 확인을 ${on ? '켜지' : '끄지'} 못함: ${error.message}`);
  }
  if (ui) { drawHead(); drawTree(); drawStrip(); drawMain(); }
}

/* 실시간 확인은 켜져 있는 것이 보통이라, 다른 화면이나 명령에서 꺼지면 알림 */
let watched = false;
function noteWatch() {
  const on = watching();
  if (watched && !on && !mine) {
    stopped = store.logs.some((entry) => entry.category === 'stores' && /변경 확인 종료/.test(entry.msg)) ? '다른 화면이나 명령에서 실시간 확인을 끔' : '서버가 다시 시작되어 실시간 확인이 꺼짐';
    announce(stopped);
  }
  if (on) stopped = null;
  if (watched !== on) mine = false;
  watched = on;
}
subscribe(['stores', 'snapshot'], () => { noteWatch(); if (ui) drawHead(); compare(); });

/* ───── 화면 틀 ───── */
export function mount(target, params) {
  root = target;
  opened = true;
  page = null;
  told = null;
  ui = build();
  fill(root, ui.node);
  timer = setInterval(() => { if (reading()) loadStores(); }, POLL_MS);
  noteWatch();
  navigate(params);
  drawHead();
  drawTree();
  firstRead();
  compare();
}

export function unmount() {
  remember();
  saveNote();
  clearInterval(timer);
  if (pending) pending.abort();
  turn += 1;
  ui.all.destroy();
  for (const grid of [ui.grid, ui.listing, ui.lines]) grid.destroy();
  root = ui = null;
}

export function update(changes) {
  if (!changes || changes.has('stores') || changes.has('snapshot')) {
    drawHead();
    if (find && !find.busy && find.rev !== (view() || {}).rev) searchNow();
    retry();
    settle();
    drawTree();
    drawStrip();
    drawMain();
    firstRead();
  } else if (changes.has('items')) judged();
  if (!changes || changes.has('snapshot')) ui.all.refresh(true);
  if (changes && changes.has('values')) { ui.all.refresh(true); refresh(); }      // 다른 화면에서 표시하거나 해제함
  if (changes && changes.has('device')) drawHead();
}

export const search = () => (!ui.all.node.hidden ? ui.all.input : !ui.sheet.hidden && sheet.pane === 'data' ? ui.cells.input : ui.find.input);

/* 한 번도 읽지 않았으면 탭을 처음 열 때 한 번만 스스로 읽음 */
function firstRead() {
  const status = store.storesStatus;
  if (started || !status || status.state !== 'idle' || status.read_at) return;
  started = true;
  readAll();
}

let delay = 0;
const later = (run) => { clearTimeout(delay); delay = setTimeout(run, 200); };

function build() {
  const side = { find: searchField({ label: '값, 열 이름, 파일 찾기', value: find ? find.q : '', main: false, onInput: searchAll }), head: el('div', { class: 'live' }), tree: el('div', { class: ['tree', 'scroll'], role: 'tree', 'aria-label': '저장소와 파일', 'data-scroll': 'st-tree' }) };
  side.find.input.addEventListener('keydown', (event) => { if (find && ['Enter', 'ArrowDown'].includes(event.key) && !event.isComposing) { event.preventDefault(); findOpen = true; drawStrip(); drawMain(); ui.lines.focus(); if (!ui.lines.selection()) ui.lines.select(0); } });
  side.tree.addEventListener('click', (event) => { const node = event.target.closest('[role=treeitem]'); if (node) openNode(node.dataset.key, Boolean(event.target.closest('.car'))); });
  side.tree.addEventListener('keydown', treeKey);
  const walk = roving(side.tree, '[role=treeitem]', { horizontal: false });

  const cells = searchField({ label: '이 표에서 찾기', value: sheet.q, onInput: (q) => later(() => { sheet.q = q; sheet.offset = 0; load(); }) });
  cells.input.addEventListener('keydown', (event) => { if (['Enter', 'ArrowDown', 'Escape'].includes(event.key) && !event.isComposing) { event.preventDefault(); event.stopPropagation(); ui.grid.focus(); } });
  const pane = segmented({ label: '표 보기', options: [['data', '데이터'], ['schema', '구조'], ['files', '파일 목록', 0]], value: sheet.pane, onChange: (next) => { sheet.pane = next; drawBar(); drawListing(); } });
  const check = (text, name) => { const input = el('input', { type: 'checkbox', checked: sheet[name], on: { change: () => { sheet[name] = input.checked; sheet.offset = 0; load(); } } }); return { input, node: el('label', { class: 'chk' }, input, text) }; };
  const only = check('표시된 값만', 'only'), moved = check('바뀐 행만', 'moved');
  const csv = el('button', { type: 'button', class: 'btn', on: { click: saveCsv } }, 'CSV로 저장');
  const grid = dataGrid({ label: '표', rowKey: (row) => row.key, rowClass: (row) => (row.kind === 'fresh' ? 'new' : row.kind), numbers: (row) => (row.kind === 'del' ? '삭제' : row.n), onSelect: () => { inspect(); uncover(); }, onOpen: () => showCell(true),
    onSort: (sort) => { sheet.sort = sort && { col: sort.col, dir: sort.dir }; load(); }, empty: emptySheet });
  const listing = dataGrid({ label: '표 구조', mode: 'row', rowKey: (row) => row.key, onOpen: ({ row }) => visit(row.href), empty: () => emptyState('표시할 내용 없음') });
  const lines = dataGrid({ label: '찾은 값', mode: 'row', rowKey: (row) => row.key, rowClass: (row) => row.cls || null, onOpen: ({ row }) => visit(row.href), empty: emptyLines });
  for (const { node: list } of [listing, lines]) list.addEventListener('click', (event) => { const link = event.target.closest('a[href]'); if (link && link.getAttribute('href') === window.location.hash && !event.ctrlKey && !event.metaKey && !event.shiftKey) { event.preventDefault(); visit(link.getAttribute('href')); } });
  const holder = el('div', { class: 'cells-h' }, grid.node, listing.node), info = el('div', { class: ['insp', 'scroll'], tabIndex: 0, 'aria-label': '고른 칸의 전체 값' });
  holder.addEventListener('keydown', (event) => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c' && !String(getSelection()) && grid.node.contains(event.target)) { event.preventDefault(); event.stopPropagation(); copyCell(); } }, true);
  grid.node.addEventListener('click', (event) => { if (event.target.closest('tr[data-i]')) showCell(true); });
  holder.addEventListener('keydown', (event) => { if (event.key === 'Escape' && !event.defaultPrevented && cellOpen()) { event.preventDefault(); showCell(false); } });
  const inner = splitPanes({ name: 'stores-cell', main: holder, right: info, rightWidth: window.innerWidth <= 1500 ? 340 : 380, rightLabel: '고른 칸', closable: true, onClose: () => { forget(); grid.focus(); } });
  const note = el('div', { class: 'st-note', role: 'status' }), foot = el('div', { class: 'ft' }), bar = el('div', { class: 'tb' }, cells.node, pane.node, only.node, moved.node, el('div', { class: 'r' }, csv));
  const box = el('div', { class: 'dbm', hidden: true }, bar, note, inner, foot);
  const linesBar = el('div', { class: 'tb' }), linesBox = el('div', { class: 'dbm two', hidden: true }, linesBar, lines.node);
  const pageBox = el('div', { class: ['page', 'scroll'], tabIndex: 0, 'aria-label': '저장소 설명', 'data-scroll': 'st-page' });
  const all = allValues({ open: visit, mark: (row, rev) => markRow(row, rev), isLog: (key) => { const at = index().get(key); return Boolean(at) && at.file.kind === 'log'; }, read: readAll });
  all.node.addEventListener('click', (event) => { const link = event.target.closest('a[href]'); if (link && link.getAttribute('href') === window.location.hash && !event.ctrlKey && !event.metaKey && !event.shiftKey) { event.preventDefault(); visit(link.getAttribute('href')); } });
  const said = el('div', { class: 'st-told', role: 'status' });
  const strip = el('div', { class: 'ot', role: 'tablist', 'aria-label': '열어 둔 표' });
  strip.addEventListener('keydown', (event) => { const close = event.key === 'Delete' && event.target.closest('span').querySelector('.cl'); if (close) { event.preventDefault(); close.click(); } });
  strip.addEventListener('wheel', (event) => { const from = strip.scrollLeft; if (!event.deltaX && !event.ctrlKey) strip.scrollLeft += event.deltaY; if (strip.scrollLeft !== from) event.preventDefault(); }, { passive: false });      // 넘친 줄은 세로 휠로도 옆으로 넘김
  roving(strip, '[role=tab]', { vertical: false });
  const node = splitPanes({ name: 'stores', left: el('div', { class: 'side' }, el('div', { class: 'side-h' }, side.find.node, side.head), side.tree), main: el('div', { class: 'body' }, el('div', { class: 'body-h' }, strip, said), el('div', { class: 'stage' }, all.node, box, linesBox, pageBox)), leftWidth: window.innerWidth <= 1400 ? 300 : 312, leftLabel: '저장소 목록' });
  return { node, all, told: said, find: side.find, head: side.head, tree: side.tree, walk, strip, sheet: box, cells, pane, only: only.input, moved: moved.input, movedBox: moved.node, onlyBox: only.node, csv, grid, listing, inner, info, note, foot, lines, linesBar, linesBox, page: pageBox, manual: null, cell: null };
}

/* ───── 이동 ───── */
let remark = null, again = null;                        // 근거에서 온 이동의 결과 {text, key}, 다시 읽은 뒤 한 번 더 찾아갈 주소

export function navigate({ path = [], query = {} }) {
  step += 1;
  remark = null;
  findOpen = false;
  route = { path, query };
  settle();
}

/* 목록에서 고른 곳을 엶. 지금 주소와 같으면 주소가 바뀌지 않아 이동이 일어나지 않으므로 직접 엶 */
function visit(href) {
  if (!href) return;
  if (href !== window.location.hash) { window.location.hash = href; return; }
  sheet.pane = 'data';
  ui.pane.set('data');
  navigate(parseHash(href));
}

/* 없던 곳을 다시 읽어서 찾음. 읽기 시작과 끝에 rev 가 하나씩 오르고, read_at 은 초 단위라 같을 수 있음 */
function retry() {
  const from = view();
  if (!again || !from || from.state === 'reading' || from.rev < again.rev + 2) return;
  const { address } = again;
  again = null;
  if (place.kind === 'lost') navigate(address);
}

const show = () => { drawTree(); drawStrip(); drawMain(); };
const hasTables = (from) => index(from).size > 0;

/* 주소에 맞는 곳을 엶. 아직 읽는 중이면 자료가 올 때까지 주소를 남겨 둠 */
function settle() {
  if (!route || !ui) return;
  const { path: [first, second], query } = route, from = view();
  if (told && !(query.path || query.table)) told = null;
  if (first === 'manual' || first === 'changes') {
    place = first === 'changes' ? { kind: 'changes' } : second ? { kind: 'manual', id: second } : { kind: 'manuals' };
    route = null;
    if (place.kind === 'manual') unfold(`m:${groupOfManual(second)}`);
    show();
    if (second) { reveal(); toMain(); }
    return;
  }
  if (!from || (!from.read_at && (from.state === 'reading' || reading() || !hasTables(from)))) { place = { kind: 'none' }; show(); return; }
  route = null;
  if (query.path || query.table) land(query);
  else if (first === ALL) { remember(); place = { kind: 'all' }; show(); toMain(); }
  else if (!first) { if (['none', 'all'].includes(place.kind)) go(id, [ALL], {}, { replace: true }); else { if (place.kind === 'table') openTable(place.id); show(); } }
  else openStore(first, second);
}


/* 드러난 값이 많은 표, 행이 있는 표 순 */
const best = (found) => [...found].sort((a, b) => b.table.exposed - a.table.exposed || (b.table.rows > 0) - (a.table.rows > 0))[0] || null;

function openStore(storeId, tableId) {
  const from = view(), found = from.stores.find((s) => s.id === storeId);
  if (tableId && (index().has(tableId) || (track.tables.get(tableId) || {}).rows)) { openTable(tableId); return; }
  if (!found) { place = { kind: 'lost', path: storeId, key: '' }; show(); return; }
  if (tableId) remark = { text: '주소에 적힌 표가 지금은 없음, 파일이 지워졌거나 다른 앱의 주소' };
  const at = best([...index().values()].filter((one) => one.store === found));
  if (at && !tableId) { unfold(`s:${storeId}`); go(id, [storeId, at.table.id], {}, { replace: true }); } else if (at) openTable(at.table.id);
  else { place = { kind: 'store', id: storeId }; if (!found.files.length) unfold('e:none'); show(); reveal(); }
}

const SHEET = { q: '', only: false, moved: false, sort: null, offset: 0, pane: 'data' };

function openTable(key, want = null) {
  const at = index().get(key) || track.tables.get(key), moved = place.kind !== 'table' || place.id !== key;
  if (!at) { place = { kind: 'lost', path: key, key: '' }; show(); return; }
  if (moved || want) {
    clearTimeout(delay);
    remember();
    if (!(want && want.n)) showCell(false);            // 줄을 가리킨 주소로 왔을 때만 열린 채 둠
    sheet = { ...SHEET };
    if (want && want.n && at.table && at.table.rows > PAGE) sheet.offset = Math.floor((at.file.kind === 'log' ? at.table.rows - want.n : want.n - 1) / PAGE) * PAGE;
  }
  place = { kind: 'table', id: key, path: at.file.path };
  unfold(`s:${at.store.id}`);
  if (at.file.tables.length > 1) unfold(`f:${at.file.path}`);
  tables = tables.includes(key) ? tables : [...tables, key].slice(-OPEN_TABLES);
  if (moved || want || !page) {
    page = broken = null;
    ui.cells.input.value = sheet.q;
    ui.only.checked = sheet.only;
    ui.moved.checked = sheet.moved;
    ui.pane.set(sheet.pane);
  }
  show();
  if (!page) load({ reset: true, want });
  reveal();
}

/* 근거에서 온 이동. 표와 행이 그대로면 그 칸, 아니면 이름으로 다시 찾음 */
async function land({ path = '', table = '', key = '', row = '', col = '' }) {
  toMain();
  const asked = step, at = index().get(table), found = at || findFile(view(), path);
  if (!found) {
    const folder = findStore(view(), path);
    if (folder) { openStore(folder.id); return; }
    place = { kind: 'lost', path, key };
    show();
    return;
  }
  if (!found.file.tables.length) { place = { kind: 'file', path: found.file.path }; unfold(`s:${found.store.id}`); show(); reveal(); return; }
  if (at && row) { openTable(table, { n: Number(row), col: Number(col) || 0, key }); ui.grid.focus(); return; }
  const all = found.file.tables.map((one) => index().get(one.id));
  for (const one of key ? all : []) {
    const spot = await seek(one, key).catch(() => null);
    if (asked !== step || !ui) return;
    if (spot) { openTable(one.table.id, spot); ui.grid.focus(); return; }
  }
  if (key) remark = { text: `‘${excerpt(key, 60)}’ 값이 지금 이 파일에 없음, 점검한 뒤에 지워졌거나 이름이 바뀜`, key };
  openTable(best(all).table.id, {});
  ui.grid.focus();
}

/* 표 안에서 근거의 이름이 있는 칸. 큰 표는 서버에서 찾음 */
async function seek(at, key) {
  const known = track.tables.get(at.table.id), ask = (more) => get(withQuery('/api/stores/table', { id: at.table.id, limit: PAGE, ...more }));
  const got = known && known.rows && !known.lost ? { cols: known.cols, rows: known.rows, total: known.rows.length } : await ask({}), name = at.table.name;
  const spot = locate({ table: name, cols: got.cols, rows: got.rows }, key);
  if (spot || got.total <= got.rows.length) return spot;
  const short = name && key.startsWith(`${name}.`) ? key.slice(name.length + 1) : key;
  if (got.cols.some((c) => c.name === short)) return locate({ table: name, cols: got.cols, rows: (await ask({ exposed: true })).rows }, key);
  return locate({ table: name, cols: got.cols, rows: (await ask({ q: short })).rows }, key);
}

/* ───── 위쪽: 실시간, 읽은 시각, 바뀐 수 ───── */
function drawHead() {
  if (!ui) return;
  const state = now(), from = view(), busy = reading(), sum = allChanges(), source = object(from && from.source) || {};
  const data = { on: watching(), every: from ? from.interval : 3, busy, progress: busy && from ? from.progress : null, first: !(from && from.read_at), error: state.error ? sentence(state.error) : store.storesError ? `목록을 받지 못함: ${store.storesError}` : '',
    lost: watching() && /연결 끊김/.test(String(state.error)), source: sentence(source.label), dump: source.kind === 'dump', at: watching() ? '' : shortTime(state.read_at), stopped, sum, compared: track.compared && !busy, since: clock(track.since, false), usable: Boolean(store.storesStatus) };
  draw(ui.head, data, headParts);
}

const reader = (d, action = null) => {
  const { done = 0, total = 0 } = d.progress || {};
  return el('div', { class: 'run' }, el('span', { class: 'run-b', role: 'progressbar', 'aria-label': '저장소 읽기 진행', 'aria-valuemin': 0, 'aria-valuemax': total || null, 'aria-valuenow': total ? done : null }, el('i', { style: { width: total ? `${Math.round((done / total) * 100)}%` : '4%' } })),
    el('div', { class: 'src' }, el('span', null, total ? `파일 ${count(total)}개 중 ${count(done)}개 읽음` : '파일 목록 받는 중'), action));
};

/* 크게 보일 것은 실시간 스위치뿐. 읽은 시각과 출처는 한 줄이고, 바뀐 값이 있거나 지켜보는 동안에만 한 줄을 더함 */
function headParts(d) {
  const link = (key, text, run, more = {}) => el('button', { type: 'button', class: 'link', 'data-key': key, ...more, on: { click: run } }, text), [from = '', ...how] = d.source.split(', ');
  const again = d.busy ? link('read', '읽기 취소', cancelRead) : link('read', d.first && !d.error ? '읽기' : '다시 읽기', readAll, { disabled: !d.usable });
  const told = d.lost ? '기기 연결이 끊겨 확인 멈춤, 다시 연결하면 이어서 확인' : d.error, tip = [d.source, d.at && `${d.at}에 읽음`, d.on && d.dump && '새 덤프를 만들면 바뀜'].filter(Boolean).join(', ');
  return [
    el('button', { type: 'button', class: 'sw', role: 'switch', 'aria-checked': String(d.on), 'data-key': 'watch', disabled: !d.usable, 'data-tip': '앱을 조작하는 동안 저장소를 계속 확인해 추가, 변경, 삭제된 값을 표시', on: { click: () => setWatch(!watching()) } }, el('i', { class: 'tg', 'aria-hidden': 'true' }), el('b', null, '실시간'), el('span', { class: 'dim' }, d.on ? `${d.every}초마다 확인` : '꺼짐, 바뀐 값 확인 안 함')),
    d.stopped && el('div', { class: 'stop' }, el('span', null, dot('warn'), d.stopped), el('span', null, link('again', '다시 켜기', () => setWatch(true)), link('close', '닫기', () => { stopped = null; drawHead(); }))),
    d.busy ? reader(d, again) : el('div', { class: ['src', d.error && 'bad'] }, d.error ? dot(d.lost ? 'red' : 'warn') : d.on && dot(''), el('span', { title: d.error || tip }, told || (from ? `${d.at ? `${d.at} ` : ''}${from}${how.includes('앱 데이터 제외') ? ', 앱 데이터 제외' : ''}` : '아직 읽지 않음')), again),
    totalOf(d.sum) > 0 ? el('p', { class: 'hint' }, el('span', { class: 'delta' }, `${d.since}부터 `, inWords(d.sum)), el('a', { class: 'link', href: formatHash(id, ['changes']), 'data-key': 'changes' }, '바뀐 값 보기'))
      : (d.on || d.compared) && el('p', { class: 'hint' }, d.on ? `바뀐 값 없음, ${d.dump ? '새 덤프를 만들면' : '앱을 조작하면'} 표시` : '지난번 내용과 같음'),
  ];
}

/* ───── 왼쪽 목록 ───── */
function unfold(key) { folded.set(key, false); }
const foldedNow = (key, first = true) => (folded.has(key) ? folded.get(key) : first);
const groupOfManual = (key) => ((list(view() && view().manual).find((m) => m.id === key)) || {}).group || 'blocked';

/* 화면에 보일 줄을 위에서부터 만듦 */
function treeRows() {
  const from = view(), out = [], q = find ? find.q.toLowerCase() : '', fits = (...names) => names.some((name) => String(name || '').toLowerCase().includes(q));
  const here = place.kind === 'table' ? index().get(place.id) || track.tables.get(place.id) : null, hits = (tableId) => (find && find.counts.get(tableId)) || 0, part = (all) => Boolean(q && find.last && all.some((t) => t.id === find.last));
  const lost = [...track.tables.values()].filter((entry) => entry.lost), bare = [];
  if (!from) return out;
  if (from.read_at) out.push({ key: 'a:all', level: 1, name: '모든 값', tip: '모든 저장소의 값을 한 표로', open: null, rows: q ? null : storedRows(), sum: null, exposed: q ? null : from.exposed, whole: true, on: place.kind === 'all' });
  for (const [group, name] of Object.entries(groupNames(from.platform))) {
    const start = out.length;
    for (const s of from.stores.filter((one) => one.group === group)) {
      const gone = lost.filter((entry) => entry.store.id === s.id), files = q ? s.files.filter((f) => fits(f.name) || f.tables.some((t) => hits(t.id) || fits(t.name))) : s.files;
      if (q && !files.length && !fits(s.name)) continue;
      const key = `s:${s.id}`, many = files.length + gone.length > 0, open = many && (q ? !foldedNow(`q${key}`, false) : !foldedNow(key));
      const sum = s.files.flatMap((f) => f.tables.map((t) => change(track.tables.get(t.id)))).concat(gone.map(change)).reduce(plus, NONE);
      if (!q && !many && from.read_at && !s.manual && !s.reason) { bare.push({ key, level: 2, bare: true, name: s.name, tip: s.path, open: null, on: place.kind === 'store' && place.id === s.id }); continue; }
      out.push({ key, level: 1, name: s.name, tip: s.path, open: many ? open : null, rows: many ? s.rows : null, sum, hits: q ? files.reduce((n, f) => n + f.tables.reduce((m, t) => m + hits(t.id), 0), 0) : null, part: part(s.files.flatMap((f) => f.tables)),
        exposed: s.exposed, manual: !s.exposed && Boolean(s.manual || (s.reason && !s.files.length)), none: s.files.length ? '' : from.read_at ? '파일 없음' : from.state === 'reading' ? '읽기 전' : '읽지 않음', on: !open && (here ? here.store.id === s.id : place.kind === 'store' && place.id === s.id) });
      if (!open) continue;
      for (const f of files) {
        const file = `f:${f.path}`, single = f.tables.length === 1 && !f.tables[0].name, nested = f.tables.length > 0 && !single, spread = nested && (q || !foldedNow(file, f.tables.length > 20));
        const own = { hits: q ? f.tables.reduce((n, t) => n + hits(t.id), 0) : null, part: part(f.tables) };
        out.push({ key: file, level: 2, name: f.name, tip: f.path, open: nested ? spread : null, rows: single ? f.tables[0].rows : null, sum: single ? change(track.tables.get(f.tables[0].id)) : null, exposed: nested && spread ? null : f.exposed,
          manual: !f.exposed && (Boolean(f.manual) || ['locked', 'unread', 'binary'].includes(f.state)), empty: f.state === 'empty', on: single ? Boolean(here && place.id === f.tables[0].id) : place.kind === 'file' && place.path === f.path, ...own });
        if (spread) for (const t of f.tables) out.push({ key: `t:${t.id}`, level: 3, name: t.name || '이름 없는 표', tip: t.name, open: null, rows: t.rows, sum: change(track.tables.get(t.id)), exposed: t.exposed, on: place.kind === 'table' && place.id === t.id, hits: q ? hits(t.id) : null, part: part([t]) });
      }
      if (!q) for (const entry of gone) out.push({ key: `t:${entry.id}`, level: 2, name: entry.title, tip: entry.file.path, open: null, gone: true, on: place.kind === 'table' && place.id === entry.id });
    }
    if (out.length > start) out.splice(start, 0, { key: `g:${group}`, head: name });
  }
  if (bare.length) {
    const open = !foldedNow('e:none');
    out.push({ key: 'e:none', fold: `파일 없는 저장소 ${count(bare.length)}곳`, level: 1, open, on: !open && bare.some((one) => one.on) });
    if (open) out.push(...bare);
  }
  const rest = out.length;
  for (const [group, name] of Object.entries(BLOCKED)) {
    const found = from.manual.filter((m) => m.group === group && (!q || fits(m.name, m.short)));
    if (!found.length) continue;
    const key = `m:${group}`, open = q ? true : !foldedNow(key);
    out.push({ key, fold: name, level: 1, open, left: found.filter((m) => m.applies !== false).length, done: found.filter((m) => m.result && m.applies !== false).length });
    if (open) for (const m of found) out.push({ key: `n:${m.id}`, level: 2, name: m.short, tip: m.name, way: true, result: m.result, off: m.applies === false, on: place.kind === 'manual' && place.id === m.id });
  }
  if (out.length > rest) out.splice(rest, 0, { key: 'g:manual', head: '직접 확인' });
  return out;
}

const deltaText = ({ add, some, mod, del }) => [add + some && `+${count(add + some)}`, mod && `±${count(mod)}`, del && `−${count(del)}`].filter(Boolean).join(' ');

function treeParts(d) {
  if (d.head) return el('span', null, d.head);
  if (d.fold) return [icon('car', 12, 'car'), el('span', { class: 'nm' }, d.fold), d.done > 0 && el('span', { class: 'dim' }, `확인 ${count(d.done)}`), d.left !== undefined && el('span', { class: 'man' }, `[수동] ${count(d.left)}`)];
  if (d.way) return [el('span', { class: 'nm' }, d.name), d.result ? statusBadge(d.result) : d.off ? el('span', { class: 'dim' }, '해당 없음') : manualTag()];
  const badge = d.hits !== null && d.hits !== undefined ? el('span', { class: 'hitn' }, d.hits ? `일치 ${count(d.hits)}${d.part ? ' 이상' : ''}` : '') : d.gone ? el('span', { class: 'dim' }, '삭제됨') : d.exposed ? el('span', { class: ['x', d.open && 'o'], title: `이 중 표시된 값 ${count(d.exposed)}개` }, `표시 ${count(d.exposed)}`)
    : d.manual ? manualTag() : d.none ? el('span', { class: 'dim' }, d.none) : d.empty && el('span', { class: 'dim' }, '빈 파일');
  return [d.level === 1 && (d.open === null ? el('span') : icon('car', 12, 'car')), el('span', { class: ['nm', d.level > 1 && !d.bare && fontOf(d.name)] }, d.name),
    el('span', { class: 'cnt' }, d.sum && totalOf(d.sum) > 0 && el('span', { class: 'delta', title: inWords(d.sum) }, deltaText(d.sum)), d.rows !== null && d.rows !== undefined && !d.hits && el('span', { class: 'rows' }, `${count(d.rows)}행`)), badge || el('span')];
}

const describe = (d) => (d.fold ? [d.fold, d.left !== undefined && `확인할 곳 ${d.left}`].filter(Boolean).join(', ') : [d.name, d.rows > 0 && `${count(d.rows)}행`, d.exposed > 0 && `표시된 값 ${count(d.exposed)}개`, d.sum && totalOf(d.sum) > 0 && `바뀐 행 ${count(totalOf(d.sum))}`, d.gone && '삭제됨', d.none, d.way && (d.result ? null : d.off ? '해당 없음' : '수동 확인'), !d.way && d.manual && '수동 확인'].filter(Boolean).join(', '));
let nodes = new Map();

function drawTree() {
  if (!ui) return;
  const rows = treeRows();
  nodes = new Map(rows.map((row) => [row.key, row]));
  reconcile(ui.tree, rows.length ? rows : [{ key: 'none', none: true }], (row) => row.key, (row) => (row.head ? el('div', { class: 'th', role: 'presentation' }) : row.key === 'none' ? el('div', { class: 'none' }) : el('div', { role: 'treeitem', tabIndex: -1, 'data-key': row.key })), (node, row) => {
    if (row.key === 'none') { fill(node, find ? [el('b', null, '맞는 저장소 없음'), el('p', null, '다른 낱말로 찾기')] : view() ? null : '저장소 목록 받는 중'); return; }
    if (!row.head) {
      node.className = ['tr', row.fold ? 'fold' : `l${row.level}`, row.way && 'way', row.bare && 'bare', row.off && 'off', row.gone && 'gone', row.on && 'on'].filter(Boolean).join(' ');
      setAttr(node, 'aria-level', row.level);
      setAttr(node, 'aria-expanded', row.open === null || row.open === undefined ? null : String(row.open));
      setAttr(node, 'aria-selected', String(Boolean(row.on)));
      setAttr(node, 'aria-label', describe(row));
      setAttr(node, 'title', row.tip || null);
    }
    draw(node, row, treeParts);
  });
  const on = $('.on', ui.tree), stop = $('[tabindex="0"]', ui.tree);
  if (on && on !== stop && !ui.tree.contains(document.activeElement)) { if (stop) stop.tabIndex = -1; on.tabIndex = 0; }
  ui.walk.reset();
}

/* 고른 줄이 목록 밖에 있으면 앞뒤 한 줄과 함께 보이게 함. 좁은 화면에서 내용을 보던 자리가 밀리지 않도록 목록만 스크롤 */
function reveal() {
  const node = ui && $('.on', ui.tree);
  if (!node) return;
  const box = node.getBoundingClientRect(), edge = ui.tree.getBoundingClientRect(), above = box.top - 44 - edge.top, below = box.bottom + 44 - edge.bottom;
  if (above < 0) ui.tree.scrollTop += above; else if (below > 0) ui.tree.scrollTop += Math.min(below, above);
}

/* 좁은 화면에서는 목록과 내용이 위아래로 놓이므로 고른 내용으로 내려감 */
const toMain = () => { if (ui.node.scrollHeight > ui.node.clientHeight + 4) ui.strip.scrollIntoView({ block: 'start' }); };

function openNode(key, caret = false) {
  const node = nodes.get(key), kind = key[0], value = key.slice(2), fold = () => { folded.set(find && kind === 's' ? `q${key}` : key, node.open); drawTree(); };
  if (!node) return;
  if (kind === 'm' || kind === 'e') { fold(); return; }
  if (kind === 'a') { findOpen = false; go(id, [ALL]); show(); toMain(); return; }
  if (kind === 'n') { go(id, ['manual', value]); toMain(); return; }
  if (kind === 't') { toMain(); const at = index().get(value) || track.tables.get(value); go(id, [at.store.id, value]); return; }
  if (kind === 's') {
    if (node.open || caret) { fold(); return; }
    if (find) { fold(); return; }
    unfold(key);
    toMain();
    go(id, [value]);
    return;
  }
  const found = findFile(view(), value);
  if (node.open !== null) { fold(); return; }
  toMain();
  if (found && found.file.tables.length) go(id, [found.store.id, found.file.tables[0].id]); else go(id, [], { path: value });
}

function treeKey(event) {
  const now = event.target.closest('[role=treeitem]'), key = now && now.dataset.key, node = key && nodes.get(key);
  if (!node || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === 'Enter' || event.key === ' ') openNode(key);
  else if (event.key === 'ArrowRight' && node.open === false) openNode(key, true);
  else if (event.key === 'ArrowRight' && node.open) { const all = $$('[role=treeitem]', ui.tree), down = all[all.indexOf(now) + 1]; if (down) down.focus(); }
  else if (event.key === 'ArrowLeft' && node.open) openNode(key, true);
  else if (event.key === 'ArrowLeft') { const all = $$('[role=treeitem]', ui.tree), up = all.slice(0, all.indexOf(now)).reverse().find((one) => Number(one.getAttribute('aria-level')) < node.level); if (up) up.focus(); }
  else return;
  event.preventDefault();
  event.stopPropagation();
}

/* ───── 열어 둔 표 ───── */
function drawStrip() {
  if (!ui) return;
  const finding = find && findOpen, moved = totalOf(allChanges()), open = tables.filter((key) => index().has(key) || track.tables.has(key));
  const data = [find && { key: 'find', name: '찾은 값', n: find.busy ? null : find.total, on: finding }, (view() || {}).read_at && { key: 'all', name: '모든 값', on: !finding && place.kind === 'all' }, (moved > 0 || place.kind === 'changes' || watching()) && { key: 'changes', name: '바뀐 값', n: moved, on: !finding && place.kind === 'changes' },
    ...open.map((key) => { const at = index().get(key), entry = track.tables.get(key); return { key, name: at ? tableTitle(at) : entry.title, on: !finding && place.kind === 'table' && place.id === key, gone: !at, close: true }; }),
    ['manual', 'manuals'].includes(place.kind) && { key: 'manual', name: '수동 확인', on: !finding }].filter(Boolean);
  const press = (key) => {
    if (key === 'find') { findOpen = true; show(); return; }
    const at = index().get(key) || track.tables.get(key);
    if (findOpen) { findOpen = false; show(); }
    if (key !== 'manual') go(id, at ? [at.store.id, key] : [key]);
  };
  const close = (key) => {
    const at = open.indexOf(key), next = open[at + 1] || open[at - 1];
    tables = tables.filter((one) => one !== key);
    if (place.kind === 'table' && place.id === key) { const beside = index().get(next) || track.tables.get(next); go(id, beside ? [beside.store.id, next] : [ALL]); } else drawStrip();
  };
  const changed = draw(ui.strip, data, () => data.map((d) => el('span', { class: [d.on && 'on', d.gone && 'gone'], role: 'presentation' },
    el('button', { type: 'button', role: 'tab', 'aria-selected': String(Boolean(d.on)), tabIndex: d.on ? 0 : -1, 'data-key': d.key, class: fontOf(d.name), title: d.name, on: { click: () => press(d.key) } }, el('span', { class: 'nm' }, d.name), d.n !== undefined && d.n !== null && el('b', { class: 'num' }, count(d.n))),
    d.close && el('button', { type: 'button', class: 'cl', tabIndex: -1, 'aria-label': `${d.name} 닫기`, on: { click: () => close(d.key) } }, icon('x', 11)))));
  if (changed) { const on = $('.on', ui.strip); if (on) on.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }
}

/* ───── 가운데 ───── */
function drawMain() {
  if (!ui) return;
  const from = view();
  if (place.kind === 'table' && from && from.read_at && from.state !== 'reading' && !index().has(place.id) && !track.tables.has(place.id)) place = { kind: 'lost', path: place.path, key: '' };
  const kind = find && findOpen ? 'find' : place.kind, lines = kind === 'find' || kind === 'changes';
  ui.sheet.hidden = kind !== 'table';
  ui.linesBox.hidden = !lines;
  ui.page.hidden = kind === 'table' || kind === 'all' || lines;
  if (kind !== 'table' && picking) { picking.abort(); seen = ''; }
  ui.all.show(kind === 'all');
  drawTold();
  if (kind === 'table') { drawBar(); drawListing(); } else if (lines) drawLines(kind); else if (kind !== 'all') drawPage(kind);
}

/* ───── 민감 표시 ───── */
/* 이름과 값으로 된 표에서는 이름이나 형식 칸을 골라도 그 줄의 값을 표시 */
const valueCol = (cols, col) => { const at = cols.findIndex((c) => c.name === '값'); return at > 0 && NAMED.includes(cols[0].name) && [cols[0].name, '형식'].includes(cols[col].name) ? at : col; };
const named = (at) => !at || at.file.kind !== 'log';      // 로그와 SDK 호출 기록에는 다시 찾을 이름이 없음

/* 지금 고른 줄이나 칸을 표시. 찾은 값 목록에서도 됨 */
function markNow() {
  if (!ui) return;
  if (!ui.all.node.hidden) { ui.all.markNow(); return; }
  if (!ui.linesBox.hidden) {
    const now = ui.lines.selection(), ref = now && now.row.ref;
    if (ref && ref.row) tell(markAt({ table: ref.table, row: ref.row, col: ref.col || 0, named: named(index().get(ref.table)) }));
    return;
  }
  const now = !ui.sheet.hidden && sheet.pane === 'data' && page && ui.grid.selection();
  if (!now || !now.row.n) return;
  const col = valueCol(page.got.cols, now.col);
  tell(markAt({ table: place.id, row: now.row.n, col, rev: page.got.rev, seen: (now.row.cells[col] || { v: '' }).v, named: named(index().get(place.id)) }));
}

/* 모든 값의 한 줄. 칸이 여럿이면 표시할 열을 고르고, 처음에는 줄이 가리키는 칸 */
function markRow(row, rev) {
  const cells = row.cells.filter((cell) => cell.v !== '' && cell.n !== '줄'), at = cells.find((cell) => cell.col === row.ref.col) || cells[0];
  if (!at) { toast('값이 비어 있어 표시할 수 없음'); return; }
  tell(markAt({ table: row.ref.table, row: row.ref.row, col: at.col, rev, seen: at.v, named: named(index().get(row.ref.table)), options: cells.map((cell) => [cell.col, `${cell.n}, ${excerpt(cell.v, 40)}`]) }));
}

async function tell(work) {
  const done = await work;
  if (done) { told = done; announce(markWords(done).join('. ')); }
  if (!ui) return;
  drawTold();
  ui.all.refresh(true);
  refresh();
}

/* 표시한 뒤 같은 값이 있는 곳을 바로 열 수 있게 보임. 다른 곳으로 옮기거나 닫을 때까지 남김 */
function drawTold() {
  const spots = new Map();                              // 표마다 앞의 세 줄만. 로그 하나가 자리를 다 차지하지 않게 함
  for (const ref of told ? told.same.places : []) { const found = spots.get(ref.table) || []; if (found.length < 3 && (found.length || spots.size < SAME_SHOWN)) spots.set(ref.table, [...found, ref]); }
  const shown = [...spots.values()].map((refs) => [index().get(refs[0].table) ? tableTitle(index().get(refs[0].table)) : refs[0].path, refs]);
  draw(ui.told, told && [told.id, shown], () => {
    if (!told) return null;
    const [what, where] = markWords(told), more = told.same.count - shown.reduce((n, [, refs]) => n + refs.length, 0);
    return el('div', null, el('b', null, what), el('span', null, where), shown.map(([name, refs]) => el('span', null, refs.map((ref, i) => [i > 0 && ', ', el('a', { class: 'link', href: refHash(ref) }, `${i ? '' : `${name} `}${count(ref.row)}행`)]))), more > 0 && shown.length > 0 && el('span', { class: 'dim' }, `외 ${count(more)}곳`),
      el('button', { type: 'button', class: 'link', 'data-key': 'told-x', on: { click: () => { told = null; drawTold(); } } }, '닫기'));
  });
}

/* ───── 표 ───── */
const NUMBER = /INT|REAL|NUM|FLOA|DOUB|DEC/i;
const shownText = (cell) => (cell.v.length > SHOWN || cell.cut ? `${cell.v.slice(0, SHOWN)}…` : cell.v);
const columnsOf = (cols) => cols.map((c, i) => ({ key: i, label: c.name, type: c.type, num: NUMBER.test(c.type), value: (row) => {
  const cell = row.cells[i];
  if (!cell) return { text: '' };
  const text = shownText(cell);
  return { text, spans: cellSpans(text, NAMED.includes(cols[0].name) && c.name === '값' ? row.cells[0].v : c.name, cell.x), cls: row.was && i in row.was ? 'was' : '' };
} }));

/* 아직 받지 못한 표의 이름 아래에 앞서 보던 표의 행과 값을 남기지 않음 */
function blank(failed = null) {
  broken = failed;
  ui.grid.setRows([], { columns: [], reset: true });
  if (picking) picking.abort();
  seen = '';
  chosen = null;
  if (failed) noCell(); else draw(ui.info, 'loading', () => loadingState());
}

let owed = null;                                        // 답을 아직 받지 못한 첫 읽기 {id, want}

/* 보고 있는 표를 다시 받음. 최신 요청의 답만 반영. 표를 연 직후 실시간 변경이 와서 첫 읽기를 대신하면 찾아갈 칸도 이어받음 */
async function load({ reset = false, want = null, live = false } = {}) {
  if (!ui || place.kind !== 'table') return;
  if (reset) owed = { id: place.id, want }; else if (owed && owed.id === place.id) { reset = true; want = owed.want; live = false; }
  const key = place.id, asked = turn += 1, entry = track.tables.get(key);
  if (pending) pending.abort();
  if (!index().has(key)) { if (entry && entry.rows) apply({ cols: entry.cols, rows: entry.lost ? [] : entry.rows, total: 0, offset: 0, note: '' }, { reset, want, live }); return; }
  pending = new AbortController();
  const wait = setTimeout(() => { if (ui && !page) blank(); }, 200);
  try {
    const sort = sheet.sort, names = page ? page.got.cols.map((c) => c.name) : [];
    const got = await get(withQuery('/api/stores/table', { id: key, limit: PAGE, offset: sheet.offset || null, q: sheet.q.trim(), exposed: sheet.only || null, sort: sort ? (names.includes(String(sort.col)) ? names[sort.col] : sort.col) : null, desc: sort && sort.dir < 0 ? true : null }), { signal: pending.signal });
    if (asked !== turn || !ui) return;
    if (!got.rows.length && got.total && sheet.offset) { sheet.offset = Math.floor((got.total - 1) / PAGE) * PAGE; load({ reset, want, live }); return; }
    apply(got, { reset, want, live });
  } catch (error) {
    if (error.name === 'AbortError' || asked !== turn || !ui) return;
    if (error.status === 404) loadStores();
    const text = sentence(error.message);
    if (page) remark = { text: `표를 읽지 못함: ${text}`, retry: true };
    else if (!broken || broken.text !== text) blank({ text, run: () => load({ reset: true, want }) });
    drawBar();
  } finally { clearTimeout(wait); }
}

const refresh = () => { if (ui && place.kind === 'table') load({ live: true }); };

/* 지워진 행은 있던 자리에 넣고(자리는 지워질 때의 번호라 나중에 지워진 행부터), 거르기와 정렬 중에는 끝에 붙임 */
function withGone(rows, entry, got) {
  const live = new Set(rows.map((row) => row.key)), by = keyColumn(got.cols, got.rows), q = sheet.q.trim().toLowerCase(), last = sheet.offset + got.rows.length >= got.total;
  const gone = (entry.lost ? [...entry.rows.map((row, at) => ({ row, at, order: entry.order })), ...entry.gone] : entry.gone)
    .filter(({ row }) => (!q || row.cells.some((cell) => cell.v.toLowerCase().includes(q))) && (!sheet.only || row.cells.some((cell) => cell.x)))
    .map(({ row, at, order }, i) => { const key = by >= 0 ? `k${(row.cells[by] || {}).v}` : ''; return { at, order, item: { n: null, cells: row.cells, kind: 'del', key: key && !live.has(key) && live.add(key) ? key : `g${i}` } }; });
  if (!gone.length) return rows;
  if (sheet.sort || sheet.offset || q || sheet.only) return last ? [...rows, ...gone.map((one) => one.item)] : rows;
  const out = [...rows];
  for (const { at, item } of gone.sort((a, b) => b.order - a.order || a.at - b.at)) out.splice(Math.min(at, out.length), 0, item);
  return out;
}

const flat = (text) => String(text ?? '').replace(/\s+/g, ' ').trim().slice(0, 200);

let strayed = null;                                     // 고른 행이 비교보다 먼저 없어져 대신 고른 행 {id, key, col, now}. 지워진 행으로 다시 나타나면 되돌아감

function apply(got, { reset = false, want = null, live = false }) {
  if (sheet.sort && page && !reset && page.cols !== JSON.stringify(got.cols)) { sheet.sort = null; load(); return; }
  owed = null;
  const at = index().get(place.id), entry = track.tables.get(place.id), log = Boolean(at && at.file.kind === 'log'), compared = Boolean(entry && entry.rows);
  const sign = signIn(got.cols), by = log ? -1 : keyColumn(got.cols, got.rows);
  let rows = got.rows.map((row) => {
    const mark = compared ? entry.marks.get(sign(row)) : null;
    return { ...row, key: by >= 0 ? `k${row.cells[by].v}` : `n${row.n}`, kind: mark ? mark.kind : !compared && row.fresh ? (log ? 'new' : 'fresh') : '', was: (mark && mark.was) || null };
  });
  if (compared) rows = withGone(rows, entry, got);
  const shown = sheet.moved ? rows.filter((row) => row.kind) : rows, cols = JSON.stringify(got.cols), before = page, turned = Boolean(before && before.offset !== got.offset), held = ui.grid.selection(), was = live && held;
  const from = !reset && !turned && strayed && strayed.id === place.id && held && held.key === strayed.now && held.col === strayed.col ? strayed : null;
  page = { got, rows, cols, offset: got.offset, whole: compared };
  show();
  setAttr(ui.grid.node, 'aria-label', `${at ? tableTitle(at) : entry.title} 표`);
  ui.grid.setRows(shown, { columns: reset || !before || before.cols !== cols ? columnsOf(got.cols) : null, reset: reset || turned });
  const q = sheet.q.trim().toLowerCase(), outline = q || (find ? find.q.toLowerCase() : '');
  if (page.outline !== outline || (before && before.outline !== outline)) ui.grid.setHits(outline ? (row, c) => Boolean(row.cells[c.key]) && row.cells[c.key].v.toLowerCase().includes(outline) : null);
  page.outline = outline;
  if (!from) strayed = null;
  if (want && want.n) showCell(pick(shown, got, want));
  else if (from && shown.some((row) => row.kind === 'del' && row.key === from.key)) { ui.grid.selectKey(from.key, from.col, { quiet: true }); strayed = null; }
  else if (was && !turned && !ui.grid.selection()) {
    ui.grid.select(was.index, was.col, { quiet: true });
    const now = ui.grid.selection();
    strayed = now ? { id: place.id, key: from ? from.key : was.key, col: was.col, now: now.key } : null;
  } else if (reset || turned || !ui.grid.selection()) first(shown);
  inspect();
  if (!live) uncover();                               // 실시간으로 다시 받을 때는 옆으로 밀어 둔 자리를 그대로 둠
}

/* 처음 고를 칸: 지난번에 보던 칸, 드러난 첫 값, 값 열 */
function first(rows) {
  const last = memo.get(place.id);
  if (last && ui.grid.selectKey(last.key, last.col, { quiet: true })) { ui.grid.node.scrollTop = last.top; return; }
  const row = rows.findIndex((one) => one.cells.some((cell) => cell.x));
  if (rows.length) ui.grid.select(Math.max(0, row), row < 0 ? Math.max(0, page.got.cols.findIndex((c) => ['값', '내용'].includes(c.name))) : rows[row].cells.findIndex((cell) => cell.x), { quiet: true });
}

/* 근거가 가리킨 행. 번호가 밀렸으면 이름으로 다시 찾음. 찾았으면 true */
function pick(rows, got, { n, col, key = '' }) {
  const fits = (row) => !key || (got.cols[col] || {}).name === key || row.cells.some((cell) => flat(cell.v) === flat(key));
  let at = rows.findIndex((row) => row.n === n);
  if (at < 0 || !fits(rows[at])) at = key ? rows.findIndex((row) => row.n && flat((row.cells[Math.max(0, keyColumn(got.cols, got.rows))] || {}).v) === flat(key)) : -1;
  if (at >= 0) { ui.grid.select(at, col, { quiet: true }); return true; }
  remark = { text: '가리킨 행이 지금 표에 없음, 앱이 그 사이 값을 지우거나 바꿈', key };
  first(rows);
  drawBar();
  return false;
}

function remember() {
  const now = ui && place.kind === 'table' && page && ui.grid.selection();
  if (now) memo.set(place.id, { key: now.key, col: now.col, top: ui.grid.node.scrollTop });
}

function emptySheet() {
  if (!page) return broken ? errorState('표를 읽지 못함', broken.text, broken.run) : loadingState();
  if (sheet.q || sheet.only || sheet.moved) return emptyState('맞는 행 없음', '찾는 낱말이나 거르기 조건을 바꾸면 표시', { label: '조건 지우기', run: () => { sheet = { ...sheet, q: '', only: false, moved: false, offset: 0 }; ui.cells.input.value = ''; ui.only.checked = ui.moved.checked = false; load(); } });
  const entry = track.tables.get(place.id);
  if (entry && entry.lost && lastCount(entry)) return emptyState('지워진 표', `행이 ${count(lastCount(entry))}개인 표라 마지막 내용을 남겨 두지 않음`);
  return emptyState('저장된 행 없음', '표만 만들어지고 아직 값이 없음');
}

/* 도구 줄, 안내, 아래 줄 */
function drawBar() {
  const at = index().get(place.id), entry = track.tables.get(place.id);
  if (!ui || (!at && !entry)) return;
  const { store: s, file } = at || entry, data = sheet.pane === 'data', lost = !at || Boolean(entry && entry.lost), sum = at && !entry ? { ...NONE, some: at.table.fresh } : change(entry), got = page && page.got;
  for (const node of [ui.cells.node, ui.onlyBox]) node.hidden = !data;
  ui.movedBox.hidden = !data || (!totalOf(sum) && !sheet.moved);
  ui.csv.disabled = lost;
  setAttr(ui.csv, 'data-tip', lost ? '지워진 파일이라 저장할 수 없음' : at.table.rows > at.table.shown ? `거르기와 상관없이 읽어 둔 ${count(at.table.shown)}행 저장` : '거르기와 상관없이 표 전체 저장');
  ui.pane.counts({ files: s.files ? s.files.length : 0 });
  const way = file.manual || (file.state !== 'ok' && s.manual) || null;
  const notes = [remark, lost && { text: `${file.name} 파일이나 표가 지워짐${entry && entry.rows.length ? `, 마지막으로 읽은 ${entry.rows.length < lastCount(entry) ? `${count(lastCount(entry))}행 중 ${count(entry.rows.length)}행` : '내용'} 표시` : ''}` }, file.reason && { text: `${file.tables.length > 1 ? `${file.name} 파일: ` : ''}${sentence(file.reason)}`, way }, !file.reason && way && { text: STATE[file.state] || '일부 값은 직접 확인 필요', way }, got && got.note && { text: sentence(got.note) }].filter(Boolean);
  draw(ui.note, notes.map(({ text, key, way: to, retry }) => ({ text, key, to, retry })), (all) => all.map((n) => el('div', null, dot(n.to ? 'manl' : 'warn'), el('span', null, n.text),
    n.key && el('button', { type: 'button', class: 'link', on: { click: () => { ui.find.input.value = n.key; searchAll(n.key, true); } } }, '모든 저장소에서 찾기'), n.retry && el('button', { type: 'button', class: 'link', on: { click: () => { remark = null; load({ reset: true }); } } }, '다시 읽기'),
    n.to && el('a', { class: 'link', href: formatHash(id, ['manual', n.to]) }, '[수동] 확인 방법 보기'))));
  const view1 = view(), rows = at ? at.table.rows : 0, filtered = got && got.total !== (at ? at.table.shown : 0), path = lost ? file.path : devicePath(view1, at);
  draw(ui.foot, { path, rows, total: got ? got.total : rows, filtered: Boolean(got && filtered && (sheet.q || sheet.only)), moved: sheet.moved, shown: sheet.moved && page ? page.rows.filter((row) => row.kind).length : 0, sum, offset: got ? got.offset : 0, size: file.size && file.mtime ? bytes(file.size) : '', at: file.mtime, x: at ? at.table.exposed : 0, off: file.state !== 'ok', log: file.kind === 'log' }, footParts);
}

function footParts(d) {
  const turnPage = (to) => () => { sheet.offset = to; load(); };
  return [
    el('span', { class: ['path', fontOf(d.path)], title: d.path }, d.path),
    el('span', null, d.moved ? `바뀐 행 ${count(d.shown)}` : d.filtered ? `${count(d.rows)}행 중 ${count(d.total)}행` : `${count(d.rows)}행`),
    d.total > PAGE && el('span', { class: 'pager' }, el('button', { type: 'button', class: 'btn', 'data-key': 'prev', disabled: !d.offset, on: { click: turnPage(Math.max(0, d.offset - PAGE)) } }, '이전'), el('span', { class: 'num' }, `${count(d.offset + 1)}–${count(Math.min(d.total, d.offset + PAGE))}`), el('button', { type: 'button', class: 'btn', 'data-key': 'next', disabled: d.offset + PAGE >= d.total, on: { click: turnPage(d.offset + PAGE) } }, '다음')),
    totalOf(d.sum) > 0 && el('span', { class: 'nwl' }, el('i', { 'aria-hidden': 'true' }), inWords(d.sum, d.log)),
    d.size && el('span', null, d.size),
    d.at && el('span', { title: dateTime(d.at, true) }, `마지막 변경 ${shortTime(d.at)}`),
    el('span', { class: 'r' }, d.off ? '열지 못함, 노출 여부 모름' : d.x ? `표시된 값 ${count(d.x)}개` : '자동 표시 없음, 직접 확인'),
  ];
}

/* 구조와 파일 목록 */
function drawListing() {
  const data = sheet.pane === 'data', from = view(), at = index().get(place.id), entry = track.tables.get(place.id);
  ui.grid.node.hidden = !data;
  ui.listing.node.hidden = data;
  ui.inner.classList.toggle('alone', !data);
  if (data || !(at || entry)) return;
  if (sheet.pane === 'schema') {
    const known = entry && entry.rows ? entry : page && page.got, rows = known ? known.rows : [];
    const sign = `schema|${place.id}`, fresh = ui.listing.sign !== sign;
    ui.listing.sign = known ? sign : '';
    ui.listing.setRows((known ? known.cols : []).map((c, i) => { const cells = rows.map((row) => row.cells[i]).filter(Boolean), sample = cells.find((cell) => cell.x) || cells.find((cell) => cell.v) || null; return { key: i, n: i + 1, name: c.name, type: c.type, x: cells.filter((cell) => cell.x).length, empty: cells.filter((cell) => cell.v === '').length, sample }; }),
      { reset: fresh, columns: fresh ? [{ key: 'n', label: '번호', num: true, width: 60 }, { key: 'name', label: '열' }, known && known.cols.some((c) => c.type) && { key: 'type', label: '형식', value: (row) => ({ text: row.type, dim: true }) }, { key: 'x', label: '표시된 값', num: true, value: (row) => ({ text: row.x ? count(row.x) : '0', dim: !row.x }) }, { key: 'empty', label: '빈 칸', num: true, value: (row) => ({ text: count(row.empty), dim: !row.empty }) },
        { key: 'sample', label: rows.length < (at ? at.table.rows : 0) ? `예 (읽어 둔 ${count(rows.length)}행 기준)` : '예', grow: true, value: (row) => { const text = row.sample ? shownText(row.sample) : ''; return { text, spans: cellSpans(text, row.name, Boolean(row.sample && row.sample.x)) }; } }].filter(Boolean) : null });
    return;
  }
  const s = at ? at.store : entry.store, sign = `files|${s.id}`, fresh = ui.listing.sign !== sign, now = from.stores.find((one) => one.id === s.id) || s;
  ui.listing.sign = sign;
  ui.listing.setRows(fileRows(now), { reset: fresh, columns: fresh ? FILE_COLUMNS : null });
}

const fileRows = (s) => s.files.flatMap((f) => (f.tables.length ? f.tables : [null]).map((t) => ({ key: t ? t.id : f.path, file: f.name, table: t ? t.name : '', rows: t ? t.rows : null, x: t ? t.exposed : 0, size: f.size, at: f.mtime, state: STATE[f.state] || '', reason: sentence(f.reason), sum: t ? change(track.tables.get(t.id)) : null,
  href: t ? formatHash(id, [s.id, t.id]) : formatHash(id, [], { path: f.path }) })));
const FILE_COLUMNS = [
  { key: 'file', label: '파일', render: (row) => el('a', { class: ['link', fontOf(row.file)], href: row.href, tabIndex: -1 }, row.file) },
  { key: 'table', label: '표', value: (row) => row.table },
  { key: 'rows', label: '행', num: true, value: (row) => (row.rows === null ? '' : count(row.rows)), sort: (row) => row.rows },
  { key: 'x', label: '표시된 값', num: true, value: (row) => ({ text: row.x ? count(row.x) : '0', dim: !row.x }), sort: (row) => row.x },
  { key: 'sum', label: '바뀐 행', num: true, value: (row) => (row.sum && totalOf(row.sum) ? { text: deltaText(row.sum), cls: 'delta' } : ''), sort: (row) => (row.sum ? totalOf(row.sum) : 0) },
  { key: 'size', label: '크기', num: true, value: (row) => (row.at ? bytes(row.size) : ''), sort: (row) => row.size },
  { key: 'at', label: '마지막 변경', value: (row) => dateTime(row.at, true) },
  { key: 'state', label: '상태', grow: true, value: (row) => row.reason || row.state },
];

async function saveCsv() {
  const at = index().get(place.id);
  if (!at) return;
  ui.csv.disabled = true;
  try {
    const answer = await fetch(withQuery('/api/stores/export', { id: at.table.id }));
    if (!answer.ok) throw new Error(sentence((await answer.json().catch(() => ({}))).detail || `서버 응답 ${answer.status}`));
    const named = /filename\*=UTF-8''([^;]+)/.exec(answer.headers.get('content-disposition') || ''), plain = /filename="([^"]+)"/.exec(answer.headers.get('content-disposition') || '');
    const name = named ? decodeURIComponent(named[1]) : plain ? plain[1] : 'table.csv', link = el('a', { download: name });
    link.href = URL.createObjectURL(await answer.blob());
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    toast(`${name} 저장함, 원문이 들어 있으니 전달 전 확인`);
  } catch (error) { toast(`CSV로 저장하지 못함: ${error.message}`); }
  if (ui) ui.csv.disabled = false;
}

/* ───── 고른 칸 ───── */
/* 서버가 앞부분만 읽은 값. 길이와 복사한 값이 전체가 아님을 알림 */
export const partial = (value, reason) => value.length === READ && /보다 긴 값 [\d,]+개는 앞부분만/.test(reason || '');

async function copyCell() {
  const now = ui.grid.selection();
  if (!now) return;
  const cell = now.row.cells[now.col] || { v: '' };
  let text = cell.v;
  const { file } = index().get(place.id) || track.tables.get(place.id);
  try { if (cell.cut && now.row.n) text = (await get(withQuery('/api/stores/cell', { id: place.id, row: now.row.n, col: now.col }))).value; } catch (error) { toast(`전체 값을 받지 못함: ${error.message}`); return; }
  toast(await copyText(text) ? `${now.column.label} 값${partial(text, file.reason) ? `의 앞 ${count(READ)}자` : ''} 복사함` : '복사 실패');
}

/* 근거 목록은 항목이 다시 점검될 때만 새로 받음 */
function findingsOf(item) {
  const mark = `${item.id}|${item.state.updated_at}`;
  if (!findings.has(item.id) || findings.get(item.id).mark !== mark) findings.set(item.id, { mark, found: get(`/api/items/${encodeURIComponent(item.id)}`).then((detail) => list(detail.findings)).catch(() => []) });
  return findings.get(item.id).found;
}

/* 근거의 값은 'token=값' 처럼 앞뒤 글이 붙기도 함. 짧은 값은 우연히 겹치므로 똑같을 때만 인정 */
export const sameValue = (cell, value) => cell === value || (value.length >= 6 && cell.includes(value)) || (cell.length >= 6 && value.includes(cell));

async function usedBy(cell) {
  const items = cell.items.map((key) => store.items.get(key)).filter(Boolean), out = [];
  for (const item of items) {
    const status = statusOf(item), from = view();
    const found = ['fail', 'review'].includes(status) ? (await findingsOf(item)).filter((f) => sameValue(cell.value, String(f.value || ''))) : [];
    const here = found.some((f) => { const ref = object(f.ref), at = ref && ref.tab === 'stores' && findFile(from, ref.path); return Boolean(at) && at.file.path === cell.path; });
    out.push({ id: item.id, status, title: headline(item), used: here ? '이 값을 근거로 판정' : found.length ? '같은 값을 근거로 판정' : '이 저장소를 확인하는 항목' });
  }
  return out;
}

let seen = '';                                          // 오른쪽에 보이는 칸
let picking = null, chosen = null;                      // 진행 중인 요청, 지금 보이는 칸의 자료와 관련 항목의 상태

/* 고른 칸의 내용은 누르거나 Enter 를 칠 때 엶. 닫혀 있는 동안에는 서버에 묻지 않음 */
const cellOpen = () => !ui.inner.classList.contains('right-off');

function forget() {
  if (picking) picking.abort();
  chosen = null;
  seen = '';
  noCell();
}

function showCell(on) {
  if (on === cellOpen()) return;
  ui.inner.showRight(on);
  if (on) { toMain(); inspect(); uncover(); } else forget();
}

/* 좁은 창에서는 내용이 표 위에 겹쳐 뜸. 고른 칸이 가려지면 표를 옆으로 옮겨 보이게 함. 긴 칸은 앞부분만 보여도 되므로 왼쪽 열이 밀려나지 않음 */
function uncover() {
  const cell = $('td[aria-selected=true]', ui.grid.node), over = ui.info.parentNode;
  if (!cell || !cellOpen() || getComputedStyle(over).position !== 'absolute') return;
  const box = cell.getBoundingClientRect(), edge = over.getBoundingClientRect().left, from = ui.grid.node.getBoundingClientRect().left + 52;      // 52 는 줄 번호 열의 폭 (grid.js)
  const hidden = box.left + Math.min(box.width, (edge - from) / 2) - edge;
  if (edge > from && hidden > 0) ui.grid.node.scrollLeft += Math.min(hidden, box.left - from);
}

const noCell = () => draw(ui.info, 'none', () => el('p', { class: 'dim' }, '칸을 고르면 전체 값과 저장한 코드, 같은 값이 있는 곳 표시'));

/* 고른 칸의 전체 값과 관련 정보. 방향키로 빠르게 지나갈 때는 멈춘 칸만 요청 */
async function inspect() {
  if (!ui || place.kind !== 'table' || !page || !cellOpen()) return;
  const now = ui.grid.selection();
  if (!now) { seen = ''; noCell(); return; }
  const asked = place.id, at = index().get(asked) || track.tables.get(asked), { row, col } = now, cell = row.cells[col] || { v: '', x: false, t: '' }, cols = page.got.cols;
  const where = `${asked}|${now.key}|${col}`, mark = JSON.stringify([where, row.n, row.kind, row.cells.map((c) => [c.v, c.x, c.t, c.m]), row.was]);
  if (mark === seen) return;
  if (!seen.startsWith(JSON.stringify([where]).slice(0, -1))) ui.info.scrollTop = 0;
  seen = mark;
  if (picking) picking.abort();
  chosen = null;
  const mine = picking = new AbortController(), named = NAMED.includes(cols[0].name) && col > 0 && row.cells[0].v;
  const own = { store: at.store.id, store_name: at.store.name, path: at.file.path, name: named || cols[col].name, type: cols[col].type, value: cell.v, length: cell.v.length, exposed: cell.x, label: cell.t, writer: null, same: [], items: at.store.items, backup: at.store.backup, cells: row.cells.map((c, i) => ({ ...cols[i], ...c })) };
  const more = { markable: row.kind !== 'del' && at.file.kind !== 'keystore', kind: row.kind, column: cols[col].name, cut: Boolean(cell.cut), was: row.was && row.was[col] ? row.was[col] : null, col, n: row.n, state: at.file.state, reason: sentence(at.file.reason), way: at.file.manual || (at.file.state !== 'ok' ? at.store.manual : null), log: at.file.kind === 'log', full: index().has(asked) ? devicePath(view(), at) : at.file.path };
  const paint = (data) => { if (ui && !mine.signal.aborted) draw(ui.info, data, cellParts); };
  if (row.kind === 'del') { paint({ ...own, ...more }); return; }
  const wait = setTimeout(() => paint({ ...own, ...more, waiting: true }), 180);
  try {
    await new Promise((resolve) => { setTimeout(resolve, 40); });
    if (mine.signal.aborted) return;
    const got = await get(withQuery('/api/stores/cell', { id: asked, row: row.n, col }), { signal: mine.signal });
    if (mine.signal.aborted) return;
    if (!got.value.startsWith(cell.v)) { refresh(); return; }          // 고르는 사이 서버의 표가 바뀜
    clearTimeout(wait);
    const known = got.items.map((key) => store.items.get(key)).filter(Boolean).map((item) => ({ id: item.id, status: statusOf(item), title: headline(item), used: '' }));
    paint({ ...got, ...more, cut: false, uses: known });
    chosen = { got, sign: '', paint: (uses) => paint({ ...got, ...more, cut: false, uses }) };
    await judged();
  } catch (error) {
    if (error.name === 'AbortError' || mine.signal.aborted) return;
    if (error.status === 404) { refresh(); loadStores(); return; }
    paint({ ...own, ...more, failed: sentence(error.message) });
  } finally { clearTimeout(wait); }
}

/* 관련 항목의 판정이 바뀌면 항목 부분만 다시 구함 */
async function judged() {
  if (!chosen) return;
  const mine = chosen, sign = mine.got.items.map((key) => { const item = store.items.get(key); return item ? `${statusOf(item)}|${item.state.updated_at}` : ''; }).join();
  if (mine.sign === sign) return;
  mine.sign = sign;
  const uses = await usedBy(mine.got);
  if (chosen === mine && mine.sign === sign) mine.paint(uses);
}

/* iOS 에만 있는 저장소 (stores/classify.py 의 이름) */
const IOS_STORES = ['ud', 'ag', 'kc', 'cd', 'doc', 'as', 'cc', 'tmp', 'wk', 'ic', 'sl', 'sk'];
/* 값의 보호 상태: [점, 제목, 설명] */
export function stateOf(d) {
  if (d.kind === 'del') return ['off', '지금은 없는 값', '실시간 확인 중에 지워짐. 지워지기 전 마지막 내용'];
  if (!d.exposed && d.state !== 'ok') return ['manl', STATE[d.state] || '도구가 읽지 못한 파일', '노출 여부를 알 수 없어 직접 확인 필요'];
  if (/^암호화된 값/.test(d.value)) return ['', '암호화된 값', '키를 둔 자리와 보호 조건은 Keystore나 Keychain 목록에서 확인'];
  if (!d.exposed) return ['off', '자동 표시 없음, 직접 확인', '이름과 형식으로 알아보지 못한 값. 민감한 값이면 표시해 점검 근거로 쓸 수 있음'];
  if (d.store === 'kc') { const when = (d.cells.find((c) => c.name === '접근 가능 시점') || {}).v || ''; return when === '항상' ? ['red', '잠금과 관계없이 읽을 수 있음', '키체인이 암호화해 보관하지만, 접근 가능 시점이 항상이라 잠긴 휴대폰에서도 꺼낼 수 있는 값'] : ['warn', '키체인에 저장됨', `키체인이 암호화해 보관하는 값. 접근 가능 시점은 ${when || '확인 안 됨'}`]; }
  if (['log', 'sl'].includes(d.store)) return ['red', '로그에 그대로 남음', 'USB로 연결한 PC나 오류 보고서에서 읽을 수 있는 값'];
  if (d.log) return ['red', '외부 SDK에 그대로 전달됨', 'SDK 회사의 서버로 보내질 수 있는 값'];
  if (['ext', 'pub'].includes(d.store)) return ['red', '암호화 없이 저장됨', '휴대폰을 PC에 연결하면 읽을 수 있는 값'];
  return ['red', '암호화 없이 저장됨', d.backup === '백업에 포함' ? '휴대폰이나 백업을 얻으면 그대로 읽을 수 있는 값' : `${IOS_STORES.includes(d.store) ? '탈옥' : '루팅'}한 휴대폰이나 디버그 접속으로 읽을 수 있는 값`];
}

const PLACE = { stores: '저장소', hooks: '후킹', flows: '트래픽', dumps: '덤프' };
const WRITERS = ['prefs', 'ds', 'db', 'edb', 'files', 'cache', 'ext', 'pub', 'log', 'ud', 'ag', 'kc', 'cd', 'doc', 'as', 'cc', 'tmp', 'sl'];

/* 이름이 같은 곳은 한 줄로 묶고, 행 번호로 각각 연결 */
function sameParts(all) {
  const groups = new Map();
  for (const one of all) { const key = `${one.tab}|${one.label}`; groups.set(key, [...(groups.get(key) || []), one]); }
  return [...groups.values()].map((group) => { const [{ tab, label, ref }] = group, one = group.length === 1; return el('div', null, el('span', { class: 'dim' }, PLACE[tab] || tab), el('span', null, el(one ? 'a' : 'span', { class: [one && 'link', fontOf(label)], href: one ? refHash(ref) : null }, label),
    !one && group.slice(0, SAME_SHOWN).map((each, i) => [' ', el('a', { class: ['link', 'row-n'], href: refHash(each.ref) }, each.ref.row ? `${count(each.ref.row)}행` : `${i + 1}번째`)]), group.length > SAME_SHOWN && [' ', el('span', { class: 'row-n' }, `외 ${count(group.length - SAME_SHOWN)}곳`)])); });
}

/* 접는 구역. 연 상태는 다른 칸을 골라도 이어짐 */
function tucked(name, heading, content) {
  const node = el('details', { class: 'more', open: unfolded.has(name) }, el('summary', { 'data-key': `tucked ${name}` }, icon('car', 12, 'car'), heading), content);
  node.addEventListener('toggle', () => { if (node.open) unfolded.add(name); else unfolded.delete(name); });
  return node;
}

/* 값 상자. 아래 줄에 펼치기, 풀어 보기, 복사. 보이지 않는 글자가 든 값은 화면의 글과 실제 값이 다르므로 접지 않고 바로 알림 */
function valueParts(d, half) {
  const all = d.cut || half ? [] : decoded(d.value), parts = all.filter(([name]) => name !== HIDDEN), told = all.filter(([name]) => name === HIDDEN), box = valueField({ value: d.value, spans: cellSpans(d.value, d.name, d.exposed), limit: 1200, all: half ? '읽은 부분 모두 보기' : undefined }), foot = box.lastChild;
  foot.lastChild.replaceWith(copyButton(d.value, d.cut || half ? '앞부분 복사' : '복사'));
  const shown = (some) => some.length > 0 && el('div', { class: 'plain' }, some.map(([name, text]) => [el('h3', null, name), el('pre', null, text)])), plain = shown(parts);
  if (!plain) return [box, shown(told)];
  const write = () => { const open = unfolded.has('plain'); plain.hidden = !open; setText(button, open ? '풀어 본 값 접기' : '풀어 보기'); setAttr(button, 'aria-expanded', String(open)); };
  const button = el('button', { type: 'button', class: 'link', 'data-key': 'plain', 'data-tip': parts.map(([name]) => name).join(', '), on: { click: () => { if (!unfolded.delete('plain')) unfolded.add('plain'); write(); } } });
  foot.lastChild.before(button);
  write();
  return [box, shown(told), plain];
}

/* 서버는 저장소, 후킹, 통신, 덤프마다 앞의 SAME_HITS 곳까지만 보냄. 다 찼으면 더 있을 수 있음 */
export const SAME_HITS = 20;
export const sameCut = (places) => { const sum = new Map(); for (const one of places) sum.set(one.tab, (sum.get(one.tab) || 0) + 1); return [...sum.values()].some((n) => n >= SAME_HITS); };

/* 값, 왜 문제인지, 저장한 코드, 같은 값이 있는 곳, 점검 항목 순서. 길이와 위치, 행 전체는 접어 둠 */
function cellParts(d) {
  if (d === 'none') return null;
  const [kind, title, detail] = stateOf(d), half = !d.cut && partial(d.value, d.reason), uses = d.uses || [];
  const same = sameParts(d.same), rest = el('div', { class: 'same', hidden: true }, same.slice(SAME_SHOWN));
  const facts = [['길이', `${count(d.length)}자${half ? ' 이상' : ''}`], ['형식', d.type], ['종류', d.label], ['저장 위치', d.store_name], ['파일 위치', d.full, 1], ['파일 상태', d.reason || (d.state === 'ok' ? '' : STATE[d.state])], ['백업', d.backup]].filter(([, value]) => value);
  return [
    el('h2', null, el('span', { class: fontOf(d.name) }, d.name || '이름 없음'), !['값', d.name].includes(d.column) && el('span', { class: ['col', fontOf(d.column)] }, d.column)),
    valueParts(d, half),
    half && el('p', { class: 'dim' }, `앞 ${count(READ)}자만 읽은 값. 전체 값은 덤프 탭에서 앱 데이터 폴더를 복사해 확인`),
    d.cut && el('p', { class: 'dim' }, d.waiting ? '전체 값 받는 중' : '앞 2,000자까지만 남아 있음'),
    d.failed && el('p', { class: 'bad' }, `자세한 정보를 받지 못함: ${d.failed}`),
    el('div', { class: 'state' }, dot(kind), el('span', null, el('b', null, title), detail && el('span', null, detail))),
    d.markable && d.id && (d.mark ? el('p', { class: 'mark-a' }, el('span', null, `${d.mark.scope === 'name' ? '이름으로' : '값으로'} 직접 표시함${d.label ? `, 종류 ${d.label}` : ''}`), el('button', { type: 'button', class: 'btn', 'data-key': 'unmark', on: { click: () => tell(unmark(d).then(() => null)) } }, '표시 해제'))
      : d.value.trim() && el('p', { class: 'mark-a' }, el('button', { type: 'button', class: 'btn', 'data-key': 'mark', 'aria-keyshortcuts': 'M', on: { click: markNow } }, '민감 표시'))),
    d.way && !d.exposed && el('p', null, el('a', { class: 'btn', href: formatHash(id, ['manual', d.way]) }, manualTag(), '확인 방법 보기')),
    d.was && [el('h3', null, '바뀌기 전 값'), el('pre', { class: 'old' }, marked(shownText(d.was), cellSpans(shownText(d.was), d.name, d.was.x)))],
    d.kind !== 'del' && WRITERS.includes(d.store) && [el('h3', null, '저장한 코드'), d.writer ? el('p', null, el('a', { class: ['link', 'm'], href: refHash(d.writer.ref) || null }, d.writer.code), el('span', { class: 'by' }, `${d.writer.at} ${d.writer.api}${d.writer.by === 'name' ? ', 이름이 같은 기록' : ''}`)) : el('p', { class: 'dim' }, d.waiting ? '찾는 중' : '저장 순간의 기록 없음. 후킹을 켠 채 앱에서 다시 저장하면 표시')],
    same.length > 0 && [el('h3', null, `같은 값이 있는 곳 ${count(d.same.length)}${sameCut(d.same) ? ' 이상' : ''}`), el('div', { class: 'same' }, same.slice(0, SAME_SHOWN)), same.length > SAME_SHOWN && [rest, el('button', { type: 'button', class: 'link', on: { click: (event) => { rest.hidden = false; event.currentTarget.remove(); } } }, `나머지 ${count(same.length - SAME_SHOWN)}줄 보기`)]],
    uses.length > 0 && [el('h3', null, '점검 항목'), uses.map((one) => el('p', { class: 'use' }, el('span', null, el('a', { class: ['link', 'm'], href: itemHash(one.id) }, one.id), statusBadge(one.status)), el('span', null, one.title), el('span', { class: 'dim' }, one.used)))],
    el('div', { class: 'mores' }, tucked('facts', '길이, 형식, 위치', el('dl', { class: 'kv' }, facts.map(([name, value, mono]) => [el('dt', null, name), el('dd', { class: mono ? fontOf(value) : null }, value)]))),
      d.cells.length > 1 && tucked('row', d.n ? `${count(d.n)}행 전체` : '지워진 행 전체', el('div', { class: 'rowv' }, d.cells.map((c, i) => el('div', { class: i === d.col ? 'cur' : null }, el('i', { class: fontOf(c.name) }, c.name), el('span', null, marked(shownText(c), cellSpans(shownText(c), i === d.col ? d.name : c.name, c.x)))))))),
  ];
}

/* ───── 모든 저장소에서 찾기, 바뀐 값 ───── */
let searching = null, typing = 0;

function searchAll(q, now = false) {
  const word = q.trim();
  clearTimeout(typing);
  if (searching) searching.abort();
  if (!word) { find = null; findOpen = false; if (ui) { show(); refresh(); } return; }
  if (find && find.q === word && !find.busy) { findOpen = true; show(); return; }
  find = { q: word, busy: true, hits: find ? find.hits : [], total: 0, cut: false, note: '', error: '', counts: find ? find.counts : new Map(), rev: (view() || {}).rev };
  findOpen = true;
  show();
  if (now) searchNow(); else typing = setTimeout(searchNow, 250);
}

/* 서버는 앞에서부터 200곳만 보냄. 로그가 그 자리를 다 쓰면 뒤의 파일이 빠지므로, 답에 없는 표는 표마다 찾음 */
async function beyond(needle, have, signal) {
  const out = [], due = [...index().values()].filter(({ file, table }) => file.kind !== 'log' && table.rows > 0 && !have.has(table.id));
  const near = (text) => { const at = text.toLowerCase().indexOf(needle), from = Math.max(0, at - 60); return `${from ? '…' : ''}${text.slice(from, at + 200)}${text.length > at + 200 ? '…' : ''}`; };
  for (const { store: s, file, table } of due) {
    const entry = track.tables.get(table.id), { cols, rows } = entry && entry.rows && !entry.lost ? entry : await get(withQuery('/api/stores/table', { id: table.id, q: needle, limit: 50 }), { signal });
    for (const row of rows) row.cells.forEach((cell, col) => { if (cell.v.toLowerCase().includes(needle)) out.push({ store: s.id, file: file.name, table: table.name, name: NAMED.includes(cols[0].name) && col > 0 && row.cells[0].v ? row.cells[0].v : cols[col].name, v: near(cell.v), x: cell.x, ref: { tab: 'stores', path: file.path, table: table.id, row: row.n, col } }); });
  }
  return out;
}

/* 서버는 값과 파일 이름에서 찾음. 열 이름은 이미 받아 둔 표에서 찾아 앞에 붙임 */
async function searchNow() {
  if (!find) return;
  const q = find.q, needle = q.toLowerCase(), rev = (view() || {}).rev;
  if (searching) searching.abort();
  searching = new AbortController();
  find.rev = rev;
  const columns = [...track.tables.values()].filter((entry) => !entry.lost && entry.cols.length).flatMap((entry) => entry.cols.map((c, col) => ({ entry, c, col })).filter(({ c }) => c.type && c.name.toLowerCase().includes(needle)));
  try {
    const { signal } = searching, got = await get(withQuery('/api/stores/search', { q }), { signal });
    const more = got.cut ? await beyond(needle, new Set(got.hits.map((hit) => hit.ref.table)), signal) : [];
    if (!find || find.q !== q) return;
    const counts = new Map(), hits = [...more, ...got.hits], last = got.cut ? got.hits.at(-1).ref.table : null;
    for (const hit of hits) if (hit.ref.table && hit.ref.row) counts.set(hit.ref.table, (counts.get(hit.ref.table) || 0) + 1);
    for (const { entry } of columns) counts.set(entry.id, (counts.get(entry.id) || 0) + 1);
    find = { q, rev, busy: false, error: '', counts, last, cut: got.cut, note: sentence(got.note), total: got.total + columns.length,
      hits: [...columns.map(({ entry, c, col }) => ({ store: entry.store.id, file: entry.file.name, table: entry.file.tables.length > 1 || entry.title.includes(' › ') ? entry.title.split(' › ')[1] || '' : '', name: c.name, v: '', x: false, kind: '열 이름', ref: { tab: 'stores', path: entry.file.path, table: entry.id, row: ((entry.rows || []).find((row) => row.cells[col] && row.cells[col].x) || (entry.rows || [])[0] || { n: 1 }).n, col } })),
        ...hits.map((hit) => ({ ...hit, kind: hit.ref.row ? '' : '파일 이름' }))] };
  } catch (error) {
    if (error.name === 'AbortError' || !find || find.q !== q) return;
    find = { ...find, busy: false, error: sentence(error.message), hits: [], total: 0, counts: new Map() };
  }
  if (ui) { show(); if (place.kind === 'table' && !findOpen) refresh(); }
}

const FIND_COLUMNS = [
  { key: 'store', label: '저장소', width: 152, sans: true, wrap: true }, { key: 'file', label: '파일', width: 160, wrap: true }, { key: 'table', label: '표', width: 100, wrap: true },
  { key: 'name', label: '이름', width: 152, wrap: true, value: (row) => row.name || row.kind, render: (row) => el('a', { class: ['link', fontOf(row.name || row.kind)], href: row.href, tabIndex: -1 }, row.name || row.kind) },
  { key: 'v', label: '값', grow: true, wrap: true, value: (row) => (row.v ? { text: row.v, spans: cellSpans(row.v, row.name, row.x) } : { text: row.kind === '열 이름' ? '열 이름이 맞음' : row.kind ? '파일 이름이 맞음' : '', dim: true }) },
];
const CHANGE_COLUMNS = [
  { key: 'state', label: '구분', width: 72, sans: true }, { key: 'store', label: '저장소', width: 152, sans: true, wrap: true }, { key: 'file', label: '파일', width: 140, wrap: true },
  { key: 'name', label: '이름', width: 152, wrap: true, value: (row) => row.name, render: (row) => el('a', { class: ['link', fontOf(row.name)], href: row.href, tabIndex: -1 }, row.name) },
  { key: 'v', label: '값', grow: true, wrap: true, value: (row) => ({ text: row.v, spans: row.spans, dim: row.dim }) },
  { key: 'was', label: '바뀌기 전 값', grow: true, wrap: true, value: (row) => ({ text: row.was ? shownText(row.was) : '', spans: row.was ? cellSpans(shownText(row.was), row.name, row.was.x) : [] }) },
];
const emptyLines = () => {
  if (find && findOpen) return find.busy ? loadingState('찾는 중') : find.error ? errorState('찾지 못함', find.error, searchNow) : emptyState('맞는 값 없음', '값, 열 이름, 파일 이름에서 찾음. 암호화되거나 읽지 못한 파일은 찾지 못함');
  return watching() ? emptyState('아직 바뀐 값 없음', '앱에서 로그인, 결제, 설정 변경을 하면 추가되거나 바뀐 값이 여기에 바로 표시') : emptyState('바뀐 값 없음', '실시간을 켜고 앱을 조작하거나, 앱을 쓴 뒤 다시 읽으면 달라진 값 표시', { label: '실시간 켜기', run: () => setWatch(true) });
};

function drawLines(kind) {
  const finding = kind === 'find', names = new Map(list(view() && view().stores).map((s) => [s.id, s.name])), key = finding ? `find|${find.q}|${find.hits.length > 0}` : 'changes', fresh = ui.lines.sign !== key, sum = allChanges();
  const data = finding ? { q: find.q, busy: find.busy, total: find.total, cut: find.cut, shown: find.hits.length, note: find.note } : { sum, since: clock(track.since, false), on: watching() };
  draw(ui.linesBar, data, finding ? (d) => [el('b', null, `‘${excerpt(d.q, 60)}’`, d.busy ? ' 찾는 중' : ` 찾은 값 ${count(d.total)}개`), el('span', { class: 'dim' }, [d.cut && `${count(d.shown)}개만 표시`, d.note, !d.busy && d.total > 0 && 'Enter로 열기'].filter(Boolean).join(', '))]
    : (d) => [el('b', null, `바뀐 값 ${count(totalOf(d.sum))}개`), el('span', { class: 'dim' }, `${d.since ? `${d.since}부터 비교, ` : ''}로그와 SDK 호출은 표시된 값이 있는 새 행만 실음`), el('div', { class: 'r' }, el('button', { type: 'button', class: 'btn', disabled: !totalOf(d.sum), on: { click: () => { resetChanges(); drawHead(); show(); refresh(); } } }, '표시 지우기'))]);
  const rows = finding ? find.hits.map((hit, i) => ({ key: i, store: names.get(hit.store) || hit.store, file: hit.file, table: hit.table, name: hit.name, kind: hit.kind, v: hit.v, x: hit.x, ref: hit.ref, href: refHash(hit.ref) }))
    : changeRows(track.tables.values()).map((one) => { const text = shownText(one.cell); return { key: one.key, state: CHANGE[one.kind], cls: one.kind, store: one.entry.store.name, file: one.entry.title, name: one.name, v: text, spans: one.cell.spans || cellSpans(text, one.name, one.cell.x), dim: one.cell.dim, was: one.was,
      href: one.n ? refHash({ tab: 'stores', path: one.entry.file.path, table: one.entry.id, row: one.n, col: one.col }) : formatHash(id, [one.entry.store.id, one.entry.id]) }; });
  ui.lines.sign = key;
  const spare = finding ? 'table' : 'was', full = rows.some((row) => row[spare]);          // 표 이름이나 바뀌기 전 값이 하나도 없으면 그 열을 빼고 값을 넓게 보임
  ui.lines.setRows(rows, { reset: fresh, columns: ui.lines.kind !== kind || fresh || ui.lines.full !== full ? (finding ? FIND_COLUMNS : CHANGE_COLUMNS).filter((c) => full || c.key !== spare) : null });
  ui.lines.full = full;
  if (ui.lines.kind !== kind) { ui.lines.kind = kind; setAttr(ui.lines.node, 'aria-label', finding ? '찾은 값' : '바뀐 값'); }
}

/* ───── 표가 없는 곳의 안내 ───── */
const progressData = () => { const from = view(); return from && from.state === 'reading' ? from.progress : null; };

function drawPage(kind) {
  if (kind === 'manual') { drawManual(); return; }
  saveNote();
  ui.manual = null;
  const from = view(), state = now(), s = from && from.stores.find((one) => one.id === place.id), all = from ? from.stores.flatMap((one) => one.files.map((file) => ({ store: one, file }))) : [];
  const file = kind === 'file' ? all.find((one) => one.file.path === place.path) : null;
  const data = kind === 'store' && s ? { kind, s: { ...s, fresh: 0 } } : kind === 'file' && file ? { kind, file: file.file, s: { id: file.store.id, name: file.store.name }, path: devicePath(from, file) } : kind === 'manuals' ? { kind, all: from ? from.manual : null }
    : kind === 'none' ? { kind, busy: reading(), progress: progressData(), error: state.error || '', missing: !store.storesStatus, failed: from ? '' : store.storesError || '', nothing: Boolean(from && from.read_at) } : { kind: 'lost', path: place.path || place.id, key: place.key || '', busy: reading() };
  if (draw(ui.page, data, PAGES[data.kind])) ui.page.scrollTop = 0;
}

const wayLink = (to, text = '확인 방법 보기') => to && el('a', { class: 'btn', href: formatHash(id, ['manual', to]) }, manualTag(), text);
const itemsLine = (items) => (items.length ? items.flatMap((key, i) => [i > 0 && ', ', el('a', { class: ['link', 'm'], href: itemHash(key) }, key)]) : null);

const PAGES = {
  none: (d) => {
    if (d.missing) return emptyState('저장소를 읽을 수 없음', '실행 중인 서버에 저장소 읽기 기능이 없음');
    if (d.busy) return el('div', { class: 'none' }, el('b', null, '저장소 읽는 중'), el('p', null, '기기에 저장된 설정 파일, DB, 캐시, 로그를 차례로 읽음. 읽은 저장소는 왼쪽 목록에 바로 표시'), reader(d), el('button', { type: 'button', class: 'btn', 'data-key': 'stop', on: { click: cancelRead } }, '읽기 취소'));
    if (d.failed) return errorState('저장소 목록을 받지 못함', d.failed, loadStores);
    if (d.error) { const [why, ...what] = String(d.error).split(/\s*→\s*/); return el('div', { class: 'none err' }, el('b', null, why), what.length > 0 && el('p', null, what.join(', ')), el('p', { class: 'dim' }, '도구가 읽지 못해도 왼쪽 아래 [수동] 목록의 방법으로 직접 확인 가능'), el('button', { type: 'button', class: 'btn', 'data-key': 'retry', on: { click: readAll } }, '다시 읽기')); }
    return d.nothing ? emptyState('저장된 값 없음', '읽은 저장소에 표로 보일 내용이 없음. 앱에서 로그인한 뒤 다시 읽기', { label: '다시 읽기', run: readAll }) : emptyState('아직 읽지 않음', '기기에서 앱의 저장소를 읽어 표로 표시. 기기의 값은 바꾸지 않음', { label: '읽기', run: readAll });
  },
  store: ({ s }) => [
    el('h1', null, s.name), el('p', { class: 'lead' }, s.note),
    s.manual || s.reason ? el('div', { class: 'warnbox' }, dot(s.manual ? 'manl' : 'warn'), el('div', null, el('b', null, sentence(s.reason) || '도구가 읽지 못한 파일이 있음'), el('p', null, wayLink(s.manual)))) : el('p', { class: 'empty' }, s.files.length ? '표로 보일 내용이 없는 파일' : '저장된 파일 없음. 앱에서 이 저장소를 쓰는 기능을 실행한 뒤 다시 읽기'),
    el('dl', { class: 'kv' }, [['위치', s.path], ['백업', s.backup], ['점검 항목', itemsLine(s.items)]].filter(([, value]) => value).map(([name, value]) => [el('dt', null, name), el('dd', { class: name === '위치' ? fontOf(value) : null }, value)])),
    s.files.length > 0 && el('div', { class: 'ev' }, el('table', { class: 'g' }, el('thead', null, el('tr', null, ['파일', '크기', '마지막 변경', '상태'].map((name) => el('th', { scope: 'col' }, name)))), el('tbody', null, s.files.map((f) => el('tr', null, el('td', null, el('a', { class: ['link', fontOf(f.name)], href: formatHash(id, [], { path: f.path }) }, f.name)), el('td', null, f.mtime ? bytes(f.size) : ''), el('td', null, dateTime(f.mtime)), el('td', null, sentence(f.reason) || STATE[f.state] || '')))))),
  ],
  file: ({ file, s, path }) => [
    el('h1', { class: 'm' }, file.name),
    file.state === 'empty' ? el('p', { class: 'empty' }, '내용이 없는 파일') : el('div', { class: 'warnbox' }, dot('manl'), el('div', null, el('b', null, STATE[file.state] || '표로 보일 내용이 없는 파일'), el('p', null, sentence(file.reason)), el('p', null, wayLink(file.manual)))),
    el('dl', { class: 'kv' }, [['위치', path], ['저장소', s.name], ['크기', file.mtime ? bytes(file.size) : ''], ['마지막 변경', dateTime(file.mtime, true)]].filter(([, value]) => value).map(([name, value]) => [el('dt', null, name), el('dd', { class: name === '위치' ? fontOf(value) : null }, value)])),
  ],
  lost: (d) => [
    el('h1', null, '가리킨 곳이 지금 저장소에 없음'), el('p', { class: 'lead' }, '점검한 뒤에 파일이 지워지거나 이름이 바뀐 경우. 앱에서 같은 기능을 다시 실행한 뒤 읽으면 나타날 수 있음'),
    el('dl', { class: 'kv' }, el('dt', null, '찾은 위치'), el('dd', { class: fontOf(d.path) }, d.path), d.key && [el('dt', null, '이름'), el('dd', { class: fontOf(d.key) }, d.key)]),
    el('p', { class: 'acts' }, el('button', { type: 'button', class: 'btn', disabled: d.busy, 'data-key': 'retry', on: { click: () => { again = { rev: view().rev, address: parseHash(window.location.hash) }; readAll(); } } }, d.busy ? '읽는 중' : '다시 읽고 찾기'), d.key && el('button', { type: 'button', class: 'btn', on: { click: () => { ui.find.input.value = d.key; searchAll(d.key, true); } } }, '이름으로 모든 저장소에서 찾기')),
  ],
  manuals: ({ all }) => {
    if (!all) return loadingState('목록 받는 중');
    const usable = all.filter((m) => m.applies !== false), done = usable.filter((m) => m.result).length;
    return [
      el('h1', null, manualTag(), ' 직접 확인할 저장소'), el('p', { class: 'lead' }, `도구가 읽지 못하는 곳 ${count(usable.length)}곳 중 ${count(done)}곳 확인. 이름을 누르면 경로와 확인 방법 표시`),
      Object.entries(BLOCKED).map(([group, name]) => [el('h2', { class: 'sec-h' }, name), el('div', { class: 'ev' }, el('table', { class: ['g', 'ways'] }, el('thead', null, el('tr', null, ['저장소', '확인 결과', '메모', '점검 항목'].map((head) => el('th', { scope: 'col' }, head)))),
        el('tbody', null, all.filter((m) => m.group === group).map((m) => el('tr', null, el('td', null, el('a', { class: 'link', href: formatHash(id, ['manual', m.id]) }, m.name)), el('td', null, m.result ? statusBadge(m.result) : m.applies === false ? el('span', { class: 'dim' }, '해당 없음') : manualTag()), el('td', null, excerpt(m.note, 160)), el('td', null, itemsLine(m.items)))))))]),
    ];
  },
};

/* ───── 직접 확인하는 저장소 ───── */
async function loadManual() {
  if (manual && manual.busy) return;
  const from = view();
  manual = { ...(manual || {}), busy: true, error: '' };
  try { manual = { ...(await get('/api/manual')), package: from && from.package }; } catch (error) { manual = { ...manual, busy: false, error: error.message }; }
  if (ui && place.kind === 'manual') drawManual();
}

/* 경로 뒤 괄호의 설명은 복사하지 않고, 경로가 아닌 곳은 글로만 표시 */
export const splitPath = (text) => (/^([/<].*?)(?: (\([^)]*\)))?$/.exec(text) || ['', '', text]).slice(1);
const pathLine = (text) => { const [path, note] = splitPath(text); return el('div', { class: 'path' }, path && el('span', { class: 'm' }, path), note && el('span', { class: path ? 'dim' : null }, note), path && copyButton(path)); };

/* 저장 결과는 목록과 함께 오고, 방법과 도구 설치 여부는 따로 받음 */
function drawManual() {
  const from = view(), fits = manual && manual.entries && (!from || (manual.platform === from.platform && manual.package === from.package)), entry = fits ? manual.entries.find((m) => m.id === place.id) : null;
  if (ui.manual && ui.manual.id === place.id) { syncManual(); return; }
  saveNote();
  ui.manual = null;
  if (!entry) {
    if (!fits && !(manual && manual.error)) { loadManual(); draw(ui.page, 'wait', () => loadingState('확인 방법 받는 중')); } else if (manual.error) draw(ui.page, ['bad', manual.error], () => errorState('확인 방법을 받지 못함', manual.error, () => { manual = null; drawManual(); }));
    else draw(ui.page, ['gone', place.id], () => emptyState('없는 확인 방법', '다른 플랫폼의 주소이거나 이름이 바뀜. 왼쪽 [수동] 목록에서 선택'));
    return;
  }
  const note = el('textarea', { class: 'note', maxlength: NOTE_LIMIT, placeholder: '찾은 파일과 값 적기', 'aria-label': '확인한 내용', on: { input: () => { drafts.set(entry.id, note.value); setText(told, '저장 전'); clearTimeout(ui.manual.timer); ui.manual.timer = setTimeout(saveNote, 1200); }, blur: () => saveNote() } }), told = el('span', { class: 'told', role: 'status' });
  const judge = new Map(['fail', 'review', 'pass'].map((result) => [result, el('button', { type: 'button', 'aria-pressed': 'false', on: { click: () => judgeManual(entry.id, resultOf(entry.id).result === result ? null : result) } }, statusBadge(result))]));
  const write = el('button', { type: 'button', class: 'link', 'data-key': 'note', on: { click: () => { ui.manual.writing = true; syncManual(); note.focus(); } } }, '메모 적기');
  const tools = entry.tools.map((name) => manual.tools.find((tool) => tool.name === name) || { name, found: false, install: '' }), part = (name, ...content) => el('section', { class: 'row' }, el('h2', null, name), content);
  const main = el('div', { class: 'way' },
    el('div', { class: 'top' }, manualTag(), el('span', null, BLOCKED[entry.group]), el('a', { class: 'link', href: formatHash(id, ['manual']) }, '전체 목록과 결과')), el('h1', null, entry.name),
    entry.applies === false && el('p', { class: 'lead' }, '이 기기에서는 도구가 읽을 수 있어 확인하지 않아도 됨'), entry.when && el('p', { class: 'lead' }, entry.when),
    el('section', { class: 'done', 'aria-label': '확인 결과' }, el('div', { class: 'judge', role: 'group', 'aria-label': '확인 결과' }, [...judge.values()]), write, told, note, el('p', { class: 'dim' }, '적은 결과는 보고서에 실리고, 점검 항목의 판정은 바꾸지 않음')),
    el('div', { class: 'pair' }, el('section', null, el('h2', null, '경로'), entry.paths.map(pathLine)), el('section', null, el('h2', null, entry.group === 'blocked' ? '볼 수 없는 이유' : '자동으로 못 보는 이유'), el('p', null, entry.why), entry.go === 'memory' && el('p', { class: 'go' }, el('a', { class: 'btn', href: '#/dump' }, '메모리 덤프 열기')))),
    part('탐색 방법', el('ol', { class: 'steps' }, entry.steps.map((one) => el('li', null, el('div', null, one.text, one.cmd && command(one.cmd)))))),
    part('판정 기준', el('dl', { class: 'crit' }, [['fail', entry.bad], ['review', entry.maybe], ['pass', entry.good]].filter(([, text]) => text).map(([result, text]) => [el('dt', null, statusBadge(result)), el('dd', null, text)]))),
    tools.length > 0 && part('필요한 도구', el('dl', { class: 'tools' }, tools.map((tool) => [el('dt', { class: 'm', title: tool.use || null }, tool.name), el('dd', null, el('span', { class: 'has' }, dot(tool.found ? '' : 'warn'), tool.found ? '설치됨' : '설치 안 됨'), !tool.found && tool.install && el('span', { class: fontOf(tool.install) }, tool.install))]))),
    part('점검 항목', entry.items.map((key) => { const item = store.items.get(key); return el('p', { class: 'about' }, el('a', { class: ['link', 'm'], href: itemHash(key) }, key), item && el('span', null, headline(item))); })));
  drawn(ui.page, main);
  ui.manual = { id: entry.id, note, told, judge, write, writing: false, timer: 0 };
  ui.page.scrollTop = 0;
  syncManual();
}

/* draw 가 기억하는 내용과 어긋나지 않게 새 표시로 채움 */
let serial = 0;
const drawn = (host, content) => draw(host, `manual${serial += 1}`, () => content);

/* 저장된 결과: 목록이 새로 오면 그 값이 기준 */
function resultOf(key) {
  const listedNow = list(view() && view().manual).find((m) => m.id === key), full = manual && list(manual.entries).find((m) => m.id === key);
  return listedNow || full || { result: null, note: '' };
}

function syncManual() {
  const { id: key, note, told, judge, write, writing: asked } = ui.manual, saved = resultOf(key), full = manual && list(manual.entries).find((m) => m.id === key);
  for (const [result, button] of judge) setAttr(button, 'aria-pressed', String(saved.result === result));
  const text = drafts.has(key) ? drafts.get(key) : saved.note || '';
  if (document.activeElement !== note && note.value !== text) note.value = text;
  note.hidden = !(asked || text || drafts.has(key) || document.activeElement === note);
  write.hidden = !note.hidden;
  if (!drafts.has(key)) setText(told, (saved.note || saved.result) && full && full.at ? `저장함, ${dateTime(full.at)}` : '');
}

let writing = Promise.resolve();

/* 순서대로 저장해 늦게 도착한 이전 글이 새 글을 덮지 않게 함. 실패하면 쓰던 글을 남김 */
function writeManual(key, result, note) {
  writing = writing.then(async () => {
    try {
      const saved = await post(`/api/manual/${encodeURIComponent(key)}`, { result, note });
      if (drafts.get(key) !== undefined && drafts.get(key).trim() === saved.note) drafts.delete(key);
      if (manual && manual.entries) manual.entries = manual.entries.map((m) => (m.id === key ? { ...m, ...saved } : m));
      const from = view(), at = from && from.manual.findIndex((m) => m.id === key);
      if (at >= 0) from.manual[at] = { ...from.manual[at], result: saved.result, note: saved.note };
      if (ui) { drawTree(); if (ui.manual && ui.manual.id === key) syncManual(); }
      return true;
    } catch (error) {
      if (ui && ui.manual && ui.manual.id === key) setText(ui.manual.told, `저장 실패: ${sentence(error.message)}`);
      toast(`확인 결과를 저장하지 못함: ${sentence(error.message)}`);
      return false;
    }
  });
  return writing;
}

const noteNow = (key) => (drafts.has(key) ? drafts.get(key) : resultOf(key).note || '');

function saveNote() {
  for (const [key, text] of [...drafts]) {
    if (text.trim() === (resultOf(key).note || '')) { drafts.delete(key); continue; }
    if (ui && ui.manual && ui.manual.id === key) { clearTimeout(ui.manual.timer); setText(ui.manual.told, '저장 중'); }
    writeManual(key, resultOf(key).result, text);
  }
}

async function judgeManual(key, result) {
  const before = resultOf(key).result, name = (list(view() && view().manual).find((m) => m.id === key) || {}).short || '확인';
  if (!await writeManual(key, result, noteNow(key))) return;
  toast(result ? `${name} 결과를 ${{ fail: '취약', review: '확인필요', pass: '양호' }[result]}${result === 'fail' ? '으로' : '로'} 저장` : `${name} 결과를 지움`, () => writeManual(key, before, noteNow(key)));
}
