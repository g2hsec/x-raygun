/* 덤프 탭: 기기에 저장된 파일을 복사하는 전체 덤프, 실행 중인 앱의 메모리에서 꺼내는 프리다 덤프.
   서버는 덤프한 파일의 내용을 보내지 않으므로 목록(manifest.json)에 적힌 내용과 파일 위치만 표시 */
import { get, post } from '../api.js';
import { $, $$, draw, el, fill, icon, reconcile, setAttr, setText } from '../dom.js';
import { bytes, clock, count, dateTime, deviceInfo, headline, list, object, parseTs } from '../format.js';
import { itemLink, refHash } from '../links.js';
import { loadDumps } from '../load.js';
import { formatHash, go, parseHash, place } from '../router.js';
import { serverNow, store, touch } from '../state.js';
import { announce, command, copyButton, dot, emptyState, errorState, loadingState, marked, messageDialog, roving, searchField, splitPanes, statusBadge, tag, valueField } from '../ui.js';

export const id = 'dump', title = '덤프';
export const keys = [{ show: ['vertical'], label: '종류와 결과 고르기' }, { show: ['/'], label: '결과에서 찾기' }];

const PAST = 6, STEP = 50, CLIP = 240;                  // 왼쪽에 먼저 보일 지난 결과 수, 표에 한 번에 보일 줄 수, 칸에 보일 글자 수
const REGION = { java: 'Java 힙', native: '네이티브 힙', stack: '스택', anon: '익명 메모리', file: '파일 매핑' };
const ACCESSIBLE = { WhenUnlocked: '잠금 해제 때', AfterFirstUnlock: '켠 뒤 첫 잠금 해제부터', Always: '항상', WhenPasscodeSet: '암호를 설정한 기기의 잠금 해제 때' };
const ENDED = { failed: '덤프 실패', cancelled: '덤프 중단' };
const CANCELLED = '사용자 중단';

const KINDS = {
  files: { name: '앱 데이터 폴더', short: '이 앱이 기기에 저장한 파일 전부', item: 'STORAGE-01', shows: '복사한 파일의 크기와 SHA-256, 저장소 점검에서 값이 나온 파일, 가져오지 못한 파일과 이유',
    about: (ios) => ['앱이 기기에 저장한 설정, DB, 파일, 캐시 전부. 폴더째 PC로 복사', '앱이 무엇을 저장하는지 빠짐없이 확인할 때', ios ? '탈옥한 기기, 실행 중인 앱, 기기의 Frida' : '루팅한 기기 또는 디버그 앱. Frida 필요 없음'] },
  memory: { name: '메모리', short: '비밀번호, 토큰, 키 찾기와 저장', item: 'STORAGE-01', shows: '찾는 값이 있는 메모리 주소, 메모리에 남은 비밀번호와 토큰, 저장한 메모리 파일',
    about: () => ['실행 중인 앱의 메모리에 있는 값. 아는 값의 주소를 찾거나 메모리를 파일로 저장', '파일에는 암호화해 둔 값이 메모리에는 풀린 채 남는지 확인할 때. 로그인이나 결제 직후에 실행', '실행 중인 앱, 기기의 Frida'] },
  dex: { name: 'DEX', short: '메모리에 올라온 실행 코드', item: 'RESILIENCE-11', only: 'Android', shows: '저장한 DEX의 크기, 메모리 주소, 클래스 수, 소스 코드로 푸는 명령',
    about: () => ['실행 중에 메모리에 올라온 앱 코드. 보호 도구로 감싼 앱도 실행되면 원래 코드가 메모리에 풀림', 'APK를 열어도 진짜 코드가 보이지 않을 때. 저장한 DEX로 소스 코드 분석', '실행 중인 앱, 기기의 Frida'] },
  module: { name: '네이티브 모듈', short: '앱이 불러온 네이티브 코드', item: 'CODE-06', shows: '저장한 모듈의 크기, 메모리 주소, 보호 기능을 확인하는 명령',
    about: (ios) => (ios ? ['앱의 실행 파일과 프레임워크. App Store 암호화가 풀린 상태로 저장', '스토어에서 받은 앱의 코드를 분석하기 전', '탈옥한 기기, 실행 중인 앱, 기기의 Frida']
      : ['앱이 불러온 네이티브 라이브러리(.so)의 메모리 내용', '실행 중에 풀리는 네이티브 코드를 분석하거나 보호 기능이 켜져 있는지 확인할 때', '실행 중인 앱, 기기의 Frida']) },
  keychain: { name: 'Keychain', short: '키체인 항목과 접근 가능 시점', item: 'STORAGE-05', only: 'iOS', shows: '항목마다 계정, 서비스, 값, 접근 가능 시점',
    about: () => ['앱이 접근할 수 있는 키체인 항목의 값과 접근 가능 시점', '비밀번호나 토큰을 어떤 조건으로 저장했는지 확인할 때', '탈옥한 기기, 실행 중인 앱, 기기의 Frida'] },
};
const GROUPS = [['전체 덤프', '기기에 저장된 파일을 복사', ['files']], ['프리다 덤프', '실행 중인 앱의 메모리에서 꺼냄', ['memory', 'dex', 'module', 'keychain']]];

/* ───── 옵션과 명령 ───── */
/* 이름은 POST /api/dumps 의 본문, flag 는 같은 일을 하는 명령의 옵션. 요청과 명령을 같은 값에서 만들어 서로 다르지 않게 함 */
const FIELDS = {
  search: { label: '찾을 값', flag: '--search', lines: true, eg: '예: P@ssw0rd!', hint: '한 줄에 하나' },
  patterns: { label: '찾을 바이트', flag: '--hex', lines: true, eg: '예: 30 82 ?? ?? 30', hint: '두 자리 16진수를 띄어 적음. ??는 아무 바이트' },
  names: { label: '모듈 이름', flag: '', lines: true, eg: '예: libapp*.so', hint: '한 줄에 하나. 비우면 앱이 넣은 모듈 전부' },
  save: { label: '메모리를 파일로 저장', flag: '--save' },
  markers: { label: '등록한 개인정보 값 찾기', flag: '--markers' },
  everything: { flag: '--all' },
  external: { label: '외부 저장소의 앱 폴더도 복사', flag: '--external' },
  deep: { label: '머리글이 지워진 DEX도 찾기', flag: '--deep' },
  process: { label: '프로세스', flag: '--process', eg: '비우면 앱의 메인 프로세스', hint: '패키지 이름:하위 이름 또는 pid' },
  max_mb: { label: '저장 상한 (MB)', flag: '--max-mb' },
};
const USES = { files: ['external'], memory: ['search', 'patterns', 'save', 'markers', 'everything'], dex: ['deep', 'everything'], module: ['names', 'everything'], keychain: [] };
const EVERYTHING = { memory: '메모리에 올라온 파일도 저장', dex: '운영체제 DEX도 저장', module: '운영체제 모듈도 저장' };

const kindOf = (status, kind) => list(status && status.kinds).find((one) => one.kind === kind) || {};

/* 이 플랫폼과 방식에서 쓸 수 있는 옵션. 앱의 다른 프로세스는 Android 에서 Frida 로 연결할 때만 고를 수 있음 */
export function fieldsOf(kind, status) {
  const android = status.platform === 'android';
  return [...USES[kind].filter((key) => key !== 'external' || android), ...(android && kindOf(status, kind).method === 'Frida' ? ['process'] : []), 'max_mb'];
}

/* 옵션을 쓸 수 없는 이유 */
export function shutReason(kind, key, given, status) {
  if (key === 'markers' && !status.markers) return '등록한 값 없음. 기기 탭의 시험 값에 점검 계정의 값 등록 필요';
  return kind === 'memory' && key === 'everything' && !given.save ? '메모리를 파일로 저장할 때만 선택 가능' : '';
}

export function requestOf(kind, given, status) {
  const body = { kind };
  for (const key of fieldsOf(kind, status)) {
    if (shutReason(kind, key, given, status)) continue;
    const raw = given[key], value = FIELDS[key].lines ? String(raw || '').split('\n').map((line) => line.trim()).filter(Boolean) : key === 'max_mb' ? Number(raw) || 0 : typeof raw === 'string' ? raw.trim() : raw;
    if (Array.isArray(value) ? value.length : value) body[key] = value;
  }
  return body;
}

/* 터미널에 붙여 넣을 인자. Windows 에서는 따옴표 바로 앞의 역슬래시도 두 번 적어야 그대로 전달됨 */
export function quoted(text, windows) {
  if (windows) return /[^\w+=:./\\-]/.test(text) || !text ? `"${text.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"` : text;
  return /[^\w@%+=:,./-]/.test(text) || !text ? `'${text.replace(/'/g, `'"'"'`)}'` : text;
}

export function commandOf({ kind, ...options }, windows) {
  const out = ['xraygun dump', kind];
  for (const [key, value] of Object.entries(options)) {
    const { flag } = FIELDS[key];
    for (const one of Array.isArray(value) ? value : [value]) {
      const text = quoted(String(one), windows);
      out.push(one === true ? flag : !flag ? text : `${flag}${String(one).startsWith('-') ? '=' : ' '}${text}`);
    }
  }
  return out.join(' ');
}

const isWindows = (path) => /^[a-z]:|\\/i.test(String(path || ''));
const joined = (folder, file) => { const mark = isWindows(folder) ? '\\' : '/'; return `${folder}${mark}${String(file).split('/').join(mark)}`; };

/* ───── 목록의 글 ───── */
const big = (text) => { try { return BigInt(text); } catch { return null; } };

/* 저장한 메모리 파일이 담은 주소 범위 */
export const rangesOf = (files) => list(files).map((file) => ({ file: file.file, from: file.address ? big(file.address) : null, size: big(file.size) })).filter((one) => one.from !== null && one.size !== null);

/* 메모리 주소가 들어 있는 저장한 파일과 그 안의 위치. 태그가 붙은 64비트 주소도 정확히 셈 */
export function placeOf(address, ranges) {
  const at = big(address), found = at === null ? null : ranges.find((one) => at >= one.from && at < one.from + one.size);
  return found ? { file: found.file, offset: `0x${(at - found.from).toString(16)}` } : null;
}

/* '검색어 1 (hunter2, 7자)' 를 찾은 값과 설명으로. 서버는 값을 80자까지 적음 */
export function searched(label) {
  const m = /^(검색어|입력 마커|바이트 패턴) (\d+) \(([\s\S]*)\)$/.exec(String(label));
  if (!m) return { value: String(label), raw: false, note: '' };
  if (m[1] === '바이트 패턴') return { value: `찾을 바이트 ${m[2]}`, raw: false, note: m[3] };
  const size = m[1] === '검색어' ? /, (\d+)자$/.exec(m[3]) : null, value = size ? m[3].slice(0, size.index) : m[3];
  return { value, raw: true, note: m[1] === '입력 마커' ? '등록한 개인정보' : size && Number(size[1]) > [...value].length ? `${size[1]}자 가운데 앞부분` : '' };
}

/* '[비밀번호] password=값' 을 종류, 글, 노출된 값의 구간으로. 서버는 노출된 구간만 이어 적으므로 이름 뒤를 모두 값으로 봄 */
export function exposedOf(text) {
  const m = /^\[([^\]\n]{1,20})\] ([\s\S]*)$/.exec(String(text)), value = m ? m[2] : String(text), spans = [];
  let at = 0;
  for (const part of value.split(' … ')) {
    const size = [...part].length, named = /^["']?[A-Za-z가-힣_][\w가-힣 .-]{0,63}["']?\s*[=:]\s*["']?(?!\/\/)(?=[^=\s])/.exec(part);
    spans.push([at + (named ? [...named[0]].length : 0), at + size]);
    at += size + 3;
  }
  return { kind: m ? m[1] : '', value, spans };
}

/* 걸린 시간 */
export function spent(from, to) {
  const a = parseTs(from), b = to instanceof Date ? to : parseTs(to);
  if (!a || !b) return '';
  const seconds = Math.max(0, Math.round((b - a) / 1000));
  return seconds < 1 ? '1초 미만' : seconds < 60 ? `${seconds}초` : `${Math.floor(seconds / 60)}분 ${seconds % 60}초`;
}

const kindIn = (name) => { const m = /^\d{8}-\d{6}_([a-z]+)/.exec(name); return m && KINDS[m[1]] ? m[1] : null; };
const startOf = (dump) => parseTs(dump.started) || (() => { const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)/.exec(dump.id); return m ? new Date(m[1], m[2] - 1, m[3], m[4], m[5], m[6]) : null; })();
const short = (date) => (!date ? '' : date.toDateString() === serverNow().toDateString() ? clock(date) : dateTime(date).slice(5));
const accessible = (name) => { const base = String(name || '').replace(/ThisDeviceOnly$/, ''); return base ? `${ACCESSIBLE[base] || base}${base === name ? '' : ', 이 기기만'}` : ''; };

/* ───── 화면 상태 ───── */
const given = Object.fromEntries(Object.keys(KINDS).map((kind) => [kind, kind === 'memory' ? { save: true } : {}]));     // 종류별로 고른 옵션. 탭을 옮겨도 유지
const refused = {};                                     // 종류별로 시작하지 못한 이유
const details = new Map();                              // 덤프 이름과 상태 → {data} 또는 {error}
const view = { kind: null, id: null, want: null, q: '', limits: {}, open: new Set(), folds: new Set(), past: false, asked: false, aimed: false, follow: false, reveal: false, cancelError: '' };
let root = null, timer = 0, find = null, left = null, files = null, seen = null, project = '';

const status = () => store.dumps || {};
const run = () => object(status().run) || {};
const busy = () => Boolean(status().running);
/* 실행 중인 덤프와, 끝났지만 목록을 다시 읽기 전인 덤프. 저장한 것이 없으면 서버가 폴더를 지우므로 목록을 읽은 뒤에 자세히 읽음 */
const making = { id: '', list: null };
const held = (id) => (busy() ? id === run().dump : Boolean(id) && id === making.id && store.dumpList === making.list);
const history = (kind) => list(store.dumpList).filter((dump) => dump.kind === kind && !held(dump.id));
const isIos = () => status().platform === 'ios';

/* 보고 있는 결과. 주소에 이름이 있으면 그 결과, 없으면 최근 결과 */
function current() {
  const past = history(view.kind);
  if (!view.id) return past[0] || null;
  if (held(view.id)) return null;
  return past.find((dump) => dump.id === view.id) || { id: view.id, kind: view.kind, unlisted: true };
}

const keyOf = (dump) => `${dump.id} ${dump.unlisted ? 'unlisted' : Boolean(dump.complete)} ${dump.finished || dump.files_total || ''}`;
/* 끝나지 않은 덤프도 그때까지의 목록이 있으면 결과로 표시 */
const itemized = (data) => Array.isArray((object(data) || {}).files);
/* 서버는 최근 덤프 100개만 목록에 넣음. 그보다 적은데 목록에 없으면 지운 덤프 */
const gone = (dump) => Boolean(dump && dump.unlisted) && list(store.dumpList).length < 100;

/* 끝난 덤프의 목록은 바뀌지 않으므로 한 번만 읽음 */
async function load(dump) {
  const key = keyOf(dump);
  if (details.has(key) || gone(dump)) return;
  details.set(key, {});
  try { details.set(key, { data: await get(`/api/dumps/${encodeURIComponent(dump.id)}`) }); } catch (error) { details.set(key, { error: error.message }); }
  if (root) drawResult();
}

/* ───── 시작과 중단 ───── */
/* 옵션을 고쳐야 하는 이유 */
function wrong() {
  const max = given[view.kind].max_mb, body = requestOf(view.kind, given[view.kind], status());
  if (max && !/^\s*[1-9]\d*\s*$/.test(max)) return '저장 상한에는 1 이상의 숫자 입력';
  return view.kind === 'memory' && !['search', 'patterns', 'markers', 'save'].some((key) => body[key]) ? '찾을 값을 적거나 메모리를 파일로 저장 선택' : '';
}

/* 시작할 수 없는 이유 */
function stopped() {
  const now = status(), only = KINDS[view.kind].only;
  if (store.conn !== 'connected') return '서버 연결이 끊겨 있음';
  if (now.reason) return now.reason;
  if (!kindOf(now, view.kind).available) return `${only || '다른 플랫폼'}에서만 가능`;
  if (busy()) return run().kind === view.kind ? '' : `${KINDS[run().kind].name} 덤프 진행 중. 끝난 뒤 시작 가능`;
  return wrong();
}

async function start() {
  const kind = view.kind, before = store.dumps;
  if (view.asked || busy() || stopped()) return;
  view.asked = true;
  delete refused[kind];
  drawGo();
  try {
    const answer = await post('/api/dumps', requestOf(kind, given[kind], status()));
    if (store.dumps === before) { store.dumps = answer; touch('dumps'); }
    announce(`${KINDS[kind].name} 덤프 시작`);
    if (root && view.kind === kind) { view.follow = true; go('dump', [kind]); spread(); drawRun(); }          // 고른 옛 결과 대신 새 결과를 보임
  } catch (error) {
    refused[kind] = error.message;
  } finally {
    view.asked = false;
    if (root) { drawGo(); if (refused[kind] && view.kind === kind) $('#dp-go .warnbox', root).scrollIntoView({ block: 'nearest' }); }      // 낮은 창에서는 이유가 화면 아래에 그려짐
  }
}

async function cancel() {
  if (run().state !== 'running') return;
  const before = store.dumps;
  view.cancelError = '';
  try { const answer = await post('/api/dumps/cancel'); if (answer && store.dumps === before) { store.dumps = answer; touch('dumps'); } } catch (error) { view.cancelError = error.message; if (root) drawRun(); }
}

/* ───── 왼쪽: 종류와 지난 결과 ───── */
function drawKinds() {
  const now = status(), shown = current(), rows = Object.fromEntries(Object.keys(KINDS).map((kind) => [kind, history(kind)]));
  const data = { now: [now.platform, list(now.kinds).map((one) => [one.kind, one.available, one.method])], at: [view.kind, shown && shown.id], past: view.past, rows, running: busy() && [run().kind, run().state], day: serverNow().toDateString(), ready: Boolean(store.dumpList) };
  const moved = draw($('#dp-kinds', root), data, () => GROUPS.map(([name, text, kinds]) => {
    const method = kindOf(now, kinds[0]).method;
    return [el('div', { class: 'dg' }, el('h2', null, name), el('p', null, text, method && ['. ', el('span', null, `Frida ${method === 'adb' ? '필요 없음' : '필요'}`)])), kinds.map((kind) => kindRows(kind, rows[kind], data, shown))];
  }));
  if (moved) left.reset();
}

function kindRows(kind, past, data, shown) {
  const at = kind === view.kind, info = KINDS[kind], can = kindOf(status(), kind).available !== false, latest = past[0];
  const state = data.running && data.running[0] === kind ? '진행 중' : !can ? `${info.only} 전용` : latest ? `최근 ${short(startOf(latest))}` : '';
  const visible = past.filter((dump, i) => view.past || i < PAST || (shown && dump.id === shown.id));      // 줄인 목록에도 보고 있는 결과는 남김
  return [el('a', { class: ['dk', !can && 'off'], href: formatHash('dump', [kind]), 'data-key': kind, 'aria-current': at ? 'true' : null, tabIndex: at ? 0 : -1 }, el('b', null, info.name), el('span', { class: 'dim num' }, state), el('p', null, info.short)),
    at && past.length > 0 && el('div', { class: 'past', role: 'group', 'aria-label': `${info.name} 지난 결과` }, visible.map((dump) => pastRow(dump, shown)),
      past.length > PAST && el('button', { type: 'button', class: 'link', 'data-key': 'past', 'aria-expanded': String(view.past), on: { click: () => { view.past = !view.past; drawKinds(); } } }, view.past ? '최근 결과만 보기' : `지난 결과 ${count(past.length)}개 모두 보기`))];
}

function pastRow(dump, shown) {
  const text = dump.files_total === undefined ? '목록 없음' : dump.files_total ? `파일 ${count(dump.files_total)}개, ${bytes(dump.total_bytes)}` : '저장한 파일 없음';
  const at = Boolean(shown) && shown.id === dump.id, end = dump.error ? (dump.error === CANCELLED ? '중단' : '실패') : dump.complete ? '' : '미완료';
  return el('a', { class: ['pr', at && 'on'], href: formatHash('dump', [dump.id]), 'data-key': dump.id, 'aria-current': at ? 'true' : null, tabIndex: -1 }, el('span', { class: 'num' }, short(startOf(dump))), el('span', { class: 'dim' }, text),
    end && el('span', { class: ['end', end === '실패' && 'bad'] }, end));
}

/* ───── 오른쪽: 설명과 진행 상태 ───── */
function drawHead() {
  const info = KINDS[view.kind], ios = isIos(), way = view.kind === 'files' ? '전체 덤프' : '프리다 덤프', only = kindOf(status(), view.kind).available === false && info.only, [what, when, needs] = info.about(ios);
  draw($('#dp-head', root), [view.kind, ios, only], () => [
    el('h1', null, info.name, el('span', { class: 'dim' }, way), only && tag(`${only} 전용`)),
    el('p', { class: 'lead' }, what), el('dl', { class: 'about' }, el('dt', null, '쓰는 때'), el('dd', null, when), el('dt', null, '필요한 것'), el('dd', null, needs))]);
}

const lines = () => { const seenLines = new Map(); return list(run().progress).map((line) => { const key = `${line.ts} ${line.msg}`, n = (seenLines.get(key) || 0) + 1; seenLines.set(key, n); return { ...line, key: `${key} ${n}` }; }); };
const lineNode = (line) => el('div', null, el('time', { class: 'm dim', dateTime: line.ts }, clock(line.ts)), el('span', null, line.msg));

/* 서버가 적은 이유: 앞은 무엇이 잘못됐는지, 화살표 뒤는 고치는 방법 */
const reason = (text) => { const [what, ...fix] = String(text).split(' → '); return [el('p', { class: 'why' }, what), fix.length > 0 && el('p', null, fix.join(', '))]; };

/* 진행 중인 덤프와, 저장한 것 없이 끝난 마지막 실행 */
function drawRun() {
  const now = run(), host = $('#dp-run', root), held = host.contains(document.activeElement), live = busy() && now.kind === view.kind, over = !busy() && now.kind === view.kind && ENDED[now.state] && !now.dump && !view.id;
  host.hidden = !live && !over;
  host.classList.toggle('bad', over && now.state === 'failed');
  const keep = () => { if (held && !host.contains(document.activeElement)) $('#dp-main', root).focus({ preventScroll: true }); };      // 중단 단추가 사라져도 키보드 위치 유지
  if (host.hidden) { view.follow = false; draw(host, null, () => null); keep(); return; }
  const fresh = draw(host, [now.kind, now.started, now.state, view.cancelError], () => [
    el('div', { class: 'run-h' }, live ? el('i', { class: 'spin', 'aria-hidden': 'true' }) : dot(now.state === 'failed' ? 'red' : 'warn'),
      el('b', null, live ? `${KINDS[now.kind].name} 덤프 ${now.state === 'stopping' ? '중단하는 중' : '진행 중'}` : `${ENDED[now.state]}, 저장한 파일 없음`),
      el('span', { class: 'dim num' }, live ? [`${clock(now.started)} 시작, `, el('span', { id: 'dp-spent' })] : `${clock(now.finished)}, ${spent(now.started, now.finished)}`),
      live && el('button', { type: 'button', class: 'btn', 'data-key': 'cancel', 'aria-disabled': String(now.state === 'stopping'), on: { click: cancel } }, '중단')),
    over && now.error && now.error !== CANCELLED && reason(now.error),
    live && now.state === 'stopping' && el('p', { class: 'dim' }, '기기의 응답이 끝나면 멈춤. 그때까지 저장한 파일은 남음'),
    view.cancelError && el('p', { class: 'why', role: 'alert' }, `중단하지 못함: ${view.cancelError}`),
    el('div', { class: 'run-l scroll', role: 'log', 'aria-live': 'off', 'aria-label': '진행 기록', tabIndex: 0 })]);
  const box = $('.run-l', host), stick = fresh || box.scrollHeight - box.scrollTop - box.clientHeight < 30, rows = lines();
  box.hidden = !rows.length;
  reconcile(box, rows, (line) => line.key, lineNode);
  if (stick) box.scrollTop = box.scrollHeight;
  if (view.follow) { host.scrollIntoView({ block: 'nearest' }); view.follow = Boolean(view.id); }      // 시작을 누른 뒤 진행 상태가 화면 아래에 가려지지 않음. 옛 결과를 보던 중이면 주소가 바뀐 뒤 한 번 더
  keep();
  tick();
}

const tick = () => { const node = root && $('#dp-spent', root); if (node) setText(node, `${spent(run().started, serverNow())} 지남`); };

/* ───── 오른쪽: 결과 ───── */
function drawResult() {
  const dump = current(), found = dump && details.get(keyOf(dump)), data = found && found.data, whole = itemized(data), listed = Boolean(store.dumpList);
  const waiting = !dump && run().kind === view.kind && (busy() || held(making.id));
  if (dump) load(dump);
  const at = dump && startOf(dump), took = whole ? spent(data.started, data.finished) : '';
  draw($('#dp-title', root), [view.kind, Boolean(view.id && dump && history(view.kind)[0] && history(view.kind)[0].id !== dump.id), at && dateTime(at, true), took], ([, old, time]) => [old ? '지난 결과' : '최근 결과', time && el('span', { class: 'dim num' }, [time, took].filter(Boolean).join(', ')), old && el('a', { class: 'link', href: formatHash('dump', [view.kind]), 'data-key': 'newest' }, '최근 결과 보기')]);
  $('#dp-bar', root).hidden = !dump || (waiting && !view.id);
  find.node.parentElement.hidden = !whole;
  const words = view.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const counted = view.kind === 'files' && whole ? [Boolean(store.stores && store.stores.read_at), [...keptOf(data)].map(([file, one]) => [file, one.exposed])] : null;
  const mark = [view.kind, dump && keyOf(dump), found && [Boolean(data), found.error], words, view.limits, view.want, waiting, listed, store.dumpsError, whole && [itemState(), counted, !busy() && run().dump === dump.id && run().finished], !busy() && dump && run().dump === dump.id && run().error];
  const fresh = draw($('#dp-result', root), mark, () => {
    if (waiting) return null;
    if (!dump && kindOf(status(), view.kind).available === false) return null;      // 할 수 없는 이유는 시작 단추 아래에 표시
    if (!dump) return listed ? emptyState('덤프한 적 없음', `덤프하면 여기에서 확인할 수 있는 것: ${KINDS[view.kind].shows}`)
      : store.dumpsError ? errorState('덤프 목록을 읽지 못함', store.dumpsError, loadDumps) : loadingState('덤프 목록 읽는 중');
    if (listed && gone(dump)) return emptyState('찾을 수 없는 덤프', `${dump.id}: 폴더를 지웠거나 다른 프로젝트에서 만든 덤프`);
    if (!found || (!data && !found.error)) return loadingState('덤프 결과 읽는 중');
    if (found.error) return errorState('덤프 결과를 읽지 못함', `${dump.id}: ${found.error}`, () => { details.delete(keyOf(dump)); loadDumps(); drawResult(); });
    return whole ? result(data, words) : unfinished(data);
  });
  const reading = dump && !gone(dump) && !data && !(found && found.error);
  if (view.reveal && !reading) { view.reveal = false; reveal(); }
  if (!fresh) return;
  files.reset();
  if (whole && view.want) aim(data);
}

const itemState = () => { const item = store.items.get(KINDS[view.kind].item); return item ? [item.id, item.state.status, headline(item)] : null; };
const folderLine = (data) => [el('div', { class: 'path' }, el('span', { class: 'm' }, data.path), copyButton(data.path, '경로 복사')),
  (data.package || (data.process && data.process.pid)) && el('p', { class: 'dim from' }, data.package && ['앱 ', el('span', { class: 'm' }, data.package)], data.process && data.process.pid && [data.package && ', ', '덤프한 프로세스 ', el('span', { class: 'm' }, data.process.name || data.package), `, pid ${data.process.pid}`])];

const again = { label: '다시 읽기', run: () => { details.clear(); loadDumps(); drawResult(); } };
const unfinished = (data) => [fault(data), ...folderLine(data), !failure(data) && emptyState('목록이 없는 덤프', '다른 창이나 명령줄에서 진행 중이거나 강제로 끝난 덤프. 그때까지 저장한 파일은 위 폴더에서 확인', again)];

/* 실패한 이유. 목록 파일을 쓰지 못해 실패하면 저장된 덤프에는 이유가 없으므로 방금 끝난 실행의 것을 씀 */
const failure = (data) => (data.error ? (data.error !== CANCELLED && data.error) : !busy() && run().state === 'failed' && run().dump === data.id && run().error) || '';
const fault = (data) => failure(data) && el('div', { class: 'warnbox', id: 'dp-fault' }, dot('red'), el('div', null, el('b', null, '덤프 실패'), reason(failure(data)), el('p', { class: 'dim' }, '아래는 실패하기 전까지 얻은 결과')));

/* 끝까지 하지 못한 덤프의 안내. 실패는 이유와 고치는 방법까지 결과 맨 앞에 표시 */
function cutShort(data) {
  if (failure(data)) return fault(data);
  if (data.error) return el('p', { class: 'note' }, dot('warn'), '직접 중단한 덤프. 중단하기 전까지 얻은 결과만 표시');
  return !data.complete && el('div', { class: 'note' }, dot('warn'), el('p', null, '끝나지 않은 덤프. 다른 창이나 명령줄에서 진행 중이거나 강제로 끝남. 그때까지 얻은 결과만 표시'), el('button', { type: 'button', class: 'link', 'data-key': 'again', on: { click: again.run } }, again.label));
}

const hit = (words, ...texts) => words.every((word) => texts.some((text) => String(text ?? '').toLowerCase().includes(word)));

function result(data, words) {
  const parts = { files: [], memory: [hits, strings], dex: [], module: [], keychain: [keychain] }[view.kind].map((part) => part(data, words));
  const body = [...parts, savedFiles(data, words), missed(data, words)].filter(Boolean);
  return [cutShort(data), ...folderLine(data), facts(data),
    view.want && el('p', { class: 'note want', id: 'dp-want', hidden: true }), words.length > 0 && !body.length ? emptyState('맞는 줄 없음', '다른 말로 찾거나 찾기 칸을 비우면 전체 표시') : body, !words.length && [after(data), places(data), said()]];
}

function facts(data) {
  const { results } = object(data.search) || {}, memory = object(data.memory), total = list(results).reduce((sum, one) => sum + one.total, 0), kept = view.kind === 'files' ? keptOf(data) : null;
  const rows = [[count(data.files_total), '파일'], [bytes(data.total_bytes) || '0 B', '전체 크기'], results && [count(total), '찾는 값이 있는 곳'], memory && [count(memory.sensitive_total), '노출된 값'], kept && kept.size > 0 && [count([...kept.values()].reduce((sum, file) => sum + file.exposed, 0)), '저장소 점검에서 찾은 값'],
    data.keychain && [count(list(data.keychain.items).length), '키체인 항목'], data.dex && data.dex.duplicates > 0 && [count(data.dex.duplicates), '내용이 같아 뺀 DEX'], data.modules && [count(data.modules.loaded), '앱이 불러온 모듈'], data.skipped_total > 0 && [count(data.skipped_total), '가져오지 못한 것']].filter(Boolean);
  return el('div', { class: 'facts' }, rows.map(([number, name]) => el('div', null, `${name} `, el('b', null, number))));
}

/* 표. columns: [이름, 폭, 클래스], 폭이 없으면 남는 자리를 나눠 씀 */
const table = (label, columns, rows) => el('div', { class: 'ev' }, el('table', { class: 'g', 'aria-label': label }, el('colgroup', null, columns.map(([, width, cls]) => el('col', { class: cls && cls.replace('num', ''), style: width ? { width } : null }))),
  el('thead', null, el('tr', null, columns.map(([name, , cls]) => el('th', { scope: 'col', class: cls }, name)))), el('tbody', null, rows)));
const heading = (name, note) => el('h2', { class: 'sec-h' }, name, note && el('span', { class: 'dim' }, note));

/* 접은 구역. 결과를 다시 그리거나 다른 탭을 보고 와도 펼친 상태 유지 */
const fold = (key, name, note, ...body) => el('details', { class: 'fold', open: view.folds.has(key), on: { toggle: (event) => { if (event.target.open) view.folds.add(key); else view.folds.delete(key); } } },
  el('summary', { 'data-key': `fold-${key}` }, icon('car', 12, 'car'), name, note && el('small', null, note)), el('div', { class: 'fold-b' }, body));

/* 긴 목록은 나눠서 보임. 다음 줄을 볼 때 처음 새로 나온 줄로 이어짐 */
function stepped(name, rows, make) {
  const limit = view.limits[name] || STEP;
  return [rows.slice(0, limit).map(make), rows.length > limit && el('button', { type: 'button', class: 'btn more', 'data-key': `more-${name}`, on: { click: () => { view.limits = { ...view.limits, [name]: limit + 200 }; drawResult(); } } }, `${count(Math.min(200, rows.length - limit))}줄 더 보기, 남은 줄 ${count(rows.length - limit)}`)];
}

/* 긴 값은 앞부분만 보이고 전체는 창으로 엶 */
function value(text, spans, name) {
  const raw = String(text ?? '');
  if (raw.length <= CLIP) return marked(raw, spans);
  return [marked(raw.slice(0, CLIP), spans), '… ', el('button', { type: 'button', class: 'link k', 'data-key': `value-${name}`, on: { click: () => messageDialog({ title: name, body: valueField({ value: raw, spans, limit: 100000 }) }) } }, `전체 보기, ${count(raw.length)}자`)];
}

/* 찾는 값이 있는 메모리 주소 */
function hits(data, words) {
  const search = object(data.search);
  if (!search) return null;
  const rows = [], groups = new Map(), ranges = rangesOf(data.files), saved = Boolean(data.memory);
  for (const one of list(search.results)) groups.set(one.search, [...(groups.get(one.search) || []), one]);
  const sums = [...groups].map(([label, results]) => {
    const target = searched(label), total = results.reduce((sum, one) => sum + one.total, 0), regions = {};
    for (const one of results) {
      for (const [region, n] of Object.entries(one.regions || {})) regions[region] = (regions[region] || 0) + n;
      for (const place of list(one.addresses)) if (hit(words, target.value, place.address, place.mapping, REGION[place.region], one.encoding)) rows.push({ target, encoding: one.encoding, ...place, at: placeOf(place.address, ranges) });
    }
    return { target, total, regions, more: results.some((one) => one.truncated), kinds: results.filter((one) => one.total).map((one) => `${one.encoding} ${count(one.total)}`), listed: results.reduce((sum, one) => sum + list(one.addresses).length, 0) };
  }).filter(({ target }) => hit(words, target.value) || rows.some((row) => row.target === target));
  if (!sums.length) return null;
  const [nodes, more] = stepped('hits', rows, (row) => el('tr', { data: { at: row.address } }, el('td', null, REGION[row.region] || row.region, row.mapping && el('div', { class: 'm dim' }, row.mapping)), el('td', { class: 'm' }, row.address), el('td', { class: 'dim' }, row.encoding),
    el('td', { class: 'm' }, targetOf(row.target, true)), el('td', { class: 'm' }, row.at ? el('a', { class: 'link', href: formatHash('dump', [data.id], { file: row.at.file, address: row.address }), title: row.at.file }, row.at.offset) : el('span', { class: 'k dim' }, saved ? '저장하지 않은 구역' : '저장 안 함'))));
  const cut = sums.some((one) => one.listed < one.total);
  return [heading('찾는 값이 있는 곳', `메모리 ${bytes(search.bytes)}에서 찾음`),
    table('찾은 값과 수', [['찾는 값'], ['찾은 곳', '172px'], ['메모리 구역', '32%']], sums.map((one) => el('tr', null, el('td', { class: 'm' }, targetOf(one.target, one.total > 0), one.target.note && el('span', { class: 'k dim' }, ` ${one.target.note}`)),
      el('td', null, one.total ? [el('b', null, `${count(one.total)}곳${one.more ? ' 이상' : ''}`), el('div', { class: 'dim' }, one.kinds.join(', '))] : el('span', { class: 'dim' }, '없음')), el('td', { class: 'dim' }, Object.entries(one.regions).map(([region, n]) => `${REGION[region] || region} ${count(n)}`).join(', '))))),
    rows.length > 0 && [el('div', { class: 'gap' }), table('찾은 주소', [['메모리 구역', '26%'], ['주소', '136px'], ['문자 형식', '100px'], ['값'], ['파일 안의 위치', '136px']], nodes), more,
      el('p', { class: 'cap' }, [cut && '문자 형식마다 앞의 50곳까지 표시.', saved ? '파일 안의 위치를 누르면 저장한 파일로 이동. 값 주변의 글은 그 파일을 열어 확인' : '메모리를 파일로 저장하면 값 주변의 글도 파일에서 확인 가능'].filter(Boolean).join(' '))],
    search.failed_total > 0 && el('p', { class: 'note' }, dot('warn'), `읽지 못해 찾지 못한 구역 ${count(search.failed_total)}개`)];
}

/* 노란 표시는 메모리에서 나온 값에만. 찾지 못한 값은 노출된 것이 아님 */
const targetOf = (target, found) => (target.raw ? value(target.value, found ? [[0, [...target.value].length]] : [], '찾는 값') : el('span', { class: 'k' }, target.value));

/* 저장한 메모리에서 종류를 알아낸 비밀번호, 토큰, 개인정보 */
function strings(data, words) {
  const memory = object(data.memory);
  if (!memory) return null;
  const all = list(memory.sensitive), rows = all.filter((one) => hit(words, one.text, ...list(one.files))), part = memory.complete === false && el('p', { class: 'cap' }, '메모리를 끝까지 저장하지 못해 저장한 구역에서만 찾은 결과. 나머지 구역은 확인하지 못함');
  if (!rows.length) return words.length ? null : [heading('메모리에 남은 노출된 값'), el('p', { class: 'dim' }, `저장한 메모리 ${count(memory.parts)}구역에서 비밀번호, 토큰, 개인정보 형식의 글자를 찾지 못함`), part];
  const [nodes, more] = stepped('strings', rows, (one, at) => {
    const { kind, value: text, spans } = exposedOf(one.text);
    return el('tr', null, el('td', null, kind || '값'), el('td', { class: 'm' }, value(text, spans, `${kind || '값'} ${at + 1}`)), el('td', { class: 'num' }, count(one.count)), el('td', { class: 'm' }, list(one.files).map((file) => el('div', null, el('a', { class: 'link', href: formatHash('dump', [data.id], { file }) }, file.replace(/^memory\//, ''))))));
  });
  return [heading('메모리에 남은 노출된 값', `${count(memory.sensitive_total)}종${memory.sensitive_total > all.length ? `, 앞의 ${count(all.length)}종 표시. 전체는 manifest.json` : ''}`),
    table('메모리에 남은 노출된 값', [['종류', '120px'], ['값'], ['찾은 수', '88px', 'num'], ['저장한 파일', '32%']], nodes), more, part];
}

function keychain(data, words) {
  const rows = list(object(data.keychain) && data.keychain.items).filter((one) => hit(words, one.account, one.service, one.label, one.tag, one.value, one.accessible, one.class, one.access_group));
  if (!rows.length) return words.length ? null : [heading('키체인 항목'), el('p', { class: 'dim' }, '앱이 접근할 수 있는 항목 없음')];
  const [nodes, more] = stepped('keychain', rows, (one, at) => {
    const open = String(one.accessible || '').startsWith('Always'), name = one.account || one.tag || one.label;
    return el('tr', null, el('td', null, el('span', { class: 'm' }, name || el('span', { class: 'k dim' }, '이름 없음')), el('div', { class: 'dim' }, one.class)), el('td', { class: 'm' }, one.service || el('span', { class: 'k dim' }, '없음'), one.access_group && el('div', { class: 'dim' }, one.access_group)),
      el('td', { class: 'm' }, one.value === null || one.value === undefined ? el('span', { class: 'k dim' }, '인증이 필요하거나 값 없음') : [value(one.value, open ? [[0, [...String(one.value)].length]] : [], name || `항목 ${at + 1}`), one.value_base64 && el('div', { class: 'k dim' }, '글자가 아닌 값, Base64로 표시')]),
      el('td', null, accessible(one.accessible) || el('span', { class: 'dim' }, '정보 없음'), one.accessible && el('div', { class: 'm dim' }, one.accessible), one.synchronizable && el('div', { class: 'dim' }, 'iCloud로 동기화')));
  });
  return [heading('키체인 항목', '항상 읽을 수 있는 항목의 값은 기기가 잠겨 있어도 읽히므로 노출로 표시'), table('키체인 항목', [['계정', '25%'], ['서비스와 접근 그룹', '25%'], ['값'], ['접근 가능 시점', '24%']], nodes), more];
}

/* 저장소 탭이 읽은 파일. 덤프의 자리(data/, container/)를 뗀 경로로 맞춤 */
function keptOf(data) {
  const known = new Map(list(store.stores && store.stores.stores).flatMap((one) => list(one.files).map((file) => [file.path, file])));
  return new Map(list(data.files).flatMap((file) => { const path = [file.source, String(file.source).replace(/^(data|container)\//, '')].find((one) => known.has(one)); return path ? [[file.file, known.get(path)]] : []; }));
}

const deviceName = () => { const info = deviceInfo(store); return [info.name, info.os].filter(Boolean).join(', '); };
const oddities = (file) => [file.unverified && '머리글과 내용이 맞지 않음', file.size_estimated && '크기를 추정해 저장', file.container && '여러 DEX가 든 파일', list(file.repaired).length > 0 && '지워진 머리글을 고침', file.missing_bytes > 0 && `${count(file.missing_bytes)}바이트를 읽지 못해 0으로 채움`].filter(Boolean).join(', ');

/* 저장한 파일. 값이 나온 파일이 앞에 오고, 이름을 누르면 전체 경로와 해시가 펼쳐짐 */
function savedFiles(data, words) {
  if (!data.files_total) return words.length ? null : data.dex ? [heading('저장한 DEX 없음'), el('p', { class: 'dim' }, data.dex.deep ? '표준 형식의 앱 DEX를 찾지 못함' : '표준 형식의 앱 DEX를 찾지 못함. 머리글이 지워진 DEX도 찾기를 켜고 다시 실행')]
    : data.modules ? [heading('저장한 모듈 없음'), el('p', { class: 'dim' }, `앱이 불러온 모듈 ${count(data.modules.loaded)}개 가운데 맞는 것 없음`)] : null;
  const kept = keptOf(data), memory = object(data.memory), exposed = new Map(), kind = view.kind, all = list(data.files);
  for (const one of list(memory && memory.sensitive)) for (const file of list(one.files)) exposed.set(file, (exposed.get(file) || 0) + 1);
  const amount = (file) => (kind === 'files' ? (kept.get(file.file) || {}).exposed : exposed.get(file.file)) || 0;
  const rows = all.filter((file) => hit(words, file.file, file.source, file.path, file.sha256, file.mapping, file.address, ...list(file.addresses))).sort((a, b) => amount(b) - amount(a));
  if (!rows.length) return null;
  const at = (file) => file.address || list(file.addresses).join(', '), sums = ['SHA-256 앞부분', '168px', 'wide'], sum = (file) => el('td', { class: 'm dim wide' }, String(file.sha256 || '').slice(0, 16));
  const [columns, cells] = {
    files: [[isIos() ? ['보호 등급', '34%', 'wide'] : ['고친 시각', '160px', 'wide'], ...(kept.size ? [['찾은 값', '88px', 'num'], ['저장소', '84px']] : [])],
      (file) => [el('td', { class: ['dim wide', isIos() && 'm'] }, isIos() ? file.protection || el('span', { class: 'k' }, '정보 없음') : dateTime(file.modified)), kept.size > 0 && [el('td', { class: 'num' }, amount(file) > 0 && el('b', null, count(amount(file)))),
        el('td', null, kept.has(file.file) && el('a', { class: 'link', href: refHash({ tab: 'stores', path: kept.get(file.file).path }), 'aria-label': `저장소 탭에서 ${file.file} 보기` }, '열기'))]]],
    memory: [[['메모리 구역', '132px'], ['노출된 값', '104px', 'num']], (file) => [el('td', null, REGION[file.region] || file.region), el('td', { class: 'num' }, amount(file) > 0 && el('b', null, count(amount(file))))]],
    dex: [[['메모리 주소', '140px'], ['클래스', '88px', 'num'], sums], (file) => [el('td', { class: 'm' }, at(file)), el('td', { class: 'num' }, file.classes === undefined ? '' : count(file.classes)), sum(file)]],
    module: [[['메모리 주소', '140px'], ['형태', '24%'], sums], (file) => [el('td', { class: 'm' }, at(file)), el('td', null, file.form), sum(file)]],
    keychain: [[sums], (file) => [sum(file)]],
  }[kind];
  const [nodes, more] = stepped('files', rows, (file) => [el('tr', { data: { file: file.file } }, el('td', null, fileButton(file, data)), el('td', { class: 'num' }, bytes(file.size)), cells(file)), view.open.has(file.file) && fileMore(file, data, columns.length + 2)]);
  const rest = data.files_total > all.length ? `, 앞의 ${count(all.length)}개 표시. 전체는 manifest.json` : '', from = !store.stores || !store.stores.read_at ? '찾은 값의 수는 저장소 탭에서 읽은 뒤 표시' : kept.size > 0 ? '찾은 값은 저장소 탭에서 읽은 결과' : '';
  return [heading('저장한 파일', `${count(data.files_total)}개${rest}`), table('저장한 파일', [['파일'], ['크기', '104px', 'num'], ...columns], nodes), more,
    kind === 'files' && from && el('p', { class: 'cap' }, from), kind === 'memory' && list(memory && memory.sensitive).some((one) => list(one.files).length >= 5) && el('p', { class: 'cap' }, '노출된 값의 수는 값마다 처음 나온 파일 5개까지 셈')];
}

function fileButton(file, data) {
  const open = view.open.has(file.file);
  return el('button', { type: 'button', class: 'fn m', 'data-key': `file-${file.file}`, 'aria-expanded': String(open), on: { click: (event) => { const row = event.currentTarget.closest('tr'); toggle(event.currentTarget, file, data); if (view.open.has(file.file)) row.nextElementSibling.scrollIntoView({ block: 'nearest' }); } } }, icon('car', 12), el('span', null, file.file));
}

/* 위아래로 놓인 좁은 창에서는 목록에서 누른 결과가 화면 아래에 있으므로 그 자리로 옮김 */
function reveal() {
  if (getComputedStyle($('.split', root)).overflowY === 'auto') $('#dp-bar', root).scrollIntoView({ block: 'start' });
}

/* 다른 줄을 다시 만들지 않고 그 자리에서만 펼침 */
function toggle(button, file, data) {
  const row = button.closest('tr'), open = !view.open.has(file.file);
  if (open) { view.open.add(file.file); row.after(fileMore(file, data, row.children.length)); } else { view.open.delete(file.file); row.nextElementSibling.remove(); }
  setAttr(button, 'aria-expanded', String(open));
}

function devicePath(file, data) {
  if (file.path) return file.path;
  const base = Object.keys(object(data.roots) || {}).filter((name) => String(file.source).startsWith(`${name}/`)).sort((a, b) => b.length - a.length)[0];
  return base ? `${data.roots[base].path}${String(file.source).slice(base.length)}` : '';
}

function fileMore(file, data, span) {
  const full = joined(data.path, file.file), want = view.want && view.want.address && [null, file.file].includes(view.want.file) ? placeOf(view.want.address, rangesOf([file])) : null, copy = (text) => [el('span', { class: 'm' }, text), ' ', copyButton(text)];
  const rows = [['저장한 위치', copy(full)], devicePath(file, data) && ['기기의 경로', el('span', { class: 'm' }, devicePath(file, data))], want && ['찾는 위치', [el('span', { class: 'm' }, `${view.want.address}, 파일 처음에서 ${want.offset}`), ' ', copyButton(want.offset)]], file.sha256 && ['SHA-256', copy(file.sha256)],
    (file.address || list(file.addresses).length > 0) && ['메모리 주소', el('span', { class: 'm' }, file.address || list(file.addresses).join(', '))], file.mapping && ['구역 이름', el('span', { class: 'm' }, file.mapping)], (file.protection || file.mode) && [file.mode ? '파일 권한' : isIos() && view.kind === 'files' ? '보호 등급' : '메모리 권한', el('span', { class: 'm' }, file.mode || file.protection)],
    file.modified && ['고친 시각', dateTime(file.modified, true)], oddities(file) && ['확인할 점', oddities(file)]].filter(Boolean);
  return el('tr', { class: 'fm' }, el('td', { colspan: span }, el('dl', { class: 'kv' }, rows.map(([name, text]) => [el('dt', null, name), el('dd', null, text)]))));
}

/* 앱 폴더마다 기기에 있던 수와 저장한 수 */
function places(data) {
  const roots = Object.values(object(data.roots) || {}), ways = roots.some((one) => one.access);
  if (!roots.length) return null;
  return fold('places', '기기에서 읽은 폴더', `${count(roots.filter((one) => one.present !== false).length)}개`, table('기기에서 읽은 폴더', [['기기의 경로'], ['결과', '40%'], ...(ways ? [['읽은 방법', '136px', 'wide']] : [])], roots.map((one) => el('tr', null, el('td', { class: 'm' }, one.path),
    el('td', { class: one.present === false && 'dim' }, one.present === false ? '기기에 없는 폴더' : `파일 ${count(one.device_files)}개 가운데 ${count(one.saved)}개 저장${one.links ? `, 바로 가기 ${count(one.links)}개 제외` : ''}`), ways && el('td', { class: 'm dim wide' }, one.access)))));
}

function missed(data, words) {
  const all = list(data.skipped), rows = all.filter((one) => hit(words, one.source, one.reason));
  if (!rows.length) return null;
  const sized = all.some((one) => one.size);
  const [nodes, more] = stepped('skipped', rows, (one) => el('tr', null, el('td', { class: 'm' }, one.source), el('td', null, one.reason), sized && el('td', { class: 'num' }, bytes(one.size))));
  return [heading('가져오지 못한 것', `${count(data.skipped_total)}건${data.skipped_total > all.length ? `, 앞의 ${count(all.length)}건 표시. 전체는 manifest.json` : ''}`), table('가져오지 못한 것', [['대상', '42%'], ['이유'], ...(sized ? [['크기', '104px', 'num']] : [])], nodes), more];
}

/* 이어서 할 일: 저장한 코드를 확인하는 명령과 관련 점검 항목 */
function after(data) {
  if (!data.files_total && !data.search) return null;
  const windows = isWindows(data.path), item = store.items.get(KINDS[view.kind].item), names = list(data.files).slice(0, 5);
  const step = view.kind === 'dex' && names.length ? ['저장한 DEX를 소스 코드로 풀어 APK에는 없던 코드가 있는지 확인', `jadx -d dex-src ${quoted(joined(data.path, 'dex'), windows)}`]
    : view.kind === 'module' && names.length ? ['스택 보호(canary)와 주소 무작위 배치(pic)가 켜져 있는지 확인', names.map((file) => `rabin2 -I ${quoted(joined(data.path, file.file), windows)}`).join('\n')]
      : view.kind === 'files' ? ['저장된 값을 표로 확인', null] : view.kind === 'memory' ? ['같은 값이 저장소에도 원문으로 있는지 확인', null] : null;
  if (!step && !item) return null;
  return [heading('다음에 할 일'), step && el('p', null, step[0], !step[1] && [' ', el('a', { class: 'link', href: formatHash('stores'), 'data-key': 'stores' }, '저장소 탭 열기')]), step && step[1] && command(step[1]),
    item && el('p', { class: 'rel' }, el('span', { class: 'dim' }, '관련 점검 항목'), itemLink(item.id), statusBadge(item), el('span', null, headline(item)))];
}

/* 마지막 실행의 진행 기록 */
function said() {
  const rows = busy() || !current() || run().dump !== current().id ? [] : lines();
  return rows.length > 0 && fold('said', '진행 기록', `${count(rows.length)}줄`, el('div', { class: 'run-l' }, rows.map(lineNode)));
}

/* 다른 탭의 근거가 가리킨 파일이나 주소를 보이고 표시 */
function aim(data) {
  const { file, address } = view.want, host = $('#dp-result', root), note = $('#dp-want', host);
  const place = address ? placeOf(address, rangesOf(data.files)) : null, name = file || (place && place.file);
  const rowOf = (key, text) => text && $$(`tr[data-${key}]`, host).find((row) => row.dataset[key] === text);
  if (name && !rowOf('file', name) && list(data.files).some((one) => one.file === name) && !view.limits.files) { view.limits = { ...view.limits, files: list(data.files).length }; drawResult(); return; }
  const row = rowOf('file', name), spot = rowOf('at', address);
  for (const node of [row, spot]) if (node) node.classList.add('want');
  if (row && !view.open.has(name)) toggle($('.fn', row), list(data.files).find((one) => one.file === name), data);
  fill(note, row || spot ? `근거가 가리킨 위치: ${[name, address].filter(Boolean).join(', ')}` : `근거가 가리킨 위치가 이 목록에 없음: ${[file, address].filter(Boolean).join(', ')}`);
  note.hidden = false;
  if (!view.aimed) (row || spot || note).scrollIntoView({ block: 'center' });      // 자료가 바뀌어 다시 그릴 때는 보던 자리를 옮기지 않음
  view.aimed = true;
}

/* ───── 오른쪽: 옵션과 시작 ───── */
const ticked = (key) => FIELDS[key].eg === undefined && key !== 'max_mb';           // 켜고 끄는 옵션. 나머지는 글을 적는 칸

function drawForm() {
  const kind = view.kind, now = status(), info = kindOf(now, kind), names = fieldsOf(kind, now), can = info.available !== false;
  $('#dp-set', root).classList.toggle('off', !can);
  draw($('#dp-form', root), [kind, now.platform, names, info.max_mb, now.markers, can], () => can && [names.filter((key) => !ticked(key)), names.filter(ticked)].map((keys, at) => keys.length > 0 && el('div', { class: at ? 'opt-c' : 'opt-t' }, keys.map((key) => field(kind, key, info)))));
  shut();
}

function field(kind, key, info) {
  const { label = EVERYTHING[kind], lines: many, eg, hint } = FIELDS[key], own = given[kind], change = (next) => { own[key] = next; shut(); drawGo(); }, name = `dp-${key}`;
  if (ticked(key)) {
    return el('div', null, el('label', { class: 'chk' }, el('input', { type: 'checkbox', checked: Boolean(own[key]), 'data-key': name, 'data-field': key, 'aria-describedby': `${name}-hint`, on: { change: (event) => change(event.target.checked) } }), label),
      el('p', { class: 'dim hint', id: `${name}-hint`, hidden: true }));
  }
  const props = { class: 'm', id: name, 'data-key': name, 'data-field': key, value: own[key] || '', placeholder: eg || `기본 ${count(info.max_mb)}`, spellcheck: 'false', autocomplete: 'off', 'aria-describedby': hint && `${name}-hint`, on: { input: (event) => change(event.target.value) } };
  return el('div', { class: 'fld' }, el('label', { htmlFor: name }, label), many ? el('textarea', { ...props, rows: 1 }) : el('input', { type: 'text', inputmode: key === 'max_mb' ? 'numeric' : null, ...props }), hint && el('p', { class: 'dim hint', id: `${name}-hint` }, hint));
}

/* 다른 옵션에 따라 쓸 수 없게 된 옵션 */
function shut() {
  for (const input of $$('#dp-form input[type=checkbox]', root)) {
    const key = input.dataset.field, why = shutReason(view.kind, key, given[view.kind], status()), hint = $(`#dp-${key}-hint`, root), text = why || (key === 'markers' ? `등록한 시험 값 ${count(status().markers)}개` : '');
    input.disabled = Boolean(why);
    input.checked = !why && Boolean(given[view.kind][key]);
    setText(hint, text);
    hint.hidden = !text;
  }
}

function drawGo() {
  const why = stopped(), info = deviceInfo(store), lost = info.state === 'disconnected', now = kindOf(status(), view.kind), mine = busy() && run().kind === view.kind, can = now.available !== false;
  const target = store.snapshot ? store.snapshot.target : {}, windows = isWindows(target.evidence_dir), body = can && !status().reason && !wrong() ? requestOf(view.kind, given[view.kind], status()) : null;
  draw($('#dp-go', root), { why, mine, asked: view.asked, refused: refused[view.kind], device: lost ? null : deviceName() || (info.state === 'connected' ? '연결됨' : ''), detail: lost && info.detail, app: target.package, other: busy() && !mine && run().kind }, (d) => [
    el('div', { class: 'go' }, el('button', { type: 'button', class: 'btn pri', 'data-key': 'start', 'aria-disabled': String(Boolean(why) || mine || d.asked), 'aria-describedby': 'dp-why', on: { click: start } }, mine ? '덤프 진행 중' : d.asked ? '시작하는 중' : '덤프 시작'),
      el('dl', { class: 'kv' }, el('div', null, el('dt', null, '기기'), el('dd', null, lost ? [dot('red'), ' 연결 안 됨', d.detail && el('span', { class: 'dim' }, `, ${d.detail}`)] : d.device || '확인 전')), el('div', null, el('dt', null, '앱'), el('dd', { class: 'm' }, d.app || el('span', { class: 'k' }, '지정 안 함'))))),
    el('p', { id: 'dp-why', class: why ? 'why' : 'dim' }, why ? [why, d.other && [' ', el('a', { class: 'link', href: formatHash('dump', [d.other]) }, '진행 상태 보기')]] : '저장한 파일과 목록에는 비밀번호, 토큰 같은 값이 원문으로 들어감'),
    d.refused && el('div', { class: 'warnbox', role: 'alert' }, dot('red'), el('div', null, el('b', null, '시작하지 못함'), reason(d.refused)))]);
  $('#dp-cmd', root).hidden = !body;
  draw($('#dp-cmd-b', root), body, () => body && [command(commandOf(body, windows)), el('p', { class: 'dim' }, 'xraygun.yaml이 있는 폴더에서 실행',
    windows && Object.values(body).flat().some((one) => /["$`]/.test(one)) && '. 명령 프롬프트(cmd)에 맞춘 표기라 PowerShell에서는 따옴표와 $를 고쳐야 함')]);
}

/* ───── 탭 ───── */
function drawAll() {
  if (!store.dumps) {
    draw($('#dp-off', root), Boolean(store.snapshot), () => emptyState('덤프 기능을 쓸 수 없음', '이 서버에 덤프 기능이 없음. 최신 버전의 xraygun serve로 다시 실행'));
    $('#dp-off', root).hidden = false;
    $('.split', root).hidden = true;
    return;
  }
  $('#dp-off', root).hidden = true;
  $('.split', root).hidden = false;
  if (!view.kind) view.kind = busy() ? run().kind : 'files';
  const at = parseHash(window.location.hash);
  if (at.tab === 'dump' && !at.path.length) place('dump', [view.id || view.kind]);      // 뒤로 가거나 탭을 옮겼다 와도 보던 결과로 돌아가도록 주소에 적음
  if (busy()) Object.assign(making, { id: run().dump || '', list: store.dumpList });
  drawKinds();
  drawHead();
  drawRun();
  drawResult();
  drawForm();
  drawGo();
}

/* 지난 결과를 골라 보거나 이 종류를 덤프하는 중이면 옵션을 접어 결과와 진행 상태가 먼저 보임 */
function spread() {
  const box = $('#dp-set', root), inside = box.contains(document.activeElement);
  box.open = !view.id && !(busy() && run().kind === view.kind);
  if (inside && !box.open) $('summary', box).focus({ preventScroll: true });
}

function open({ path, query }) {
  const [name = view.id || ''] = path, kind = KINDS[name] ? name : kindIn(name), picked = kind && kind !== name ? name : null, before = `${view.kind} ${view.id}`;
  if (kind) view.kind = kind;
  view.id = picked;
  view.want = picked && (query.file || query.address) ? { file: query.file || null, address: query.address || null } : null;
  view.aimed = false;
  if (before === `${view.kind} ${view.id}`) return;
  Object.assign(view, { limits: {}, open: new Set(), cancelError: '' });
  if (!before.startsWith(`${view.kind} `)) view.past = false;
  if (root && !view.follow) $('#dp-main', root).scrollTop = 0;
  if (root) spread();
}

export function mount(host, params) {
  find = searchField({ label: '값, 파일 이름 찾기', value: view.q, onInput: (text) => { view.q = text; view.limits = {}; drawResult(); } });
  const line = fold('cmd', '같은 작업의 명령', '', el('div', { id: 'dp-cmd-b' }));
  line.id = 'dp-cmd';
  const main = el('div', { class: 'dm scroll', id: 'dp-main', tabIndex: 0, 'data-scroll': 'dump' }, el('div', { id: 'dp-head' }),
    el('details', { class: 'set', id: 'dp-set' }, el('summary', { 'data-key': 'set' }, icon('car', 12, 'car'), el('h2', null, '옵션과 시작')), el('div', { class: 'opt', id: 'dp-form' }), el('div', { id: 'dp-go' }), line),
    el('section', { id: 'dp-run', class: 'run', hidden: true, 'aria-label': '진행 상태' }),
    el('section', { 'aria-label': '결과' }, el('div', { class: 'sec-h bar', id: 'dp-bar' }, el('h2', { id: 'dp-title' }), el('span', { class: 'r' }, find.node)), el('div', { id: 'dp-result' })));
  const nav = el('div', { role: 'navigation', class: 'scroll', id: 'dp-kinds', 'aria-label': '덤프 종류와 결과', 'data-scroll': 'dump-kinds' });
  nav.addEventListener('click', (event) => {
    const row = event.target.closest('.pr');
    if (!row || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (row.getAttribute('href') === window.location.hash) reveal(); else view.reveal = true;
  });
  const split = splitPanes({ name: 'dump', left: nav, main, leftWidth: 320, leftLabel: '덤프 종류와 결과' });
  split.dataset.scroll = 'dump-page';                // 좁은 창에서는 이 칸이 스크롤됨
  root = el('div', { class: 'dp' }, split, el('div', { class: 'card', id: 'dp-off', hidden: true }));
  host.append(root);
  left = roving(nav, '.dk, .pr', { horizontal: false, onMove: (node) => go('dump', [node.dataset.key], {}, { replace: true }) });
  files = roving($('#dp-result', root), '.fn', { horizontal: false });
  seen = ending();
  project = projectOf();
  open(params);
  if (store.dumps) loadDumps();                 // 명령줄에서 만든 덤프도 보이도록 탭을 열 때마다 읽음
  drawAll();
  spread();
  timer = setInterval(tick, 1000);
}

const projectOf = () => JSON.stringify([status().platform, store.snapshot && store.snapshot.target]);
const ending = () => `${run().started} ${run().state}`;

export function navigate(params) {
  open(params);
  drawAll();
}

export function update(changes) {
  if (changes.has('snapshot')) {
    details.clear();
    if (project !== projectOf()) {                  // 다른 프로젝트로 다시 시작한 서버
      project = projectOf();
      store.dumpList = null;
      Object.assign(view, { kind: null, id: null, limits: {}, open: new Set(), past: false, cancelError: '' });
      go('dump', [], {}, { replace: true });
    }
  }
  if (changes.has('dumps') && ending() !== seen) {
    seen = ending();
    if (!busy() && run().kind) announce(`${KINDS[run().kind].name} ${ENDED[run().state] || '덤프 끝'}`);
  }
  if (['snapshot', 'dumps', 'device', 'conn', 'items', 'stores'].some((part) => changes.has(part))) drawAll();
}

export function unmount() {
  clearInterval(timer);
  root = find = left = files = null;
}

export const search = () => (find && !find.node.parentElement.hidden ? find.input : null);
