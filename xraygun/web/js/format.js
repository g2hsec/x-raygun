/* 값을 화면 글자로 바꾸는 함수. 화면 요소를 건드리지 않아 node 로도 시험 가능 */
export const STATUS = { fail: '취약', review: '확인필요', pass: '양호', na: '해당없음', pending: '미점검', error: '오류',
  running: '점검 중', queued: '대기', device_wait: '기기 대기' };
export const SEVERITY = { high: '상', medium: '중', low: '하', info: '정보' };
const AREA = { STORAGE: '저장소', CRYPTO: '암호화', AUTH: '로그인·권한', NETWORK: '통신', PLATFORM: '앱 연동', CODE: '코드', RESILIENCE: '앱 보호', PRIVACY: '개인정보' };
const HANGUL = /[ㄱ-ㅎㅏ-ㅣ가-힣]/;

const two = (n) => String(n).padStart(2, '0');
export const object = (value) => (value && typeof value === 'object' && !Array.isArray(value) ? value : null);
export const list = (value) => (Array.isArray(value) ? value : []);
export const hangul = (text) => HANGUL.test(String(text ?? ''));
export const count = (n) => (Number(n) || 0).toLocaleString('ko-KR');
export const area = (group, title = '') => AREA[group] || String(title || group).replace(/\s*\([^)]*\)\s*$/, '');

/* ISO 문자열, epoch 초, epoch 밀리초를 모두 받음 */
export function parseTs(value) {
  if (value === null || value === undefined || value === '') return null;
  const number = Number(value);
  const date = Number.isFinite(number) ? new Date(number > 1e11 ? number : number * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) || (Number.isFinite(number) && number <= 0) ? null : date;
}

export function clock(value, seconds = true) {
  const d = value instanceof Date ? value : parseTs(value);
  return d ? `${two(d.getHours())}:${two(d.getMinutes())}${seconds ? `:${two(d.getSeconds())}` : ''}` : '';
}

export function dateTime(value, seconds = false) {
  const d = value instanceof Date ? value : parseTs(value);
  return d ? `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${clock(d, seconds)}` : '';
}

/* 오늘이면 시각만, 아니면 날짜까지 */
export function shortTime(value, now = new Date()) {
  const d = value instanceof Date ? value : parseTs(value);
  return d ? (d.toDateString() === now.toDateString() ? clock(d, false) : dateTime(d)) : '';
}

export function bytes(n) {
  const size = Number(n);
  if (n === null || n === undefined || !Number.isFinite(size)) return '';
  if (size < 1024) return `${size} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = size / 1024, unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value < 100 ? value.toFixed(1).replace(/\.0$/, '') : Math.round(value)} ${units[unit]}`;
}

/* 서버의 문구는 '상태 → 할 일' 꼴이므로 화살표를 쉼표로 바꿔 한 문장으로 보임 */
export const sentence = (text) => String(text ?? '').replace(/\s*→\s*/g, ', ');

export function excerpt(text, limit = 120) {
  const flat = String(text ?? '').replace(/\s+/g, ' ').trim();
  return flat.length > limit ? `${flat.slice(0, limit - 1)}…` : flat;
}

/* 링크는 http, https 와 같은 서버의 주소만 허용 (javascript:, data:, file: 등은 null) */
export function safeHref(value, base = 'http://localhost/') {
  const raw = String(value ?? '').trim();
  if (!raw) return null;
  try {
    const url = new URL(raw, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return url.username || url.password ? null : raw;
  } catch { return null; }
}

/* 서버가 준 구간([시작, 끝], 글자 단위)으로 글을 나눔: [{text, hit}]. JS 문자열은 이모지 한 글자를 두 칸으로 세므로 글자 단위로 다시 계산 */
export function pieces(text, spans) {
  const raw = String(text ?? '');
  const chars = /[\ud800-\udfff]/.test(raw) ? Array.from(raw) : null;
  const size = chars ? chars.length : raw.length;
  const cut = (a, b) => (chars ? chars.slice(a, b).join('') : raw.slice(a, b));
  const sorted = list(spans).map((s) => [Math.max(0, Math.trunc(Number(s[0]))), Math.min(size, Math.trunc(Number(s[1])))])
    .filter(([a, b]) => b > a).sort((x, y) => x[0] - y[0]);
  const out = [];
  let at = 0;
  for (const [start, end] of sorted) {
    const from = Math.max(start, at);
    if (end <= from) continue;
    if (from > at) out.push({ text: cut(at, from), hit: false });
    if (out.length && out[out.length - 1].hit && from === at) out[out.length - 1].text += cut(from, end);
    else out.push({ text: cut(from, end), hit: true });
    at = end;
  }
  if (at < size) out.push({ text: cut(at, size), hit: false });
  return out;
}

/* ───── 점검 항목 ───── */
export const statusOf = (item) => String((object(item && item.state) || {}).status || 'pending');

/* 도구가 판단할 수 없어 사람이 확인하는 항목. 취약이나 오류가 아닌 동안 취약점의 수에 넣지 않고 수동 점검표에서만 보임 (서버의 lane) */
export const isManual = (item) => Boolean(item) && item.lane === 'manual';

/* 도구가 찾은 의심 근거의 수. 수동 점검표에서는 단서로 적음 */
export const leadsOf = (item) => Number(item.finding_count) || 0;

/* 진행 중인 표시가 판정보다 앞섬: 점검 중, 대기, 기기 대기, 판정 순 */
export const shownStatus = (item) => (item.running ? 'running' : item.queued ? 'queued' : item.device_wait ? 'device_wait' : statusOf(item));

/* 서버가 준 order(심각도, 노출 수, 공격 난이도, 근거 수, 항목 번호)를 앞에서부터 비교 */
export function byOrder(a, b) {
  const x = list(a.order), y = list(b.order);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    if (x[i] === y[i]) continue;
    return typeof x[i] === 'number' && typeof y[i] === 'number' ? x[i] - y[i] : String(x[i] ?? '').localeCompare(String(y[i] ?? ''));
  }
  return String(a.id).localeCompare(String(b.id));
}

export const headline = (item) => item.headline || item.title || item.id;
export const lastCheck = (item) => { const s = object(item.state) || {}; return parseTs(s.evaluated_at) || (statusOf(item) === 'na' ? null : parseTs(s.updated_at)); };

export function latestCheck(items) {
  let last = null;
  for (const item of items) { const d = lastCheck(item); if (d && (!last || d > last)) last = d; }
  return last;
}

/* ───── 후킹 기록 ───── */
export const eventRef = (event, session = '') => `${event.session || session}:${event.seq}`;
export const eventTime = (event) => parseTs(event.ts);

/* ───── 기기와 아래 상태 줄 ───── */
export function isSimulation(snapshot) {
  const target = object(snapshot && snapshot.target) || {};
  return String(target.device || '') === 'demo' || /시뮬레이션|^demo\b/i.test(String((snapshot && snapshot.backend) || ''));
}

/* 연결 끊김을 시뮬레이션 표시보다 먼저 알림 (끊긴 사실이 가려지지 않게) */
export function deviceInfo(store) {
  const device = object(store.device), env = object(store.environment) || {}, props = object(env.props) || {}, ios = object(env.device) || {};
  const hook = object((object(store.hooks) || {}).device) || {};
  const state = !device ? 'unknown' : device.connected === false ? 'disconnected' : isSimulation(store.snapshot) ? 'demo' : 'connected';
  const name = props['ro.product.model'] || ios.DeviceName || ios.ProductType || hook.name || '';
  const os = props['ro.build.version.release'] ? `Android ${props['ro.build.version.release']}` : ios.ProductVersion ? `iOS ${ios.ProductVersion}` : hook.os || '';
  return { state, name: String(name), os: String(os), detail: String((device && device.detail) || ''), since: device ? device.since || null : null };
}

const HOOK_LINE = { idle: ['off', '후킹 연결 전'], connecting: ['warn', '후킹 연결 중'], waiting: ['warn', '후킹, 앱 실행 대기 중'], spawned: ['warn', '후킹 연결 중'],
  detached: ['red', '후킹 연결 끊김'], error: ['red', '후킹 오류'] };
export const loadedScripts = (hooks) => list(hooks && hooks.scripts).filter((script) => script && script.state === 'loaded');

export function hookLine(hooks) {
  if (!object(hooks) || hooks.enabled === false) return { dot: 'off', text: '후킹 사용 안 함', tip: '' };
  const tip = String(hooks.diagnostic || hooks.detail || hooks.message || '');
  if (hooks.state === 'attached') return { dot: '', text: `후킹 연결됨, 스크립트 ${loadedScripts(hooks).length}개`, tip };
  const [dot, text] = HOOK_LINE[hooks.state] || ['off', `후킹 ${hooks.state_ko || hooks.state || '상태 확인 전'}`];
  return { dot, text, tip };
}

export function trafficLine(traffic) {
  if (!object(traffic) || traffic.enabled === false) return { dot: 'off', text: '트래픽 수집 사용 안 함', tip: '' };
  const session = object(traffic.active_session), tip = String(traffic.warning || traffic.description || '');
  if (!session) return { dot: 'warn', text: '트래픽 캡처 세션 없음', tip };
  if (session.proxy_reachable === false) return { dot: 'red', text: '기기에서 프록시 연결 안 됨', tip };
  return traffic.received_any ? { dot: '', text: '프록시 수신 중', tip } : { dot: 'warn', text: '프록시 수신 대기', tip };
}

export function storesLine(status) {
  if (!object(status)) return null;
  const tip = status.read_at ? `마지막으로 읽은 시각 ${dateTime(status.read_at, true)}` : '';
  if (status.state === 'error') return { dot: 'red', text: '저장소 읽기 실패', tip: String(status.error || tip) };
  if (status.watch) return { dot: '', text: '저장소 확인 중', tip };          // 켜져 있는 것이 보통이므로 짧게, 꺼진 때만 눈에 띄게
  if (status.state === 'reading') return { dot: '', text: '저장소 읽는 중', tip };
  return { dot: 'warn', text: status.read_at ? '저장소 실시간 확인 꺼짐' : '저장소 읽기 전', tip: ['앱이 바꾼 값이 화면에 바로 나오지 않음. 저장소 탭의 실시간을 켜면 다시 확인', tip].filter(Boolean).join('\n') };
}
