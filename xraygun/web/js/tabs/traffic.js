/* 트래픽 탭: 프록시로 받은 요청, 서버별 집계, 캡처 세션. 고른 줄의 내용(헤더와 본문, 기록 정보)은 줄을 누르면 열리는 아래 칸 */
import { get, post, withQuery } from '../api.js';
import { $, clear, draw, el, fill, icon, setAttr, setText } from '../dom.js';
import { exposedSpans } from '../exposed.js';
import { bytes, clock, count, dateTime, excerpt, headline, list, object, statusOf } from '../format.js';
import { dataGrid } from '../grid.js';
import { itemLink } from '../links.js';
import { loadSessions } from '../load.js';
import { flowTags, scriptName } from '../names.js';
import { itemLines, itemMarks, openPin, pinnedItems, pinnedList } from '../pins.js';
import { parseHash, place } from '../router.js';
import { LIMIT, notice, store } from '../state.js';
import { choices, confirmDialog, copyButton, emptyState, errorState, field, formDialog, loadingState, marked, searchField, segmented, statusBadge, toast } from '../ui.js';

export const id = 'traffic', title = '트래픽';

/* ───── 이름 ───── */
const TABS = { flows: '요청', hosts: '서버', sessions: '캡처 세션' };
const CLASSES = { first_party: '앱 회사 서버', app_static: '앱 회사 서버 (앱 코드에 주소가 있음)', third_party_sdk: '외부 SDK 서버', tracker: '추적 서비스', os_noise: '운영체제 통신', ip_literal: 'IP로 직접 접속', unknown: '분류하지 못함' };
const LEVELS = { exact: '확정', strong: '가능성 높음', probable: '가능성 중간', weak: '가능성 낮음', excluded: '대상 앱의 통신이 아님' };
const RANK = ['excluded', 'weak', 'probable', 'strong', 'exact'];
const METHODS = { session: '캡처 세션 중에 기록됨', listener: '대상 앱용 프록시 포트로 들어옴', client_ip: 'USB로 연결한 기기에서 들어옴', foreground: '그때 앱이 화면에 떠 있었음', 'ua:app': 'User-Agent에 앱 이름이 있음', sni: '연결 정보에 서버 이름만 있음',
  hook_connect: '후킹에서 본 접속과 일치', 'host_class:first_party': '앱 회사 서버로 접속', 'host_class:app_static': '앱 코드에 있는 주소로 접속' };
const OWNER = { app: '대상 앱의 연결', shared: '대상 앱과 UID를 함께 쓰는 앱의 연결', other: '다른 앱의 연결, 판단에는 쓰지 않음', unknown: '어느 앱인지 알 수 없는 UID, 판단에는 쓰지 않음' };
const TUNNEL = { app: '대상 앱만 쓰는 터널', shared: '다른 앱도 쓰는 터널, 판단에는 쓰지 않음', other: '대상 앱이 쓰지 않는 터널, 판단에는 쓰지 않음', unknown: '대상 앱이 정해지지 않음, 판단에는 쓰지 않음' };
const TRUST = { unknown: ['미확인', '아직 확인하지 않음', 'CA 미확인 단계'], none: ['미설치', '프록시 인증서를 설치하지 않은 상태', 'CA 미설치 단계'], user: ['사용자 저장소', '사용자가 설치한 인증서로 등록', '사용자 저장소 단계'], system: ['시스템 저장소', '시스템 인증서로 등록 (iOS는 전체 신뢰 켬)', '시스템 저장소 단계'] };
const TRANSPORT = { usb: 'USB', wifi: 'Wi-Fi 프록시', wireguard: 'WireGuard 터널', manual: '수동' };
const ENDED = { operator: '점검자가 종료', 'server-stop': '서버 종료', replaced: '새 세션으로 교체' };
const SOURCES = { har: 'HAR 1.2', burp_xml: 'Burp 저장 항목 XML', burp_log: 'Burp 로그', caido_json: 'Caido JSON', caido_csv: 'Caido CSV', mitm: 'mitmproxy 플로우 파일', live: '실시간' };
const PROTOCOLS = { http: 'HTTP', websocket: 'WebSocket', tls_failed: 'TLS 실패', tls_ok: 'TLS 연결만', tcp: 'TCP' };
const PARTS = { talk: '요청과 응답', info: '기록 정보' };
const PORTS = { https: 443, wss: 443, http: 80, ws: 80 };
/* 접어 두는 조건: 고르는 칸의 이름 → [조건, 화면의 이름] */
const CONDITIONS = { session: ['session', '캡처 세션'], tag: ['tag', '주의할 점'], type: ['type', '통신 종류'], sender: ['sender', '보낸 앱'] };
const PAGE = 200, DETAILS = 30, CHUNK = 20000, MORE = 100000, REREAD = 5000, DEEP = 60;

/* ───── 계산 ───── */
const number = (value) => Math.max(0, Math.trunc(Number(value) || 0));
const flowId = (row) => String(row.id);
export const failed = (row) => row.kind === 'tls_failed' || Boolean(row.tls_failed);
const inPlain = (row) => list(row.tags).some((one) => one === 'cleartext' || one === 'ws_cleartext') || row.scheme === 'http' || row.scheme === 'ws';
const port = (row) => (row.port && Number(row.port) !== (PORTS[row.scheme] || 443) ? `:${row.port}` : '');
const has = (row, ...names) => list(row.tags).some((one) => names.includes(one));
const KINDS = { all: ['전체', () => true], plain: ['평문 통신', inPlain], pii: ['개인정보', (row) => Boolean(row.sensitive) || has(row, 'pii', 'marker', 'plaintext_json', 'token_in_url')],
  sdk: ['외부 SDK', (row) => row.host_class === 'third_party_sdk' || row.host_class === 'tracker' || has(row, 'third_party')], failed: ['연결 실패', failed] };
export const kindTest = (kind) => KINDS[kind][1];

/* 암호화 칸: [글, 주의 여부] */
export function cipher(row) {
  if (inPlain(row)) return ['없음', true];
  if (failed(row)) return ['실패', true];
  const version = String(row.tls_version || '').replace(/^TLSv(\d)$/, 'TLS $1.0').replace('TLSv', 'TLS ');
  return [version || (row.scheme === 'https' || row.kind === 'tls_ok' ? 'TLS' : ''), has(row, 'tls_legacy')];
}

/* 경로 칸. 내용이 없는 연결은 무엇을 본 것인지 적음 */
export function said(row) {
  if (row.kind === 'tls_failed') return { text: '암호화 연결이 맺어지지 않음', dim: true };
  if (row.kind === 'tls_ok') return { text: '암호화 연결만 확인됨', dim: true };
  if (row.kind === 'tcp') return { text: `소켓 통신, 포트 ${row.port || '모름'}`, dim: true };
  const text = String(row.path || '/');
  return { text, spans: exposedSpans(text) };
}
const method = (row) => ({ tls_failed: 'TLS', tls_ok: 'TLS', tcp: 'TCP' }[row.kind] || String(row.method || 'HTTP'));
const status = (row) => (failed(row) ? '실패' : row.status === null || row.status === undefined ? '' : String(row.status));

/* 한 줄 JSON 을 여러 줄로 나눔. 문자열과 숫자는 받은 그대로 두고 줄바꿈과 들여쓰기만 넣으므로 잘린 본문에도 사용 가능. 지나치게 깊은 자료는 그대로 */
export function laidOut(text, type = '') {
  if (!/^\s*[{[]/.test(text) || text.includes('\n')) return text;
  if (!/json/i.test(type)) { try { JSON.parse(text); } catch { return text; } }
  const out = [];
  let depth = 0, before = '';
  for (const [token] of text.matchAll(/"[^"\\]*(?:\\[^][^"\\]*)*"?|[{}[\],:]|[^\s"{}[\],:]+/g)) {
    const opened = before === '{' || before === '[';
    if (token === '}' || token === ']') { depth = Math.max(0, depth - 1); if (!opened) out.push('\n', '  '.repeat(depth)); } else if (opened || before === ',') out.push('\n', '  '.repeat(depth));
    out.push(token === ':' ? ': ' : token);
    if ((token === '{' || token === '[') && (depth += 1) > DEEP) return text;
    before = token;
  }
  return out.join('');
}

/* 대상 앱이 보낸 통신인지와 그 근거: [{text, verdict, weak}]. 연결 단위의 근거(소켓 소유자, 터널)가 다른 앱을 가리키면 나머지는 판단에 쓰이지 않음 */
export function senderLines(attribution) {
  const a = object(attribution);
  if (!a) return [];
  const level = String(a.level || 'weak'), out = [{ text: `대상 앱: ${LEVELS[level] || level}${typeof a.score === 'number' ? ` (점수 ${a.score})` : ''}`, weak: level !== 'exact' && level !== 'strong' }];
  for (const name of list(a.methods)) if (Object.hasOwn(METHODS, name)) out.push({ text: METHODS[name] });
  const owner = object(a.socket_owner), tunnel = object(a.wireguard), hook = object(a.hook_match), stranger = Boolean(owner) && ['other', 'unknown'].includes(owner.match);
  const add = (name, facts, verdict) => out.push({ text: `${name}: ${facts.filter(Boolean).join(', ')}`, verdict });
  if (owner) add('소켓 소유자', [`uid ${owner.uid ?? '모름'}`, list(owner.packages).join(' ') || '앱 이름 모름', owner.local && `기기 ${owner.local}`, owner.remote && `서버 ${owner.remote}`, owner.state, owner.reason], OWNER[owner.match] || String(owner.match || '결과 없음'));
  if (tunnel) add('WireGuard 터널', [`피어 ${tunnel.peer || '모름'}`, `포함 앱 ${list(tunnel.apps).join(' ') || '모름'}`], tunnel.match === 'app' && stranger ? '소켓 소유자와 맞지 않음, 판단에는 쓰지 않음' : TUNNEL[tunnel.match] || String(tunnel.match || '결과 없음'));
  if (hook) add('후킹에서 본 접속', [hook.script && scriptName(hook.script), hook.target, hook.api, hook.event && `이벤트 ${hook.event}`, typeof hook.delta_ms === 'number' && `시각 차이 ${hook.delta_ms > 0 ? '+' : ''}${hook.delta_ms} ms`],
    stranger || (tunnel && tunnel.match === 'other') ? '소켓 소유자나 터널과 맞지 않음, 판단에는 쓰지 않음' : '서버와 시각이 일치 (같은 연결이라는 증명은 아님)');
  if (a.foreground_app) out.push({ text: `그때 화면에 떠 있던 앱: ${a.foreground_app}` });
  return out;
}

const texts = new WeakMap();
function searchText(row) {
  if (!texts.has(row)) {
    const tags = list(row.tags).map(String), kind = String(row.host_class || '');
    texts.set(row, [`${row.scheme ? `${row.scheme}://` : ''}${row.host || ''}${port(row)}${row.path || ''}`, method(row), status(row), cipher(row)[0], ...tags, ...flowTags(tags).map((one) => one.name), PROTOCOLS[row.kind], CLASSES[kind], row.id].filter(Boolean).join(' ').toLowerCase());
  }
  return texts.get(row);
}

/* ───── 화면 상태. 다른 탭에 다녀와도 고른 조건을 유지 ───── */
const fresh = () => ({ kind: 'all', query: '', host: '', session: '', tag: '', type: '', sender: '' });
const view = { tab: 'flows', at: '', host: '', session: '', held: null, mine: false, filter: fresh(), part: 'talk', narrow: false };        // mine: 고른 줄이 직접 고르거나 링크로 연 것. part: 아래 칸에서 볼 것. narrow: 조건을 펼쳤는지
const extra = new Map();             // 더 불러온 지난 요청과 번호로 찾은 요청
const details = new Map();           // 요청 번호 → { row, got, error, whole, stamp }
let root = null, grid = null, tabs = null, kinds = null, parts = null, search_ = null, watch = null, layout = '', timer = 0, waiting = 0, address = 0, asking = 0, asked = '', reading_ = '', busy = '', missing = '', hosts = null, trouble = '', counted = 0, linked = null, abort = null, serial = 0, searching = 0, kept = null, openedAt = 0;

const traffic = () => object(store.traffic);
const enabled = () => Boolean(traffic()) && traffic().enabled !== false;
const active = () => (enabled() ? object(traffic().active_session) : null);
const sessions = () => list(store.sessions && store.sessions.sessions).filter((one) => object(one) && one.id).sort((a, b) => String(b.started || '').localeCompare(String(a.started || '')));

function rows() {
  if (view.held) return view.held;
  if (!extra.size) return store.flows;
  const all = new Map(extra);
  for (const row of store.flows) all.set(row.id, row);
  return [...all.values()].sort((a, b) => (Number(b.ts) || 0) - (Number(a.ts) || 0));
}

/* 요청 번호 → 이 요청을 근거로 쓴 점검 항목. 취약과 확인필요가 먼저 */
function itemsOf(row) {
  if (!linked) {
    linked = new Map();
    const order = (item) => ({ fail: 0, review: 1 }[statusOf(item)] ?? 2);
    for (const item of [...store.items.values()].sort((a, b) => order(a) - order(b))) {
      for (const [name, result] of Object.entries(object(item.state && item.state.results) || {})) {
        if (name.startsWith('flow.')) for (const flow of list(object(object(result) && result.data) && result.data.flow_ids)) linked.set(flow, [...new Set([...(linked.get(flow) || []), item.id])]);
      }
    }
  }
  return linked.get(row.id) || [];
}

function matching() {
  const f = view.filter, words = f.query.toLowerCase().split(/\s+/).filter(Boolean);
  return rows().filter((row) => (!f.host || row.host === f.host) && (!f.type || row.kind === f.type) && (!f.session || (f.session === 'unsessioned' ? !row.session : row.session === f.session))
    && (!f.sender || RANK.indexOf(row.attr) >= RANK.indexOf(f.sender)) && (!f.tag || flowTags(row.tags).some((one) => one.name === f.tag)) && words.every((word) => searchText(row).includes(word) || itemsOf(row).some((one) => one.toLowerCase().includes(word))));
}

function listed() {
  if (view.tab === 'flows') return matching().filter(KINDS[view.filter.kind][1]);
  const words = view.filter.query.toLowerCase().split(/\s+/).filter(Boolean), about = (one) => (view.tab === 'hosts' ? `${one.host} ${CLASSES[one.class] || one.class}` : `${one.id} ${one.name || ''} ${one.notes || ''}`).toLowerCase();
  return (view.tab === 'hosts' ? list(hosts) : sessions()).filter((one) => words.every((word) => about(one).includes(word)));
}

const keyOf = (row) => (view.tab === 'hosts' ? String(row.host) : flowId(row));
/* 고른 줄. 가득 찬 목록에서 새 요청에 밀려 빠졌으면 읽던 내용은 유지. 목록이 비워졌거나 바뀌었으면 버림 */
function chosen() {
  if (view.tab === 'hosts') return list(hosts).find((one) => one.host === view.host) || null;
  if (view.tab === 'sessions') return sessions().find((one) => one.id === view.session) || null;
  const row = rows().find((one) => one.id === view.at);
  if (row) kept = row;
  return row || (kept && kept.id === view.at && rows().length >= LIMIT.flows ? kept : null);
}

/* 서버에는 있고 아직 받지 않은 요청 수 */
function behind() {
  const f = view.filter, own = f.session && f.session !== 'unsessioned' ? sessions().find((one) => one.id === f.session) : null;
  const total = own ? number(own.flows) : f.session ? number(traffic().unsessioned) : number(traffic().in_memory ?? store.flowTotal);
  return Math.max(0, total - (f.session ? rows().filter((row) => (f.session === 'unsessioned' ? !row.session : row.session === f.session)).length : rows().length));
}

/* ───── 서버에서 읽기 ───── */
async function fetchRows(params) {
  try {
    const answer = await get(withQuery('/api/flows', { limit: PAGE, session: view.filter.session || null, ...params }));
    for (const row of list(answer.flows)) if (object(row) && row.id) extra.set(row.id, row);
    if (root) drawRows();
  } catch (error) { notice(`트래픽 목록 읽기 실패: ${error.message}`, 'warn'); toast(`요청 목록을 읽지 못함: ${error.message}`); }
}

async function older() {
  if (busy) return;
  busy = 'older';
  drawCount();
  const f = view.filter;
  await fetchRows({ offset: f.session ? rows().filter((row) => (f.session === 'unsessioned' ? !row.session : row.session === f.session)).length : rows().length });
  busy = '';
  if (root) drawCount();
}

/* 서버별 집계와 캡처 세션 수는 그 목록을 보고 있을 때만 몇 초에 한 번 다시 읽음 */
async function reread(force = false) {
  if (!enabled() || (!force && (view.tab === 'flows' || Date.now() - counted < REREAD))) return;
  counted = Date.now();
  if (view.tab !== 'hosts') { await loadSessions(); return; }
  try { hosts = await get(withQuery('/api/flows/hosts', { session: view.filter.session || null })); trouble = ''; } catch (error) { trouble = error.message; }
  if (root && view.tab === 'hosts') drawRows();
}

/* 고른 요청의 내용. 방향키로 빠르게 지나가는 줄은 묻지 않음 */
function ask(row, whole = false) {
  clearTimeout(asking);
  clearTimeout(waiting);
  if (abort) abort.abort();
  asked = row.id;
  const mine = abort = new AbortController();
  asking = setTimeout(async () => {
    let got = null, error = '';
    try { got = await get(withQuery(`/api/flows/${encodeURIComponent(row.id)}`, { body: whole ? 'full' : null }), { signal: mine.signal }); } catch (failure) { if (mine.signal.aborted) return; error = failure.message; }
    if (whole) for (const [key, one] of details) if (one.whole && key !== row.id) details.delete(key);
    details.delete(row.id);
    details.set(row.id, { row, got, error, whole, stamp: serial += 1 });
    if (details.size > DETAILS) details.delete(details.keys().next().value);
    asked = reading_ = '';
    clearTimeout(waiting);
    if (root) drawDetail();
  }, whole || !details.size ? 0 : 90);
  waiting = setTimeout(() => { if (root && asked === row.id) { reading_ = row.id; drawDetail(); } }, 350);
}

/* ───── 캡처 세션 ───── */
async function act(action, body, done, fail) {
  try {
    const answer = await post('/api/flows/session', { action, ...body });
    toast(typeof done === 'function' ? done(answer || {}) : done);
    await loadSessions();
    return true;
  } catch (error) { notice(`${fail}: ${error.message}`, 'warn'); toast(`${fail}: ${error.message}`); return false; }
}

function sessionForm(one) {
  const value = one || {}, text = (name, now, about = '') => el('input', { type: 'text', name, value: now || '', placeholder: about, autocomplete: 'off' });
  const check = (name, label, about, checked = false) => el('label', { class: 'choice' }, el('input', { type: 'checkbox', name, checked }), el('span', null, el('b', null, label), el('span', null, about)));
  const transport = el('select', { name: 'transport' }, [['', '정하지 않음'], ...Object.entries(TRANSPORT)].map(([key, name]) => el('option', { value: key, selected: key === ((object(value.proxy) || {}).transport || '') }, name)));
  return formDialog({ title: one ? '캡처 세션 정보 바꾸기' : '캡처 세션 시작', yes: one ? '바꾸기' : '시작', body: [
    !one && '이제부터 받는 요청을 한 묶음으로 기록', field('이름', text('name', value.name, one ? '' : '비우면 CA 상태로 이름을 정함')), el('div', { class: 'field' }, el('b', null, '기기에 설치한 프록시 CA'), choices('ca_trust', Object.entries(TRUST).map(([key, [name, about]]) => [key, name, about]), TRUST[value.ca_trust] ? value.ca_trust : 'unknown')),
    one && check('retag', '이미 받은 요청도 함께 바꿈', '고르지 않으면 바꾼 뒤에 받는 요청에만 적용'), check('tls_floor_lowered', 'TLS 최소 버전을 낮춤', '프록시가 TLS 1.0, 1.1도 받도록 설정한 경우', Boolean(value.tls_floor_lowered)),
    field('전송 경로', transport, '기기에서 프록시로 보내는 방법'), field('기기나 앱에서 바꾼 설정', text('tweaks', list(value.tweaks).join(', ')), '여러 개는 쉼표로 구분. 보고서에 함께 기록'), field('메모', text('notes', value.notes))].filter(Boolean),
  submit: async (form) => {
    const f = form.elements, trust = f.ca_trust.value, name = f.name.value.trim();
    const body = { ca_trust: trust, tls_floor_lowered: f.tls_floor_lowered.checked, transport: f.transport.value || null, tweaks: f.tweaks.value.split(',').map((part) => part.trim()).filter(Boolean), notes: f.notes.value.trim(), name: name || (one ? null : TRUST[trust][2]) };
    if (one) body.retag = f.retag.checked || null;
    const answer = await post('/api/flows/session', { action: one ? 'update' : 'start', ...body });
    toast(one ? '캡처 세션 정보를 바꿈' : `캡처 세션 시작함: ${(answer && answer.name) || body.name}`);
    await loadSessions();
  } });
}

async function stop() {
  const one = active();
  if (one && await confirmDialog({ title: '캡처 세션 종료', body: [one.name || one.id, '이 세션의 요청으로 트래픽 항목을 판정함. 이후 요청은 세션 없이 기록됨'], yes: '종료' })) act('stop', {}, '캡처 세션을 종료함', '캡처 세션 종료 실패');
}

async function consent() {
  if (await confirmDialog({ title: '동의한 때 표시', body: '지금부터 받는 요청은 개인정보 동의 후에 보낸 것으로 봄. 남긴 표시는 지울 수 없음', yes: '표시' })) act('mark', { marker: { kind: 'consent' } }, '동의한 때를 표시함', '표시 실패');
}

function phase() {
  const input = el('input', { type: 'text', name: 'label', required: true, maxlength: 80, autocomplete: 'off', placeholder: '예: 로그인' });
  return formDialog({ title: '점검 단계 표시', yes: '표시', body: [field('단계 이름', input, '지금부터 하는 일. 요청이 어느 단계에서 나왔는지 시각으로 비교')],
    submit: async () => { await post('/api/flows/session', { action: 'mark', marker: { kind: 'phase', label: input.value.trim() } }); toast(`점검 단계 표시함: ${input.value.trim()}`); await loadSessions(); } });
}

function bring() {
  const path = el('input', { type: 'text', name: 'path', required: true, autocomplete: 'off', spellcheck: 'false', placeholder: 'C:\\captures\\app.har' });
  return formDialog({ title: '통신 기록 가져오기', yes: '가져오기', body: ['다른 도구에서 저장한 요청을 지금 목록에 더함. HAR, Burp XML, Caido JSON과 CSV, mitmproxy 파일', field('파일 경로', path, 'x-raygun을 실행한 PC의 경로. 읽을 수 있는 폴더는 프로젝트 폴더와 증적 폴더, 설정의 traffic.import_dirs'),
    el('label', { class: 'choice' }, el('input', { type: 'checkbox', name: 'force' }), el('span', null, el('b', null, '이미 가져온 파일도 다시 읽음'), el('span', null, '고르지 않으면 내용이 같은 파일은 건너뜀')))],
  submit: async (form) => {
    const answer = await post('/api/flows/import', { path: path.value.trim().replace(/^"|"$/g, ''), force: form.elements.force.checked || null }) || {};
    toast([`요청 ${count(answer.imported)}건 가져옴 (${SOURCES[answer.kind] || answer.kind || '형식 모름'}`, number(answer.assigned) && `, 캡처 세션에 넣음 ${count(answer.assigned)}건`, number(answer.merged) && `, 이미 있던 기록과 합침 ${count(answer.merged)}건`, number(answer.invalid) && `, 읽지 못함 ${count(answer.invalid)}건`, ')', list(answer.notes).length && `. ${answer.notes.join(', ')}`].filter(Boolean).join(''));
    fetchRows({});
    loadSessions();
    reread();
  } });
}

/* ───── 위: 찾기, 조건, 캡처 세션 ───── */
const button = (label, run, { cls = '', key = label, tip = null, off = false } = {}) => el('button', { type: 'button', class: ['btn', cls], 'data-key': key, 'data-tip': tip, disabled: off, on: { click: run } }, label);
const linkTo = (label, run, key = label) => el('button', { type: 'button', class: 'link', 'data-key': key, on: { click: run } }, label);

function drawTop() {
  const on = enabled(), one = active(), stats = traffic() || {}, online = store.conn === 'connected';
  root.classList.toggle('off', !on);
  root.dataset.tab = view.tab;
  tabs.counts({ flows: Math.max(rows().length, number(stats.in_memory ?? store.flowTotal)), hosts: number(stats.hosts), sessions: Math.max(sessions().length, number(stats.sessions)) });
  draw($('#tr-acts', root), [on, online, one && one.id, one && one.auto], () => on && [button('파일 가져오기', bring, { key: 'bring', off: !online }), one && button('캡처 세션 종료', stop, { key: 'stop', off: !online }), (!one || one.auto) && button('캡처 세션 시작', () => sessionForm(null), { key: 'start', cls: one ? '' : 'pri', off: !online })]);
  draw($('#tr-cap', root), [on && one ? [one.name || one.id, one.ca_trust, one.auto, online] : null], () => on && one && [el('i', { class: ['dot', !online && 'off'], 'aria-hidden': 'true' }), el('span', { class: ['t', !online && 'dim'], title: online ? one.name || one.id : `${one.name || one.id} (서버 연결이 끊기기 전 상태)` }, one.auto ? '자동으로 시작한 세션에 기록 중' : `${one.name || one.id}에 기록 중`), view.tab !== 'sessions' && linkTo('세션 정보', () => { view.session = one.id; show('sessions'); openDetail(); }, 'session')]);
  const notes = !on ? [] : [!one && ['캡처 세션 없음', '받은 요청이 어느 단계의 것인지 남지 않음. 캡처 세션을 시작한 뒤 앱을 조작'], one && one.proxy_reachable === false && ['프록시 연결이 확인되지 않음', `${(object(one.proxy) || {}).listen || '프록시'} 주소로 접속되지 않음. 프록시가 켜져 있는지 확인`],
    one && one.ca_trust === 'unknown' && ['프록시 CA 상태 미확인', '연결 실패가 인증서 고정 때문인지 판단할 수 없음. 세션 정보에서 기기에 설치한 상태를 지정'], stats.warning && one && ['확인 필요', String(stats.warning)]].filter(Boolean);
  draw($('#tr-notes', root), notes, () => notes.map(([name, text]) => el('p', { class: 'note' }, el('b', null, name), el('span', null, text))));
}

function drawFilters() {
  const f = view.filter, base = matching(), all = rows();
  kinds.counts(Object.fromEntries(Object.entries(KINDS).map(([key, [, test]]) => [key, base.filter(test).length])));
  const names = new Map(sessions().map((one) => [one.id, one.name || one.id])), types = [...new Set(all.map((row) => row.kind))].filter(Boolean), tags = [...new Set(all.flatMap((row) => flowTags(row.tags).map((one) => one.name)))].sort((a, b) => a.localeCompare(b, 'ko'));
  for (const row of all) if (row.session && !names.has(row.session)) names.set(row.session, row.session);
  const loose = number(traffic() && traffic().unsessioned) > 0 || all.some((row) => !row.session);
  options('#tr-session', '모든 세션', [...[...names].map(([key, name]) => [key, excerpt(name, 40)]), loose && ['unsessioned', '세션 없음']].filter(Boolean), f.session);
  options('#tr-tag', '모든 주의할 점', tags.map((name) => [name, name]), f.tag);
  options('#tr-type', '모든 통신 종류', types.map((key) => [key, PROTOCOLS[key] || key]), f.type);
  options('#tr-sender', '모든 앱', [['exact', '대상 앱 확정'], ['strong', '대상 앱 가능성 높음 이상'], ['probable', '대상 앱 가능성 중간 이상'], ['weak', '다른 앱의 통신 제외']], f.sender);
  const chip = $('#tr-host', root);
  chip.hidden = !f.host;
  if (f.host) draw(chip, f.host, () => [f.host, icon('x', 12)]);
  setAttr(chip, 'aria-label', f.host ? `서버 조건 ${f.host} 지우기` : null);
  drawNarrow();
}

/* 고르는 칸은 조건 단추로 펼치고, 쓰는 중인 조건은 접혀 있어도 이름을 보임. 누르면 그 조건을 지움 */
function drawNarrow() {
  const used = Object.entries(CONDITIONS).filter(([, [key]]) => view.filter[key]).map(([name, [key, label]]) => { const node = $(`#tr-${name}`, root), picked = [...node.options].find((one) => one.value === view.filter[key]); return [key, label, picked ? picked.text : view.filter[key]]; });
  const open = $('#tr-narrow', root);
  $('#tr-cond', root).hidden = !view.narrow;
  setAttr(open, 'aria-expanded', String(view.narrow));
  draw(open, [view.narrow, used.length], () => ['조건', used.length > 0 && el('span', { class: 'num' }, count(used.length)), icon(view.narrow ? 'up' : 'down', 12)]);
  draw($('#tr-used', root), used, () => used.map(([key, label, name]) => el('button', { type: 'button', class: 'chip', 'data-key': `used ${key}`, 'aria-label': `${label} 조건 ${name} 지우기`, on: { click: () => { view.filter[key] = ''; refilter(); $('#tr-narrow', root).focus(); } } }, el('span', { class: 'dim' }, label), el('span', { class: 'v-n' }, name), icon('x', 12))));
}

/* 고를 것이 하나뿐이면 숨김. 펼쳐 고르는 중에는 목록을 바꾸지 않음 */
function options(selector, all, found, value) {
  const node = $(selector, root);
  if (document.activeElement === node) return;
  node.hidden = found.length < 2 && !value;
  draw(node, found, () => [el('option', { value: '' }, all), found.map(([key, name]) => el('option', { value: key }, name))]);
  node.value = value;
}

function drawCount() {
  const n = grid.rows.length, more = view.tab === 'flows' && enabled() && !view.held && !view.filter.query && !view.filter.host ? behind() : 0, late = view.held ? store.flows.filter((row) => !view.held.includes(row)).length : 0;
  draw($('#tr-more', root), [more > 0, busy === 'older'], () => more > 0 && linkTo(busy === 'older' ? '이전 요청 읽는 중' : '이전 요청 더 보기', older, 'older'));
  setText($('#tr-count', root), [view.held && `멈춤${late ? `, 새로 받은 요청 ${count(late)}건` : ''}`, more > 0 ? `${count(n)}건 표시, 서버에 ${count(more)}건 더 있음` : `${count(n)}건`].filter(Boolean).join(', '));
}

/* ───── 가운데: 표 ───── */
/* 표시는 먼저 볼 것 하나와 나머지 수. 전체는 아래 칸 */
const tagCell = (row) => { const [first, ...rest] = [...flowTags(row.tags).filter((one) => one.tone), ...(row.kind === 'websocket' ? [{ name: 'WebSocket', tone: '', about: '' }] : [])];
  return first && [el('span', { class: ['tag', first.tone], title: first.about || null }, first.name), rest.length > 0 && el('span', { class: 'dim', title: rest.map((one) => one.name).join(', ') }, `외\u00a0${rest.length}`)]; };
const hostOf = (row) => `${row.host || '모름'}${port(row)}`;
/* 긴 경로는 두 줄까지. 좁으면 한 줄로 줄이고 서버를 그 아래에 적음 */
function pathCell(row, tight) {
  const { text, spans, dim } = said(row);
  return [el('span', { class: ['clip', tight && 'one', dim && 'k dim'] }, marked(text.length > 400 ? `${text.slice(0, 400)}…` : text, spans)), tight && el('span', { class: 'sub m' }, hostOf(row))];
}
const amount = (key, label, tone = '') => ({ key, label, width: 92, num: true, sans: true, sort: (row) => number(row[key]), value: (row) => (number(row[key]) ? { text: count(row[key]), cls: tone } : { text: '0', dim: true }) });

function columns(wide) {
  if (view.tab === 'hosts') {
    const small = new Set([wide < 900 && 'decrypted', wide < 700 && 'last_ts', wide < 700 && 'class', wide < 500 && 'tls_failed', wide < 500 && 'sensitive']);
    return [{ key: 'host', label: '서버', grow: true }, { key: 'class', label: '분류', width: wide > 1100 ? 260 : 150, sans: true, value: (row) => CLASSES[row.class] || row.class || CLASSES.unknown }, amount('count', '요청'), amount('decrypted', '내용 확인'), amount('cleartext', '평문 통신', 'bad'), amount('tls_failed', '연결 실패', 'check'), amount('sensitive', '개인정보', 'check'),
      { key: 'last_ts', label: '마지막', width: 98, value: (row) => ({ text: clock(row.last_ts), dim: true }), sort: (row) => Number(row.last_ts) || 0 }].filter((one) => !small.has(one.key));
  }
  if (view.tab === 'sessions') return [{ key: 'name', label: '이름', grow: true, value: (row) => row.name || row.id }, { key: 'ca_trust', label: '프록시 CA', width: 130, sans: true, value: (row) => (TRUST[row.ca_trust] || TRUST.unknown)[0] }, { key: 'started', label: '시작', width: 184, value: (row) => dateTime(row.started, true) },
    { key: 'ended', label: '종료', width: 184, value: (row) => (row.ended ? dateTime(row.ended, true) : '기록 중') }, amount('flows', '요청'), amount('tls_failures', '연결 실패')].filter((one) => (wide > 760 || !['ended', 'ca_trust'].includes(one.key)) && (wide > 500 || !['started', 'tls_failures'].includes(one.key)));
  const tight = wide < 780, small = new Set([tight && 'host', wide < 480 && 'tags', wide < 600 && 'time']);
  return [
    { key: 'method', label: '방식', width: wide > 1100 ? 96 : 78, render: (row) => el('span', { class: ['mt', method(row) === 'GET' ? 'get' : /^(POST|PUT|PATCH|DELETE)$/.test(method(row)) && 'post'] }, method(row)), sort: method },
    { key: 'host', label: '서버', width: wide > 1100 ? 280 : wide > 800 ? 220 : 170, value: hostOf },
    { key: tight ? 'path1' : 'path', label: '경로', grow: true, wrap: true, render: (row) => pathCell(row, tight), sort: (row) => said(row).text },
    { key: 'status', label: '응답', width: 74, num: true, sans: true, value: (row) => ({ text: status(row), cls: failed(row) || Number(row.status) >= 500 ? 'st5' : null }) },
    { key: 'tags', label: '주의할 점', width: wide > 1100 ? 230 : wide > 800 ? 190 : 160, sans: true, render: tagCell, sort: (row) => flowTags(row.tags).filter((one) => one.tone).map((one) => one.name).join(' ') },
    { key: 'time', label: '시각', width: 98, value: (row) => ({ text: clock(row.ts), dim: true }), sort: (row) => Number(row.ts) || 0 },
  ].filter((one) => !small.has(one.key));
}

/* 끌어서 글을 고르는 동안에는 표를 바꾸지 않음 */
const selecting = (node) => { const s = getSelection(); return Boolean(s) && !s.isCollapsed && node.contains(s.anchorNode); };

function drawRows(reset = false) {
  clearTimeout(timer);
  timer = 0;
  if (!root) return;
  if (!reset && selecting(grid.node)) { timer = setTimeout(drawRows, 500); return; }
  drawTop();
  const found = enabled() ? listed() : [], cols = columns(grid.node.clientWidth || 1200), key = `${view.tab} ${cols.map((one) => `${one.key}${one.width || ''}`).join()}`;
  grid.setRows(found, { reset, columns: key === layout ? null : cols, hold: view.mine });
  layout = key;
  if (view.tab === 'flows') drawFilters();
  // 표는 고른 줄을 스스로 기억. 다시 고르면 그 줄로 스크롤되므로 표에 고른 줄이 없을 때만 고름
  const now = { flows: view.at, hosts: view.host, sessions: view.session }[view.tab], still = reset || !grid.node.scrollTop || !chosen();
  if (!grid.selection() && found.length && !missing && still && !(now && grid.selectKey(now, 0, { quiet: true })) && (reset || !chosen())) { grid.select(0, 0, { quiet: true }); remember(grid.selection().row); view.mine = false; }
  root.classList.toggle('bare', !found.length && !missing);
  drawCount();
  drawDetail();
}

function remember(row) { if (view.tab === 'flows') view.at = row.id; else if (view.tab === 'hosts') view.host = row.host; else view.session = row.id; }
const later = () => { if (!timer) timer = setTimeout(drawRows, 200); };
const filtered = () => { const f = view.filter; return Boolean(f.query || f.host || f.session || f.tag || f.type || f.sender); };

function empty() {
  if (!enabled()) return emptyState('트래픽 분석 사용 안 함', '프로젝트 설정 파일에서 traffic.enabled를 true로 바꾸고 다시 실행');
  if (view.tab === 'hosts' && (trouble || !hosts)) return trouble ? errorState('서버 목록을 읽지 못함', trouble, () => reread(true)) : loadingState('서버 목록 읽는 중');
  if (view.tab === 'sessions' && !view.filter.query) return emptyState('캡처 세션 없음', '세션을 시작하면 받은 요청을 점검 단계별로 묶어 기록', { label: '캡처 세션 시작', run: () => sessionForm(null) });
  if (view.tab === 'flows' ? rows().length : view.filter.query) return emptyState(view.tab === 'flows' && !filtered() ? `${KINDS[view.filter.kind][0]} 요청 없음` : '조건에 맞는 것 없음', '찾는 말이나 위의 조건을 바꾸거나 지우기', { label: '조건 지우기', run: resetFilters });
  return emptyState('받은 요청 없음', '기기의 프록시를 연결한 뒤 앱을 조작. 연결할 프록시 파일의 위치는 xraygun proxy addon-path 명령으로 확인', { label: '저장한 통신 기록 가져오기', run: bring });
}

/* 바뀐 조건으로 다시 그림. 다른 요청이 골라졌는데 주소에 이전 요청이 남으면 다른 탭에 다녀올 때 조건이 지워지므로 함께 지움 */
function refilter() {
  drawRows(true);
  if (view.tab === 'flows' && parseHash(window.location.hash).path[0] !== view.at) place('traffic');
}

function resetFilters() {
  view.filter = fresh();
  search_.input.value = '';
  kinds.set('all');
  refilter();
  grid.focus();
}

/* 서버에 더 있으면 찾는 말로 한 번 더 물어봄. 서버는 서버 이름과 경로에서 찾음 */
function typed(text) {
  view.filter.query = text;
  if (view.tab === 'flows') place('traffic');         // 거르기 전에 다른 탭으로 가도 찾던 말이 남음
  clearTimeout(searching);
  searching = setTimeout(() => {
    if (!root) return;
    refilter();
    if (view.tab === 'flows' && text.trim() && !view.held && behind() > 0) fetchRows({ q: text.trim() });
  }, 150);
}

function show(tab) {
  if (view.tab === tab) return;
  view.tab = tab;
  view.filter.query = search_.input.value = '';
  missing = '';
  tabs.set(tab);
  const label = { flows: '주소, 표시, 점검 항목 찾기', hosts: '서버 이름 찾기', sessions: '세션 이름 찾기' }[tab];
  setAttr(search_.input, 'placeholder', label);
  setAttr(search_.input, 'aria-label', label);
  setAttr(grid.node, 'aria-label', { flows: '받은 요청', hosts: '서버', sessions: '캡처 세션' }[tab]);
  drawRows(true);
  reread(true);
}

function pause() {
  view.held = view.held ? null : rows().slice();
  drawPause();
  drawRows();
}
function drawPause() { const node = $('#tr-pause', root); setText(node, view.held ? '이어 보기' : '멈춤'); setAttr(node, 'aria-pressed', String(Boolean(view.held))); }

/* 서버나 세션 하나의 요청만 보기 */
function only(filter) {
  view.filter = { ...fresh(), ...filter };
  view.at = '';
  kinds.set('all');
  show('flows');
  if (behind() > 0) fetchRows({ host: filter.host || null });
}

/* ───── 아래 칸 열고 닫기 ───── */
const opened = () => root.classList.contains('open');

function openDetail(focus = '') {
  const was = opened(), box = $('.rr', root), now = grid.selection();
  root.classList.add('open');
  if (!was) openedAt = performance.now();
  if (!was && now) grid.select(now.index, now.col, { quiet: true });        // 표가 낮아져 고른 줄이 가려지면 보이는 곳으로 옮김
  if (focus) $('.scroll', pane(focus)).focus({ preventScroll: true });
  if (!was && window.matchMedia('(max-width:1000px),(max-height:680px)').matches) box.scrollIntoView({ block: 'start' });        // 위아래로 이어 스크롤하는 크기에서는 연 칸이 화면 밖에 있음
}

function closeDetail() {
  if (!opened()) return;
  root.classList.remove('open');
  grid.focus();
}

/* 고른 줄의 내용을 엶 */
function openRow(focus = '') {
  const now = grid.selection();
  if (!now) return;
  if (!view.mine || missing) pick(now);
  openDetail(focus);
}

function showPart(part) {
  view.part = part;
  root.dataset.part = part;
  parts.set(part);
}

/* ───── 아래: 고른 줄의 내용 ───── */
const section = (name, ...body) => el('section', null, name && el('h3', null, name), body);
const pairs = (found) => el('dl', { class: 'kv' }, found.filter(([, value]) => value !== null && value !== undefined && value !== '' && value !== false && value !== 0).map(([name, value]) => [el('dt', null, name), el('dd', null, value)]));
const pane = (name) => $(`#tr-${name}`, root);

function drawPane(name, data, titles, build) {
  const node = pane(name), [head, side, label = head] = titles;
  draw($('h2', node), [head, side], () => [el('span', null, head), side && el('span', { class: 'side', title: side }, side)]);
  const body = $('.scroll', node), changed = draw(body, data, build);
  setAttr(body, 'aria-label', label);
  return changed;
}

function drawDetail() {
  const row = chosen(), bar = $('#tr-bar', root), fresh_ = root.dataset.shown !== `${view.tab} ${row ? keyOf(row) : ''}`;
  root.dataset.shown = `${view.tab} ${row ? keyOf(row) : ''}`;
  if (view.tab !== 'flows') { if (row) (view.tab === 'hosts' ? hostView : sessionView)(row, bar); } else if (!row) { if (missing) { fill(bar); drawPane('request', ['missing', missing], ['요청', ''], () => errorState('이 요청을 목록에서 찾지 못함', missing)); drawPane('response', ['missing'], ['응답', ''], () => null); drawPane('info', ['missing'], ['기록 정보', ''], () => null); } } else flowView(row, bar);
  if (fresh_) for (const name of ['request', 'response', 'info']) $('.scroll', pane(name)).scrollTop = 0;
}

function flowView(row, bar) {
  const known = details.get(row.id), ids = itemsOf(row), marks = itemMarks(ids), pins = pinnedItems('flow', row.id);
  if (asked !== row.id && (!known || JSON.stringify(known.row) !== JSON.stringify(row))) ask(row, Boolean(known && known.whole));
  const first = store.items.get(ids[0]), tags = flowTags(row.tags).filter((one) => one.about && one.tone), ready = known && known.got;
  draw(bar, [row.id, marks, tags, Boolean(ready), pins.length], () => [first && [statusBadge(first), itemLink(first.id), el('span', { class: 'hd' }, headline(first))], !first && !tags.length && el('span', { class: 'dim' }, '연결된 점검 항목과 주의할 점 없음'),
    tags.length > 0 && el('span', { class: ['about', first && 'dim'], title: tags.map((one) => `${one.name}: ${one.about}`).join('\n') }, `${tags[0].name}: ${tags[0].about}`),
    el('span', { class: 'r' }, pins.length > 0 && linkTo(`지정한 증적 ${count(pins.length)}건`, () => showPart('info'), 'pins'), ready && copyButton(() => JSON.stringify(details.get(row.id).got, null, 2), 'JSON 복사'), linkTo('증적으로 지정', pinChosen, 'pin'))]);
  const secure = cipher(row)[0], titles = [['요청', [hostOf(row), secure && !failed(row) && (secure === '없음' ? '암호화 없음' : secure)].filter(Boolean).join(', '), '요청 내용'], ['응답', failed(row) ? '연결 실패' : [status(row), bytes(row.size)].filter(Boolean).join(', '), '응답 내용']];
  if (!known) {
    if (reading_ !== row.id && pane('request').querySelector('.scroll').childElementCount) return;       // 곧 도착할 내용이면 이전 화면을 비우지 않음
    drawPane('request', ['wait', row.id], titles[0], () => loadingState('요청 읽는 중'));
    drawPane('response', ['wait'], titles[1], () => null);
    drawPane('info', ['wait'], ['기록 정보', ''], () => null);
    return;
  }
  if (known.error) {
    drawPane('request', ['error', row.id, known.error], titles[0], () => errorState('요청 내용을 읽지 못함', known.error, () => { details.delete(row.id); drawDetail(); }));
    drawPane('response', ['error'], titles[1], () => null);
    drawPane('info', ['error'], ['기록 정보', ''], () => null);
    return;
  }
  drawPane('request', [known.stamp, 'request'], titles[0], () => requestView(row, ready, known.whole));
  drawPane('response', [known.stamp, 'response'], titles[1], () => responseView(row, ready, known.whole));
  drawPane('info', [known.stamp, marks, pins, ids.length], ['기록 정보', ''], () => infoView(row, ready, ids));
}

const line = (name, text) => el('div', null, el('span', { class: 'h' }, `${name}: `), marked(text, exposedSpans(text, name)));
const headers = (found) => list(found).filter((one) => Array.isArray(one) && one.length > 1).map(([name, text]) => line(String(name), String(text ?? '')));

/* 긴 글은 나누어 그림. 한 번에 모두 그리면 화면이 멈춤 */
function longText(text) {
  const host = el('div', { class: 'long' }), more = linkTo('', () => add(MORE), 'more');
  let at = 0;
  function add(size) {
    let end = Math.min(text.length, at + size);
    if (end < text.length) { const cut = text.lastIndexOf('\n', end); if (cut > at) end = cut + 1; else if (/[\ud800-\udbff]/.test(text[end - 1])) end += 1; }
    const part = text.slice(at, end);
    host.insertBefore(el('span', null, marked(part, exposedSpans(part))), more);
    at = end;
    more.hidden = at >= text.length;
    setText(more, `이어서 보기, ${count(text.length)}자 중 ${count(at)}자 표시`);
  }
  host.append(more);
  add(CHUNK);
  return host;
}

function bodyView(row, side, whole) {
  const body = object(side.body) || {};
  if (!body.present) return el('p', { class: 'dim' }, '본문 없음');
  const type = String(body.content_type || ''), text = String((whole ? body.text : null) ?? body.preview ?? ''), size = number(body.size);
  if (!text && !size && !body.streamed) return el('p', { class: 'dim' }, '본문 없음');
  const about = [body.encoding && !/^utf-?8$/i.test(body.encoding) && `글자 인코딩 ${body.encoding}`, body.streamed && '나누어 받는 응답이라 기록하지 않음', body.truncated && '저장 한도를 넘어 앞부분만 기록됨'].filter(Boolean).join(', ');
  const cut = !whole && size > new Blob([text]).size && !text.startsWith('<binary');
  return [about && el('p', { class: 'dim' }, about), text ? longText(laidOut(text, type)) : !body.streamed && el('p', { class: 'dim' }, `글로 볼 수 없는 내용, ${type || '형식 모름'}, ${bytes(size)}`),
    cut && el('p', null, linkTo(`본문 전체 보기, ${bytes(size)}`, (event) => { setText(event.currentTarget, '본문 읽는 중'); ask(row, true); }, 'whole'))];
}

function requestView(row, got, whole) {
  const request = object(got.request);
  if (!request) return el('p', { class: 'say' }, row.kind === 'tcp' ? '앱이 소켓으로 보낸 통신. HTTP가 아니라 요청 내용은 없음' : `${said(row).text}. 프록시가 내용을 풀지 못해 요청은 없음`);
  const path = String(request.path || '/'), found = list(request.headers);
  return el('div', { class: 'raw' }, el('div', null, el('span', { class: ['mt', request.method === 'GET' ? 'get' : 'post'] }, String(request.method || 'GET')), ' ', marked(path, exposedSpans(path)), ` ${request.http_version || ''}`),
    !found.some((one) => /^(host|:authority)$/i.test(String(one && one[0]))) && line('Host', `${request.host || row.host}${port({ ...row, ...request })}`), headers(found), el('br'), bodyView(row, request, whole));
}

function responseView(row, got, whole) {
  const response = object(got.response), trouble_ = object(got.error), socket = object(got.websocket), samples = list(socket && socket.samples).filter(object);
  return [response ? el('div', { class: 'raw' }, el('div', null, `${response.http_version || 'HTTP'} `, el('b', { class: Number(response.status) >= 500 ? 'st5' : null }, String(response.status ?? '')), ` ${response.reason || ''}`), headers(response.headers), el('br'), bodyView(row, response, whole))
    : el('p', { class: 'say' }, failed(row) ? '앱이 프록시 인증서를 받아들이지 않았거나 암호화 연결이 맺어지지 않음. 인증서 고정이 적용된 서버일 수 있음' : { tls_ok: '암호화 연결만 확인됨. 응답 내용은 기록되지 않음', tcp: '소켓 통신이라 응답 내용은 기록되지 않음' }[row.kind] || '응답 없음'),
  trouble_ && trouble_.msg && el('p', { class: 'say' }, el('b', null, '프록시가 남긴 오류'), el('span', { class: 'm' }, String(trouble_.msg))),
  socket && el('div', { class: 'say' }, el('b', null, `주고받은 메시지 ${count(socket.messages)}건${number(socket.messages) > samples.length ? `, 앞의 ${count(samples.length)}건 표시` : ''}`), el('ul', { class: 'talk' }, samples.map((one) => { const text = String(one.text ?? ''); return el('li', null, el('span', { class: 'h' }, one.from_client ? '보냄' : '받음'), el('div', { class: 'm' }, longText(text))); })))];
}

function infoView(row, got, ids) {
  const tags = flowTags(list(got.tags).length ? got.tags : row.tags), client = object(got.client) || {}, server = object(got.server) || {}, source = object(got.source) || {}, trust = TRUST[got.ca_trust] || TRUST.unknown, ios = (((store.snapshot || {}).target) || {}).platform === 'ios';
  const hits = [...new Set(list(got.sensitive_hits).map((one) => /^\[(.+?)\] ([^:]+): /.exec(String(one))).filter(Boolean).map((one) => `${one[1]}, ${one[2]}`))], marks = list(got.markers).map((one) => `등록한 시험 값 ${String(one).replace(/^marker:/, '')}`);
  const link = (side) => [side.tls_version, side.cipher, side.alpn, side.sni && `SNI ${side.sni}`].filter(Boolean).join(', '), pins = pinnedList('flow', row.id);
  return el('div', { class: 'cols' },
    section('점검 항목', ids.length ? itemLines(ids) : el('p', { class: 'dim' }, '연결된 점검 항목 없음'), pins && [el('p', { class: 'dim' }, '직접 지정한 항목'), pins]),
    tags.length > 0 && section('주의할 점', el('ul', { class: 'facts' }, tags.map((one) => el('li', null, el('b', { class: one.tone || null }, one.name), one.about && `: ${one.about}`)))),
    hits.length + marks.length > 0 && section('찾은 값', el('ul', { class: 'facts' }, [...hits, ...marks].map((text) => el('li', null, text)))),
    list(got.jwt).filter(object).length > 0 && section('토큰 내용', got.jwt.filter(object).map((one) => el('div', { class: 'token' }, el('p', null, [one.where, one.signed || one.alg ? `서명 ${one.alg || '모름'}` : '서명 없음', typeof one.age_hours === 'number' && `유효 시간 ${one.age_hours}시간`, one.exp ? `만료 ${dateTime(one.exp)}` : '만료 시각 없음'].filter(Boolean).join(', ')),
      one.claims_text && el('p', { class: 'm' }, marked(excerpt(one.claims_text, 2000), exposedSpans(excerpt(one.claims_text, 2000))))))),
    object(got.attribution) && section('보낸 앱', el('ul', { class: 'facts' }, senderLines(got.attribution).map((one) => el('li', { class: one.weak ? 'check' : null }, one.text, one.verdict && el('span', { class: 'verdict' }, one.verdict))))),
    section('연결', pairs([['서버', [server.host || row.host, server.ip, `포트 ${server.port || row.port || '모름'}`].filter(Boolean).join(', ')], ['분류', CLASSES[got.host_class || row.host_class] || CLASSES.unknown], ['암호화', cipher(row)[0]], ['앱과 프록시', link(client)], ['프록시와 서버', link(server)],
      ['서버 인증서', [server.cert_subject && `대상 ${server.cert_subject}`, server.cert_issuer && `발급 ${server.cert_issuer}`, server.cert_fingerprint && `지문 ${server.cert_fingerprint}`].filter(Boolean).join(', ')],
      ['그때 프록시 CA', `${trust[0]}${ios && got.ca_trust === 'system' ? ', 기기의 전체 신뢰 스위치 확인 필요' : ''}`], ['우회', list(got.bypass_active).length > 0 && `${got.bypass_active.map(scriptName).join(', ')} 적용 중에 기록됨`]])),
    section('기록', pairs([['시각', dateTime(row.ts, true)], ['응답 크기', bytes(row.size)], ['번호', el('span', { class: 'm' }, row.id)], ['같은 기록', number(got.count) > 1 && `${count(got.count)}회`], ['받은 곳', [[source.tool, source.version].filter(Boolean).join(' '), SOURCES[source.kind] || source.kind, source.file].filter(Boolean).join(', ')], ['캡처 세션', got.session || row.session || '없음'],
      ['값 가림', got.mask_mode && got.mask_mode !== 'off' && '기록할 때 값을 가린 요청. 원문은 남아 있지 않음']])));
}

function hostView(row, bar) {
  draw(bar, ['host', row.host, row.class], () => [el('b', { class: 'm' }, row.host), el('span', { class: 'dim' }, CLASSES[row.class] || CLASSES.unknown), el('span', { class: 'r' }, linkTo('이 서버의 요청 보기', () => only({ host: row.host, session: view.filter.session }), 'only'))]);
  drawPane('request', ['host', row], ['서버 집계', ''], () => el('div', { class: 'say' }, pairs([['서버', row.host], ['분류', CLASSES[row.class] || row.class], ['요청', `${count(row.count)}건, 내용 확인 ${count(row.decrypted)}건`], ['평문 통신', number(row.cleartext) ? `${count(row.cleartext)}건, 암호화하지 않은 통신` : '없음'], ['연결 실패', number(row.tls_failed) ? `${count(row.tls_failed)}건, 암호화 연결이 맺어지지 않음` : '없음'],
    ['개인정보', number(row.sensitive) ? `${count(row.sensitive)}건, 개인정보나 비밀값 형식을 찾음` : '없음'], ['처음', dateTime(row.first_ts, true)], ['마지막', dateTime(row.last_ts, true)], ['캡처 세션', list(row.sessions).join(', ') || '없음']])));
  const own = rows().filter((one) => one.host === row.host).slice(0, 50);
  drawPane('response', ['host', own.map((one) => [one.id, status(one)])], ['최근 요청', own.length ? `${count(own.length)}건` : ''], () => (own.length ? el('ul', { class: 'recent' }, own.map((one) => { const text = said(one); return el('li', null, el('span', { class: 'm dim' }, clock(one.ts)), el('span', { class: 'mt' }, method(one)), el('button', { type: 'button', class: 'link m', 'data-key': one.id, on: { click: () => reveal(one.id) } }, marked(excerpt(text.text, 200), text.spans)), el('span', { class: failed(one) ? 'st5' : 'dim' }, status(one))); }))
    : el('p', { class: 'say' }, '받아 둔 목록에 없음. 이 서버의 요청 보기를 누르면 서버에서 찾음')));
}

function sessionView(one, bar) {
  const live = active() && active().id === one.id, proxy = object(one.proxy) || {}, trust = TRUST[one.ca_trust] || TRUST.unknown, skew = Number(one.skew_ms) || 0;
  draw(bar, ['session', one.id, one.name, live, Boolean(one.ended)], () => [el('b', null, one.name || one.id), el('span', { class: 'dim' }, live ? '기록 중' : '종료됨'), el('span', { class: 'r' }, live && [linkTo('동의한 때 표시', consent), linkTo('점검 단계 표시', phase), linkTo('정보 바꾸기', () => sessionForm(active()), 'edit')], one.ended && linkTo('이어 쓰기', () => act('resume', { id: one.id }, '캡처 세션을 이어 씀', '세션 이어 쓰기 실패')), linkTo('이 세션의 요청 보기', () => only({ session: one.id }), 'only'))]);
  drawPane('request', ['session', one], ['캡처 세션', ''], () => el('div', { class: 'say' }, pairs([['번호', el('span', { class: 'm' }, one.id)], ['기간', `${dateTime(one.started, true)}부터 ${one.ended ? `${dateTime(one.ended, true)}까지${one.ended_reason ? `, ${ENDED[one.ended_reason] || one.ended_reason}` : ''}` : '기록 중'}${one.auto ? ', 자동으로 시작됨' : ''}`], ['요청', `${count(one.flows)}건, 연결 실패 ${count(one.tls_failures)}건`],
    ['프록시 CA', `${trust[0]}, ${trust[1]}`], ['CA 지문', [one.ca_fingerprint, one.ca_hash && `해시 ${one.ca_hash}`].filter(Boolean).join(', ')], ['프록시', [proxy.tool, proxy.listen, TRANSPORT[proxy.transport] || proxy.transport].filter(Boolean).join(', ')], ['프록시 연결', one.proxy_reachable === false && '확인되지 않음, 프록시 실행과 주소 확인 필요'],
    ['앱과 기기', [one.app, one.device, { android: 'Android', ios: 'iOS' }[one.platform]].filter(Boolean).join(', ')], ['시각 차이', skew !== 0 && `기기와 PC의 시각이 ${(skew / 1000).toFixed(1)}초 다름`], ['후킹 세션', one.hook_session_id && el('span', { class: 'm' }, one.hook_session_id)]])));
  const changed = [one.tls_floor_lowered && 'TLS 최소 버전을 낮춤', ...list(one.tweaks), ...list(one.bypass_active).map((name) => `우회 ${scriptName(name)}`)].filter(Boolean);
  drawPane('response', ['session', one.markers, changed, one.notes], ['남긴 표시와 바꾼 설정', ''], () => el('div', { class: 'say' }, section('표시', list(one.markers).length ? el('ul', { class: 'facts' }, one.markers.filter(object).map((mark) => el('li', null, el('span', { class: 'm dim' }, dateTime(mark.ts, true)), ` ${mark.kind === 'consent' ? `동의함${mark.label ? ` (${mark.label})` : ''}` : mark.label || '이름 없음'}`))) : el('p', { class: 'dim' }, '없음. 개인정보 동의를 누른 때나 점검 단계를 남기면 요청의 시각과 비교')),
    section('바꾼 설정', changed.length ? el('ul', { class: 'facts' }, changed.map((text) => el('li', null, text))) : el('p', { class: 'dim' }, '없음')), section('메모', el('p', { class: one.notes ? null : 'dim' }, one.notes || '없음'))));
}

function pinChosen() {
  if (view.tab !== 'flows') { toast('요청 목록에서 쓰는 키'); return; }
  const row = root.classList.contains('bare') ? null : chosen();        // 표가 비면 내용도 숨기므로 보이지 않는 요청은 지정하지 않음
  if (row) openPin({ kind: 'flow', ref: row.id, label: `${method(row)} ${row.host || ''}${port(row)}${row.path || ''}`, items: itemsOf(row) });
}

/* ───── 고르기와 주소 ───── */
function pick({ row }) {
  remember(row);
  view.mine = true;
  missing = '';
  drawDetail();
  if (view.tab !== 'flows') return;
  clearTimeout(address);
  address = setTimeout(() => { if (root) place('traffic', [row.id]); }, 200);        // 방향키를 누르고 있어도 주소는 멈춘 뒤 한 번만 바꿈
}

/* Enter 와 두 번 누르기. 닫혀 있으면 내용을 열고, 서버와 세션은 열린 뒤에 한 번 더 누르면 그 요청만 보임 */
function enter({ row }) {
  if (view.tab === 'flows') openRow(view.part === 'info' ? 'info' : 'request');
  else if (!opened()) openRow();
  else if (view.tab === 'hosts') only({ host: row.host, session: view.filter.session });
  else only({ session: row.id });
}

function reveal(ref) {
  const row = rows().find((one) => one.id === ref);
  if (!row) return false;
  missing = '';
  view.at = ref;
  view.mine = true;
  show('flows');
  if (!listed().includes(row)) { view.filter = fresh(); search_.input.value = ''; kinds.set('all'); }
  drawRows(true);
  openDetail();
  return true;
}

/* 근거에서 온 주소 #/traffic/<번호>. 그 요청의 내용을 연 채로 보임. 목록에 없으면 번호로 물어봄 */
export async function navigate({ path }) {
  const ref = path[0] || '';
  if (!ref) return;
  if (view.tab === 'flows' && ref === view.at && !missing) { openDetail(); return; }
  if (view.held && reveal(ref)) return;         // 멈춘 목록에 있는 요청은 멈춘 채로 보임
  view.held = null;
  drawPause();
  if (!enabled() || reveal(ref)) return;
  try {
    const got = await get(`/api/flows/${encodeURIComponent(ref)}`), request = object(got.request) || {}, response = object(got.response) || {}, server = object(got.server) || {};
    extra.set(got.id, { ...request, headers: undefined, body: undefined, id: got.id, ts: got.ts, kind: got.kind, host: request.host || server.host, port: request.port || server.port, status: response.status, tls_version: (object(got.client) || {}).tls_version, tls_failed: got.kind === 'tls_failed', host_class: got.host_class,
      attr: (object(got.attribution) || {}).level, session: got.session, tags: got.tags, sensitive: Boolean(list(got.sensitive_hits).length + list(got.markers).length), size: (object(response.body) || {}).size });
  } catch { /* 아래의 안내로 알림 */ }
  if (!root || reveal(ref)) return;
  view.at = '';
  missing = `${ref}. 오래되어 밀려났거나 서버를 다시 시작함. 증적 폴더의 flows/flows.jsonl 파일에서 확인`;
  show('flows');
  grid.clear();
  root.classList.remove('bare');
  drawDetail();
  openDetail();
}

/* ───── 탭 ───── */
const step = (n) => () => { grid.focus(); grid.move(n); };
export const keys = [
  { show: ['vertical'], label: '요청 이동', on: { ArrowDown: step(1), ArrowUp: step(-1) } },
  { show: ['Enter'], label: '고른 줄의 내용 열기' },
  { show: ['Esc'], label: '내용 닫기', on: { Escape: closeDetail } },
  { show: ['/'], label: '찾기' },
  { show: ['P'], label: '증적 지정', on: { KeyP: pinChosen } },
  { show: ['S'], label: '멈춤', on: { KeyS: () => { if (!enabled()) return; if (view.tab === 'flows') pause(); else toast('요청 목록에서 쓰는 키'); } } },
];
export const search = () => search_ && search_.input;

/* 읽는 구역의 방향키는 스크롤에 사용 */
const ownKeys = (event) => { if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End'].includes(event.key)) event.stopPropagation(); };

/* 아래 칸이 열리며 표를 덮음. 두 번 누르기의 둘째 누름이 그 칸의 단추에 닿지 않게 막음 */
const twice = (event) => { if (event.detail > 1 && performance.now() - openedAt < 600) { event.preventDefault(); event.stopPropagation(); } };

function build() {
  const f = view.filter;
  search_ = searchField({ label: '주소, 표시, 점검 항목 찾기', value: f.query, onInput: typed });
  search_.input.addEventListener('keydown', (event) => { if (!event.isComposing && (event.key === 'Enter' || event.key === 'ArrowDown')) { event.preventDefault(); if (grid.rows.length) grid.focus(); } });
  tabs = segmented({ label: '볼 목록', options: Object.entries(TABS).map(([key, name]) => [key, name, 0]), value: view.tab, onChange: (next) => { show(next); place('traffic', next === 'flows' && view.at ? [view.at] : []); } });
  kinds = segmented({ label: '요청 종류', options: Object.entries(KINDS).map(([key, [name]]) => [key, name, 0]), value: f.kind, onChange: (next) => { view.filter.kind = next; refilter(); } });
  parts = segmented({ label: '볼 내용', options: Object.entries(PARTS), value: view.part, onChange: showPart });
  grid = dataGrid({ label: '받은 요청', mode: 'row', rowKey: keyOf, onSelect: pick, onOpen: enter, empty });
  grid.node.addEventListener('click', (event) => { if (event.target.closest('tr[data-i]') && !event.target.closest('a, button') && !selecting(grid.node)) openRow(); });        // 이미 고른 줄을 눌러도 열림
  const select = (name, label, key) => el('select', { id: `tr-${name}`, 'aria-label': label, hidden: true, on: { change: (event) => { view.filter[key] = event.target.value; refilter(); }, blur: () => { if (root) drawFilters(); } } });
  const half = (name) => el('section', { class: 'half', id: `tr-${name}` }, el('h2'), el('div', { class: 'scroll', tabIndex: 0, role: 'region', 'data-scroll': name, on: { keydown: ownKeys } }));
  const node = el('div', { class: 'tf', 'data-part': view.part }, el('section', { class: 'card paper', 'aria-label': '목록' },
    el('div', { class: 'tb' }, tabs.node, search_.node, el('span', { class: 'link-s', id: 'tr-cap' }), el('span', { class: 'r', id: 'tr-acts' })), el('div', { id: 'tr-notes', role: 'status' }),
    el('div', { class: 'tb two' }, kinds.node, el('button', { type: 'button', class: 'btn', id: 'tr-narrow', 'aria-expanded': 'false', 'aria-controls': 'tr-cond', on: { click: () => { view.narrow = !view.narrow; drawNarrow(); } } }), el('button', { type: 'button', class: 'chip m', id: 'tr-host', hidden: true, on: { click: () => { view.filter.host = ''; refilter(); grid.focus(); } } }), el('span', { class: 'used', id: 'tr-used' }),
      el('span', { class: 'r' }, el('span', { id: 'tr-more' }), el('span', { class: 'dim num', id: 'tr-count' }), el('button', { type: 'button', class: 'btn', id: 'tr-pause', 'aria-pressed': 'false', 'data-tip': '새 요청이 와도 목록을 그대로 둠', on: { click: pause } }, '멈춤'))),
    el('div', { class: 'cond', id: 'tr-cond', hidden: true }, Object.entries(CONDITIONS).map(([name, [key, label]]) => select(name, label, key))), grid.node),
  el('section', { class: 'card rr', 'aria-label': '고른 줄의 내용' }, el('div', { class: 'rr-h' }, el('div', { class: 'ri', id: 'tr-bar' }), parts.node, el('button', { type: 'button', class: 'x', 'aria-label': '고른 줄의 내용 닫기', 'data-tip': '닫기 (Esc)', on: { click: closeDetail } }, icon('x', 16))), half('request'), half('response'), half('info')));
  for (const type of ['mousedown', 'click']) node.addEventListener(type, twice, true);
  return node;
}

export function mount(host, params) {
  layout = missing = '';
  linked = null;
  clear(host).append(root = build());
  watch = new ResizeObserver(() => { if (root && `${view.tab} ${columns(grid.node.clientWidth).map((one) => `${one.key}${one.width || ''}`).join()}` !== layout) later(); });
  watch.observe(grid.node);
  drawPause();
  drawRows(true);
  navigate(params);
  if (view.tab !== 'flows') reread(true);
}

export function update(changes) {
  if (changes.has('snapshot')) { extra.clear(); details.clear(); linked = null; drawRows(); reread(); return; }
  if (changes.has('conn')) drawTop();
  if (changes.has('items')) linked = null;
  if (changes.has('flows') || changes.has('items')) { later(); if (changes.has('flows')) reread(); }
}

export function unmount() {
  for (const one of [timer, waiting, address, asking, searching]) clearTimeout(one);
  timer = 0;
  asked = reading_ = '';
  if (abort) abort.abort();
  watch.disconnect();
  grid.destroy();
  root = grid = tabs = kinds = parts = search_ = watch = null;
}
