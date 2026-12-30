/* 후킹 탭: 용도별 스크립트, 앱이 부른 기능과 넘긴 값. 고른 호출의 자세한 내용은 줄을 누르면 열리는 오른쪽 칸 */
import { get, getText, post, withQuery } from '../api.js';
import { $, clear, draw, el, fill, setAttr, setText } from '../dom.js';
import { exposedSpans, readable } from '../exposed.js';
import { STATUS, clock, count, dateTime, eventRef, excerpt, headline, hookLine, list, object } from '../format.js';
import { dataGrid } from '../grid.js';
import { evidenceUrl } from '../links.js';
import { hookTags, scriptName } from '../names.js';
import { itemLines, itemMarks, knownItems, openPin, pinnedItems, pinnedList } from '../pins.js';
import { place } from '../router.js';
import { LIMIT, addHookEvents, notice, store } from '../state.js';
import { choices, confirmDialog, copyButton, dot, emptyState, errorState, field, focusReturn, formDialog, loadingState, marked, roving, searchField, segmented, splitPanes, tag, toast, valueField } from '../ui.js';

export const id = 'hooks', title = '후킹';

/* ───── 이름과 문구 ───── */
/* 기록이 없는 까닭과 다음에 할 일. report.HOOK_EMPTY_KO 와 같은 사전이며 시험이 대조 */
export const HOOK_EMPTY_KO = {
  disabled: '후킹 서비스 비활성 (hooks.enabled: false)',
  idle: '후킹 이벤트 없음 → 부착 전 (연결 버튼 또는 xraygun hooks attach)',
  waiting: '후킹 이벤트 없음 → 앱 실행 대기 (기기에서 대상 앱 실행)',
  connecting: '후킹 이벤트 없음 → 스크립트 적용 중 (잠시 후 확인)',
  spawned: '후킹 이벤트 없음 → 기동 후 부착 중 (잠시 후 확인)',
  attached: '후킹 이벤트 없음 → 앱 기능 수행 후 확인',
  detached: '후킹 이벤트 없음 → 분리됨 ({reason}), 부착 재시도',
  error: '후킹 이벤트 없음 → 오류 ({reason}), 조치 후 부착 재시도',
};
const GONE = { 'application-requested': '요청에 의한 종료', 'process-replaced': '프로세스 교체', 'process-terminated': '프로세스 종료', 'connection-terminated': 'frida-server 연결 종료', 'device-lost': '기기 연결 끊김' };
const RESTART = '지금까지 받은 호출 목록을 비우고 새 세션으로 시작. 증적 파일은 남음';
const PROBE = '실행 중 보호 기능이 있는 앱은 종료될 수 있음. 다른 확인을 끝낸 뒤 실행';
const TECHNIQUE = '우회 스크립트를 적용하는 동안 관련 항목의 자동 판정은 보류됨';
const KINDS = { call: ['호출', ['evidence']], verdict: ['판정', ['finding', 'verdict']], log: ['로그', ['log']], file: ['파일', ['file']], step: ['진행', ['hello', 'progress', 'summary']], all: ['전체', null] };
const MODES = { observe: '관측', probe: '시험', technique: '우회', custom: '사용자 스크립트' };
const LEVELS = { info: '정보', ok: '양호', warn: '주의', fail: '취약', error: '오류' };
const COUNTS = { hello: '시작', evidence: '호출', finding: '판정', verdict: '판정(항목)', log: '로그', file: '파일', progress: '진행', invalid: '형식 오류', legacy: '옛 형식', dropped: '버림', evicted: '오래되어 밀려남', restored: '불러옴' };
/* 쓰임이 비슷한 스크립트끼리 묶음. 호출이 늘어도 자리가 바뀌지 않게 순서를 고정 */
const GROUPS = [
  ['저장과 기록', ['storage_writes', 'keychain_access', 'external_storage', 'file_protection', 'backup_eligible', 'logging', 'clipboard', 'pasteboard']],
  ['통신', ['network_apis', 'trust_eval', 'pinning_observe']],
  ['암호화와 인증', ['crypto_params', 'random', 'biometric', 'screen_lock']],
  ['웹 화면', ['webview_settings', 'webview_bridge', 'webview_urlloading', 'webview_file_access', 'webview_cleanup', 'webview_debug']],
  ['개인정보', ['identifiers', 'sdk_data', 'protected_resources']],
  ['앱 연동', ['deeplink', 'implicit_intents', 'intent_results', 'notifications', 'permissions', 'entitlement_apis']],
  ['화면 보호', ['screenshot_flags', 'background_snapshot', 'text_fields', 'accessibility']],
  ['실행 환경 확인', ['root_detection', 'jailbreak_detection', 'emulator_detection', 'virtual_device', 'debugger_detection', 'hook_detection_probe', 'enforced_update', 'strictmode']],
];
const SKEW = 2000, AGAIN = 5000, FETCH = 1000, CELL = 260, LONG = 600;

/* ───── 계산 ───── */
const number = (value) => Math.max(0, Math.trunc(Number(value) || 0));
const plain = (value) => (typeof value === 'string' ? value : JSON.stringify(value) ?? '');
const base = (name) => String(name ?? '').replace(/_(?:android|ios)$/, '');
const kindOf = (event) => String(event.kind || 'evidence');
const seenAt = (event) => Number(event.last_ts) || Number(event.ts) || 0;
const times = (event) => Math.max(1, number(event.count));
const itemsOf = (event) => [...new Set([event.item, ...list(event.items)].filter(Boolean).map(String))];
const newest = (a, b) => seenAt(b) - seenAt(a) || number(b.seq) - number(a.seq);

const goneBecause = (gone) => gone.reason_ko || GONE[gone.reason] || gone.reason;

export function hookEmptyText(hooks) {
  if (!object(hooks) || hooks.enabled === false) return HOOK_EMPTY_KO.disabled;
  const template = HOOK_EMPTY_KO[hooks.state || 'idle'] || HOOK_EMPTY_KO.attached, gone = object(hooks.detached) || {};
  const reason = hooks.state === 'detached' ? goneBecause(gone) || hooks.detail || '사유 미상' : hooks.diagnostic || hooks.detail || '원인 미상';
  return template.replace('{reason}', () => excerpt(String(reason).replace(/\r\n|\n/g, '\\n').replace(/\r/g, '\\r'), 100));
}

/* 지금 끌 수 있는 스크립트. 서버는 관측 스크립트를 마지막에 적용한 하나만 내려 줌 (HookService._check_unload_allowed 와 같은 규칙) */
export function unloadableScripts(scripts) {
  const loaded = list(scripts).filter((script) => script.state === 'loaded'), last = Math.max(0, ...loaded.map((script) => number(script.load_seq)));
  return loaded.filter((script) => script.mode !== 'observe' || (last > 0 && number(script.load_seq) === last));
}

/* 이 스크립트에 지금 할 수 있는 일: load, unload 또는 할 수 없는 까닭 */
export function switchOf(script, hooks) {
  if (script.disabled) return { why: script.disabled_reason || '프로젝트 설정에서 사용 안 함으로 둔 스크립트' };
  if (!hooks || !['attached', 'spawned'].includes(hooks.state)) return { why: '앱에 연결한 뒤 켤 수 있음' };
  if (script.state === 'loading') return { why: '적용하는 중' };
  if (script.state !== 'loaded') return { action: 'load' };
  return unloadableScripts(hooks.scripts).includes(script) ? { action: 'unload' } : { why: '관측 스크립트는 마지막에 적용한 하나만 끌 수 있음. 나머지는 앱 다시 시작으로 다시 적용' };
}

export function groupScripts(scripts) {
  const left = new Map(list(scripts).filter((script) => object(script) && script.name).map((script) => [script.name, script])), out = [];
  const take = (name, found) => { if (found.length) { out.push({ name, scripts: found }); for (const one of found) left.delete(one.name); } };
  for (const [name, order] of GROUPS) take(name, [...left.values()].filter((one) => one.origin !== 'project' && order.includes(base(one.name))).sort((a, b) => order.indexOf(base(a.name)) - order.indexOf(base(b.name))));
  take('직접 추가', [...left.values()].filter((one) => one.origin === 'project'));
  take('기타', [...left.values()]);
  return out;
}

/* 넘긴 값마다 {text, spans}. 이름과 값을 함께 넘기는 호출은 이름을 보고 값을 판단. 스크립트가 민감하다고 표시한 복사 값은 이름이 없어도 드러난 값 */
export function callValues(event) {
  const args = list(event.args).map(plain), method = String(event.api || '').replace(/\]+$/, '').split(/[.\s:\]]/).at(-1), copied = list(event.tags).includes('sensitive');
  const [label, ...rest] = (args[0] || '').split('='), labelled = label === 'label' && rest.length > 0;
  return args.map((text, i) => {
    const name = i !== 1 ? '' : /^(?:(?:put|set|add|insert|append)\w*|header)$/.test(method) ? args[0] : labelled ? rest.join('=') : '';
    const spans = exposedSpans(text, name), start = text.startsWith('text=') ? 5 : 0;
    if (!spans.length && copied && (start || (i === 1 && labelled)) && readable(text.slice(start))) spans.push([start, text.length]);
    return { text, spans };
  });
}

const cached = new WeakMap();
/* 표에 보일 [불린 기능, 값 목록]. 호출이 아닌 기록은 종류와 내용을 같은 칸에 적음 */
export function describe(event) {
  if (cached.has(event)) return cached.get(event);
  const kind = kindOf(event), extra = object(event.extra) || {}, text = (value) => ({ text: String(value ?? ''), spans: exposedSpans(value) });
  const made = kind === 'finding' || kind === 'verdict' ? [`스크립트 판정: ${STATUS[event.status || 'review'] || event.status}`, [text(event.summary)]]
    : kind === 'log' ? [`로그: ${LEVELS[event.level || 'info'] || event.level}`, [text(event.msg)]]
      : kind === 'file' ? ['저장한 파일', [text(event.name || '이름 없음'), extra.note && text(extra.note)].filter(Boolean)]
        : kind === 'progress' ? ['적용 진행', [text([extra.phase || '단계 없음', `함수 ${number(extra.hooked)}개`, number(extra.failed) && `실패 ${number(extra.failed)}개`].filter(Boolean).join(', '))]]
          : kind === 'hello' ? ['스크립트 시작', [text([extra.fridaVersion && `Frida ${extra.fridaVersion}`, extra.pid && `pid ${extra.pid}`, extra.arch].filter(Boolean).join(', '))]]
            : kind === 'summary' ? ['기록 생략', [text(`한 번에 보낼 수 있는 수를 넘어 ${count(event.dropped)}건 생략`)]]
              : [String(event.api || 'send'), callValues(event)];
  cached.set(event, made);
  return made;
}

/* 클래스와 함수 이름만. Objective-C 이름은 그대로 */
export const shortApi = (api) => (/^[-+]\[/.test(api) || /\s/.test(api) ? api : api.split('.').slice(-2).join('.'));

const texts = new WeakMap();
/* 찾기 대상: 함수, 값, 부른 위치, 스크립트와 표시의 두 이름, 항목 */
function searchText(event) {
  if (!texts.has(event)) {
    const tags = list(event.tags).map(String);
    texts.set(event, [event.api, ...list(event.args).map(plain), event.ret, ...list(event.backtrace), event.script, scriptName(event.script), ...tags, ...hookTags(tags).map((one) => one.name), ...itemsOf(event),
      event.summary, event.msg, event.name, event.module, event.test].filter(Boolean).join(' ').toLowerCase());
  }
  return texts.get(event);
}

/* ───── 화면 상태. 다른 탭에 다녀와도 고른 조건을 유지 ───── */
const view = { script: '', kind: 'call', item: '', query: '', at: '', side: 'call', about: '', held: null, mine: false, open: new Set() };        // mine: 고른 호출이 직접 고르거나 링크로 연 것
const issues = new Map();            // 서버가 적용을 거부하며 알려 준 문제: 스크립트 이름 → 줄별 목록
let root = null, grid = null, kinds = null, search_ = null, move = null, watch = null, layout = '', timer = 0, searching = 0, again = 0, asked = 0, counted = -1, busy = '', missing = '', address = 0, kept = null, openedAt = 0;

const hooks = () => object(store.hooks);
const enabled = () => Boolean(hooks()) && hooks().enabled !== false;
const scripts = () => (enabled() ? list(hooks().scripts).filter((one) => object(one) && one.name) : []);
const script = (name) => scripts().find((one) => one.name === name) || null;
const events = () => view.held || store.hookEvents;
const ofKind = (event) => { const kind = KINDS[view.kind][1]; return !kind || kind.includes(kindOf(event)); };
/* 고른 호출. 가득 찬 목록에서 새 호출에 밀려 빠졌으면 읽던 내용은 유지. 목록이 비워졌거나 바뀌었으면 버림 */
function chosen() {
  const event = view.at && events().find((one) => eventRef(one) === view.at);
  if (event) kept = event;
  return event || (kept && view.at === eventRef(kept) && events().length >= LIMIT.events ? kept : null);
}
const packaged = () => `${((store.snapshot && store.snapshot.target) || {}).package || ''}.`;

function found() {
  const words = view.query.toLowerCase().split(/\s+/).filter(Boolean);
  return events().filter((event) => ofKind(event) && (!view.script || event.script === view.script) && (!view.item || itemsOf(event).includes(view.item)) && words.every((word) => searchText(event).includes(word)));
}

/* ───── 서버에 시키는 일 ───── */
async function act(name, path, body, { done = '', fail }) {
  if (busy) return null;
  busy = name;
  drawLink();
  try {
    const answer = await post(path, body);
    if (done) toast(done);
    return answer || {};
  } catch (error) {
    notice(`${fail}: ${error.message}`, 'warn');
    toast(`${fail}: ${error.message}`);
    return { error };
  } finally { busy = ''; if (root) { drawLink(); drawScripts(); } }
}

const connect = (mode) => act('attach', '/api/hooks/attach', { mode }, { fail: '후킹 연결 실패' });

async function disconnect() {
  if (await confirmDialog({ title: '후킹 연결 끊기', body: '적용한 스크립트를 모두 내림. 받은 호출과 증적 파일은 남음', yes: '연결 끊기' })) act('detach', '/api/hooks/detach', undefined, { done: '후킹 연결을 끊음', fail: '후킹 연결을 끊지 못함' });
}

function restart() {
  return formDialog({ title: '앱 다시 시작', yes: '다시 시작', body: [RESTART, choices('mode', [['spawn', '앱을 껐다 켜서 연결', '앱이 시작할 때의 호출까지 기록'], ['attach', '실행 중인 앱에 다시 연결', '앱은 끄지 않고 스크립트만 다시 적용']], 'spawn')],
    submit: async (form) => { await post('/api/hooks/restart', { mode: form.elements.mode.value }); toast('후킹을 새 세션으로 다시 시작함'); } });
}

async function probe() {
  if (await confirmDialog({ title: '후킹 탐지 시험', body: ['후킹 흔적을 남겨 앱이 알아채고 막는지 확인', PROBE], yes: '시험 시작' })) act('probe', '/api/hooks/probe', undefined, { done: '후킹 탐지 시험 시작', fail: '후킹 탐지 시험 실패' });
}

function bring() {
  const input = el('input', { type: 'text', name: 'session', required: true, autocomplete: 'off', spellcheck: 'false', placeholder: 'hk-날짜-시각-pid' });
  return formDialog({ title: '지난 세션 불러오기', yes: '불러오기', body: ['증적 폴더에 남은 세션의 호출을 지금 목록에 더함', field('세션 번호', input, '증적 폴더의 hooks 아래에 있는 폴더 이름')],
    submit: async () => { const session = input.value.trim(); await post('/api/hooks/import', { session }); toast(`${session} 세션을 불러옴`); refetch(true); } });
}

/* 서버는 프로젝트의 hooks 폴더 안에 있는 스크립트만 적용. 브라우저에서 파일을 올리는 기능은 서버에 없음 */
function addFile() {
  const input = el('input', { type: 'text', name: 'file', required: true, autocomplete: 'off', spellcheck: 'false', placeholder: 'my_hook.js' });
  return formDialog({ title: '스크립트 파일 추가', yes: '적용', body: [field('파일 이름', input, 'x-raygun을 실행한 PC에서 프로젝트의 hooks 폴더에 넣어 둔 .js 파일. 하위 폴더는 이름 앞에 함께 적기'), '적용하는 즉시 앱 안에서 실행됨. 우회 방식의 스크립트면 관련 항목의 자동 판정을 보류'],
    submit: async () => {
      const name = input.value.trim().replace(/\\/g, '/'), added = await post(`/api/hooks/scripts/${scriptPath(name)}/load`, {});
      toast(`${name} 적용함`);
      choose((added && added.name) || '', true);
    } });
}

const scriptPath = (name) => name.split('/').map(encodeURIComponent).join('/');

async function toggle(one) {
  const { action, why } = switchOf(one, hooks()), name = scriptName(one.name);
  if (!action) { toast(`${name}: ${why}`); return; }
  const warning = action === 'load' ? { probe: PROBE, technique: TECHNIQUE }[one.mode] : '';
  if (warning && !await confirmDialog({ title: `${name} 켜기`, body: warning, yes: '켜기' })) return;
  issues.delete(one.name);
  const answer = await act(`${action} ${one.name}`, `/api/hooks/scripts/${scriptPath(one.name)}/${action}`, action === 'load' ? {} : undefined, { done: `${name} ${action === 'load' ? '켬' : '끔'}`, fail: `${name} ${action === 'load' ? '켜기' : '끄기'} 실패` });
  if (root && answer && answer.error && answer.error.issues.length) { issues.set(one.name, answer.error.issues); showScript(one.name); }
}

/* 반복된 호출은 서버가 횟수만 올리고 다시 보내지 않으므로, 횟수가 달라지면 몇 초에 한 번 다시 읽음 */
async function refetch(force = false) {
  const now = Date.now();
  if (!enabled() || (!force && now - asked < AGAIN)) { if (enabled() && !again) again = setTimeout(() => { again = 0; if (root) refetch(); }, AGAIN - (now - asked)); return; }
  asked = now;
  counted = number((hooks().counts || {}).evidence);
  try {
    const known = new Map(store.hookEvents.map((event) => [eventRef(event), event]));
    const answers = await Promise.all((force ? ['evidence', null] : ['evidence']).map((kind) => get(withQuery('/api/hooks/events', { kind, limit: FETCH }))));
    addHookEvents(answers.flatMap((answer) => list(answer.events)).filter((event) => { const old = known.get(eventRef(event)); return !old || old.count !== event.count || old.last_ts !== event.last_ts; }));
  } catch (error) { notice(`후킹 기록 읽기 실패: ${error.message}`, 'warn'); }
}

/* ───── 왼쪽: 스크립트 ───── */
const stateOf = (one) => (one.state === 'error' || number((one.lint || {}).errors) ? 'bad' : one.disabled ? 'off' : one.state === 'loading' ? 'wait' : one.state === 'loaded' ? 'on' : 'off');
const WORD = { bad: '오류', wait: '적용 중' };

function drawScripts() {
  const host = $('#hk-scripts', root), groups = groupScripts(scripts()), counts = new Map();
  for (const event of events()) if (ofKind(event)) counts.set(event.script, (counts.get(event.script) || 0) + 1);
  const total = scripts().length;
  setText($('#hk-total', root), total ? `스크립트 ${count(total)}개` : '스크립트');
  // 줄 구성이 바뀔 때만 다시 만들고, 개수와 상태는 있는 줄에 반영해 초점과 스크롤을 유지
  draw(host, groups.map((group) => [group.name, group.scripts.map((one) => one.name)]), () => [
    total > 0 && scriptRow('', '모든 스크립트'), groups.map((group) => el('div', { role: 'group', 'aria-label': group.name }, el('h3', { 'aria-hidden': 'true' }, group.name), group.scripts.map((one) => scriptRow(one.name, scriptName(one.name)))))]);
  const all = [...counts.values()].reduce((sum, n) => sum + n, 0);
  for (const row of host.querySelectorAll('.sw')) {
    const { name } = row.dataset, one = name && script(name), n = name ? counts.get(name) || 0 : all;
    setAttr(row, 'data-on', view.script === name ? 'true' : null);
    setAttr($('.nm', row), 'aria-pressed', String(view.script === name));
    const state = one ? stateOf(one) : 'on', word = one && one.disabled ? '사용 안 함' : WORD[state] || (state === 'off' && !n ? '꺼짐' : n ? count(n) : '');
    setText($('.c', row), word);
    row.className = `sw ${state}`;
    if (!one) continue;
    const { action, why } = switchOf(one, hooks()), button = $('.tg', row);
    setAttr(button, 'aria-checked', String(one.state === 'loaded'));
    setAttr(button, 'aria-disabled', action && !busy ? null : 'true');
    setAttr(button, 'data-tip', action ? (action === 'load' ? '켜기' : '끄기') : why);
  }
  move.reset();
}

function scriptRow(name, label) {
  return el('div', { class: 'sw', 'data-name': name }, name ? el('button', { type: 'button', class: 'tg', role: 'switch', 'data-key': `tg ${name}`, tabIndex: -1, 'aria-label': `${label} 켜기`, on: { click: () => { const one = script(name); if (one) toggle(one); } } }) : el('i'),
    el('button', { type: 'button', class: 'nm', 'data-key': `nm ${name}`, tabIndex: -1, title: name || null, on: { click: () => choose(name) } }, label), el('span', { class: 'c' }));
}

/* 고른 스크립트의 호출만 보임. 오른쪽 칸이 열려 있으면 그 내용도 스크립트 정보로 바꾸고, 닫혀 있으면 표만 바꿈 */
function choose(name, open = false) {
  view.script = name;
  if (name && (open || opened())) showScript(name); else view.side = 'call';
  drawScripts();
  refilter();
}

/* 바뀐 조건으로 다시 고름. 주소에 이전 호출이 남으면 다른 탭에 다녀올 때 그 호출을 여느라 조건이 지워지므로 함께 지움 */
function refilter() {
  view.at = '';
  drawCalls(true);
  place('hooks');
}

function showScript(name) { view.side = 'script'; view.about = name; drawSide(true); openSide(); }

/* ───── 오른쪽 칸 열고 닫기 ───── */
const opened = () => Boolean(root) && !root.classList.contains('right-off');

function openSide(focus = false) {
  const side = $('#hk-side', root), was = opened();
  root.showRight(true);
  if (!was) { openedAt = performance.now(); drawCalls(); side.scrollTop = 0; }        // 표의 폭이 바뀌었으므로 열을 바로 맞춤
  const active = document.activeElement;
  if (focus || (root.contains(active) && !active.offsetParent)) side.focus({ preventScroll: true });        // 창이 좁으면 왼쪽 목록이 숨으므로 초점도 옮김
  if (!was && window.matchMedia('(max-width:1000px)').matches) side.closest('.pane').scrollIntoView({ block: 'start' });        // 칸을 위아래로 쌓는 폭에서는 연 칸이 화면 밖에 있음
}

/* 고른 호출의 내용을 엶. 고른 줄이 없으면 첫 줄 */
function openCall(focus = false) {
  if (!grid.selection()) grid.select(0, 0, { quiet: true });
  const now = grid.selection();
  if (!now) return;
  if (!view.mine || eventRef(now.row) !== view.at) pick(now);
  else if (view.side !== 'call' || missing) { view.side = 'call'; missing = ''; drawSide(true); }
  openSide(focus);
}

/* 닫은 뒤. 초점은 연 단추나 고른 줄로 돌아감 */
function afterClose() {
  const from = { link: '#hk-link [data-key=info]', script: '#hk-about [data-key=about]' }[view.side];
  view.side = 'call';
  drawCalls();
  const back = from && $(from, root);
  if (back) back.focus(); else grid.focus();
}

function closeSide() { if (opened()) { root.showRight(false); afterClose(); } }

/* ───── 가운데 위: 연결 상태와 실행 ───── */
const button = (label, run, { cls = '', key = label, tip = null, off = false } = {}) => el('button', { type: 'button', class: ['btn', cls], 'data-key': key, 'data-tip': tip, disabled: off, on: { click: run } }, label);

function drawLink() {
  const h = hooks(), on = enabled(), state = on ? h.state || 'idle' : '', online = store.conn === 'connected';
  root.classList.toggle('off', !on);
  const line = hookLine(h), frida = (on && object(h.frida)) || {};
  const text = state === 'attached' ? '앱에 연결됨' : line.text.replace(/^후킹,? /, ''), about = state === 'attached' ? [`pid ${h.pid || '모름'}`, (frida.server || frida.host) && `Frida ${frida.server || frida.host}`].filter(Boolean).join(', ') : '';
  draw($('#hk-link', root), [on, state, text, about, line.dot, online], () => on && [dot(online ? line.dot : 'off'), el('b', { class: !online && 'dim', title: online ? null : '서버 연결이 끊기기 전 상태' }, text), about && el('span', { class: 't dim', title: about }, about), el('button', { type: 'button', class: 'link', 'data-key': 'info', on: { click: () => { view.side = 'link'; drawSide(true); openSide(); } } }, '연결 정보')]);
  draw($('#hk-acts', root), [on, state, busy, online, Boolean(on && h.probe_active)], () => {
    if (!on) return null;
    const off = Boolean(busy) || !online, can = ['idle', 'waiting', 'detached', 'error'].includes(state), live = ['attached', 'waiting', 'connecting', 'spawned'].includes(state);
    return [can && button(busy === 'attach' ? '연결 중' : '연결', () => connect(null), { cls: 'pri', off, key: 'connect' }), can && button('앱을 새로 켜서 연결', () => connect('spawn'), { off, key: 'spawn', tip: '앱이 시작할 때의 호출까지 기록' }),
      ['attached', 'spawned'].includes(state) && button(h.probe_active ? '탐지 시험 중' : '탐지 시험', probe, { off: off || h.probe_active, key: 'probe', tip: '앱이 후킹을 알아채고 막는지 확인' }),
      live && button('연결 끊기', disconnect, { off, key: 'detach' }), ['attached', 'spawned'].includes(state) && button('앱 다시 시작', restart, { off, key: 'restart' })];
  });
  drawNotes();
}

/* 결과를 볼 때 알아야 할 것만. 없으면 줄도 없음 */
function drawNotes() {
  const h = enabled() ? hooks() : null, frida = object(h && h.frida) || {}, gone = object(h && h.detached) || {}, skew = Number(h && h.skew_ms) || 0;
  const notes = !h ? [] : [
    h.state === 'error' && ['bad', '후킹 오류', h.diagnostic || h.detail || '원인 미상'],
    h.state === 'detached' && ['bad', '연결 끊김', [goneBecause(gone) || h.detail || '사유 미상', h.diagnostic].filter(Boolean).join('. ')],
    h.state === 'waiting' && ['', '앱 실행 대기 중', `기기에서 앱을 켜면 바로 연결${h.waiting_since ? `, ${clock(h.waiting_since)}부터 대기` : ''}`],
    !['error', 'detached'].includes(h.state) && h.diagnostic && ['', '확인 필요', h.diagnostic],
    list(h.bypass_active).length > 0 && ['', '우회 적용 중', `${h.bypass_active.map(scriptName).join(', ')}. ${TECHNIQUE}`],
    frida.version_match === false && ['', 'Frida 버전이 다름', `PC ${frida.host || '모름'}, 기기 ${frida.server || '모름'}. 같은 버전으로 맞춘 뒤 확인`],
    Math.abs(skew) >= SKEW && ['', '기기 시각 확인 필요', `기기와 PC의 시각이 ${(Math.abs(skew) / 1000).toFixed(1)}초 다름`],
  ].filter(Boolean);
  draw($('#hk-notes', root), notes, () => notes.map(([kind, name, text]) => el('p', { class: ['note', kind] }, el('b', null, name), el('span', null, text))));
}

/* ───── 가운데: 호출 표 ───── */
/* 표의 값 칸: 앞부분만 보이고 전체는 오른쪽에서 */
function valueCell(event) {
  const out = [];
  let left = CELL;
  for (const [i, { text, spans }] of describe(event)[1].entries()) {
    if (left <= 0) { out.push(' …'); break; }
    out.push(i ? el('span', { class: 'dim' }, ', ') : null, marked(text.slice(0, left), spans), text.length > left ? '…' : null);
    left -= text.length;
  }
  return out;
}

/* 표시는 먼저 볼 것 하나와 나머지 수. 전체는 오른쪽 칸 */
const tagCell = (event) => { const [first, ...rest] = hookTags(event.tags); return first && [el('span', { class: ['tag', first.tone], title: first.name }, first.name), rest.length > 0 && el('span', { class: 'dim', title: rest.map((one) => one.name).join(', ') }, `외\u00a0${rest.length}`)]; };
const calledName = (event) => { const [name] = describe(event); return kindOf(event) === 'evidence' ? shortApi(name) : name; };

/* 자리가 모자라면 앞의 클래스 이름을 줄이고 함수 이름은 남김. 여섯 글자도 못 보일 만큼 좁으면 함수 이름만 적음. 전체는 오른쪽 칸 */
function nameCell(event, width) {
  const name = calledName(event), at = kindOf(event) !== 'evidence' ? -1 : /^[-+]\[\S+ /.test(name) ? name.indexOf(' ') : /\s/.test(name) ? -1 : name.lastIndexOf('.'), own = name.slice(at), room = Math.floor((width - 33) / 7.7);
  if (at > 0 && name.length > room && own.length + 6 > room) return el('span', { class: 'api', title: describe(event)[0] }, own.replace(/^[. ]/, '').replace(/\]$/, ''));
  return el('span', { class: 'api', title: describe(event)[0] }, at > 0 ? [el('span', { class: 'cls', style: { '--own': `${own.length}ch` } }, name.slice(0, at)), own] : name);
}

/* 한 줄의 높이는 글 두 줄까지. 좁으면 주의할 점은 넘긴 값 아래에 적고 횟수와 시각은 뺌. 정렬에 쓰는 열은 좁아도 남김 */
function columns(wide, sorted = '') {
  const tight = wide < 680, one = Boolean(view.script), first = wide > 1000 ? 300 : wide > 780 ? 250 : wide > 460 ? 200 : 150;
  const cols = [
    { key: one ? 'api1' : 'api', label: '불린 기능', width: first, wrap: true, sort: calledName, render: (event) => [nameCell(event, first), !one && el('span', { class: 'sub' }, scriptName(event.script))] },
    { key: tight ? 'args1' : 'args', label: '넘긴 값', grow: true, wrap: true, sort: (event) => describe(event)[1].map((value) => value.text.slice(0, 200)).join(', '), render: (event) => [el('span', { class: ['clip', tight && 'one'] }, valueCell(event)), tight && list(event.tags).length > 0 && el('span', { class: 'sub' }, tagCell(event))] },
    { key: 'tags', label: '주의할 점', width: wide > 1000 ? 210 : 190, sans: true, render: tagCell, sort: (event) => hookTags(event.tags).map((one_) => one_.name).join(' ') },
    { key: 'count', label: '횟수', width: 72, num: true, sans: true, value: (event) => count(times(event)), sort: times },
    { key: 'time', label: '시각', width: 98, value: (event) => ({ text: clock(seenAt(event)), dim: true }), sort: seenAt },
  ];
  const hidden = new Set([tight && 'tags', wide < 760 && 'count', wide < 460 && 'time']);
  hidden.delete(sorted);
  return cols.filter((col) => !hidden.has(col.key));
}
const shape = (cols) => cols.map((one) => `${one.key}${one.width || ''}`).join();

/* 표는 열을 바꾸면 정렬을 잊음. 칸을 여닫아도 줄 순서가 그대로이게 같은 열을 다시 고름 */
let shownColumns = [];
const NAMES = { api1: 'api', args1: 'args' }, plainKey = (key) => NAMES[key] || key;
function sortedBy() {
  const head = $('th[aria-sort]', grid.node), col = head && shownColumns[Number(head.getAttribute('aria-colindex')) - 1];
  return col ? { key: plainKey(col.key), down: head.getAttribute('aria-sort') === 'descending' } : null;
}
function sortAgain({ key, down }) {
  const at = shownColumns.findIndex((col) => plainKey(col.key) === key);
  for (let k = 0; at >= 0 && k < (down ? 2 : 1); k += 1) $(`th [data-key="sort${at}"]`, grid.node).click();
}

/* 끌어서 글을 고르는 동안에는 표를 바꾸지 않음 */
const reading = (node) => { const s = getSelection(); return Boolean(s) && !s.isCollapsed && node.contains(s.anchorNode); };

function drawCalls(reset = false) {
  clearTimeout(timer);
  timer = 0;
  if (!root) return;
  if (!reset && reading(grid.node)) { timer = setTimeout(drawCalls, 500); return; }
  const sorted = sortedBy(), cols = columns(grid.node.clientWidth || 900, sorted && sorted.key), key = shape(cols), before = new Map(reset ? [] : grid.rows.map((event, i) => [eventRef(event), i]));
  const rows = found().sort(newest);
  // 아래로 내려 보는 중에는 다시 불린 호출이 위로 옮겨 가지 않게 보던 순서를 유지하고 새 호출만 맨 위에 더함
  if (!reset && grid.node.scrollTop > 0) rows.sort((a, b) => (before.get(eventRef(a)) ?? -1) - (before.get(eventRef(b)) ?? -1));
  const changed = key !== layout;
  grid.setRows(rows, { reset, columns: changed ? cols : null, hold: view.mine });
  layout = key;
  if (changed) { shownColumns = cols; if (sorted) sortAgain(sorted); }
  // 표는 고른 줄을 스스로 기억. 다시 고르면 그 줄로 스크롤되므로 표에 고른 줄이 없을 때만 고름
  // 조건에 맞지 않아 표에 없는 호출은 버리고 첫 줄을 고름. 표에 없는 호출의 내용이 남으면 다른 호출을 증적으로 지정하게 됨
  const now = view.at && chosen();
  if (view.at && !(now && rows.includes(now)) && (!now || reset || events().includes(now))) view.at = '';
  if (view.at && !grid.selection() && (reset || !grid.node.scrollTop)) grid.selectKey(view.at, 0, { quiet: true });
  if (!view.at && !missing && view.side === 'call' && rows.length && (reset || !grid.node.scrollTop)) { view.at = eventRef(grid.rows[0]); view.mine = false; grid.selectKey(view.at, 0, { quiet: true }); }
  const late = view.held ? store.hookEvents.filter((event) => ofKind(event) && !view.held.includes(event)).length : 0;
  setText($('#hk-count', root), [view.held && `멈춤${late ? `, 새로 바뀐 기록 ${count(late)}건` : ''}`, `${count(rows.length)}건`].filter(Boolean).join(', '));
  drawItems();
  drawAbout();
  drawSide();
}

/* 스크립트 하나만 볼 때 무엇을 감시하는지. 자세한 정보와 원문은 오른쪽 칸 */
function drawAbout() {
  const node = $('#hk-about', root), one = script(view.script);
  node.hidden = !one;
  draw(node, one && [one.name, one.description], () => one && [el('b', null, scriptName(one.name)), el('span', { class: 't dim', title: one.description || null }, one.description || ''), el('button', { type: 'button', class: 'link', 'data-key': 'about', on: { click: () => showScript(one.name) } }, '스크립트 정보와 원문')]);
}

const later = () => { if (!timer) timer = setTimeout(drawCalls, 200); };

/* 항목 고르기. 펼쳐 고르는 중에는 목록을 바꾸지 않음 */
function drawItems() {
  const select = $('#hk-item', root), ids = [...new Set([...events().filter(ofKind).flatMap(itemsOf), view.item].filter((one) => one && store.items.has(one)))].sort();
  if (document.activeElement === select) return;
  draw(select, ids.map((one) => [one, headline(store.items.get(one))]), (rows) => [el('option', { value: '' }, '모든 항목'), rows.map(([one, name]) => el('option', { value: one }, `${one}  ${excerpt(name, 40)}`))]);
  select.value = view.item;
}

function empty() {
  if (!enabled()) return emptyState(HOOK_EMPTY_KO.disabled, '프로젝트 설정 파일에서 hooks.enabled를 true로 바꾸고 다시 실행');
  if (events().length && (view.query || view.item)) return emptyState('조건에 맞는 기록 없음', '찾는 말이나 점검 항목을 바꾸거나 지우기', { label: '조건 지우기', run: resetFilters });
  if (events().some(ofKind) && view.script) return emptyState(`이 스크립트의 ${KINDS[view.kind][0]} 없음`, '이 스크립트가 감시하는 기능을 앱에서 쓰면 표시', { label: '모든 스크립트 보기', run: () => choose('') });
  if (events().length) return emptyState(`${KINDS[view.kind][0]} 기록 없음`, '위의 종류를 바꾸면 다른 기록 표시', { label: '전체 보기', run: () => showKind('all') });
  const [head, about = ''] = hookEmptyText(hooks()).split(' → '), can = ['idle', 'detached', 'error'].includes(hooks().state || 'idle');
  return emptyState(head, about, can ? { label: '연결', run: () => connect(null) } : null);
}

function resetFilters() {
  view.query = search_.input.value = '';
  view.item = '';
  $('#hk-item', root).value = '';
  drawCalls(true);
  grid.focus();
}

function showKind(kind) { view.kind = kind; kinds.set(kind); drawScripts(); refilter(); }

function pause() {
  view.held = view.held ? null : store.hookEvents.slice();
  drawPause();
  drawScripts();
  drawCalls();
}

function drawPause() { const node = $('#hk-pause', root); setText(node, view.held ? '이어 보기' : '멈춤'); setAttr(node, 'aria-pressed', String(Boolean(view.held))); }

/* ───── 오른쪽: 고른 호출, 스크립트, 연결 정보 ───── */
const section = (name, ...body) => el('section', null, name && el('h2', null, name), body);
const rows = (pairs) => el('dl', { class: 'kv' }, pairs.filter(([, value]) => value !== null && value !== undefined && value !== '' && value !== false).map(([name, value]) => [el('dt', null, name), el('dd', null, value)]));
const boxes = (values, always = false) => el('div', { class: ['args', !always && values.length === 1 && 'one'] }, values.map(({ text, spans, cls }, i) => el('div', { class: cls }, (always || values.length > 1) && el('i', null, i + 1), text.length > LONG ? valueField({ value: text, spans, limit: LONG }) : el('span', null, marked(text, spans)))));

/* 펼친 상태를 기억하는 묶음. 자료가 바뀌어 다시 그려도 접히지 않음 */
function fold(key, name, body) {
  return el('details', { open: view.open.has(key), on: { toggle: (event) => { if (event.target.open) view.open.add(key); else view.open.delete(key); } } }, el('summary', { class: 'link', 'data-key': key }, name), body);
}

function drawSide(reset = false) {
  const host = $('#hk-side', root), event = chosen(), one = script(view.about);
  if (view.side === 'script' && !one) view.side = 'call';
  if (view.side === 'link') draw(host, ['link', hooks()], linkView);
  else if (view.side === 'script') draw(host, ['script', one, issues.get(one.name), itemMarks(one.items), switchOf(one, hooks()), busy], () => scriptView(one));
  else if (event) {
    draw(host, ['call', view.at, itemMarks(itemsOf(event)), pinnedItems('hook', view.at), Boolean(script(event.script))], () => callView(event));
    setText($('#hk-when', host), [dateTime(event.ts, true), times(event) > 1 && `같은 호출 ${count(times(event))}회, 마지막 ${clock(seenAt(event))}`].filter(Boolean).join(', '));
  } else draw(host, ['none', missing, enabled()], () => (missing ? errorState('이 기록을 목록에서 찾지 못함', missing) : enabled() ? emptyState('고른 호출 없음', '표에서 줄을 고르면 넘긴 값과 부른 위치 표시') : null));
  if (reset) host.scrollTop = 0;
}

/* 도구가 붙이는 값의 이름. 스크립트가 직접 정한 이름은 그대로 보임 */
const EXTRA = { module: '라이브러리', phase: '단계', hooked: '감시한 함수', failed: '감시하지 못한 함수', evidence: '근거', size: '크기' };
function callView(event) {
  const kind = kindOf(event), [name, values] = describe(event), extra = object(event.extra) || {}, ids = itemsOf(event), tags = hookTags(event.tags), ref = eventRef(event), own = script(event.script);
  const cut = (frame) => { const text = String(frame).replace(/^at /, ''); return text.startsWith(packaged()) ? text.slice(packaged().length) : text; };
  const frames = list(event.backtrace).map((frame, i) => ({ text: cut(frame), spans: [], cls: i === extra.app_frame ? 'own' : null })), callers = list(extra.callers).map((frame) => ({ text: cut(frame), spans: [] }));
  const rest = Object.entries({ ...extra, module: event.module }).filter(([key, value]) => !['callers', 'note', 'app_frame', 'bridges', 'restored_count'].includes(key) && value !== null && value !== undefined && value !== '' && !(typeof value === 'object' && !Object.keys(value).length));
  const file = event.path && evidenceUrl(event.path), pins = pinnedList('hook', ref), returned = event.ret === null || event.ret === undefined || event.ret === '' ? null : plain(event.ret);
  return [
    el('section', { class: 'head' }, el('h2', null, scriptName(event.script) || '기록'), el('p', { class: kind === 'evidence' ? 'm' : null }, kind === 'evidence' ? name : [name, event.api && el('span', { class: 'm dim' }, ` ${event.api}`)]), el('p', { class: 'dim', id: 'hk-when' })),
    values.length > 0 && section(kind === 'evidence' ? ['넘긴 값', copyButton(() => values.map((one) => one.text).join('\n'))] : '내용', boxes(values)),
    returned !== null && section('돌려준 값', boxes([{ text: returned, spans: exposedSpans(returned) }])),
    event.path && section('증적 파일', el('p', { class: 'm' }, file ? el('a', { class: 'link', href: file, target: '_blank', rel: 'noopener' }, event.path) : event.path)),
    tags.length > 0 && section('주의할 점', el('p', null, tags.map((one) => el('span', { class: ['tag', one.tone] }, one.name)))),
    section('점검 항목', knownItems(ids).length ? itemLines(ids) : el('p', { class: 'dim' }, ids.length ? `체크리스트에 없는 항목 ${ids.join(', ')}` : '연결된 점검 항목 없음'), pins && [el('p', { class: 'dim' }, '직접 지정한 항목'), pins],
      event.seq ? el('button', { type: 'button', class: 'btn', 'data-key': 'pin', on: { click: pinChosen } }, '이 호출을 증적으로 지정') : null),
    frames.length > 0 && section('부른 위치', boxes(frames, true), el('p', { class: 'dim' }, '1번이 직접 부른 코드'), callers.length > 0 && fold('callers', `같은 호출을 부른 다른 위치 ${count(callers.length)}곳`, boxes(callers))),
    section('', fold('record', '스크립트와 기록 정보', [rows([['스크립트', el('span', { class: 'm' }, event.script || '이름 없음')], ['감시하는 함수', own && own.description], ...rest.map(([key, value]) => [EXTRA[key] || key, el('span', { class: 'm' }, marked(excerpt(plain(value), 400), exposedSpans(excerpt(plain(value), 400))))]),
      ['번호', el('span', { class: 'm' }, ref)], ['시험 번호', event.test && el('span', { class: 'm' }, event.test)], ['구분', event.restored && '지난 세션에서 불러온 기록']]),
    own && el('button', { type: 'button', class: 'link', 'data-key': 'script', on: { click: () => showScript(own.name) } }, '스크립트 정보와 원문')])),
  ];
}

const LEVEL = { error: '오류', warning: '주의', info: '안내' };
const issueLine = (issue) => el('li', { class: issue.level }, el('b', null, LEVEL[issue.level] || issue.level || '문제'), issue.line ? ` ${issue.line}번째 줄: ` : ' ', issue.message);

function scriptView(one) {
  const { action, why } = switchOf(one, hooks()), lint = object(one.lint) || {}, found_ = issues.get(one.name) || [], errors = number(lint.errors), warnings = number(lint.warnings), progress = object(one.progress), mode = MODES[one.mode] || one.mode;
  const state = one.disabled ? '사용 안 함' : { loaded: '켜짐', loading: '적용 중', error: '오류' }[one.state] || '꺼짐', params = Object.entries(object(one.params) || {});
  return [
    el('section', { class: 'head' }, el('h2', null, scriptName(one.name)), el('p', { class: 'm dim' }, one.name),
      el('div', { class: 'acts' }, el('button', { type: 'button', class: 'btn', 'data-key': 'turn', disabled: !action || Boolean(busy), on: { click: () => toggle(one) } }, one.state === 'loaded' ? '끄기' : '켜기'), button('원문 보기', () => showSource(one.name), { key: 'source' })),
      why && el('p', { class: 'dim' }, why)),
    section('하는 일', el('p', null, one.description || '설명 없음')),
    section('상태', rows([['지금', [state, one.loaded_at && one.state === 'loaded' && `${dateTime(one.loaded_at)}부터`].filter(Boolean).join(', ')], ['받은 기록', `${count(one.events)}건${number(one.errors) ? `, 실행 중 오류 ${count(one.errors)}건` : ''}`],
      ['오류', one.error && el('span', { class: 'bad' }, one.error)], ['적용', progress && [progress.hooked !== undefined && `함수 ${count(progress.hooked)}개 감시`, number(progress.failed) && `실패 ${count(progress.failed)}개`, progress.partial && '일부만 적용'].filter(Boolean).join(', ')],
      ['바뀐 파일', one.stale && '적용한 뒤 파일이 바뀜. 앱 다시 시작을 누르면 새 내용으로 적용'], ['방식', `${mode}${one.autorun ? ', 연결할 때 자동으로 켜짐' : ''}`]])),
    section('검증', errors || warnings || found_.length ? el('p', { class: errors ? 'bad' : null }, `오류 ${count(errors)}건, 주의 ${count(warnings)}건`) : el('p', { class: 'dim' }, '검증에서 찾은 문제 없음'),
      found_.length > 0 ? el('ul', { class: 'issues' }, found_.slice(0, 50).map(issueLine)) : (errors || warnings) > 0 && el('p', { class: 'dim' }, '줄 위치는 xraygun hooks lint 명령으로 확인')),
    section('점검 항목', knownItems(one.items).length ? itemLines(one.items) : el('p', { class: 'dim' }, '연결된 점검 항목 없음')),
    section('파일', rows([['위치', el('span', { class: 'm' }, one.path)], ['구분', one.origin === 'project' ? '프로젝트에서 추가' : 'x-raygun 내장'], ['버전', one.version], ['Frida', one.frida], ['sha256', one.sha256 && el('span', { class: 'm' }, String(one.sha256).slice(0, 16))], ['시험 번호', list(one.tests).join(', ')]]),
      params.length > 0 && fold('params', `설정값 ${count(params.length)}개`, rows(params.map(([key, value]) => [key, el('span', { class: 'm' }, plain(value))])))),
  ];
}

function linkView() {
  const h = hooks();
  if (!enabled()) return emptyState(HOOK_EMPTY_KO.disabled);
  const device = object(h.device) || {}, frida = object(h.frida) || {}, gone = object(h.detached) || {}, crash = object(gone.crash) || {}, loaded = scripts().filter((one) => one.state === 'loaded').length;
  const received = Object.entries(object(h.counts) || {}).filter(([, n]) => number(n)).map(([key, n]) => `${COUNTS[key] || key} ${count(n)}`).join(', ');
  return [
    el('section', { class: 'head' }, el('h2', null, '후킹 연결'), rows([['상태', hookLine(h).text], ['내용', h.detail], ['끊긴 까닭', h.state === 'detached' && [goneBecause(gone), crash.report_file && `크래시 기록 ${crash.report_file}`].filter(Boolean).join(', ')], ['진단', h.diagnostic],
      ['앱', [h.process, h.pid && `pid ${h.pid}`, { attach: '실행 중인 앱에 연결', spawn: '앱을 새로 켜서 연결' }[h.mode]].filter(Boolean).join(', ')], ['기기', [device.name, device.os, device.arch, device.type].filter(Boolean).join(', ')],
      ['Frida', (frida.host || frida.server) && `PC ${frida.host || '모름'}, 기기 ${frida.server || '모름'}${{ true: ', 버전 일치', false: ', 버전 다름' }[frida.version_match] || ''}`], ['Frida 설정', [frida.policy && `정책 ${frida.policy}`, frida.runtime && `런타임 ${frida.runtime}`].filter(Boolean).join(', ')]])),
    section('세션', rows([['번호', h.session_id && el('span', { class: 'm' }, h.session_id)], ['시작', dateTime(h.attached_at, true)], ['다시 연결', number(h.reconnects) > 0 && `${count(h.reconnects)}회`], ['불러온 세션', h.restored_from && `${h.restored_from}, ${count(h.restored_events)}건`],
      ['스크립트', `${count(scripts().length)}개 중 ${count(loaded)}개 켜짐`], ['받은 기록', received], ['증적 폴더', h.evidence_dir && el('span', { class: 'm' }, h.evidence_dir)]]), button('지난 세션 불러오기', bring, { key: 'bring' })),
    list(h.terminations).length > 0 && section('앱 종료', el('ul', { class: 'issues' }, h.terminations.map((one) => el('li', null, `연결 ${count(one.seconds)}초 뒤 종료${one.probe ? ', 후킹 탐지 시험 직후' : ''}${one.crash ? `, ${plain(one.crash)}` : ''}`)))),
  ];
}

/* 스크립트 원문. 서버가 거부하며 알려 준 줄은 표시 */
function showSource(name) {
  const back = focusReturn(), body = el('div', { class: 'code scroll', tabIndex: 0, role: 'region', 'aria-label': '원문' }, loadingState('원문 읽는 중')), tools = el('span', { class: 'r' });
  const node = el('dialog', { class: 'source', 'aria-label': `${scriptName(name)} 원문` }, el('div', { class: 'tb' }, el('b', null, scriptName(name)), el('span', { class: 'm dim' }, `${name}.js`), tools), body);
  const close = el('button', { type: 'button', class: 'btn', on: { click: () => node.close() } }, '닫기');
  const read = async () => {
    try {
      const text = await getText(`/api/hooks/scripts/${scriptPath(name)}/source`), lines = new Map((issues.get(name) || []).filter((issue) => issue.line).map((issue) => [Number(issue.line), issue]));
      fill(tools, copyButton(text), close);
      fill(body, el('ol', null, text.split(/\r?\n/).map((line, i) => { const issue = lines.get(i + 1); return el('li', { class: issue && issue.level }, line || ' ', issue && el('em', null, issue.message)); })));
      const first = $('li.error, li.warning', body);
      if (first) first.scrollIntoView({ block: 'center' });
    } catch (error) { fill(body, errorState('원문을 읽지 못함', error.message, read)); }
  };
  fill(tools, close);
  node.addEventListener('close', () => { node.remove(); back(); });
  root.append(node);
  node.showModal();
  body.focus();
  read();
}

function pinChosen() {
  const event = chosen();
  if (!event || !event.seq) return;
  const [name, values] = describe(event);
  openPin({ kind: 'hook', ref: eventRef(event), label: `${scriptName(event.script)}, ${name} ${values.map((one) => one.text.slice(0, 200)).join(', ')}`, items: itemsOf(event) });
}

/* ───── 고르기와 주소 ───── */
function pick({ row }) {
  view.at = eventRef(row);
  view.mine = true;
  view.side = 'call';
  missing = '';
  drawSide(true);
  clearTimeout(address);
  address = setTimeout(() => { if (root) place('hooks', [view.at]); }, 200);        // 방향키를 누르고 있어도 주소는 멈춘 뒤 한 번만 바꿈
}

function reveal(ref) {
  const event = events().find((one) => eventRef(one) === ref);
  if (!event) return false;
  if (!ofKind(event)) { view.kind = 'all'; kinds.set('all'); }
  if (!found().includes(event)) { view.script = view.item = view.query = search_.input.value = ''; $('#hk-item', root).value = ''; }
  missing = '';
  view.at = ref;
  view.mine = true;
  view.side = 'call';
  drawScripts();
  drawCalls(true);
  drawSide(true);
  openSide();
  return true;
}

/* 근거에서 온 주소 #/hooks/<세션:번호>. 고른 호출의 내용을 연 채로 보임. 목록에 없으면 번호로 한 번 물어봄 */
export async function navigate({ path }) {
  const ref = path[0] || '';
  if (!ref) return;
  if (ref === view.at && !missing) { if (view.side !== 'call') { view.side = 'call'; drawSide(true); } openSide(); return; }
  if (view.held && reveal(ref)) return;         // 멈춘 목록에 있는 호출은 멈춘 채로 보임
  view.held = null;
  drawPause();
  if (reveal(ref)) return;
  const at = ref.lastIndexOf(':'), session = at > 0 ? ref.slice(0, at) : '', seq = Number(ref.slice(at + 1));
  try { if (enabled() && seq > 0 && (!session || session === hooks().session_id)) addHookEvents((await get(withQuery('/api/hooks/events', { since: seq - 1 || null, limit: seq > 1 ? 1 : FETCH }))).events); } catch { /* 아래의 안내로 알림 */ }
  if (!root || reveal(ref)) return;
  view.at = '';
  missing = `${ref}. 오래되어 목록에서 밀려났거나 이전 세션의 기록${session ? `. 이전 세션의 기록은 증적 폴더 hooks/${session}에 있음` : ''}`;
  view.side = 'call';
  grid.clear();
  drawSide(true);
  openSide();
}

/* ───── 탭 ───── */
const step = (n) => () => { grid.focus(); grid.move(n); };
export const keys = [
  { show: ['vertical'], label: '호출 이동', on: { ArrowDown: step(1), ArrowUp: step(-1) } },
  { show: ['Enter'], label: '고른 호출의 내용 열기' },
  { show: ['Esc'], label: '내용 닫기', on: { Escape: closeSide } },
  { show: ['/'], label: '찾기' },
  { show: ['P'], label: '증적 지정', on: { KeyP: pinChosen } },
  { show: ['S'], label: '멈춤', on: { KeyS: () => { if (enabled()) pause(); } } },
];
export const search = () => search_ && search_.input;

/* 읽는 구역의 방향키는 스크롤에 사용 */
const ownKeys = (event) => { if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End'].includes(event.key)) event.stopPropagation(); };

/* 칸이 열리면 막대의 줄 수가 바뀌어 표가 밀림. 두 번 누르기의 둘째 누름이 다른 줄이나 단추에 닿지 않게 막음 */
const twice = (event) => { if (event.detail > 1 && performance.now() - openedAt < 600) { event.preventDefault(); event.stopPropagation(); } };

function build() {
  const small = window.innerWidth <= 1400;
  search_ = searchField({ label: '함수, 값, 코드 찾기', value: view.query, onInput: (text) => { view.query = text; place('hooks'); clearTimeout(searching); searching = setTimeout(() => { if (root) refilter(); }, 120); } });
  search_.input.addEventListener('keydown', (event) => { if (!event.isComposing && (event.key === 'Enter' || event.key === 'ArrowDown')) { event.preventDefault(); if (grid.rows.length) { grid.focus(); if (!grid.selection()) grid.select(0); } } });
  kinds = segmented({ label: '기록 종류', options: Object.entries(KINDS).map(([key, [name]]) => [key, name]), value: view.kind, onChange: showKind });
  grid = dataGrid({ label: '앱이 부른 기능', mode: 'row', rowKey: eventRef, onSelect: pick, onOpen: () => openCall(true), empty });
  grid.node.addEventListener('click', (event) => { if (event.target.closest('tr[data-i]') && !event.target.closest('a, button') && !reading(grid.node)) openCall(); });        // 이미 고른 줄을 눌러도 열림
  const scriptList = el('div', { class: 'scroll', id: 'hk-scripts', 'data-scroll': 'scripts' });
  move = roving(scriptList, '.sw button');
  const left = el('div', { class: 'hk-l' }, el('div', { class: 'hk-lh' }, el('b', { id: 'hk-total' }, '스크립트'), el('button', { type: 'button', class: 'link', id: 'hk-add', on: { click: addFile } }, '파일 추가')), scriptList);
  const main = el('div', { class: 'hk-m' },
    el('div', { class: 'tb' }, el('span', { class: 'link-s', id: 'hk-link', role: 'status' }), el('span', { class: 'r', id: 'hk-acts' })),
    el('div', { id: 'hk-notes' }),
    el('div', { class: 'tb two' }, search_.node, kinds.node, el('select', { id: 'hk-item', 'aria-label': '점검 항목', on: { change: (event) => { view.item = event.target.value; refilter(); }, blur: drawItems } }),
      el('span', { class: 'r' }, el('span', { class: 'dim num', id: 'hk-count' }), el('button', { type: 'button', class: 'btn', id: 'hk-pause', 'aria-pressed': 'false', 'data-tip': '새 호출이 와도 목록을 그대로 둠', on: { click: pause } }, '멈춤'))),
    el('p', { class: 'about', id: 'hk-about', hidden: true }), grid.node);
  const side = el('div', { class: 'hk-r scroll', id: 'hk-side', tabIndex: 0, role: 'region', 'aria-label': '고른 호출의 내용', 'data-scroll': 'side', on: { keydown: ownKeys } });
  const node = splitPanes({ name: 'hooks', left, main, right: side, leftWidth: small ? 248 : 272, rightWidth: small ? 350 : 384, leftLabel: '스크립트', rightLabel: '고른 호출', closable: true, onClose: afterClose });
  for (const type of ['mousedown', 'click']) node.addEventListener(type, twice, true);
  return node;
}

export function mount(host, params) {
  layout = '';
  missing = '';
  shownColumns = [];
  view.side = 'call';
  clear(host).append(root = build());
  watch = new ResizeObserver(() => { if (root && shape(columns(grid.node.clientWidth, (sortedBy() || {}).key)) !== layout) later(); });
  watch.observe(grid.node);
  drawAll();
  navigate(params);
  // 다시 읽으면 호출의 순서가 바뀜. 직접 고른 호출이 없으면 맨 위의 호출을 다시 골라 오른쪽 내용과 보이는 줄을 맞춤
  if (enabled()) refetch(true).then(() => { if (root && view.side === 'call' && !view.mine && !view.held && !grid.node.scrollTop) { view.at = ''; drawCalls(true); } });
}

function drawAll() {
  drawPause();
  drawLink();
  drawScripts();
  drawCalls(true);
}

export function update(changes) {
  if (changes.has('snapshot')) { const top = grid.node.scrollTop, session = (hooks() || {}).session_id; if (!list(view.held).some((event) => event.session === session)) view.held = null; drawAll(); grid.node.scrollTop = top; if (enabled()) refetch(true); return; }
  if (changes.has('hooks')) {
    drawLink();
    drawScripts();
    if (view.side !== 'call') drawSide();
    if (enabled() && number((hooks().counts || {}).evidence) !== counted) refetch();
    if (!events().length) later();
  }
  if (changes.has('conn')) drawLink();
  if (changes.has('events')) { if (!view.held) drawScripts(); later(); }
  if (changes.has('items')) drawSide();
}

export function unmount() {
  clearTimeout(timer);
  clearTimeout(searching);
  clearTimeout(again);
  clearTimeout(address);
  timer = again = address = 0;
  watch.disconnect();
  grid.destroy();
  root = grid = kinds = search_ = move = watch = null;
}
