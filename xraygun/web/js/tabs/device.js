/* 기기 탭: 연결된 기기, iOS SSH 계정, 입력한 시험 값, 점검 환경, 실행 기록. 구역마다 주소가 있고 한 번에 하나만 보임 */
import { get, post } from '../api.js';
import { $, $$, draw, el, setText } from '../dom.js';
import { bytes, count, dateTime, deviceInfo, hookLine, isSimulation, list, loadedScripts, object, storesLine, trafficLine } from '../format.js';
import { devicesView } from '../devices.js';
import { logView } from '../logs.js';
import { formatHash, go } from '../router.js';
import { sshView } from '../ssh.js';
import { store, touch } from '../state.js';
import { announce, command, copyButton, dot, emptyState, errorState, loadingState, segmented } from '../ui.js';
import { valuesView } from '../values.js';

export const id = 'device', title = '기기', keys = [];
const PARTS = [['devices', '연결된 기기'], ['ssh', 'iOS SSH'], ['values', '시험 값'], ['setup', '점검 환경'], ['log', '실행 기록']];

const CONN = { unknown: ['off', '확인 전'], disconnected: ['red', '연결 안 됨'], demo: ['', '시뮬레이션'], connected: ['', '연결됨'] };
const WAYS = { usb: 'USB', wifi: 'Wi-Fi 프록시', wireguard: 'WireGuard', manual: '직접 설정' };

/* 점검에 쓰는 자료. checks 는 이 자료를 읽는 자동 점검, instead 는 없을 때 대신 읽는 자료 */
const SOURCE = { name: '소스 코드', keys: ['source_dir'], checks: /^source\./, use: '코드에서 취약한 호출과 직접 적은 키 찾기' };
const HOSTS = { name: '서버 주소', keys: ['api_hosts'], checks: /^net\./, use: '서버의 TLS 버전과 인증서 확인' };
const INPUTS = {
  android: [SOURCE,
    { name: '매니페스트', keys: ['manifest'], checks: /^manifest\./, use: '권한, 외부에 공개된 화면, 백업 설정 확인', instead: { apk: 'APK 안의 매니페스트로 대신함' } },
    { name: 'APK', keys: ['apk'], checks: /^apk\./, use: '서명 인증서와 네이티브 라이브러리 확인', instead: { source_dir: '소스 폴더로 대신함. v2 이상의 서명과 풀지 않은 라이브러리는 확인 불가' } }, HOSTS],
  ios: [{ name: 'IPA, 앱 폴더', keys: ['ipa', 'app_dir'], checks: /^ios\.(binary_|bundle_|entitlements|plist_|privacy_)/, use: '실행 파일의 보호 기능, Info.plist, 권한 확인' }, SOURCE, HOSTS],
};

/* 자료마다 있는지, 이 자료를 읽는 자동 점검이 들어간 항목 수. only 는 다른 자동 점검이 없는 항목 수 */
export function inputsOf(target, items) {
  const own = (key) => { const value = target[key]; return Array.isArray(value) ? value.join(', ') : String(value || '').trim(); };
  const used = [...items].map((item) => list(item.checks).map((check) => check.name));
  return list(INPUTS[target.platform]).map(({ name, keys: names, checks, use, instead }) => {
    const using = used.filter((all) => all.some((one) => checks.test(one)));
    const other = Object.entries(instead || {}).find(([key]) => own(key));
    return { name, keys: names, value: names.map(own).find(Boolean) || '', use, items: using.length, only: using.filter((all) => all.every((one) => checks.test(one))).length, instead: other ? other[1] : '' };
  });
}

let root = null, view = null, part = '', nav = null, tools = null, toolsError = '';

const table = (label, columns, rows) => el('div', { class: 'ev' }, el('table', { class: 'g', 'aria-label': label }, el('colgroup', null, columns.map(([, width]) => el('col', { style: width ? { width } : null }))),
  el('thead', null, el('tr', null, columns.map(([name]) => el('th', { scope: 'col' }, name)))), el('tbody', null, rows)));
const named = (label, rows) => el('div', { class: 'ev' }, el('table', { class: 'g kvt', 'aria-label': label }, el('colgroup', null, el('col', { class: 'kn' }), el('col')), el('tbody', null, rows.filter(Boolean).map(([name, ...value]) => el('tr', null, el('th', { scope: 'row' }, name), el('td', null, value))))));
const heading = (name, note) => el('h2', { class: 'sec-h' }, name, note && el('span', { class: 'dim' }, note));
const state = (kind, text) => el('span', { class: 'stt' }, dot(kind), text);
const code = (text) => el('span', { class: 'm' }, text);
const copied = (text) => [code(text), ' ', copyButton(text)];
const small = (text) => text && el('div', { class: 'dim' }, text);
const given = (value) => value !== null && value !== undefined && value !== '';
const target = () => (store.snapshot && store.snapshot.target) || {};

/* ───── 기기와 앱 ───── */
function drawDevice() {
  const info = deviceInfo(store), env = object(store.environment), hook = object((object(store.hooks) || {}).device) || {};
  draw($('#dv-device', root), [info, env, store.snapshot && store.snapshot.backend, hook.access], () => {
    const props = object(env && env.props) || {}, ios = object(env && env.device) || {}, users = list(env && env.users), lost = info.state === 'disconnected', at = dateTime(info.since, true);
    return named('기기', [['상태', state(...CONN[info.state]), at && el('span', { class: 'dim num' }, ` ${at}부터`), lost && info.detail && el('div', { class: 'why' }, info.detail)],
      info.name && ['기기', info.name, ios.ProductType && el('span', { class: 'dim' }, ` ${ios.ProductType}`)], info.os && ['운영체제', info.os, props['ro.build.version.sdk'] && el('span', { class: 'dim' }, `, SDK ${props['ro.build.version.sdk']}`), ios.BuildVersion && el('span', { class: 'dim' }, `, 빌드 ${ios.BuildVersion}`)],
      props['ro.build.type'] && ['빌드', code([props['ro.build.type'], props['ro.build.tags']].filter(Boolean).join(', ')), props['ro.debuggable'] === '1' && small('개발용 빌드. 앱 설정과 상관없이 모든 앱에 디버거 연결 가능')],
      ios.PasswordProtected && ['화면 잠금', ios.PasswordProtected === 'true' ? '암호 설정됨' : '암호 없음'], hook.access === 'jailed' && ['권한', '루팅이나 탈옥하지 않은 기기로 확인됨'],
      given(env && env.user) && ['사용자', `${env.user}번`, users.length > 1 && el('span', { class: 'dim' }, `, 기기의 사용자 ${users.join(', ')}번`)],
      !lost && info.detail && ['연결 방법', info.detail], env && env.ts && ['확인한 시각', el('span', { class: 'num' }, dateTime(env.ts, true))], !env && ['기기 정보', el('span', { class: 'dim' }, '아직 없음. 기기를 연결하고 전체 점검을 실행하면 표시')],
      env && !env.props && !env.device && ['기기 정보', el('span', { class: 'why' }, '읽지 못함'), small(env.summary)]]);
  });
}

function drawApp() {
  const snap = store.snapshot || {}, app = object(snap.artifact), env = object(store.environment) || {}, ios = object(env.app) || {}, own = target();
  draw($('#dv-app', root), [app, env.pid, 'pid' in env, ios, own.package, own.platform], () => {
    const version = (app && app.version) || ios.CFBundleShortVersionString, build = app && given(app.version_code) ? app.version_code : ios.CFBundleVersion, signer = object(app && app.signer) || {}, sdk = app && [given(app.min_sdk) && `최소 SDK ${app.min_sdk}`, given(app.target_sdk) && `대상 SDK ${app.target_sdk}`].filter(Boolean).join(', ');
    return named('점검 대상 앱', [['패키지', own.package ? copied(own.package) : el('span', { class: 'why' }, '지정 안 함. xraygun.yaml의 target.package에 입력 필요')], ios.CFBundleDisplayName && ['표시 이름', ios.CFBundleDisplayName],
      'pid' in env && ['실행 상태', env.pid ? `실행 중, pid ${env.pid}` : '실행 중이 아님', small('마지막 기기 확인 때 기준')],
      ['버전', version ? [String(version), given(build) && ` (${build})`, app && app.version_source && el('span', { class: 'dim' }, `, ${app.version_source}에서 읽음`)] : el('span', { class: 'dim' }, '확인 못함')],
      app && ['앱 파일', copied(app.path || app.name), app.exists === false && el('div', { class: 'why' }, '이 위치에 파일 없음')], app && app.size > 0 && ['크기', bytes(app.size), el('span', { class: 'dim num' }, `, ${count(app.size)}바이트`)],
      app && ['SHA-256', app.sha256 ? copied(app.sha256) : el('span', { class: 'dim' }, app.kind === 'app_dir' ? '폴더라서 계산하지 않음' : '확인 못함')], sdk && ['지원 범위', sdk], app && app.debuggable === true && ['디버그', '허용된 앱'],
      (signer.sha256 || signer.dn || signer.error) && ['서명 인증서', signer.dn && el('div', null, signer.dn), signer.sha256 && el('div', null, copied(signer.sha256)), !signer.sha256 && signer.error && el('span', { class: 'dim' }, signer.error)],
      app && list(app.splits).length > 0 && ['나뉜 APK', `${count(app.splits.length)}개`], app && list(app.notes).length > 0 && ['참고', app.notes.map((note) => el('div', null, note))],
      !app && ['앱 파일', el('span', { class: 'dim' }, `지정 안 함. ${own.platform === 'ios' ? 'IPA나 앱 폴더' : 'APK'}가 있어야 크기와 SHA-256 확인 가능`)]]);
  });
}

/* ───── 점검에 쓰는 자료 ───── */
function drawInputs() {
  const own = target(), rows = inputsOf(own, store.items.values()), android = own.platform === 'android', lacking = rows.some((row) => !row.value && row.keys[0] !== 'api_hosts');
  draw($('#dv-inputs', root), [rows, isSimulation(store.snapshot)], () => [heading('점검에 쓰는 자료', '파일을 읽는 자동 점검에 필요'), table('점검에 쓰는 자료', [['이름', '128px'], ['상태', '112px'], ['위치'], ['쓰는 점검', '42%']], rows.map((row) => el('tr', null, el('td', null, el('b', null, row.name)),
    el('td', null, row.value ? state('', '있음') : row.instead ? state('off', '없어도 됨') : row.items ? state('warn', '없음') : state('off', '쓰지 않음')),
    el('td', { class: 'm' }, row.value || el('span', { class: 'k dim' }, `xraygun.yaml의 ${row.keys.map((key) => `target.${key}`).join(' 또는 ')}에 입력`)),
    el('td', null, row.value || !row.items ? [row.use, row.items > 0 && small(`${count(row.items)}개 항목에서 사용`)] : row.instead ? [row.instead, small(`${count(row.items)}개 항목에서 사용`)]
      : [el('span', { class: 'why' }, `${count(row.items)}개 항목에서 이 점검을 하지 못함`), small(`${row.use}${row.only ? `. ${count(row.only)}개는 다른 자동 점검도 없음` : ''}`)])))),
    lacking && android && !isSimulation(store.snapshot) && el('div', { class: 'tip' }, el('p', { class: 'dim' }, '기기에서 APK를 꺼내 코드로 풀고 위치를 xraygun.yaml에 적는 명령'), command('xraygun pull --decompile --update'))]);
}

/* ───── 연결된 기능 ───── */
function hookRow() {
  const hooks = object(store.hooks), line = hookLine(hooks), frida = object(hooks && hooks.frida) || {}, on = hooks && hooks.enabled !== false, all = list(hooks && hooks.scripts).length;
  const same = frida.version_match !== false, versions = [frida.host && `PC ${frida.host}`, frida.server && `기기 ${frida.server}`].filter(Boolean).join(', ');
  return [{ name: 'Frida', dot: !on ? 'off' : !frida.server ? 'off' : same ? '' : 'red', text: !on ? '사용 안 함' : !frida.server ? '기기 확인 전' : same ? '정상' : '버전이 서로 다름', lines: [versions, !same && 'PC와 기기의 Frida를 같은 버전으로 맞춰야 후킹과 프리다 덤프가 안정적으로 동작'], hint: '후킹과 프리다 덤프에 사용' },
    { name: '후킹', dot: line.dot, text: line.text, tab: 'hooks', lines: on ? [hooks.process && `${hooks.process}, pid ${hooks.pid}`, hooks.attached_at && `${dateTime(hooks.attached_at, true)}에 연결${hooks.reconnects ? `, 다시 연결 ${count(hooks.reconnects)}번` : ''}`, all > 0 && `스크립트 ${count(all)}개 가운데 ${count(loadedScripts(hooks).length)}개 적용${hooks.counts && hooks.counts.evidence ? `, 호출 ${count(hooks.counts.evidence)}건` : ''}`,
      hooks.state !== 'attached' && (hooks.diagnostic || hooks.detail || hooks.message)] : ['xraygun.yaml의 hooks.enabled에서 켤 수 있음'] }];
}

function trafficRow() {
  const traffic = object(store.traffic), line = trafficLine(traffic), session = object(traffic && traffic.active_session), proxy = object(session && session.proxy) || {};
  if (!traffic || traffic.enabled === false) return { name: '트래픽', dot: line.dot, text: line.text, tab: 'traffic', lines: ['xraygun.yaml의 traffic.enabled에서 켤 수 있음'] };
  return { name: '트래픽', dot: line.dot, text: line.text, tab: 'traffic', lines: [proxy.listen && `프록시 ${[proxy.tool, proxy.listen, WAYS[proxy.transport] || proxy.transport].filter(Boolean).join(', ')}`, session && `캡처 세션 ${session.name || session.id}, ${dateTime(session.started, true)} 시작`,
    session && traffic.ca_trust_ko && `프록시 인증서: ${traffic.ca_trust_ko}${session.tls_floor_lowered ? '. TLS 최소 버전을 낮춘 상태' : ''}`, `요청 ${count(traffic.flows)}건, 서버 ${count(traffic.hosts)}곳${traffic.sensitive ? `, 노출된 값이 있는 요청 ${count(traffic.sensitive)}건` : ''}${traffic.cleartext ? `, 암호화하지 않은 요청 ${count(traffic.cleartext)}건` : ''}${traffic.tls_failed ? `, TLS 연결 실패 ${count(traffic.tls_failed)}건` : ''}`, traffic.warning] };
}

function storesRow() {
  const line = storesLine(store.storesStatus), found = list(store.stores && store.stores.stores).length, source = object(store.stores && store.stores.source);
  if (!line) return { name: '저장소', dot: 'off', text: '저장소 보기 사용 안 함', lines: ['이 서버에 저장소를 읽는 기능 없음'] };
  return { name: '저장소', dot: line.dot, text: line.text, tab: 'stores', lines: [store.storesStatus.error, found > 0 && `저장소 ${count(found)}개`, source && source.label && `읽은 곳: ${source.label}`, line.tip] };
}

function dumpRow() {
  const dumps = object(store.dumps), made = list(store.dumpList).length;
  if (!dumps) return { name: '덤프', dot: 'off', text: '덤프 사용 안 함', lines: ['이 서버에 덤프 기능 없음'] };
  return { name: '덤프', dot: dumps.available ? '' : 'off', text: dumps.running ? '덤프 진행 중' : dumps.available ? '덤프 가능' : '덤프 불가', tab: 'dump', lines: [dumps.reason, made > 0 && `만든 덤프 ${count(made)}개`] };
}

/* 요청이 계속 들어와도 고른 글이 풀리지 않도록 바뀐 줄만 다시 그림 */
function drawServices() {
  const lines = $$('#dv-services tbody tr', root);
  [...hookRow(), trafficRow(), storesRow(), dumpRow()].forEach((row, at) => draw(lines[at], row, () => [el('td', null, el('b', null, row.name)), el('td', null, state(row.dot, row.text)),
    el('td', null, row.lines.filter(Boolean).map((text) => el('div', null, text)), small(row.hint)), el('td', null, row.tab && el('a', { class: 'link', href: formatHash(row.tab), 'data-key': `go-${row.tab}`, 'aria-label': `${row.name} 탭 열기` }, '탭 열기'))]));
}

/* ───── 설정 ───── */
async function watch(event) {
  const box = event.target, on = box.checked, say = (text) => { if (root) setText($('#dv-watch', root), text); };
  try {
    const status = await post('/api/stores/watch', { on });
    if (!store.storesStatus || status.rev >= store.storesStatus.rev) store.storesStatus = { ...store.storesStatus, ...status };      // 기다리는 사이 도착한 이벤트가 더 새로움
    touch('stores');
    say('');
    announce(on ? '저장소 실시간 확인 켜짐' : '저장소 실시간 확인 꺼짐');
  } catch (error) {
    box.checked = !on;
    say(`저장소 실시간 확인을 바꾸지 못함: ${error.message}`);
  }
}

function drawSettings() {
  const snap = store.snapshot || {}, engine = object(snap.engine) || {}, sheet = object(snap.checklist) || {}, stores = object(store.storesStatus), interval = store.stores && store.stores.interval, own = target();
  draw($('#dv-settings', root), [engine.watch_inputs, engine.device_poll, engine.max_parallel, sheet.name, sheet.version, sheet.source, stores && stores.watch, interval, own.evidence_dir, store.items.size, store.conn], () => [heading('설정', `아래 값은 xraygun.yaml에서 읽음${stores ? '. 저장소 실시간 확인만 여기에서 변경 가능' : ''}`),
    named('설정', [stores && ['저장소 실시간 확인', el('label', { class: 'chk' }, el('input', { type: 'checkbox', checked: Boolean(stores.watch), disabled: store.conn !== 'connected', 'data-key': 'watch', on: { change: watch } }), '앱을 조작하는 동안 바뀐 저장소를 자동으로 다시 읽기'), small(`저장소 탭의 실시간과 같은 설정. ${given(interval) ? `${interval}초마다 확인, ` : ''}간격은 stores.interval, 처음에 켜 둘지는 stores.watch에서 변경`)],
      given(engine.watch_inputs) && ['자료 변경 확인', engine.watch_inputs ? '켜짐' : '꺼짐', small('소스, 매니페스트, APK, IPA가 바뀌면 파일을 읽는 점검을 자동으로 다시 실행. engine.watch_inputs에서 변경')],
      given(engine.device_poll) && ['기기 확인 간격', engine.device_poll ? `${engine.device_poll}초` : '확인 안 함', small('기기가 연결되어 있는지 확인하는 간격. engine.device_poll에서 변경')], given(engine.max_parallel) && ['동시에 하는 점검', `${count(engine.max_parallel)}개`, small('engine.max_parallel에서 변경')],
      sheet.name && ['점검 항목표', `${sheet.name}, 버전 ${sheet.version}`, small(`${count(store.items.size)}개 항목`), sheet.source && el('div', { class: 'm dim' }, sheet.source)], own.evidence_dir && ['증적 폴더', copied(own.evidence_dir), small('덤프, 화면 캡처, 후킹과 트래픽 기록을 저장하는 폴더')]])]);
}

/* ───── 도구 ───── */
async function loadTools() {
  const before = tools;
  if (!store.storesStatus) { toolsError = '저장소를 읽는 기능이 없는 서버라 도구 목록도 없음'; drawTools(); return; }
  toolsError = '';
  tools = null;
  drawTools();
  try { tools = list((await get('/api/manual')).tools); } catch (error) { toolsError = error.message; tools = before; }
  drawTools();
}

function drawTools() {
  const host = root && $('#dv-tools', root);
  if (!host) return;            // 읽는 동안 다른 구역이나 다른 탭으로 옮김
  const missing = list(tools).filter((tool) => !tool.found).length;
  draw(host, [tools, toolsError], () => [el('div', { class: 'sec-h' }, el('h2', null, '수동 확인에 쓰는 도구'), tools && el('span', { class: 'dim' }, `저장소 탭의 [수동] 안내에서 사용. ${missing ? `${count(tools.length)}개 가운데 ${count(missing)}개 설치 안 됨` : '모두 설치됨'}`), tools && el('span', { class: 'r' }, el('button', { type: 'button', class: 'link', 'data-key': 'tools', on: { click: loadTools } }, '다시 확인'))),
    toolsError ? (store.storesStatus ? errorState('도구를 확인하지 못함', toolsError, loadTools) : emptyState('도구를 확인할 수 없음', toolsError)) : !tools ? loadingState('설치된 도구 확인 중') : table('수동 확인에 쓰는 도구', [['이름', '128px'], ['상태', '112px'], ['위치 또는 설치 방법'], ['쓰는 곳', '36%']], tools.map((tool) => el('tr', null, el('td', null, el('b', null, tool.name)), el('td', null, tool.found ? state('', '설치됨') : state('off', '설치 안 됨')),
      el('td', { class: 'm' }, tool.found ? tool.path || '설치됨' : [el('span', { class: 'ins' }, tool.install), ' ', copyButton(tool.install.replace(/ \(.*\)$/, ''))]), el('td', null, tool.use))))]);
}

/* ───── 구역 ───── */
const section = (key) => el('section', { id: `dv-${key}` });

/* 구역마다 node 와, 바뀐 자료를 받는 update, 끝낼 때 부르는 destroy (없어도 됨) */
const VIEWS = {
  devices() {
    const list_ = devicesView();
    const node = el('div', null, list_.node, el('div', { class: 'two' }, el('section', null, heading('점검 대상 앱'), section('app')), el('section', null, heading('점검 중인 기기'), section('device'))));
    return { node, update(changes) { drawDevice(); drawApp(); list_.update(changes); }, destroy: list_.destroy };
  },
  ssh: sshView,
  values: valuesView,
  setup() {
    const node = el('div', null, section('inputs'), el('section', { id: 'dv-services' }, heading('연결된 기능'), table('연결된 기능', [['이름', '128px'], ['상태', '232px'], ['자세한 내용'], ['탭', '92px']], ['Frida', '후킹', '트래픽', '저장소', '덤프'].map(() => el('tr')))),
      section('settings'), el('p', { id: 'dv-watch', class: 'why', role: 'alert' }), section('tools'),
      el('section', null, heading('자동 점검에 쓰는 도구'), el('p', null, 'adb, jadx, apktool, Frida, mitmproxy의 설치 여부와 위치, 설치 방법은 터미널에서 확인'), command('xraygun doctor')));
    return { node, ready: loadTools, update(changes) { drawInputs(); drawServices(); drawSettings(); if (toolsError && changes && changes.has('snapshot')) loadTools(); } };
  },
  log() { const log = logView(); return { node: el('div', { class: 'lg card' }, log.node), destroy: log.destroy }; },
};

export const crumb = () => (PARTS.find(([key]) => key === part) || [])[1];

export function navigate({ path }) {
  const next = PARTS.some(([key]) => key === path[0]) ? path[0] : PARTS[0][0];
  if (next === part && view) return;
  if (view && view.destroy) view.destroy();
  part = next;
  nav.set(part);
  view = VIEWS[part]();
  const host = $('.dv-b', root);
  host.className = `dv-b ${part}`;
  host.replaceChildren(view.node);
  root.scrollTop = 0;
  if (view.update) view.update(null);
  if (view.ready) view.ready();
}

export function mount(host, params) {
  nav = segmented({ label: '기기 탭의 구역', options: PARTS, value: '', line: true, onChange: (next) => go('device', next === PARTS[0][0] ? [] : [next]) });
  root = el('div', { class: 'dv frame', tabIndex: -1, 'data-scroll': 'device' }, nav.node, el('div', { class: 'dv-b' }));
  host.append(root);
  navigate(params);
}

export function update(changes) {
  if (view && view.update && ['snapshot', 'items', 'device', 'hooks', 'flows', 'stores', 'dumps', 'conn', 'ssh', 'values'].some((one) => changes.has(one))) view.update(changes);
}

export function unmount() {
  if (view && view.destroy) view.destroy();
  root = view = nav = null;
  part = '';
}
