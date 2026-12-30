/* 개요 탭: 취약 건수, 분류별 점검 결과, 먼저 고칠 취약점, 저장소별 저장된 값, 점검 환경. 수동 점검표의 항목은 판정 수에 넣지 않고 남은 수만 따로 보임 */
import { runAll } from '../actions.js';
import { post } from '../api.js';
import { $, clear, draw, el } from '../dom.js';
import { STATUS, area, byOrder, count, dateTime, deviceInfo, excerpt, headline, isManual, isSimulation, latestCheck, list, loadedScripts, object, statusOf, trafficLine } from '../format.js';
import { itemHash } from '../links.js';
import { loadStores } from '../load.js';
import { formatHash } from '../router.js';
import { manualTally, notice, runnable, runningAll, store, storedRows, tally } from '../state.js';
import { dot, errorState, fontOf, loadingState, manualTag, markedValue, roving, severityLabel, toast } from '../ui.js';

export const id = 'overview', title = '개요', keys = [];

const FIRST = 5, SHOWN_STORES = 9;                      // 먼저 고칠 취약점과 저장소에 보일 줄 수
const COLUMNS = ['fail', 'review', 'pass', 'na', 'pending', 'error'];      // 분류별 표의 열. 점검 중 오류는 있을 때만 표시
const vulns = (status, group) => formatHash('vulns', [], { status, group });
let root = null;

/* ───── 계산 ───── */
const all = () => [...store.items.values()].filter((item) => !isManual(item));
const failed = () => all().filter((item) => statusOf(item) === 'fail').sort(byOrder);
const started = () => all().some((item) => item.state.evaluated_at || !['pending', 'na'].includes(statusOf(item)));
/* ───── 제목과 요약 ───── */
function drawHead() {
  const items = all(), counts = tally(), total = items.length, applicable = total - counts.na, review = items.filter((item) => statusOf(item) === 'review');
  const suspect = review.filter((item) => item.suspect).length, info = deviceInfo(store), waiting = items.filter((item) => item.device_wait).length;
  const data = { first: !started(), fail: counts.fail, high: failed().filter((item) => item.severity === 'high').length, total, applicable, suspect, left: review.length - suspect,
    pending: counts.pending, error: counts.error, busy: runningAll(), run: store.run, at: dateTime(latestCheck(items)), simulation: isSimulation(store.snapshot),
    lost: info.state === 'disconnected' ? [info.detail, dateTime(info.since), waiting] : null, automatic: runnable().length };
  draw($('#ov-head', root), data, () => [data.first ? firstRun(data) : results(data), data.lost && lostDevice(data.lost)]);
}

const progress = ({ run: { left, total } }) => el('span', { class: 'run' }, el('span', { class: 'run-b', role: 'progressbar', 'aria-label': '전체 점검 진행', 'aria-valuemin': 0, 'aria-valuemax': total, 'aria-valuenow': total - left },
  el('i', { style: { width: `${Math.round(((total - left) / total) * 100)}%` } })), `점검 중, ${count(total)}개 중 ${count(total - left)}개 완료`);


function results(d) {
  return [
    el('h1', null, d.fail ? ['취약 ', el('em', null, `${count(d.fail)}건`), d.high ? `, 이 중 심각도 상 ${count(d.high)}건` : ', 심각도 상은 없음'] : '취약으로 판정된 항목 없음'),
    el('div', { class: 'meta' }, el('span', null, `${count(d.total)}개 항목 중 ${count(d.applicable)}개 적용`),
      (d.suspect || d.left) > 0 && el('a', { class: 'link', href: vulns('review'), 'data-key': 'review' }, [d.suspect && `의심 근거가 있어 확인할 항목 ${count(d.suspect)}개`, d.left && `직접 확인만 남은 항목 ${count(d.left)}개`].filter(Boolean).join(', ')),
      d.pending > 0 && el('a', { class: 'link', href: vulns('pending'), 'data-key': 'pending' }, `점검하지 않은 항목 ${count(d.pending)}개`),
      d.error > 0 && el('a', { class: 'link', href: vulns('error'), 'data-key': 'error' }, `점검 중 오류가 난 항목 ${count(d.error)}개`),
      d.simulation && el('span', null, '시뮬레이션 자료'),
      d.busy && progress(d)),
  ];
}

function firstRun(d) {
  return [
    el('h1', null, d.busy ? '첫 점검 진행 중' : '아직 점검하지 않음'),
    el('div', { class: 'meta' }, el('span', null, `${count(d.total)}개 항목 중 ${count(d.applicable)}개 적용`), d.simulation && el('span', null, '시뮬레이션 자료'), d.busy && progress(d)),
    !d.busy && el('div', { class: 'start' }, el('p', null, `전체 점검을 누르면 ${count(d.automatic)}개 항목을 도구가 자동으로 점검. 도구가 판단할 수 없는 항목은 수동 점검표에서 직접 확인`),
      el('button', { type: 'button', class: 'btn pri', 'data-key': 'run', on: { click: runAll } }, '전체 점검')),
  ];
}

const lostDevice = ([detail, since, waiting]) => el('div', { class: 'warnbox' }, dot('red'), el('div', null, el('b', null, `기기 연결 안 됨${since ? `, ${since}부터` : ''}`),
  el('p', null, waiting ? `기기가 필요한 점검이 남은 항목 ${count(waiting)}개. 다시 연결하면 이어서 실행` : '아래 결과는 연결이 끊기기 전까지 점검한 내용'), detail && el('p', { class: 'dim' }, detail)));

/* ───── 분류별 점검 결과: 수를 누르면 그 분류와 판정으로 좁힌 취약점 목록 ───── */
const meter = (n, whole) => el('span', { class: 'meter', 'aria-hidden': 'true' }, el('i', { style: { width: `${whole ? (n / whole) * 100 : 0}%` } }));

function drawMap() {
  const groups = list((object(store.snapshot && store.snapshot.checklist) || {}).groups), items = all(), columns = COLUMNS.filter((status) => status !== 'error' || items.some((item) => statusOf(item) === status));
  const tallyOf = (own) => columns.map((status) => own.filter((item) => statusOf(item) === status).length);
  const rows = groups.map((group) => { const own = items.filter((item) => item.group === group.id); return [group.id, area(group.id, group.title), group.title, own.length, tallyOf(own)]; }).filter((row) => row[3]);
  draw($('#ov-map', root), [columns, rows], () => [
    el('thead', null, el('tr', null, el('th', { scope: 'col' }, '분류'), columns.map((status) => el('th', { scope: 'col', class: 'num' }, STATUS[status])), el('th', { scope: 'col', class: 'num' }, '전체'), el('th', { scope: 'col', class: 'part' }, '취약 비율'))),
    el('tbody', null, rows.map(([key, name, full, total, numbers]) => el('tr', { 'data-group': key }, el('th', { scope: 'row', title: full }, name),
      columns.map((status, i) => el('td', { class: ['num c', status, !numbers[i] && 'z'] }, numbers[i] ? el('a', { href: vulns(status, key), 'data-key': `${key} ${status}`, tabIndex: -1, 'aria-label': `${name} ${STATUS[status]} ${count(numbers[i])}개` }, count(numbers[i])) : '0')),
      el('td', { class: 'num' }, count(total)), el('td', { class: 'part' }, meter(numbers[0], total))))),
    el('tfoot', null, el('tr', null, el('th', { scope: 'row' }, '전체'), tallyOf(items).map((n) => el('td', { class: 'num' }, count(n))), el('td', { class: 'num' }, count(items.length)), el('td', { class: 'part' }))),
  ]);
  cells.reset();
  /* 사람이 확인하는 항목은 위의 수에 넣지 않고 따로 셈 */
  draw($('#ov-hand', root), manualTally(), (d) => d.total > 0 && el('a', { href: formatHash('checklist'), 'data-key': 'checklist' }, el('span', null, '수동 점검표'), el('span', null, `사람이 확인하는 항목 ${count(d.total)}개. 양호 ${count(d.pass)}, 해당없음 ${count(d.na)}${d.leads ? `, 단서 있음 ${count(d.leads)}` : ''}`), el('span', { class: 'c' }, d.left ? `${count(d.left)}개 남음` : '모두 확인')));
}
let cells = null;

/* ───── 먼저 고칠 취약점 ───── */
/* true, 없음처럼 짧은 설정값은 무엇의 값인지 이름을 함께 적음 */
const proof = ({ name, value, exposed }) => [!exposed && name && String(value ?? '').length <= 12 && el('span', { class: 'dim' }, `${name} `), markedValue({ value, exposed })];

function drawFirst() {
  const found = failed(), rows = found.slice(0, FIRST), section = $('#ov-first', root);
  section.hidden = !rows.length;
  draw(section, [found.length, rows.map((item) => [item.id, item.severity, headline(item), item.risk, item.top])], () => [
    el('div', { class: 'first card', role: 'table', 'aria-labelledby': 'ov-first-h' },
      el('div', { class: 'first-h' }, el('h2', { id: 'ov-first-h' }, '먼저 고칠 취약점'), el('span', { class: 'dim' }, '심각도, 새어 나가는 정보, 공격 난이도 순'), el('a', { class: 'link', href: vulns('fail'), 'data-key': 'all' }, `취약 ${count(found.length)}건 모두 보기`)),
      el('div', { class: 'fh', role: 'row' }, ['심각도', '취약점과 위험', '확인된 값'].map((name) => el('span', { role: 'columnheader' }, name))),
      rows.map((item) => el('div', { class: 'fr', role: 'row' },
        el('span', { role: 'cell' }, severityLabel(item.severity)),
        el('div', { role: 'cell' }, el('b', null, el('a', { class: 'cover', href: itemHash(item.id), 'data-key': `row-${item.id}` }, headline(item))), item.risk && el('p', { class: 'w' }, item.risk)),
        el('span', { class: ['el', item.top ? fontOf(item.top.value) : ''], role: 'cell', title: item.top ? [item.top.name, item.top.value].filter(Boolean).join(': ') : null }, item.top ? proof(item.top) : '')))),
  ]);
}

/* 첫 점검 전: 어떤 자료로 점검하는지 */
function drawInputs() {
  const section = $('#ov-inputs', root), target = (store.snapshot && store.snapshot.target) || {}, ios = target.platform === 'ios';
  section.hidden = started();
  const rows = [['소스 코드', target.source_dir, '코드 검색'], ios ? ['앱 파일(IPA)', target.ipa, '앱 파일 검사'] : ['앱 파일(APK)', target.apk, '앱 파일 검사, 라이브러리 취약점 조회'],
    [ios ? '앱 설정(Info.plist)' : '앱 설정(AndroidManifest)', target.manifest, '앱 설정 검사'], ios && ['앱 폴더', target.app_dir, '설치된 앱 검사'], ['결과를 저장할 폴더', target.evidence_dir, '증적 저장']].filter(Boolean);
  draw(section, [section.hidden, rows], () => (section.hidden ? null : [el('div', { class: 'sec-h' }, el('h2', null, '점검에 쓰는 자료')),
    el('div', { class: 'ev' }, el('table', { class: 'g' }, el('thead', null, el('tr', null, ['자료', '위치', '쓰는 곳'].map((name) => el('th', { scope: 'col' }, name)))),
      el('tbody', null, rows.map(([name, path, use]) => el('tr', null, el('td', { class: 'name' }, name), el('td', { class: path ? 'm' : 'dim' }, path || '설정하지 않음, 이 자료가 필요한 점검은 건너뜀'), el('td', { class: 'dim' }, use))))))]));
}

/* ───── 저장소별 저장된 값 ───── */
async function readStores() {
  try { await post('/api/stores/refresh'); } catch (error) { notice(`저장소 다시 읽기 실패: ${error.message}`, 'warn'); toast(`저장소를 읽지 못함: ${error.message}`); }
}

const storeHref = (one) => formatHash('stores', [one.id]);

function storeRows(data) {
  const blind = data.stores.filter((one) => one.reason), kept = data.stores.filter((one) => one.rows), empty = data.stores.filter((one) => !one.rows && !one.reason);
  const waiting = list(data.manual).filter((one) => one.applies !== false), blocked = waiting.filter((one) => one.group === 'blocked').length;
  const top = kept.length > SHOWN_STORES + 1 ? kept.slice(0, SHOWN_STORES) : kept, rest = kept.slice(top.length), sum = (found, key) => found.reduce((n, one) => n + (Number(one[key]) || 0), 0);
  const line = (key, href, name, rows, exposed, tip) => el('tr', null, el('th', { scope: 'row' }, el('a', { href, 'data-key': key, 'data-tip': tip || null }, name)), el('td', { class: 'num' }, count(rows)), el('td', { class: 'num' }, exposed ? count(exposed) : el('span', { class: 'dim', 'data-tip': '이름과 형식으로 알아보지 못한 곳. 민감한 값이 없다는 뜻이 아니므로 저장된 값을 직접 확인' }, '자동 표시 없음')));
  return [
    kept.length > 0 && el('table', { class: 'kept' }, el('thead', null, el('tr', null, el('th', { scope: 'col' }, '저장소'), el('th', { scope: 'col', class: 'num' }, '저장된 행'), el('th', { scope: 'col', class: 'num' }, '표시된 값'))),
      el('tbody', null, top.map((one) => line(one.id, storeHref(one), one.name, one.rows, one.exposed, list(one.labels).join(', '))),
        rest.length > 0 && line('rest', formatHash('stores'), `그 밖의 ${count(rest.length)}곳`, sum(rest, 'rows'), sum(rest, 'exposed'), rest.map((one) => one.name).join(', ')))),
    el('div', { class: 'bars' },
    empty.length > 0 && el('div', null, el('span', null, '빈 곳'), el('span', null, `${empty.map((one) => one.name).join(', ')}, 지금 저장된 값이 없음`)),
    blind.length > 0 && el('div', null, manualTag(), el('span', null, blind.map((one, i) => [i ? ', ' : '', el('a', { class: 'link', href: storeHref(one), 'data-key': one.id, 'data-tip': one.reason }, one.name)]), ', 도구가 열지 못함')),
    waiting.length > 0 && el('a', { href: formatHash('stores', ['manual']), 'data-key': 'manual' }, manualTag(), el('span', null, [blocked && `구조상 볼 수 없는 곳\u00a0${count(blocked)}`, waiting.length - blocked && `아직 자동으로 못 보는 곳\u00a0${count(waiting.length - blocked)}`].filter(Boolean).join(', ')), el('span', { class: 'c' }, count(waiting.length)))),
  ];
}

function drawStores() {
  const status = store.storesStatus, data = store.stores, reading = status && status.state === 'reading';
  const view = !status ? 'none' : store.storesError || status.state === 'error' ? 'error' : data && data.read_at ? 'data' : data && !reading && !status.read_at ? 'idle' : 'reading';
  const from = data && object(data.source) && data.source.kind !== 'device' ? data.source.label : '', rows = storedRows();
  const shown = view === 'data' ? [data.stores.map(({ id: key, name, rows: stored, exposed, labels, reason }) => [key, name, stored, exposed, labels, reason]), list(data.manual).map((one) => [one.group, one.applies])] : null;
  draw($('#ov-stores', root), [view, from, shown, store.storesError, status && status.error, status && status.progress], () => [
    el('h2', null, '저장소별 저장된 값', view === 'data' && el('small', null, [`저장된 값 ${count(rows)}행`, from].filter(Boolean).join(', ')), view === 'data' && el('a', { class: 'link', href: formatHash('stores'), 'data-key': 'values' }, '모든 값 보기')),
    view === 'data' && storeRows(data),
    view === 'none' && el('p', { class: 'dim' }, '이 서버에서는 저장소를 읽지 않음'),
    view === 'reading' && loadingState(status.progress ? `저장소 읽는 중, ${count(status.progress.total)}곳 중 ${count(status.progress.done)}곳` : '저장소 읽는 중'),
    view === 'error' && errorState('저장소를 읽지 못함', store.storesError || status.error || '', store.storesError ? loadStores : readStores),
    view === 'idle' && el('p', { class: 'ask' }, '아직 읽지 않음', el('button', { type: 'button', class: 'btn', 'data-key': 'read', on: { click: readStores } }, '저장소 읽기')),
  ]);
}

/* ───── 점검 환경 ───── */
function appState() {
  const hooks = store.hooks || {}, env = store.environment;
  if (hooks.state === 'attached' && hooks.pid) return ['실행 중 ', el('span', { class: 'dim' }, `pid ${hooks.pid}`)];
  if (hooks.app_installed === false) return '설치되지 않음';
  if (!env) return '확인 전';
  return env.pid ? ['실행 중 ', el('span', { class: 'dim' }, `pid ${env.pid}, ${dateTime(env.ts)} 확인`)] : '실행 중이 아님';
}

function dumpState() {
  if (!store.dumps) return '사용 안 함';
  if (store.dumps.available === false) return isSimulation(store.snapshot) ? '시뮬레이션에서는 사용 안 함' : excerpt(store.dumps.reason || '사용할 수 없음', 90);
  if (!store.dumpList) return '확인 중';
  const files = store.dumpList.filter((one) => one.kind === 'files').length, frida = store.dumpList.length - files;
  return store.dumpList.length ? `전체 ${count(files)}회, 프리다 ${count(frida)}회` : '만든 덤프 없음';
}

function drawEnvironment() {
  const info = deviceInfo(store), hooks = object(store.hooks), traffic = object(store.traffic), session = traffic && object(traffic.active_session), scripts = hooks ? list(hooks.scripts) : [];
  const version = hooks && object(hooks.frida) ? hooks.frida.server || hooks.frida.host : '', proxy = session && object(session.proxy) ? session.proxy.listen : '';
  const rows = [
    ['기기', info.state === 'disconnected' ? '연결 안 됨' : [info.name, info.os].filter(Boolean).join(', ') || '확인 전'],
    ['앱 상태', appState()],
    ['후킹', !hooks || hooks.enabled === false ? '사용 안 함' : [version && `Frida ${version}`, hooks.state === 'attached' ? `스크립트 ${loadedScripts(hooks).length}/${scripts.length}개` : hooks.state_ko].filter(Boolean).join(', ')],
    ['트래픽', !traffic || traffic.enabled === false ? '사용 안 함' : [proxy || trafficLine(traffic).text, `요청 ${count(store.flowTotal)}건`].join(', ')],
    ['덤프', dumpState()],
  ];
  draw($('#ov-env', root), [info, rows.map(([name, value]) => [name, Array.isArray(value) ? value.map((part) => (part instanceof Node ? part.textContent : part)) : value])], () => [
    el('h2', null, '점검 환경', el('a', { class: 'link', href: formatHash('device'), 'data-key': 'device' }, '자세히')),
    el('dl', { class: 'facts' }, rows.map(([name, value]) => el('div', null, el('dt', null, name), el('dd', null, value)))),
  ]);
}

/* ───── 탭 ───── */
export function mount(host) {
  root = el('div', { class: 'ov frame', 'data-scroll': 'main', tabIndex: -1 }, el('div', { id: 'ov-head' }),
    el('div', { class: 'pair' },
      el('section', { class: 'card plot' }, el('h2', { id: 'ov-map-h' }, '분류별 점검 결과'), el('table', { id: 'ov-map', 'aria-labelledby': 'ov-map-h' }), el('div', { id: 'ov-hand', class: 'bars' })),
      el('section', { id: 'ov-stores', class: 'card plot' })),
    el('section', { id: 'ov-first', hidden: true }), el('section', { id: 'ov-inputs', hidden: true }), el('section', { id: 'ov-env', class: 'card' }));
  clear(host).append(root);
  cells = roving($('#ov-map', root), 'a');
  drawItems();
  drawStores();
  drawEnvironment();
}

function drawItems() { drawHead(); drawMap(); drawFirst(); drawInputs(); }

export function update(changes) {
  const has = (...parts) => parts.some((part) => changes.has(part));
  if (has('snapshot', 'items', 'summary', 'device')) drawItems();
  if (has('snapshot', 'stores')) drawStores();
  if (has('snapshot', 'device', 'hooks', 'flows', 'dumps')) drawEnvironment();
}

export function unmount() { root = null; cells = null; }
