/* 고른 항목의 내용. 취약점 탭과 수동 점검표가 함께 쓰고, 탭이 열려 있는 동안 하나만 있음. 판정과 비고는 제목 바로 아래.
   설명은 점검자가 읽는 순서를 따름: 무슨 취약점인지, 왜 취약한지, 이 앱에서 찾은 근거, 악용, 피해, 고치는 방법. 도구의 자세한 기록은 그 아래에 접어 둠.
   탭이 열릴 때 itemPane() 을 화면에 넣고, 고르면 showItem(id), 자료가 바뀌면 updateItem(changes), 닫힐 때 closeItem() */
import { get, post } from './api.js';
import { $, draw, el, fill, icon, setAttr, setText } from './dom.js';
import { SEVERITY, STATUS, area, byOrder, clock, count, dateTime, eventRef, eventTime, excerpt, hangul, headline, isManual, leadsOf, list, object, sentence, shownStatus, statusOf } from './format.js';
import { evidenceUrl, isImage, itemLink, refHash, refLink } from './links.js';
import { formatHash, go } from './router.js';
import { applyEvent, store } from './state.js';
import { findFile } from './tabs/stores.js';
import { confirmDialog, copyButton, emptyState, errorState, fontOf, loadingState, marked, severityLabel, statusBadge, tag, toast, valueField } from './ui.js';

const JUDGE = [['fail', 'V'], ['review', 'C'], ['pass', 'G'], ['na', 'N']];
export const RANKED = ['fail', 'review'];
const METHOD = { auto: '자동 점검', manual: '직접 점검', hybrid: '자동 점검과 직접 확인' }, PLATFORM = { android: 'Android', ios: 'iOS' };
const RESULT = { ...STATUS, skip: '실행 안 함' };
const HISTORY = { auto: '자동 점검', manual: '직접 판정', confirm: '같은 판정으로 확인', note: '비고', pin: '증적 지정' };
const BY = { dashboard: '웹 화면', tui: '터미널 화면', cli: '명령' };
const STANDARDS = [['masvs', 'MASVS', '모바일 앱 보안 기준'], ['maswe', 'MASWE', '모바일 약점 목록'], ['mastg', 'MASTG', '시험 방법'], ['cwe', 'CWE', '공통 약점 번호'], ['mtop10', 'Top 10', '모바일 10대 위험']];
const ROWS = 5, VALUE = 400, CACHE = 30, EVENTS = 20, FILES = 12;      // 처음 보이는 근거 줄 수, 표 안의 값 글자 수, 기억할 항목 수, 후킹 기록 수, 파일 수
const DATA_LIST = 8, DATA_TEXT = 240, CALLS = ['evidence', 'finding', 'verdict'], LOGS = ['adb.logcat_sensitive', 'ios.syslog_sensitive'];
/* 점검 이름의 쉬운 말. 명령줄 화면(cli_views.FOUND_BY)과 같은 표이고, 없는 이름은 점 앞부분으로 찾음 */
export const FOUND_BY = {
  'source.grep': '소스 코드 검색', 'source.obfuscation': '난독화 확인', 'source.sdk_inventory': '외부 SDK 목록 확인', 'secrets.scan': '비밀 값 검색', 'sca.osv': '공개 취약점 조회', manifest: '앱 설정 파일 분석',
  'apk.native_libs': '네이티브 라이브러리 확인', 'apk.signing_cert': '앱 서명 확인', 'net.tls_scan': '서버 통신 설정 확인', flow: '통신 기록', 'hook.observe': '실행 중 함수 감시', 'hook.probe': '후킹 탐지 반응 확인',
  'ios.storage_scan': '기기 저장 파일과 키체인 읽기', 'adb.prefs_plaintext': '기기 저장 파일 읽기', 'adb.sqlite_scan': '기기 DB 읽기', 'adb.logcat_sensitive': '기기 로그 읽기', 'adb.file_permissions': '기기 파일 권한 읽기', 'adb.clipboard': '클립보드 상태 읽기',
  'adb.flag_secure': '화면 보호 설정 읽기', 'adb.screenshot': '화면 캡처', 'adb.proxy_settings': '기기 프록시 설정 읽기', 'adb.allow_backup': '설치된 앱 설정 읽기', 'adb.debuggable': '설치된 앱 설정 읽기',
  'adb.webview_debug': '웹 화면 디버그 확인', 'adb.root_detection': '루팅 탐지 반응 확인', 'adb.emulator_detection': '가상 휴대폰 탐지 반응 확인', 'adb.frida_detection': '후킹 탐지 반응 확인', 'adb.device_info': '기기 정보 읽기',
  'ios.plist_ats': '앱 설정 파일 분석', 'ios.plist_url_schemes': '앱 설정 파일 분석', 'ios.privacy_manifest': '개인정보 선언 파일 분석', 'ios.entitlements': '앱 권한 설정 확인', 'ios.binary_protections': '실행 파일 보호 설정 확인',
  'ios.binary_strings': '실행 파일 문자열 검색', 'ios.bundle_inventory': '앱 구성 파일 확인', 'ios.jailbreak_detection': '탈옥 탐지 반응 확인', 'ios.device_info': '기기 정보 읽기', 'ios.screenshot': '화면 캡처', 'ios.syslog_sensitive': '기기 로그 읽기',
};

/* ───── 계산 ───── */
export const foundBy = (check) => FOUND_BY[check] || FOUND_BY[String(check).split('.')[0]] || String(check);
/* 받침에 맞는 조사: 취약으로, 양호로 */
export const toward = (word) => { const end = (word.charCodeAt(word.length - 1) - 0xac00) % 28; return `${word}${end === 0 || end === 8 ? '로' : '으로'}`; };
/* 의심 근거 없이 직접 확인만 남은 항목 */
export const unproven = (item) => statusOf(item) === 'review' && !item.suspect;
const results = (item) => Object.entries(object(item.state.results) || {}).filter(([, r]) => object(r));
/* 실행한 점검의 결과를 둘로 나눔: 앱에 대해 알려 주는 것과, 찾았으나 나오지 않은 것(서버가 quiet 로 표시). 뒤의 것은 앱이 안전하다는 뜻이 아니므로 결과로 보이지 않음 */
export function splitResults(item) {
  const ran = results(item).filter(([, r]) => r.status !== 'skip');
  return { told: ran.filter(([, r]) => !r.quiet), none: ran.filter(([, r]) => r.quiet) };
}
const isWeak = (item, kind) => kind === 'pass' || (kind === 'review' && !item.suspect);        // 의심 근거 없이 검사한 내용만 보이는 항목
export const areaOf = (item) => area(item.group, item.group_title);
/* 점검자가 쓴 비고. 도구가 적은 요약은 비고가 아님 */
export const ownNote = (item) => { const s = item.state, note = String(s.note || ''); return (s.note_manual ?? note !== String(s.auto_summary || '')) ? note : ''; };
/* 고정한 항목에서 도구가 마지막으로 낸 판정. 이력에 없으면 빈 글 */
export const toolVerdict = (item) => String((list(item.state.history).findLast((h) => h && h.kind === 'auto') || {}).status || '');

const texts = new WeakMap();
/* 찾기 대상 글: 번호, 제목, 분류, 판정 방식, 플랫폼, 기준, 비고, 증적 원문 */
export function searchText(item) {
  if (!texts.has(item)) {
    const s = item.state, only = list(item.platform), top = object(item.top) || {};
    texts.set(item, [item.id, item.title, item.headline, item.risk, item.description, item.group, item.group_title, areaOf(item), METHOD[item.method], only.length === 1 && `${PLATFORM[only[0]] || only[0]} 전용`, item.masvs, ...list(item.maswe), ...list(item.mastg),
      ...list(item.mtop10), ...list(item.tags), top.name, top.value, s.note, s.auto_summary, ...list(s.evidence), ...results(item).flatMap(([name, r]) => [name, foundBy(name), r.summary, ...list(r.evidence)]), ...list(s.pinned).flatMap((p) => [p.ref, p.label, p.note])].filter(Boolean).join('\n').toLowerCase());
  }
  return texts.get(item);
}

/* 문장 단위로 나눔. 한글로 끝나는 마침표만 보므로 파일 이름과 '..' 은 나뉘지 않음 */
export const sentences = (text) => String(text || '').split(/(?<=[가-힣)”"]\.)\s+/).map((part) => part.trim()).filter(Boolean);

/* 점검 절차 글을 묶음으로 나눔: [공통], [Android], [iOS], [자동]. 다른 플랫폼의 절차는 뺌 */
export function procedure(howto, platform) {
  const other = Object.keys(PLATFORM).filter((key) => key !== platform).map((key) => PLATFORM[key]), out = [];
  for (const line of String(howto || '').split('\n').map((part) => part.trim()).filter(Boolean)) {
    const [, name = '', text] = /^(?:\[([^\]\n]{1,30})\]\s*)?(.*)$/s.exec(line);
    if (!other.includes(name)) out.push({ name: name === '자동' ? '도구가 하는 점검' : name, steps: sentences(text) });
  }
  return out;
}

/* 표에 넣을 만큼 자른 값. 노출된 부분이 뒤에 있으면 그 자리부터 보임 */
export function clip(value, spans, limit = VALUE) {
  const text = String(value ?? ''), marks = list(spans), first = marks[0], from = first && first[1] > limit ? Math.max(0, first[0] - 40) : 0;
  if (text.length <= limit) return { text, spans: marks, size: text.length, cut: false };
  const chars = /[\ud800-\udfff]/.test(text) ? Array.from(text) : text, part = chars.slice(from, from + limit), lead = from ? '… ' : '';
  return { text: `${lead}${typeof part === 'string' ? part : part.join('')}${from + limit < chars.length ? ' …' : ''}`, spans: marks.filter(([a]) => a < from + limit).map(([a, b]) => [a - from + lead.length, Math.min(b, from + limit) - from + lead.length]), size: chars.length, cut: true };
}

/* ───── 상태 ───── */
let pane = null, timer = 0, selected = '', reads = 0;
const details = new Map(), loading = new Set(), busy = new Set(), drafts = new Map(), folds = new Map(), nextRun = new Map(), pinned = new Map();
const current = () => store.items.get(selected) || null;
const online = () => store.conn === 'connected';
const platform = () => String((object(store.snapshot && store.snapshot.target) || {}).platform || 'android');

/* ───── 항목 자료 ───── */
const stamp = (item) => { const s = item.state; return [s.status, s.evaluated_at, s.updated_at, item.finding_count, item.exposed_count].join(); };
const noteNext = (item) => { if (Number.isFinite(item.next_run)) nextRun.set(item.id, Date.now() + item.next_run * 1000); else nextRun.delete(item.id); };

/* 점검할 때마다 기기 로그의 차례가 돌아가도, 같은 근거면 읽던 줄이 제자리에 있게 앞서 본 차례로 둠 */
export function keepOrder(rows, before) {
  const spot = new Map(before.map((one, i) => [rowKey(one), i]));
  if (rows.length !== before.length || !rows.every((one) => spot.has(rowKey(one)))) return rows;
  return [...rows].sort((a, b) => spot.get(rowKey(a)) - spot.get(rowKey(b)));
}

/* 근거와 설명은 고른 항목만 읽음. 보이는 내용이 같으면 rev 를 그대로 두어 다시 그리지 않음 (고른 글자가 풀리지 않게). 시각이 든 원문 줄은 펼칠 때 새로 읽음 */
async function load(key, again = false) {
  const item = store.items.get(key), had = details.get(key);
  if (!item || loading.has(key) || (!again && had && !had.error && had.stamp === stamp(item))) return;
  loading.add(key);
  try {
    const data = await get(`/api/items/${encodeURIComponent(key)}`);
    if (had && had.data) data.findings = keepOrder(list(data.findings), list(had.data.findings));
    const print = JSON.stringify([list(data.findings).map((one) => ({ ...one, raw: '' })), data.findings_total, data.explain]);
    details.delete(key);
    details.set(key, { data, print, rev: had && had.print === print ? had.rev : ++reads, stamp: stamp(item) });
    if (details.size > CACHE) details.delete(details.keys().next().value);
    noteNext(data);
  } catch (error) { details.set(key, { ...had, error: error.message }); } finally { loading.delete(key); }
  if (!pane || key !== selected) return;
  drawDetail();
  if (store.items.get(key) !== item) load(key);
}

/* ───── 글 조각 ───── */
/* 설명 글. 역따옴표 안의 명령과 함수 이름은 고정폭 */
const prose = (text) => String(text ?? '').split(/`([^`\n]+)`/).map((part, i) => (i % 2 ? el('code', null, part) : part));
const steps = (items, cls = '') => (items.length > 1 ? el('ol', { class: ['steps', cls] }, items.map((text) => el('li', null, el('span', null, prose(text))))) : el('p', null, prose(items[0])));
const row = (name, body, note = '') => el('section', { class: 'row' }, el('h2', null, name, note && el('small', null, note)), el('div', null, body));
const word = (text) => (hangul(text) ? 'k' : 'm');

/* 접는 구역. 열린 상태를 항목마다 기억하고, 내용은 처음 열 때 만듦 */
function fold(name, heading, note, build, first = false) {
  const key = `${selected} ${name}`;
  const node = el('details', { class: 'more', open: folds.get(key) ?? first }, el('summary', { 'data-key': `fold ${name}` }, icon('car', 12, 'car'), heading, note && el('small', null, note)));
  const open = () => { if (node.open && node.childElementCount === 1) node.append(el('div', { class: 'more-b' }, build())); };
  node.addEventListener('toggle', () => { folds.set(key, node.open); open(); });
  open();
  return node;
}

/* 긴 글은 앞부분만 보이고 펼침 */
function longText(name, text, limit = 260) {
  if (text.length <= limit) return el('p', { class: 'sum' }, text);
  const key = `${selected} ${name}`, body = el('span'), button = el('button', { type: 'button', class: 'link', 'data-key': name });
  const write = () => { const open = Boolean(folds.get(key)); setText(body, open ? text : excerpt(text, limit)); setText(button, open ? '줄여 보기' : '모두 보기'); setAttr(button, 'aria-expanded', String(open)); };
  button.addEventListener('click', () => { folds.set(key, !folds.get(key)); write(); });
  write();
  return el('p', { class: 'sum' }, body, ' ', button);
}

/* ───── 가운데: 설명과 근거 ───── */
function drawDetail() {
  const item = current(), got = details.get(selected), data = got && got.data;
  pane.classList.toggle('off', !item);
  $('#vd-judge', pane).hidden = !item;
  if (!item) { for (const part of ['head', 'body', 'tail']) draw($(`#vd-${part}`, pane), [part, selected], () => (part === 'body' ? emptyState(selected ? `${excerpt(selected, 40)} 항목 없음` : '고른 항목 없음', '왼쪽 목록에서 항목을 고르면 내용 표시') : null)); return; }
  const tool = item.state.locked ? toolVerdict(item) : '', now = statusOf(item);
  /* 직접 양호로 바꿔도 도구가 찾은 근거의 설명은 남김 */
  const kind = ['pass', 'na'].includes(now) && RANKED.includes(tool) ? tool : now, known = data && (object(data.explain) || {});
  draw($('#vd-head', pane), [item.id, isManual(item), shownStatus(item), now, tool, item.state.locked, headline(item), item.title, item.severity, kind, ownNote(item), item.state.auto_summary, item.state.locked && item.state.updated_by], () => head(item, now, tool, kind));
  draw($('#vd-body', pane), data ? [item.id, kind, isManual(item), now, item.state.locked, got.rev, item.suspect, item.finding_count, results(item).map(([name, r]) => [name, r.status, r.quiet, isWeak(item, kind) || kind === 'error' ? r.summary : '']), folds.get(`${item.id} rows`), logPlace()] : [item.id, got && got.error], () => (data ? body(item, data, known, kind) : got && got.error ? errorState('항목 내용을 읽지 못함', got.error, () => load(item.id, true)) : loadingState('근거를 읽는 중')));
  drawControls(item, tool);
  drawTail(item, data, kind);
}

function head(item, now, tool, kind) {
  const only = list(item.platform), changed = tool && tool !== now, note = ownNote(item), auto = String(item.state.auto_summary || '');
  return [
    el('div', { class: 'top' }, resultOf(item), RANKED.includes(kind) ? severityLabel(item.severity, true) : el('span', { class: 'sev' }, `심각도 ${SEVERITY[item.severity] || item.severity}`), el('span', { class: 'm' }, item.id), el('span', null, areaOf(item)),
      only.length === 1 && tag(`${PLATFORM[only[0]] || only[0]} 전용`), !list(item.checks).length && tag('직접 확인하는 항목', '도구가 자동으로 점검할 수 없어 사람이 확인해 판정하는 항목')),
    el('h1', null, headline(item)),
    item.title !== headline(item) && el('p', { class: 'nm' }, item.title),
    item.state.locked && (changed || auto) && el('div', { class: 'jn' },
      el('p', null, changed ? ['도구 판정 ', statusBadge(tool), ' 내 판정 ', statusBadge(now)] : [el('b', null, '직접 확인해 고정한 판정')], el('span', { class: 'why' }, note ? `이유: ${excerpt(note, 200)}` : changed ? '바꾼 이유를 비고에 적으면 보고서에 함께 표시' : '자동 점검이 바꾸지 않음')),
      auto && el('div', null, el('b', null, '도구가 적은 결과'), longText('auto', auto))),
  ];
}

/* 수동 점검표에서는 확인필요와 미점검이 모두 남은 일이므로 '남음' 으로 적음 */
const wordOf = (manual, status) => (manual && ['review', 'pending'].includes(status) ? '남음' : STATUS[status] || status);
export const resultOf = (item) => (wordOf(isManual(item), shownStatus(item)) === '남음' ? el('span', { class: 'v left' }, '남음') : statusBadge(item));

function body(item, data, known, kind) {
  const { told: ran, none } = splitResults(item), found = list(data.findings), weak = isWeak(item, kind), manual = isManual(item);
  const what = known.what || item.description, check = sentences(known.retest), hand = manual || ['review', 'pending', 'error'].includes(kind);
  const todo = hand && row('확인할 것', [check.length ? steps(check) : el('p', null, '아래 점검 절차를 따라 확인'), el('p', { class: 'dim after' }, '확인한 뒤 제목 아래에서 판정. 문제가 있으면 취약, 없으면 양호, 이 앱에 없는 기능이면 해당없음')]);
  const ask = kind === 'fail' ? ['무슨 취약점인가', '왜 취약한가'] : ['어떤 문제일 수 있나', '왜 위험한가'];
  const evidence = found.length > 0 && [table(item, found, kind), data.findings_total > found.length && el('p', { class: 'dim after' }, `근거 ${count(data.findings_total)}건 가운데 앞의 ${count(found.length)}건 표시. 나머지는 아래 점검별 결과의 증적에서 확인`)];
  const suspects = leadsOf(item), lead = manual && suspects > 0, other = data.findings_total - suspects;        // 수동 점검표의 의심 근거는 목록과 같은 말(단서)로 적음
  const note = !found.length ? '' : lead ? `${count(suspects)}건${other ? `, 참고할 근거 ${count(other)}건` : ''}` : `${count(data.findings_total)}건${suspects && other ? `, 이 중 의심 근거 ${count(suspects)}건` : ''}`;
  return [
    kind === 'na' && row('적용하지 않은 이유', el('p', null, whyNot(item))),
    (what || known.why) && el('div', { class: ['two', kind === 'review' && 'rv', !RANKED.includes(kind) && 'plain', !known.why && 'one'] }, el('div', null, el('h2', null, ask[0]), el('p', null, prose(what))), known.why && el('div', null, el('h2', null, ask[1]), el('p', null, prose(known.why)))),
    kind === 'error' && row('점검 오류', el('ul', { class: 'plain-l' }, ran.filter(([, r]) => r.status === 'error').map(([name, r]) => el('li', null, el('b', null, foundBy(name)), ' ', sentence(r.summary))))),
    weak && todo,
    weak && ran.length > 0 && row('도구가 확인한 것', el('ul', { class: 'plain-l' }, ran.map(([name, r]) => el('li', null, el('b', null, foundBy(name)), ' ', excerpt(sentence(r.summary), 400))))),
    weak && !manual && !ran.length && row('도구가 확인한 것', el('p', null, none.length ? '자동 점검만으로는 문제가 있는지 알 수 없는 항목' : list(item.checks).length ? '이 앱과 기기에서 실행할 수 있는 자동 점검이 없음' : '자동 점검이 없는 항목, 직접 확인해 판정')),
    evidence ? row(lead ? '자동으로 찾은 단서' : weak || kind === 'na' ? '참고할 근거' : '이 앱에서 찾은 근거', evidence, note)
      : (kind === 'fail' || (kind === 'review' && !weak) || kind === 'pending') && row('이 앱에서 찾은 근거', el('p', null, kind === 'pending' && !ran.length && !none.length ? '아직 점검하지 않음' : item.state.locked ? '자동으로 찾은 근거 없음, 직접 확인해 판정' : '자동으로 찾은 근거 없음, 직접 확인 필요')),
    !weak && todo,
    RANKED.includes(kind) && !weak && [
      list(known.attack).length > 0 && row('어떻게 악용되나', steps(list(known.attack), 'hurt')),
      (known.impact || item.risk) && row('예상 피해', el('p', null, prose(known.impact || item.risk))),
      (list(known.fix).length > 0 || known.code) && row('고치는 방법', [list(known.fix).length > 0 && el('ul', { class: 'fix' }, list(known.fix).map((text) => el('li', null, prose(text)))), code(known.code)]),
    ],
    kind === 'fail' && check.length > 0 && row('다시 확인하는 방법', steps(check)),
  ];
}

function whyNot(item) {
  const only = list(item.platform);
  if (only.length && !only.includes(platform())) return `${only.map((one) => PLATFORM[one] || one).join(', ')} 전용 항목이라 이번 ${PLATFORM[platform()] || platform()} 점검 대상이 아님`;
  return item.state.locked ? ownNote(item) || '점검자가 이 앱에 해당하지 않는다고 판정. 이유를 비고에 적으면 보고서에 함께 표시' : String(item.state.auto_summary || '이 앱에 해당하지 않는 항목');
}

function code(sample) {
  if (!object(sample) || !(sample.bad || sample.good)) return null;
  const part = (name, text, cls) => text && [el('h3', null, name, el('span', null, sample.lang || ''), copyButton(String(text))), el('pre', { class: cls }, String(text).replace(/\n+$/, ''))];
  return el('div', { class: 'diff' }, part('문제가 되는 코드 예시', sample.bad, 'b'), part('고친 코드 예시', sample.good, 'g'));
}

/* ───── 근거 표 ───── */
const CALLER = /\(([^():]+):(\d+)\)\s*$/;
const rowKey = (one) => [one.check, one.where, one.name, String(one.value).slice(0, 80)].join('|');

function table(item, rows, kind) {
  const all = Boolean(folds.get(`${item.id} rows`)), more = rows.length - ROWS;
  const open = () => { folds.set(`${item.id} rows`, !all); drawDetail(); };
  return [el('div', { class: 'ev' }, el('table', { class: 'g' },
    el('thead', null, el('tr', null, ['위치', '이름', '값', ''].map((name, i) => el('th', { scope: 'col', class: ['w', 'n', 'val', 'act'][i] }, name || el('span', { class: 'offscreen' }, '자세히'))))),
    el('tbody', null, (all ? rows : rows.slice(0, more > 2 ? ROWS : rows.length)).map((one, i) => finding(item, one, i, kind))))),
  more > 2 && el('button', { type: 'button', class: 'link after', 'data-key': 'rows', 'aria-expanded': String(all), on: { click: open } }, all ? '앞의 근거만 보기' : `나머지 ${count(more)}건 보기`)];
}

/* 기기 로그를 읽은 저장소 표. 로그를 읽지 않았으면 null */
const logPlace = () => { const file = list(store.stores && store.stores.stores).flatMap((one) => list(one.files)).find((one) => one.kind === 'log'); return file ? file.path : null; };

function finding(item, one, i, kind) {
  const logs = LOGS.includes(one.check) && logPlace(), value = clip(one.value, one.spans), key = `${item.id} row ${rowKey(one)}`, from = CALLER.exec(one.frame || ''), ref = object(one.ref) || (logs ? { tab: 'stores', path: logs } : null), panel = `ev-${i}`;
  const link = refLink(ref), file = ref && ref.tab === 'code' && ref.file ? `${ref.file}${ref.line ? `:${ref.line}` : ''}` : '';
  const toggle = el('button', { type: 'button', class: 'tg', 'data-key': key, 'aria-expanded': 'false', 'aria-controls': panel, 'aria-label': `${one.where} ${one.name} 근거 자세히`, 'data-tip': '자세히', on: { click: () => { folds.set(key, !folds.get(key)); more(); } } }, icon('car', 12, 'car'));
  if (link) { const tip = link.textContent; setText(link, one.where); link.dataset.key = `${key} link`; link.dataset.tip = tip; link.setAttribute('aria-label', `${one.where}, ${tip}`); }
  const main = el('tr', null,
    el('td', { class: ['loc', word(one.where)] }, link || one.where, from && el('span', { class: 'by' }, `${from[1]} ${from[2]}줄에서 호출`)),
    el('td', { class: word(one.name) }, one.name),
    el('td', { class: ['val', fontOf(one.value)] }, marked(value.text, value.spans), value.cut && el('span', { class: 'by' }, `전체 ${count(value.size)}자`), one.status !== kind && RESULT[one.status] && el('span', { class: 'by' }, statusBadge(one.status))),
    el('td', { class: 'act' }, toggle));
  const extra = el('tr', { class: 'sub', id: panel, hidden: true }, el('td', { colspan: 4 }));
  const more = () => {
    const on = Boolean(folds.get(key));
    setAttr(toggle, 'aria-expanded', String(on));
    extra.hidden = !on;
    const { raw } = list(((details.get(item.id) || {}).data || {}).findings).find((next) => rowKey(next) === rowKey(one)) || one;
    if (on && !extra.firstChild.firstChild) extra.firstChild.append(el('dl', { class: 'kv' }, [['값', valueField({ value: one.value, spans: one.spans })], file && ['파일', [el('span', { class: 'm' }, file), ' ', copyButton(file, '경로 복사')]], one.frame && ['호출한 코드', el('span', { class: 'm' }, one.frame)],
      ['찾은 방법', [foundBy(one.check), ' ', el('span', { class: 'm dim' }, one.check), ' ', statusBadge(RESULT[one.status] ? one.status : 'review')]], raw && ['점검이 남긴 줄', valueField({ value: raw, limit: 1200 })]].filter(Boolean).map(([name, content]) => [el('dt', null, name), el('dd', null, content)])));
  };
  more();
  return [main, extra];
}

/* ───── 아래: 지정한 증적, 관련된 곳, 도구의 기록 ───── */
function drawTail(item = current(), data = (details.get(selected) || {}).data, kind = statusOf(item)) {
  const s = item.state, pins = list(s.pinned).filter(object), files = list(item.files), { none } = splitResults(item), hush = new Set(none.map(([name]) => name)), specs = list(item.checks).filter((spec) => !hush.has(spec.name)), plan = procedure(item.howto, platform());
  const notes = list(data && data.notes).filter((text) => !String(text).startsWith('증적 파일:')), calls = hookCalls(item), flows = flowResults(item);
  const bare = isManual(item) || (kind === 'review' && !item.suspect) || (['pending', 'error'].includes(kind) && !specs.length), known = (data && object(data.explain)) || {}, found = list(data && data.findings);
  const places = placesOf(item, data), same = data ? sameFile(item, found) : [];
  draw($('#vd-tail', pane), [item.id, pins.map((pin) => [pin, presence(pin)]), files, specs.map((one) => [one.name, one.interval]), results(item).map(([name, r]) => [name, r.status, r.quiet, r.ts, r.stale]), notes, calls.map((e) => [eventRef(e), e.count]), flows.length && flows.map(([, , ids]) => ids.map((one) => Boolean(flowOf(one)))), s.history, item.howto, bare,
    known.basis, known.cwe, item.severity, item.tags, item.refs, places, same.map((one) => [one.id, headline(one)])], () => [
    pins.length > 0 && row('직접 지정한 증적', el('ul', { class: 'pins' }, pins.map((pin) => pinRow(item, pin)))),
    (places.length > 0 || same.length > 0) && row('함께 볼 곳', related(places, same)),
    files.length > 0 && fold('files', '증적 파일', `${count(files.length)}개`, () => evidenceFiles(files), files.some((file) => isImage(file.path))),
    plan.length > 0 && fold('howto', '자세한 점검 절차', '', () => plan.map(({ name, steps: parts }) => el('div', { class: 'plan' }, name && el('h3', null, name), steps(parts))), bare),
    specs.length > 0 && fold('checks', '점검별 결과', tallyResults(item, specs), () => specs.map((spec) => checkResult(item, spec))),
    none.length > 0 && fold('quiet', `찾았으나 나오지 않은 것 ${count(none.length)}개`, '문제가 없다는 뜻이 아님', () => el('ul', { class: 'plain-l' }, none.map(([name, r]) => el('li', null, el('b', null, foundBy(name)), ' ', excerpt(sentence(r.summary), 400))))),
    notes.length > 0 && fold('notes', '점검 범위와 조건', `${count(notes.length)}줄`, () => el('ul', { class: 'plain-l dim' }, notes.map((text) => el('li', null, text)))),
    calls.length > 0 && fold('hooks', '이 항목의 후킹 기록', `최근 ${count(calls.length)}건`, () => el('ul', { class: 'obs' }, calls.map(hookCall))),
    flows.length > 0 && fold('flows', '이 항목의 통신 기록', `${count(flows.reduce((sum, [, , ids]) => sum + ids.length, 0))}건`, () => flows.map(flowResult)),
    list(s.history).length > 0 && fold('history', '판정 이력', `${count(s.history.length)}건`, () => el('ul', { class: 'hist' }, list(s.history).filter(object).toReversed().map(historyRow))),
    fold('about', '심각도 이유, 점검 방법, 기준', String(item.masvs || ''), () => el('div', { class: 'about' }, [
      known.basis && RANKED.includes(kind) && [el('h2', null, `심각도를 ${toward(SEVERITY[item.severity] || String(item.severity))} 본 이유`), el('p', null, prose(known.basis))],
      methods(item, found), standards(item, known)].filter(Boolean).map((part) => el('section', null, part)))),
  ]);
}

/* 지정한 증적. 서버가 지웠거나 이전 세션의 기록이면 열 수 없음을 알림 */
function presence(pin) {
  const ref = String(pin.ref || ''), key = `${pin.kind} ${ref}`;
  if (pin.kind === 'flow' ? store.flows.some((flow) => flow.id === ref) : store.hookEvents.some((event) => eventRef(event) === ref)) return true;
  if (!pinned.has(key)) { pinned.set(key, null); findPin(pin.kind, ref).then((found) => { pinned.set(key, found); if (pane && current()) drawTail(); }); }
  return pinned.get(key);
}

async function findPin(kind, ref) {
  try {
    if (kind === 'flow') { await get(`/api/flows/${encodeURIComponent(ref)}`); return true; }
    const cut = ref.lastIndexOf(':'), seq = Number(ref.slice(cut + 1));
    if (!Number.isInteger(seq) || seq <= 0 || ref.slice(0, cut) !== ((store.hooks && store.hooks.session_id) || '')) return false;
    return list((await get(`/api/hooks/events?since=${seq - 1}&limit=1`)).events).some((event) => Number(event.seq) === seq);
  } catch (error) { return error.status === 404 ? false : null; }
}

function pinRow(item, pin) {
  const flow = pin.kind === 'flow', ref = String(pin.ref || ''), gone = presence(pin) === false;
  const unpin = async () => {
    const yes = await confirmDialog({ title: '지정한 증적 해제', body: [`${item.id}에 지정한 ${flow ? '요청' : '후킹 기록'} ${pin.label || ref}`, '기록은 지워지지 않고 이 항목과의 연결만 풀림'], yes: '해제' });
    if (yes && await change(item, pathOf(item, 'pins'), { action: 'unpin', kind: pin.kind, ref }, '증적 해제 실패')) toast(`${item.id} 증적 지정 해제`);
  };
  return el('li', null, el('b', null, flow ? '요청' : '후킹'), el('div', null, el('span', { class: 'm' }, pin.label || ref), pin.note && el('p', null, pin.note),
    el('p', { class: 'dim' }, [pin.label && ref, pin.ts && `${dateTime(pin.ts)} 지정`].filter(Boolean).join(', ')),
    gone && el('p', { class: 'gone' }, flow ? '요청 기록이 지워져 화면에서 열 수 없음. 결과 폴더의 flows/flows.jsonl에서 확인' : '지난 후킹 세션이거나 지워진 기록이라 화면에서 열 수 없음. 결과 폴더의 hooks 아래 세션 폴더에서 확인')),
  el('span', { class: 'r' }, !gone && refLink(flow ? { tab: 'flows', id: ref } : { tab: 'hooks', ref }), el('button', { type: 'button', class: 'link', 'data-key': `unpin ${pin.kind} ${ref}`, on: { click: unpin } }, '해제')));
}

function fileLink(file) {
  const path = String(file.path || file), url = evidenceUrl(file), name = path.split(/[\\/]/).pop();
  return url ? el('a', { class: 'link m', href: url, target: '_blank', rel: 'noopener noreferrer', title: path }, name) : el('span', { class: 'm' }, path);
}

function evidenceFiles(files) {
  const picture = (file) => {
    const image = el('img', { src: evidenceUrl(file), alt: `${foundBy(file.check)} 그림 ${file.path.split('/').pop()}`, loading: 'lazy' });
    const frame = el('a', { class: 'shot', href: evidenceUrl(file), target: '_blank', rel: 'noopener noreferrer' }, image);
    image.addEventListener('error', () => fill(frame, el('span', { class: 'gone' }, '파일 없음 (보관 수를 넘겨 지워졌거나 경로가 바뀜)')));
    return el('figure', null, frame, el('figcaption', null, foundBy(file.check), ' ', fileLink(file)));
  };
  const images = files.filter((file) => isImage(file.path) && evidenceUrl(file)), groups = new Map();
  for (const file of files) if (!images.includes(file)) groups.set(foundBy(file.check), [...(groups.get(foundBy(file.check)) || []), file]);
  return [images.length > 0 && el('div', { class: 'shots' }, images.map(picture)), [...groups].map(([name, all]) => el('div', { class: 'files' }, el('h3', null, name, el('span', { class: 'dim' }, `${count(all.length)}개`)), firstOf(`files ${name}`, all, FILES, (file) => el('li', null, fileLink(file)))))];
}

/* 긴 목록은 앞부분만 보이고 펼침 */
function firstOf(name, all, limit, make) {
  const key = `${selected} ${name}`, host = el('ul'), more = el('button', { type: 'button', class: 'link', on: { click: () => { folds.set(key, !folds.get(key)); write(); } } });
  const write = () => { const open = Boolean(folds.get(key)); fill(host, (open ? all : all.slice(0, limit)).map(make)); setText(more, open ? '앞부분만 보기' : `나머지 ${count(all.length - limit)}개 보기`); setAttr(more, 'aria-expanded', String(open)); };
  write();
  return [host, all.length > limit && more];
}

function tallyResults(item, specs) {
  const counts = new Map();
  for (const spec of specs) { const r = (object(item.state.results) || {})[spec.name], name = r ? RESULT[r.status] || r.status : '결과 없음'; counts.set(name, (counts.get(name) || 0) + 1); }
  return [...counts].map(([name, n]) => `${name} ${n}`).join(', ');
}

/* 점검 하나의 판정 표시. 이것만으로 양호로 보지 않는 결과와 지금 앱의 것이 아닌 결과는 어디에 표시하든 그 사실을 붙임 (report.result_label 과 같은 기준) */
export const resultMarks = (r) => [r.status === 'pass' && object(r.data) && r.data.support_only && '보조 근거', r.stale].filter(Boolean).join(', ');
const resultBadge = (r) => [r.status === 'skip' ? el('span', { class: 'dim' }, RESULT.skip) : statusBadge(RESULT[r.status] ? r.status : 'review'), resultMarks(r) && el('span', { class: 'dim' }, ` ${resultMarks(r)}`)];

function checkResult(item, spec) {
  const r = object((object(item.state.results) || {})[spec.name]), data = r ? Object.entries(object(r.data) || {}) : [], lines = r ? list(r.evidence).map(String) : [];
  return el('div', { class: 'ck' }, el('div', { class: 'ck-h' }, el('b', null, foundBy(spec.name)), el('span', { class: 'm dim' }, spec.name), el('span', { class: 'dim' }, spec.interval ? `${spec.interval}초마다` : '한 번'), r && r.ts && el('time', { class: 'dim num', title: dateTime(r.ts, true) }, clock(r.ts)),
    el('span', { class: 'r' }, r ? resultBadge(r) : el('span', { class: 'dim' }, '결과 없음'))),
  r && r.summary && longText(`sum ${spec.name}`, sentence(r.summary), 400),
  (lines.length > 0 || data.length > 0) && fold(`raw ${spec.name}`, '증적 원문과 자료', `증적 ${count(lines.length)}줄, 자료 ${count(data.length)}개`, () => [lines.length > 0 && valueField({ value: lines.join('\n'), limit: 6000 }),
    data.length > 0 && el('dl', { class: 'kv data' }, data.map(([key, value]) => [el('dt', { class: 'm' }, key), el('dd', null, dataValue(key, value, spec.name))]))]));
}

function dataValue(key, value, check) {
  if (value === null || value === undefined) return '-';
  if (!Array.isArray(value)) return excerpt(typeof value === 'object' ? JSON.stringify(value) : value, DATA_TEXT);
  if (!value.length) return el('span', { class: 'dim' }, '비어 있음');
  const rest = value.length - DATA_LIST, first = value.slice(0, DATA_LIST);
  return [key === 'files' && value.every((one) => typeof one === 'string') ? first.map((path, i) => [i ? ', ' : '', fileLink({ path, check })]) : excerpt(first.map((one) => (object(one) || Array.isArray(one) ? JSON.stringify(one) : String(one))).join(', '), DATA_TEXT), rest > 0 && el('span', { class: 'dim' }, ` 외 ${count(rest)}개`)];
}

/* 이 항목과 연결된 최근 함수 호출: 기록에 적힌 항목이거나, 이 항목의 점검이 쓰는 스크립트의 기록 */
function hookCalls(item) {
  const names = new Set(), out = [], last = (ref) => String(ref).split(':').pop();
  for (const { name = '', params } of list(item.checks)) if (String(name).startsWith('hook.')) for (const refs of [(object(params) || {}).scripts, (object(params) || {}).script]) for (const ref of [refs].flat()) if (ref) names.add(last(ref));
  for (const [name, r] of results(item)) if (name.startsWith('hook.')) for (const one of list((object(r.data) || {}).scripts)) names.add(String(one));
  for (const one of list(store.hooks && store.hooks.scripts)) if (list(one && one.items).includes(item.id)) names.add(one.name);
  for (let i = store.hookEvents.length - 1; i >= 0 && out.length < EVENTS; i -= 1) {
    const event = store.hookEvents[i];
    if (CALLS.includes(event.kind) && (list(event.items).includes(item.id) || event.item === item.id || names.has(String(event.script)))) out.push(event);
  }
  return out;
}

function hookCall(event) {
  const args = list(event.args).map((arg) => (typeof arg === 'object' ? JSON.stringify(arg) : String(arg))).join(', ');
  return el('li', null, el('time', { class: 'dim num' }, clock(eventTime(event))), el('span', { class: 'm' }, excerpt(event.api ? `${event.api}(${args})` : event.summary || event.msg || event.name || event.kind, 300), Number(event.count) > 1 && el('span', { class: 'dim' }, ` ${count(event.count)}번`)), refLink({ tab: 'hooks', ref: eventRef(event) }));
}

const flowOf = (key) => store.flows.find((flow) => flow.id === key);
const flowResults = (item) => results(item).filter(([name]) => name.startsWith('flow.')).map(([name, r]) => [name, r, list((object(r.data) || {}).flow_ids).map(String)]).filter(([, r, ids]) => r.status !== 'skip' || ids.length);

function flowResult([name, r, ids]) {
  const data = object(r.data) || {};
  return el('div', { class: 'ck' }, el('div', { class: 'ck-h' }, el('b', null, foundBy(name)), el('span', { class: 'm dim' }, name), data.session && el('span', { class: 'dim' }, `세션 ${data.session}`), el('span', { class: 'r' }, resultBadge(r))),
    ids.length ? el('ul', { class: 'obs' }, ids.map((key) => { const flow = flowOf(key); return el('li', null, el('time', { class: 'dim num' }, flow ? clock(flow.ts) : ''), el('span', { class: 'm' }, flow ? excerpt(`${flow.method || flow.kind || ''} ${flow.host || ''}${flow.path || ''} ${flow.status ?? ''}`, 300) : key), refLink({ tab: 'flows', id: key })); })) : el('p', { class: 'dim' }, r.summary || '근거로 적힌 요청 없음'));
}

function historyRow(one) {
  const by = String(one.by || '');
  return el('li', null, el('time', { class: 'dim num' }, dateTime(one.ts, true)), statusBadge(String(one.status || 'pending')), el('span', null, [HISTORY[one.kind] || one.kind, by.startsWith('auto') ? '' : BY[by] || by].filter(Boolean).join(', '), one.note && el('p', { class: 'dim' }, excerpt(one.note, 200))));
}

/* ───── 제목 아래: 판정과 비고 ───── */
function drawControls(item = current(), tool = item.state.locked ? toolVerdict(item) : '') {
  drawJudge(item, tool);
  drawNote(item);
  drawNext();
}

function drawJudge(item, tool) {
  const now = statusOf(item), { locked } = item.state, can = online(), checks = list(item.checks).length > 0;
  draw($('#vr-judge', pane), [item.id, isManual(item), now, locked, tool, can, checks, results(item).length > 0], () => [
    el('div', { class: 'judge', role: 'group', 'aria-label': '판정' }, JUDGE.map(([key, letter]) => el('button', { type: 'button', 'data-key': key, 'aria-pressed': String(now === key), 'aria-keyshortcuts': letter, 'data-tip': key === 'review' && isManual(item) ? `아직 확인하지 않은 항목으로 둠 (${letter})` : `${toward(STATUS[key])} 판정하고 고정 (${letter})`, disabled: !can, on: { click: () => judge(key) } }, key === 'review' && isManual(item) ? el('span', { class: 'v left' }, '남음') : statusBadge(key)))),
    checks && el('button', { type: 'button', class: 'btn', 'data-key': 'run', 'aria-keyshortcuts': 'R', disabled: !can, on: { click: rerun } }, '다시 점검'),
    el('button', { type: 'button', class: 'link', id: 'note-open', 'aria-keyshortcuts': 'E', on: { click: writeNote } }, '비고 적기'),
    (now !== 'pending' || results(item).length > 0) && el('button', { type: 'button', class: 'link', 'data-key': 'wipe', disabled: !can, on: { click: wipe } }, '결과 지우기'),
    el('p', { class: 'dim' }, el('span', null, locked ? `${tool ? `도구 판정 ${STATUS[tool] || tool}, ` : ''}내 판정 ${toward(wordOf(isManual(item), now))} 고정` : now === 'pending' || (isManual(item) && now === 'review') ? '아직 판정 없음' : `도구 판정 ${STATUS[now] || now}`), checks && el('span', { class: 'num', id: 'vr-next' })),
    !can && el('p', { class: 'gone' }, '서버 연결이 끊겨 판정을 저장할 수 없음'),
  ]);
}

/* 다음 자동 점검까지 남은 시간 */
function drawNext() {
  const node = pane && $('#vr-next', pane), item = current();
  if (!node || !item) return;
  const at = nextRun.get(item.id), left = at ? Math.ceil((at - Date.now()) / 1000) : 0;
  setText(node, item.running ? '점검 중' : item.queued ? '앞선 점검이 끝나기를 기다리는 중' : item.state.locked ? '고정한 동안 자동 점검 멈춤' : statusOf(item) === 'na' ? '해당 없는 항목이라 자동으로 점검하지 않음' : item.device_wait ? '기기를 연결하면 이어서 점검' : !at ? '주기적으로 다시 점검하지는 않음' : left > 0 ? `${left}초 뒤 자동으로 다시 점검` : '곧 자동으로 다시 점검');
}

/* 비고. 쓰는 중에는 서버 값으로 덮지 않고, 저장하지 않은 글은 다른 항목을 보고 와도 남음 */
function drawNote(item) {
  const box = $('#note', pane), saved = ownNote(item), draft = drafts.get(item.id);
  if (draft === saved) drafts.delete(item.id);
  const next = drafts.has(item.id) ? draft : saved;
  if (box.value !== next) box.value = next;
  setAttr(box, 'aria-label', `${item.id} 비고`);
  const open = Boolean(next) || drafts.has(item.id) || folds.get(`${item.id} note`);
  $('#note-box', pane).hidden = !open;
  if ($('#note-open', pane)) $('#note-open', pane).hidden = Boolean(open);
  $('#note-acts', pane).hidden = !drafts.has(item.id);
  $('#note-save', pane).disabled = !online();
}

function writeNote() {
  if (!current()) return;
  folds.set(`${selected} note`, true);
  drawNote(current());
  $('#note', pane).focus();
}

function typed(event) {
  drafts.set(selected, event.target.value);
  if (current()) drawNote(current());
}

/* 이 항목에 쓴 점검 방법. 근거 없이 확인필요로 끝난 점검은 관찰하지 못한 때도 있어 발견 없음에 넣지 않음 */
export function methodsOf(item, found) {
  const seen = new Set(found.map((one) => one.check)), used = splitResults(item).told;
  const hit = new Map(used.filter(([name, r]) => seen.has(name) || r.status === 'fail').map(([name]) => [foundBy(name), name])), rest = used.filter(([name]) => !hit.has(foundBy(name)));
  const named = (test) => [...new Set(rest.filter(([, r]) => test(r.status)).map(([name]) => foundBy(name)))], broken = named((status) => status === 'error'), open = named((status) => status === 'review');
  return { hit, broken, open, miss: named((status) => !['error', 'review'].includes(status)).filter((name) => !open.includes(name) && !broken.includes(name)) };
}

function methods(item, found) {
  const { hit, miss, open, broken } = methodsOf(item, found);
  if (!hit.size && !miss.length && !open.length && !broken.length) return null;
  return [el('h2', null, hit.size ? '찾은 방법' : '점검한 방법'), [...hit].map(([name, check]) => el('div', { class: 'hw' }, name, el('span', { class: 'm dim' }, check))),
    miss.length > 0 && el('p', { class: 'dim' }, `${hit.size ? '함께 확인, ' : ''}발견 없음: ${miss.join(', ')}`), open.length > 0 && el('p', { class: 'dim' }, `추가 확인 필요: ${open.join(', ')}`), broken.length > 0 && el('p', { class: 'gone' }, `실행 오류: ${broken.join(', ')}`)];
}

/* 근거가 나온 저장소. 파일 목록에 없으면 폴더 위치로 찾음 */
export function storeOf(from, path) {
  if (!object(from)) return null;
  const exact = findFile(from, path);
  if (exact) return exact.store;
  const inside = (text) => String(text || '').replace(/^\/data\/(?:data|user\/\d+)\/[^/]+\//, '').replace(/\/+$/, '');
  const under = (one) => { const dir = inside(one.path); return dir && inside(path).startsWith(`${dir}/`) ? dir.length : 0; };
  return list(from.stores).filter(under).sort((a, b) => under(b) - under(a))[0] || null;
}

/* 저장소 탭이 읽은 노출된 값 가운데 이 항목의 근거에 없는 저장소. iOS 는 점검이 저장 파일을 열지 않아 근거에 값이 나오지 않음 */
export const exposedElsewhere = (from, id, known) => list(object(from) && from.stores).filter((one) => Number(one.exposed) > 0 && list(one.items).includes(id) && !known.has(one.id));

function placesOf(item, data) {
  const places = new Map();
  for (const { ref } of list(data && data.findings)) {
    if (!object(ref) || ref.tab !== 'stores') continue;
    const one = storeOf(store.stores, String(ref.path)), key = one ? one.id : ref.path;
    places.set(key, { key, name: one ? one.name : ref.path, unit: '근거', n: ((places.get(key) || {}).n || 0) + 1, href: one ? formatHash('stores', [one.id]) : refHash(ref) });
  }
  const more = data ? exposedElsewhere(store.stores, item.id, places).map((one) => ({ key: one.id, name: one.name, unit: '표시된 값', n: one.exposed, href: formatHash('stores', [one.id]) })) : [];
  return [...places.values(), ...more];
}

/* 근거가 나온 저장소와 값이 노출된 저장소, 같은 파일에서 나온 다른 항목 */
const related = (places, same) => el('div', { class: 'near' },
  places.map((one) => el('a', { class: 'rl', href: one.href, 'data-key': `store ${one.key}` }, el('span', { class: 'link' }, one.name), el('span', { class: 'dim num' }, `${one.unit} ${count(one.n)}`))),
  same.map((one) => el('p', { class: 'sib' }, itemLink(one.id), ' ', headline(one), el('span', { class: 'dim' }, ' 같은 파일'))));

/* 같은 소스 파일에서 근거가 나온 취약, 확인필요 항목 */
export function sameFile(item, findings, items = store.items.values()) {
  const files = new Set(list(findings).map((one) => object(one.ref)).filter((ref) => ref && ref.tab === 'code' && ref.file).map((ref) => `${ref.file}:`.toLowerCase()));
  return files.size ? [...items].filter((one) => one.id !== item.id && RANKED.includes(statusOf(one)) && [...files].some((file) => searchText(one).includes(file))).sort((a, b) => unproven(a) - unproven(b) || byOrder(a, b)).slice(0, 4) : [];
}

function standards(item, known) {
  const all = object(store.snapshot && store.snapshot.standards) || {}, link = (href, text, tip) => el('a', { class: 'link', href, target: '_blank', rel: 'noopener noreferrer', 'data-tip': tip }, text);
  const one = (key) => { const info = object(all[key]) || {}, tip = info.title && info.title !== key ? info.title : null; return el('dd', null, info.url ? link(info.url, key, tip) : el('span', { 'data-tip': tip }, key)); };
  const rows = STANDARDS.map(([key, name, about]) => [name, about, [item[key] ?? known[key]].flat().filter(Boolean)]);
  const covers = list(item.tags).filter((text) => String(text).startsWith('covers:')).map((text) => String(text).slice(7)), tags = list(item.tags).filter((text) => !String(text).startsWith('covers:')), refs = list(item.refs).filter((ref) => !rows.some(([, , ids]) => ids.some((key) => (all[key] || {}).url === ref)));
  return [el('h2', null, '기준'), el('dl', { class: 'std' }, [...rows, ['점검 코드', '함께 확인하는 점검', covers], ['태그', '', tags]].filter(([, , ids]) => ids.length).map(([name, about, ids]) => [el('dt', null, name, about && el('small', null, about)), el('div', null, ids.map(one))]),
    refs.length > 0 && [el('dt', null, '참고'), el('div', null, refs.map((ref) => el('dd', null, link(ref, String(ref).replace(/^https?:\/\//, '')))))])];
}

/* ───── 판정과 실행 ───── */
/* 요청을 보내고 돌려받은 항목을 바로 반영. 같은 항목의 요청은 한 번에 하나. caught 가 true 를 돌려주면 오류를 알리지 않음 */
async function change(item, path, data, what, caught = null) {
  if (busy.has(item.id)) return false;
  busy.add(item.id);
  try {
    const next = await post(path, data);
    if (object(next.state)) applyEvent({ type: 'item', item: next });
    return true;
  } catch (error) {
    if (!(caught && caught(error))) toast(`${item.id} ${what}: ${error.message}`);
    return false;
  } finally { busy.delete(item.id); }
}

const pathOf = (item, name) => `/api/items/${encodeURIComponent(item.id)}/${name}`;
const statusPath = (item) => pathOf(item, 'status'), runPath = (item) => pathOf(item, 'run');

/* 저장이 끝난 비고는 쓰던 글에서 지움. 그 사이 더 쓴 글은 남김 */
function settle(key, note) {
  if (drafts.get(key) === note) drafts.delete(key);
  if (pane && current()) drawNote(current());
}

async function judge(next) {
  const item = current(), manual = item && isManual(item);
  if (!item) return;
  const before = { now: statusOf(item), locked: Boolean(item.state.locked), ran: results(item).some(([, r]) => r.status !== 'skip'), note: ownNote(item) }, note = drafts.get(item.id) ?? null;
  if (before.now === next && before.locked && note === null) { toast(`${item.id} 이미 ${toward(wordOf(manual, next))} 고정한 판정`); return; }
  if (!await change(item, statusPath(item), { status: next, note, by: 'dashboard' }, '판정 저장 실패')) return;
  settle(item.id, note);
  const after = store.items.get(item.id), moved = after && isManual(after) !== manual ? `, ${toward(manual ? '취약점' : '수동 점검표')} 옮김` : '';
  toast(before.now === next ? `${item.id} ${wordOf(manual, next)} 판정을 고정` : `${item.id} 판정을 ${wordOf(manual, before.now)}에서 ${toward(wordOf(manual, next))} 변경${moved}`, () => undo(item.id, before, note));
}

/* 되돌리기: 이전 판정으로 바꾸고, 고정하지 않았던 항목은 고정을 풀어 도구가 다시 판정. 함께 저장한 비고는 저장 전 글로 돌려놓음 */
async function undo(key, before, note) {
  const item = store.items.get(key), again = !before.locked && before.ran;
  if (!item) return;
  if (before.now !== 'error' && !await change(item, statusPath(item), { status: before.now, note: before.note, by: 'dashboard' }, '되돌리기 실패')) return;
  if (note !== null && !drafts.has(key)) drafts.set(key, note);
  if (again && before.now !== 'pending' && !await change(item, `${runPath(item)}?unlock=true`, undefined, '다시 점검 실패')) return;
  if (pane && current()) drawNote(current());
  toast(`${key} 판정을 ${toward(STATUS[before.now] || before.now)} 되돌림${again ? ', 도구가 다시 점검' : ''}`);
}

async function saveNote() {
  const item = current(), note = item ? drafts.get(item.id) : undefined;
  if (note === undefined || !await change(item, statusPath(item), { status: null, note, by: 'dashboard' }, '비고 저장 실패')) return;
  settle(item.id, note);
  toast(`${item.id} 비고 ${note.trim() ? '저장' : '지움'}`);
}

/* 다시 점검. 고정한 판정은 확인을 받고 풂. 그 사이 다른 화면에서 고정했으면(409) 다시 물음 */
async function rerun() {
  const item = current();
  if (!item) return;
  if (!list(item.checks).length) { toast(`${item.id} 자동 점검이 없는 항목, 직접 확인해 판정`); return; }
  if (item.running || item.queued) { toast(`${item.id} 이미 점검 중`); return; }
  let ask = Boolean(item.state.locked), done = false;
  if (!ask) done = await change(item, runPath(item), undefined, '다시 점검 실패', (error) => { ask = error.status === 409; return ask; });
  if (ask && await confirmDialog({ title: `${item.id} 고정을 풀고 다시 점검`, body: [`직접 정한 판정(${STATUS[statusOf(store.items.get(item.id))]})을 풀고 도구의 판정으로 바꿈. 비고는 그대로 남음`, '도구가 낼 결과가 없으면 지금 판정을 유지'], yes: '풀고 다시 점검' })) done = await change(item, `${runPath(item)}?unlock=true`, undefined, '다시 점검 실패');
  if (done) toast(`${item.id} 다시 점검 시작`);
}

async function wipe() {
  const item = current();
  if (!item) return;
  const body = ['점검 결과, 증적, 비고를 지우고 미점검으로 바꿈. 되돌릴 수 없음', `판정 이력과 저장된 증적 파일은 남음${list(item.checks).length ? '. 자동 점검이 있는 항목은 곧 다시 점검' : ''}`];
  if (!await confirmDialog({ title: `${item.id} 결과 지우기`, body, yes: '지우기', danger: true }) || !await change(item, statusPath(item), { status: 'pending', note: null, by: 'dashboard' }, '결과 지우기 실패')) return;
  settle(item.id, drafts.get(item.id));
  toast(`${item.id} 결과를 지우고 미점검으로 바꿈`);
}

/* ───── 두 탭의 목록에서 함께 쓰는 이동 ───── */
/* 위아래 이동. 줄은 data-id 를 가진 링크. 뒤로 가기에는 남기지 않음 */
export function walkList({ tab, host, order, selected: now, to }) {
  const at = order.indexOf(now), next = order[Math.max(0, Math.min(order.length - 1, to === 'first' ? 0 : to === 'last' ? order.length - 1 : at < 0 ? 0 : at + to))];
  if (!next) return;
  const inside = host.contains(document.activeElement);
  if (next !== now) go(tab, [next], {}, { replace: true });
  const node = $(`[data-id="${CSS.escape(next)}"]`, host);
  if (!node) return;
  node.scrollIntoView({ block: 'nearest' });
  if (inside) node.focus({ preventScroll: true });
}

export function listKeys(event, step) {
  const move = { Home: 'first', End: 'last', PageDown: 10, PageUp: -10 }[event.key];
  if (!move || event.ctrlKey || event.metaKey || event.altKey) return;
  event.preventDefault();
  step(move);
}

/* ───── 내용 칸 ───── */
/* 두 탭이 함께 쓰는 단축키 */
export const itemKeys = [
  { show: JUDGE.map(([, letter]) => letter), label: '판정', on: Object.fromEntries(JUDGE.map(([key, letter]) => [`Key${letter}`, () => judge(key)])) },
  { show: ['E'], label: '비고', on: { KeyE: writeNote } },
  { show: ['R'], label: '다시 점검', on: { KeyR: rerun } },
];

/* 내용을 읽는 중의 방향키는 스크롤에 씀 */
const readKeys = (event) => { if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End'].includes(event.key)) event.stopPropagation(); };

export function itemPane() {
  const note = el('textarea', { class: 'note', id: 'note', placeholder: '확인한 내용 적기', on: { input: typed, keydown: (event) => { if (event.ctrlKey && event.key === 'Enter') { event.preventDefault(); saveNote(); } } } });
  const control = el('div', { id: 'vd-judge' }, el('div', { id: 'vr-judge' }), el('div', { id: 'note-box', hidden: true }, note,
    el('div', { class: 'acts', id: 'note-acts', hidden: true }, el('button', { type: 'button', class: 'btn', id: 'note-save', 'data-tip': 'Ctrl+Enter', on: { click: saveNote } }, '비고 저장'), el('button', { type: 'button', class: 'link', on: { click: () => { drafts.delete(selected); drawNote(current()); note.focus(); } } }, '취소'), el('span', { class: 'dim' }, '저장 전'))));
  pane = el('div', { class: 'vd-m scroll', id: 'vd', tabIndex: 0, role: 'region', 'aria-label': '항목 내용', 'data-scroll': 'main', on: { keydown: readKeys } }, el('div', { id: 'vd-head' }), control, el('div', { id: 'vd-body' }), el('div', { id: 'vd-tail' }));
  for (const item of store.items.values()) if (!nextRun.has(item.id)) noteNext(item);
  timer = setInterval(drawNext, 1000);
  return pane;
}

export function showItem(key) {
  if (key !== selected) { selected = key; pane.scrollTop = 0; }
  drawDetail();
  load(selected);
}

export function updateItem(changes) {
  const items = changes.has('snapshot') ? null : changes.get('items');
  if (changes.has('snapshot')) pinned.clear();
  if (items !== undefined) {
    for (const key of items || store.items.keys()) if (store.items.has(key)) noteNext(store.items.get(key));
    if (!items || items.has(selected)) { drawDetail(); load(selected); }
  } else if (changes.has('conn') && current()) drawControls();
  if (!current()) return;
  if (changes.has('events') || changes.has('hooks') || changes.has('flows')) drawTail();
  if (changes.has('stores')) drawDetail();
}

export function closeItem() {
  clearInterval(timer);
  pane = null;
}
