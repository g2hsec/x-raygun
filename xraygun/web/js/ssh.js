/* 탈옥한 iOS 기기의 SSH 계정: 등록, 연결 확인, 이 프로젝트에서 쓸 계정 고르기, 저장소 읽기. 비밀번호는 서버로 보낸 뒤 화면에 남기지 않음.
   쓰는 곳은 기기 탭. const view = sshView(); 끝낼 때 view.destroy() */
import { get, post, remove } from './api.js';
import { clear, draw, el, setText } from './dom.js';
import { list, object } from './format.js';
import { formatHash } from './router.js';
import { confirmDialog, dot, emptyState, errorState, field, formDialog, loadingState, segmented, toast } from './ui.js';

const input = (id, more = {}) => el('input', { type: 'text', id: `ssh-${id}`, autocomplete: 'off', spellcheck: 'false', ...more });
const labelled = (name, control, small = false) => el('label', { class: ['field', small && 's'] }, el('span', null, name), control);
const at = (name) => `/api/ssh/${encodeURIComponent(name)}`;

export function sshView() {
  let data = null, error = '', busy = '', gone = false, way = 'usb', auth = 'key';
  const checked = new Map();     // 계정 이름 → 마지막 연결 확인 결과. 화면을 떠나면 지움
  const name = input('name', { required: true, maxlength: 32, placeholder: '예: lab-iphone' }), host = input('host', { placeholder: '예: 192.168.0.20' }), port = input('port', { inputmode: 'numeric', value: '22' }), udid = input('udid', { placeholder: '비우면 연결된 기기 한 대' });
  const user = input('user', { value: 'root' }), key = input('key', { placeholder: '예: C:\\Users\\이름\\.ssh\\id_ed25519' }), password = input('password', { type: 'password', autocomplete: 'new-password' });
  const remember = el('input', { type: 'checkbox', checked: true }), said = el('p', { class: 'why', role: 'alert' }), save = el('button', { type: 'submit', class: 'btn pri' }, '등록');
  const only = { host: labelled('주소', host), udid: labelled('UDID (선택)', udid), key: labelled('개인 키 파일 경로', key), password: labelled('비밀번호', password), remember: el('label', { class: 'chk' }, remember, '비밀번호를 이 PC에 암호화해 저장') };
  const ways = segmented({ label: '접속 방법', options: [['usb', 'USB'], ['network', '네트워크']], value: way, onChange: (next) => { way = next; arrange(); } });
  const auths = segmented({ label: '인증 방법', options: [['key', '키 파일'], ['agent', 'ssh-agent'], ['password', '비밀번호']], value: auth, onChange: (next) => { auth = next; arrange(); } });
  const group = (title, control) => el('fieldset', null, el('legend', null, title), control.node);
  const form = el('form', { class: 'card fm', autocomplete: 'off', on: { submit: add } },
    el('div', { class: 'fm-r' }, labelled('계정 이름', name), group('접속 방법', ways), only.udid, only.host, labelled('SSH 포트', port, true)),
    el('div', { class: 'fm-r' }, labelled('사용자', user, true), group('인증 방법', auths), only.key, only.password, only.remember), said, el('div', { class: 'fm-r' }, save));
  const table = el('div', { id: 'ssh-list' });
  const node = el('section', { id: 'dv-ssh', 'aria-label': 'iOS SSH' }, el('div', { class: 'sec-h' }, el('h2', null, 'iOS SSH 계정')),
    el('p', { class: 'lead' }, '탈옥한 iPhone에 SSH로 접속해 앱의 저장소를 읽음. 기기에는 읽는 명령만 보냄. 계정은 이 PC의 사용자 폴더에만 저장하고 프로젝트 파일에는 이름만 적음'), table,
    el('div', { class: 'sec-h' }, el('h2', null, '새 계정 등록')), form);

  function arrange() {
    only.host.hidden = way !== 'network';
    only.udid.hidden = way !== 'usb';
    host.required = way === 'network';
    only.key.hidden = auth !== 'key';
    key.required = auth === 'key';
    only.password.hidden = only.remember.hidden = auth !== 'password';
    password.required = auth === 'password';
  }

  /* 연결 확인에서 알게 된 것: 권한, 탈옥 종류, 빠진 명령, 대상 앱의 폴더 */
  function told(found) {
    const app = object(found.app);
    return [[found.ios && `iOS ${found.ios}`, found.jailbreak_label].filter(Boolean).join(', '), `사용자 ${found.user}${found.uid === null ? '' : `, uid ${found.uid}`}`, list(found.missing).length > 0 && `기기에 없는 명령 ${found.missing.join(', ')}`,
      app && (app.found ? `앱 폴더 ${app.container}` : `${app.package} 앱 폴더를 찾지 못함: ${app.reason}`)].filter(Boolean);
  }

  function stateOf(one) {
    if (busy === `test ${one.name}`) return el('span', { class: 'dim' }, '연결하는 중');
    const seen = checked.get(one.name) || (one.state === 'failed' ? { ok: false, lines: [one.error] } : one.state === 'connected' ? { ok: true, lines: [] } : null);
    if (!seen) return el('span', { class: 'dim' }, one.needs_password ? '비밀번호를 저장하지 않음, 연결할 때 입력' : '확인 전');
    return [el('span', { class: 'stt' }, dot(seen.ok ? '' : 'red'), seen.ok ? '연결됨' : '연결 안 됨'), seen.lines.map((text) => el('div', { class: 'dim' }, text)),
      seen.kind === 'hostkey-changed' && el('button', { type: 'button', class: 'link', disabled: Boolean(busy), 'data-key': `trust ${one.name}`, on: { click: () => trust(one) } }, '새 지문 확인')];
  }

  function paint() {
    save.disabled = Boolean(busy);
    draw(table, [data, error, busy, [...checked]], () => {
      if (!data) return error ? errorState('SSH 계정을 읽지 못함', error, read) : loadingState('등록한 계정을 읽는 중');
      const rows = list(data.accounts);
      if (!rows.length) return el('div', { class: 'card' }, emptyState('등록한 SSH 계정 없음', '아래 양식이나 xraygun ssh add 명령으로 등록'));
      const act = (kind, one, text, run) => el('button', { type: 'button', class: 'link', disabled: Boolean(busy), 'data-key': `${kind} ${one.name}`, on: { click: run } }, text);
      return [el('div', { class: 'ev' }, el('table', { class: 'g', 'aria-label': '등록한 SSH 계정' }, el('colgroup', null, ['17%', '27%', '18%', '', '132px'].map((width) => el('col', width ? { style: { width } } : null))),
        el('thead', null, el('tr', null, ['이름', '접속', '인증', '상태', ''].map((text) => el('th', { scope: 'col' }, text || el('span', { class: 'offscreen' }, '할 일'))))),
        el('tbody', null, rows.map((one) => el('tr', null,
          el('td', null, el('b', null, one.name), one.used && el('div', { class: 'dim' }, '이 프로젝트에서 사용')),
          el('td', null, one.address, one.host_key && el('div', { class: 'dim m' }, one.host_key.fingerprint)),
          el('td', null, one.auth_label, el('div', { class: 'dim' }, one.auth === 'key' ? one.key : one.kept_label)),
          el('td', null, stateOf(one)),
          el('td', { class: 'acts' }, act('test', one, '연결 확인', () => test(one)), data.platform === 'ios' && !one.used && act('use', one, '이 계정 사용', () => use(one)), one.used && el('a', { class: 'link', href: formatHash('stores') }, '저장소 열기'), act('drop', one, '삭제', () => drop(one)))))))),
        data.platform !== 'ios' && el('p', { class: 'dim tip' }, '지금 프로젝트는 Android 앱을 점검 중. 계정은 iOS 프로젝트로 서버를 실행했을 때 사용')];
    });
  }

  async function read() {
    try { data = await get('/api/ssh'); error = ''; } catch (problem) { error = problem.message; }
    if (!gone) paint();
  }

  async function work(what, run) {
    if (busy) return;
    busy = what;
    setText(said, '');
    paint();
    try { await run(); } catch (problem) { setText(said, problem.message); toast(problem.message); }
    busy = '';
    if (!gone) await read();
  }

  /* 지문은 사람이 확인한 뒤에만 등록. 전과 다르면 가로채는 서버일 수 있음을 먼저 알림 */
  const agreed = (answer) => confirmDialog({ title: answer.changed ? '호스트 키가 전과 다름' : '기기의 호스트 키 확인', danger: Boolean(answer.changed), yes: '지문이 맞음, 등록', body: [
    answer.changed ? '기기를 초기화했거나 SSH를 다시 설치한 적이 없으면 다른 서버가 응답한 것일 수 있음' : answer.known ? '전에 등록한 지문과 같음' : '처음 접속하는 기기. 아래 지문이 이 기기의 지문과 같을 때만 등록',
    el('code', { class: 'print' }, answer.fingerprint), answer.changed && el('p', { class: 'dim' }, `전에 등록한 지문 ${answer.old_fingerprint}`), `${answer.address}, 키 종류 ${answer.key_type}${answer.server ? `, 서버 ${answer.server}` : ''}`,
    answer.exists && !answer.changed && `이름이 ${answer.name}인 계정이 이미 있어 새 내용으로 바뀜`].filter(Boolean) });

  async function add(event) {
    event.preventDefault();
    const body = { name: name.value.trim(), way, port: Number(port.value) || 22, user: user.value.trim(), auth };
    if (way === 'network') body.host = host.value.trim(); else if (udid.value.trim()) body.udid = udid.value.trim();
    if (auth === 'key') body.key = key.value.trim();
    if (auth === 'password') { body.password = password.value; body.remember = remember.checked; }
    await work('add', async () => {
      const answer = await post('/api/ssh', body);
      if (answer.needs_confirm) {
        if (!await agreed(answer)) return;
        await post('/api/ssh', { ...body, confirm: true, fingerprint: answer.fingerprint });
      }
      password.value = '';
      name.value = '';
      toast('SSH 계정 등록');
    });
    delete body.password;
  }

  /* 비밀번호를 저장하지 않은 계정은 연결할 때마다 물음. 서버를 끌 때까지만 기억 */
  async function test(one) {
    let body;
    if (one.needs_password) {
      const typed = el('input', { type: 'password', autocomplete: 'off', required: true });
      body = await formDialog({ title: `${one.name} 비밀번호`, body: field('비밀번호', typed, '저장하지 않고 서버를 끌 때까지만 기억'), yes: '연결 확인', submit: () => ({ password: typed.value }) });
      if (!body) return;
    }
    await work(`test ${one.name}`, async () => {
      try {
        const seen = await post(`${at(one.name)}/test`, body);
        checked.set(one.name, seen.ok ? { ok: true, lines: told(object(seen.result) || {}) } : { ok: false, kind: seen.kind, lines: [seen.message] });
      } catch (problem) { checked.set(one.name, { ok: false, lines: [problem.message] }); }
    });
  }

  const trust = (one) => work(`trust ${one.name}`, async () => {
    const answer = await post(`${at(one.name)}/trust`, { confirm: false });
    if (!await agreed(answer)) return;
    await post(`${at(one.name)}/trust`, { confirm: true, fingerprint: answer.fingerprint });
    checked.delete(one.name);
    toast('새 호스트 키 등록');
  });

  const use = (one) => work(`use ${one.name}`, async () => { const answer = await post(`${at(one.name)}/use`); toast(answer.message || `${one.name} 계정으로 저장소를 읽음`); });

  async function drop(one) {
    if (!await confirmDialog({ title: 'SSH 계정 삭제', body: [`${one.name}, ${one.address}`, '저장한 비밀번호와 호스트 키도 함께 삭제'], yes: '삭제', danger: true })) return;
    await work(`drop ${one.name}`, async () => { await remove(at(one.name)); checked.delete(one.name); toast('SSH 계정 삭제'); });
  }

  arrange();
  read();
  return { node, update(changes) { if (changes && changes.has('stores')) paint(); }, destroy() { gone = true; password.value = ''; clear(table); } };
}
