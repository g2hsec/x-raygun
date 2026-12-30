/* 연결된 기기: Android 와 iOS 를 함께 찾아 기기마다 점검 준비 상태를 보임. 기기에는 읽는 명령만 보냄.
   쓰는 곳은 기기 탭. const view = devicesView(); 붙인 뒤 끝낼 때 view.destroy() */
import { get } from './api.js';
import { clear, draw, el, setText } from './dom.js';
import { clock, list, object, parseTs } from './format.js';
import { formatHash } from './router.js';
import { command, copyButton, dot, errorState, loadingState, tag } from './ui.js';

const EVERY = 20000;                                    // 화면을 보고 있는 동안 다시 확인하는 간격(ms)
const SYSTEM = { android: 'Android', ios: 'iOS' };
const STATE = { ready: ['', '사용 가능'], unauthorized: ['warn', '승인 필요'], offline: ['red', '응답 없음'], locked: ['warn', '잠김'], untrusted: ['warn', '신뢰 필요'], error: ['red', '오류'] };
const ROOT = { yes: ['', '사용 가능'], no: ['warn', '사용 불가'], unknown: ['off', ''] };

/* 기기 하나의 사실을 [이름, 점 색, 글, 덧붙일 글]로. 확인하지 못한 것은 못했다고 적음 */
export function factsOf(row) {
  const app = object(row.app), frida = object(row.frida) || {}, ios = row.platform === 'ios', [mark, word] = ROOT[row.root] || ROOT.unknown, out = [];
  if (ios) out.push(['SSH', list(row.ssh_ports).length ? '' : 'off', list(row.ssh_ports).length ? `포트 ${row.ssh_ports.join(', ')} 응답` : '응답 없음', row.root_text]);
  else out.push(['루트 권한', mark, word || '확인 안 됨', row.root === 'unknown' && row.root_text === '확인 안 됨' ? '' : row.root_text]);
  out.push(['Frida', frida.running ? (frida.match === '불일치' ? 'red' : '') : 'off', frida.running === null || frida.running === undefined ? '확인 안 됨' : frida.running ? '실행 중' : '실행 안 됨',
    frida.version ? `기기 ${frida.version}${frida.host ? `, PC ${frida.host}${frida.match === '불일치' ? ' (버전이 다름)' : ''}` : ''}` : '']);
  if (app) out.push(['대상 앱', app.installed ? '' : app.installed === false ? 'warn' : 'off', app.installed ? (app.running ? '실행 중' : app.running === false ? '설치됨, 실행 안 함' : '설치됨') : app.installed === false ? '설치 안 됨' : '확인 안 됨', [app.version && `버전 ${app.version}`, app.pid && `pid ${app.pid}`, app.note].filter(Boolean).join(', ')]);
  return out;
}

function card(row, scan) {
  const [mark, word] = STATE[row.state] || STATE.error, more = [row.message, ...list(row.actions)].filter(Boolean), live = ['ready', 'locked'].includes(row.state);
  const name = row.name || row.model || `이름 확인 안 됨 (${SYSTEM[row.platform] || row.platform})`;
  return [
    el('div', { class: 'dc-h' }, el('b', null, name), row.selected ? tag('점검할 기기', row.why) : null, el('span', { class: 'stt r' }, dot(mark), word)),
    el('p', { class: 'dim' }, [row.os || SYSTEM[row.platform], row.abi, row.connection].filter(Boolean).join(', '), row.id && [', ', el('span', { class: 'm' }, row.id), ' ', copyButton(row.id)]),
    live && el('dl', { class: 'facts' }, factsOf(row).map(([label, color, text, extra]) => el('div', null, el('dt', null, label), el('dd', null, el('span', { class: 'stt' }, dot(color), text), extra && el('span', { class: 'dim' }, extra))))),
    more.length > 0 && el('ul', { class: 'todo' }, more.map((text) => el('li', null, text))),
    row.platform === 'ios' && live && list(row.ssh_ports).length > 0 && el('p', null, el('a', { class: 'link', href: formatHash('device', ['ssh']), 'data-key': `ssh ${row.id}` }, 'SSH 계정 등록하고 저장소 읽기')),
    !row.selected && scan.project && row.platform === scan.project.platform && el('div', { class: 'use' }, el('span', { class: 'dim' }, '이 기기를 점검하려면 서버를 멈추고 실행'), command(`xraygun devices --use ${row.id}`)),
    !row.selected && scan.project && row.platform !== scan.project.platform && el('p', { class: 'dim' }, `지금 프로젝트는 ${SYSTEM[scan.project.platform] || scan.project.platform} 앱을 점검하므로 이 기기를 쓰지 않음`),
  ];
}

export function devicesView() {
  let scan = null, error = '', busy = false, timer = 0, gone = false;
  const when = el('span', { class: 'dim num' }), again = el('button', { type: 'button', class: 'btn', 'data-key': 'scan', on: { click: () => read(true) } }, '다시 확인'), host = el('div', { class: 'devs' });
  const node = el('section', { id: 'dv-found', 'aria-label': '연결된 기기' }, el('div', { class: 'sec-h' }, el('h2', null, '연결된 기기'), when, el('span', { class: 'r' }, again)), host);

  function paint() {
    const rows = list(scan && scan.devices), at = scan && parseTs(scan.scanned);
    setText(when, busy ? '확인하는 중' : at ? `${clock(at)} 확인` : '');
    again.disabled = busy;
    draw(host, [error, scan && { ...scan, scanned: '', took: 0 }], () => {
      if (error && !scan) return errorState('연결된 기기를 확인하지 못함', error, () => read(true));
      if (!scan) return loadingState('Android와 iOS 기기를 찾는 중');
      return [
        rows.map((row) => el('article', { class: ['card', 'dc', row.selected && 'on'] }, card(row, scan))),
        !rows.length && el('div', { class: 'card none' }, el('b', null, '연결된 기기 없음'), list(scan.hints).map((text) => el('p', null, text))),
        rows.length > 0 && !scan.selected && scan.choice && el('p', { class: 'why' }, scan.choice),
        rows.length > 0 && list(scan.hints).length > 0 && scan.hints.map((text) => el('p', { class: 'dim' }, text)),
        list(scan.problems).map((one) => el('p', { class: 'why' }, `${SYSTEM[one.platform] || one.platform} 기기를 찾을 수 없음: ${one.message}`)),
        error && el('p', { class: 'why', role: 'alert' }, `다시 확인하지 못함: ${error}`),
      ];
    });
  }

  async function read(fresh = false) {
    if (busy) return;
    busy = true;
    clearTimeout(timer);
    paint();
    try { scan = await get(`/api/devices${fresh ? '?refresh=1' : ''}`); error = ''; } catch (problem) { error = problem.message; }
    busy = false;
    if (gone) return;
    paint();
    wait();
  }
  function wait() { timer = setTimeout(() => (document.hidden ? wait() : read()), EVERY); }

  read();
  return { node, update(changes) { if (changes && changes.has('device')) read(true); }, destroy() { gone = true; clearTimeout(timer); clear(host); } };
}
