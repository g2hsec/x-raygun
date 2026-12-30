/* 실행 기록 보기. 어느 탭에나 붙일 수 있는 부품: const log = logView(); root.append(log.node); 끝낼 때 log.destroy() */
import { el, fill, icon, reconcile, setAttr, setText } from './dom.js';
import { clock, count, parseTs } from './format.js';
import { store, subscribe, touch } from './state.js';
import { itemLink } from './links.js';
import { emptyState, segmented } from './ui.js';

const LINES = 500;
const DEVICE = /^(기기 연결됨|기기 연결 해제|점검 환경 기록|기기 상태 확인|기기 감시)|기기 미연결 대기/;
const LEVEL = { info: '안내', ok: '안내', warn: '주의', fail: '취약', error: '오류' };
const KINDS = [['', '전체'], ['fail', '취약'], ['warn', '주의'], ['error', '오류'], ['device', '기기'], ['hook', '후킹'], ['flow', '트래픽'], ['dump', '덤프']];

/* 분류가 없는 옛 기록은 문장 앞부분으로 기기 기록인지 구분 */
export const logKind = (entry) => String(entry.category || '') || (DEVICE.test(String(entry.msg || '')) ? 'device' : '');
export const logMatches = (entry, kind) => !kind || (LEVEL[kind] ? entry.level === kind : logKind(entry) === kind);

const ids = new WeakMap();
let serial = 0;
const idOf = (entry) => { if (!ids.has(entry)) ids.set(entry, serial += 1); return ids.get(entry); };

function line(entry) {
  const at = parseTs(entry.ts), level = LEVEL[entry.level] ? entry.level : 'info';
  return el('div', { class: ['log-l', level] }, el('time', { class: 'm', dateTime: entry.ts }, at ? clock(at) : ''), el('span', { class: 'log-v' }, level === 'ok' && entry.item ? '양호' : LEVEL[level]),
    el('span', null, entry.item ? itemLink(entry.item) : ''), el('span', { class: 'log-m' }, entry.local ? `[화면] ${entry.msg}` : entry.msg || ''));
}

export function logView() {
  let kind = '', paused = null, stick = true;
  const amount = el('span', { class: 'dim' });
  const body = el('div', { class: ['log-b', 'scroll'], role: 'log', 'aria-label': '실행 기록', tabIndex: 0 });
  const none = el('div', { hidden: true }, emptyState('맞는 기록 없음'));
  const hold = el('button', { type: 'button', class: 'btn', 'aria-pressed': 'false', on: { click: () => { paused = paused ? null : [...store.logs]; render(); } } }, '멈춤');
  const wipe = el('button', { type: 'button', class: 'btn', 'data-tip': '이 화면의 목록만 비움. 저장된 기록은 그대로 유지', on: { click: () => { store.logs = []; paused = null; touch('logs'); render(); } } }, '화면 비우기');
  const end = el('button', { type: 'button', class: ['btn', 'log-end'], hidden: true, on: { click: () => { stick = true; render(); } } }, icon('down', 12), '맨 아래로');
  const choice = segmented({ label: '기록 종류', options: KINDS, value: kind, onChange: (next) => { kind = next; stick = true; render(); } });
  const node = el('section', { class: 'log', 'aria-label': '실행 기록' }, el('div', { class: 'tb' }, choice.node, amount, el('span', { class: 'r' }, hold, wipe)), el('div', { class: 'log-w' }, body, none, end));

  function render() {
    const found = (paused || store.logs).filter((entry) => logMatches(entry, kind)), rows = found.slice(-LINES);
    reconcile(body, rows, idOf, line);
    none.hidden = rows.length > 0;
    setText(amount, paused ? `${count(found.length)}건, 멈춘 뒤 ${count(Math.max(0, store.logs.length - paused.length))}건 더 받음` : `${count(found.length)}건${found.length > LINES ? `, 최근 ${LINES}건 표시` : ''}`);
    setAttr(hold, 'aria-pressed', String(Boolean(paused)));
    setText(hold, paused ? '이어 보기' : '멈춤');
    if (stick) body.scrollTop = body.scrollHeight;
    end.hidden = stick;
  }

  // 위로 올리면 끝 고정을 풀고, 끝까지 내리면 다시 고정
  body.addEventListener('scroll', () => { stick = body.scrollHeight - body.scrollTop - body.clientHeight < 40; end.hidden = stick; }, { passive: true });
  const watch = new ResizeObserver(() => { if (stick) body.scrollTop = body.scrollHeight; });
  watch.observe(body);
  const stop = subscribe(['logs'], render);
  render();
  return { node, destroy() { stop(); watch.disconnect(); fill(node); } };
}
