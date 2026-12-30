/* 증적 지정: 후킹 호출이나 통신 요청 하나를 점검 항목의 증적으로 붙임. 후킹 탭과 트래픽 탭이 함께 사용 */
import { post } from './api.js';
import { el } from './dom.js';
import { STATUS, area, excerpt, headline, list, object, statusOf } from './format.js';
import { itemLink } from './links.js';
import { applyEvent, notice, store } from './state.js';
import { field, formDialog, statusBadge, toast } from './ui.js';

const NOTE_LIMIT = 200;
const NAME = { hook: '후킹 호출', flow: '요청' };

/* 체크리스트에 있는 항목만, 나온 순서대로 한 번씩 */
export const knownItems = (ids) => [...new Set(list(ids).filter(Boolean).map(String))].filter((id) => store.items.has(id));

const pinOf = (item, kind, ref) => list(object(item.state).pinned).find((pin) => object(pin) && pin.kind === kind && String(pin.ref) === ref);
export const pinnedItems = (kind, ref) => [...store.items.values()].filter((item) => pinOf(item, kind, ref)).map((item) => item.id);

async function send(id, body) {
  applyEvent({ type: 'item', item: await post(`/api/items/${encodeURIComponent(id)}/pins`, body) });
}

/* 되돌리기에서 다시 부르는 요청. 창이 없으므로 실패는 알림과 기록으로 전함 */
async function quietly(id, body, done, undo = null) {
  try { await send(id, body); toast(done, undo); } catch (error) {
    notice(`${id} 증적 지정 변경 실패: ${error.message}`, 'warn');
    toast(`증적 지정을 바꾸지 못함: ${error.message}`);
  }
}

const option = (id) => { const item = store.items.get(id); return el('option', { value: id }, `${id}  ${STATUS[statusOf(item)]}, ${excerpt(headline(item), 60)}`); };

/* kind: hook 또는 flow. ref: 세션:번호 또는 요청 번호. label: 무엇을 지정하는지 보일 글. items: 연결된 항목 (먼저 보임) */
export function openPin({ kind, ref, label, items = [] }) {
  const near = knownItems(items), groups = new Map();
  for (const item of store.items.values()) if (!near.includes(item.id)) groups.set(item.group, [...(groups.get(item.group) || []), item.id]);
  const target = el('select', { name: 'item', required: true }, !near.length && el('option', { value: '' }, '항목 고르기'),
    near.length > 0 && el('optgroup', { label: `이 ${kind === 'hook' ? '호출' : '요청'}과 연결된 항목` }, near.map(option)),
    [...groups].map(([group, ids]) => el('optgroup', { label: area(group) }, ids.map(option))));
  const note = el('input', { type: 'text', name: 'note', maxlength: NOTE_LIMIT, autocomplete: 'off', placeholder: '비워도 됨' });
  return formDialog({ title: '증적으로 지정', yes: '지정', body: [el('p', { class: 'm' }, excerpt(label, 200)), field('점검 항목', target, '지정한 기록은 이 항목의 근거와 보고서에 함께 실림'), field('메모', note, '이 기록을 붙이는 이유')],
    submit: async () => {
      const id = target.value, item = store.items.get(id), before = item && pinOf(item, kind, ref);
      if (!item) throw new Error('증적을 붙일 항목을 고르지 않음');
      await send(id, { action: 'pin', kind, ref, note: note.value.trim() || null });
      toast(before ? `${id}에 이미 지정한 ${NAME[kind]}, 메모만 바꿈` : `${id}의 증적으로 지정함`, before ? null : () => quietly(id, { action: 'unpin', kind, ref }, `${id} 증적 지정 해제`));
      return id;
    } });
}

/* 이 기록을 증적으로 지정한 항목과 해제 단추. 없으면 null */
export function pinnedList(kind, ref) {
  const ids = pinnedItems(kind, ref);
  return ids.length ? el('ul', { class: 'pinned' }, ids.map((id) => {
    const { note } = pinOf(store.items.get(id), kind, ref);
    return el('li', null, itemLink(id), note && el('span', { class: 'dim' }, note), el('button', { type: 'button', class: 'link', 'data-key': `unpin-${id}`, 'aria-label': `${id} 증적 지정 해제`,
      on: { click: () => quietly(id, { action: 'unpin', kind, ref }, `${id} 증적 지정 해제`, () => quietly(id, { action: 'pin', kind, ref, note: note || null }, `${id}의 증적으로 다시 지정함`)) } }, '해제'));
  })) : null;
}

/* 연결된 항목: 번호, 판정, 제목 */
export const itemLines = (ids) => knownItems(ids).map((id) => { const item = store.items.get(id); return el('div', { class: 'item-l' }, itemLink(id), statusBadge(item), el('span', null, headline(item))); });
export const itemMarks = (ids) => knownItems(ids).map((id) => { const item = store.items.get(id); return [id, item.running, item.queued, item.device_wait, statusOf(item), headline(item)]; });
