/* 민감 표시: 도구가 알아보지 못한 값을 점검자가 민감하다고 표시하고 해제. 저장소 탭의 표와 모든 값 목록, 찾은 값에서 함께 씀 */
import { get, post, remove, withQuery } from './api.js';
import { el, fill } from './dom.js';
import { count, excerpt, sentence } from './format.js';
import { choices, field, formDialog, toast } from './ui.js';

const readCell = (table, row, col) => get(withQuery('/api/stores/cell', { id: table, row, col }));

/* 고른 칸을 표시하는 창. 이미 표시한 칸이면 해제. 성공하면 서버의 답, 취소하거나 해제하면 null.
   place: {table, row, col, rev, seen: 화면에 보이던 값, named: 이름으로도 표시할 수 있는지, options: 고를 수 있는 열 [[번호, 이름]]} */
export async function markAt({ table, row, col, rev = null, seen = null, named = true, options = [] }) {
  let cell;
  try { cell = await readCell(table, row, col); } catch (error) { toast(`표시하지 못함: ${sentence(error.message)}`); return null; }
  if (seen !== null && !cell.value.startsWith(seen)) { toast('그 사이 표가 바뀜, 다시 골라 표시'); return null; }
  if (cell.mark) { await unmark(cell); return null; }
  let labels = [];
  try { labels = (await get('/api/values')).labels || []; } catch { /* 종류의 보기 없이도 적을 수 있음 */ }
  const what = el('div');
  const kind = el('input', { type: 'text', name: 'label', autocomplete: 'off', maxlength: 30, list: 'mark-kinds', placeholder: '예: 비밀번호, 고객번호' });
  const paint = () => {
    /* 짧은 값은 다른 글자와 우연히 같아 서버가 받지 않으므로 이름을 먼저 고름 */
    const before = what.querySelector('input:checked'), scope = !named ? 'value' : before ? before.value : cell.value.trim().length < 4 ? 'name' : 'value';
    fill(what, el('span', { class: 'print' }, cell.value.trim() ? excerpt(cell.value, 300) : '빈 값'),
      choices('scope', [['value', '이 값', '같은 값이 저장된 모든 곳과 로그, 통신을 표시하고 점검 근거로 씀'], named && ['name', `이 이름, ${excerpt(cell.name || cell.column, 60)}`, '이 파일의 이 이름(열이나 키)에 저장되는 값은 내용이 바뀌어도 계속 표시하고 점검 근거로 씀']].filter(Boolean), scope));
  };
  const pick = options.length > 1 && el('select', { name: 'col', on: { change: async () => {
    const next = Number(pick.value);
    try { cell = await readCell(table, row, next); paint(); } catch (error) { toast(`값을 읽지 못함: ${sentence(error.message)}`); }
  } } }, options.map(([key, name]) => el('option', { value: String(key), selected: key === col }, name)));
  paint();
  const done = await formDialog({ title: '민감 표시', yes: '표시', body: [pick && field('열', pick), what, field('종류', kind, '비워 두어도 됨'), el('datalist', { id: 'mark-kinds' }, labels.map((name) => el('option', { value: name })))].filter(Boolean),
    submit: async (form) => {
      if (cell.mark) throw new Error('이미 표시한 값');
      try { return await post('/api/stores/mark', { table, row, col: cell.col, scope: new FormData(form).get('scope'), label: kind.value.trim(), ...(rev === null ? {} : { rev }) }); } catch (error) { throw new Error(sentence(error.message)); }
    } });
  return done ? { ...done, cell } : null;
}

/* 표시 해제. 되돌리면 같은 값이나 이름을 다시 표시. cell 은 /api/stores/cell 의 답 */
export async function unmark(cell) {
  const { mark, value, label, path, name } = cell;
  try { await remove(`/api/values/${encodeURIComponent(mark.id)}`); } catch (error) { toast(`표시를 해제하지 못함: ${sentence(error.message)}`); return false; }
  toast(mark.scope === 'name' ? `이름 ‘${excerpt(name, 40)}’ 표시 해제` : '이 값의 표시 해제', async () => {
    try { await (mark.scope === 'name' ? post('/api/values/marks', { path, name, label }) : post('/api/values', { value, label, marked: true })); toast('다시 표시함'); } catch (error) { toast(`다시 표시하지 못함: ${sentence(error.message)}`); }
  });
  return true;
}

/* 표시한 뒤 알릴 말: 무엇을 표시했고 같은 값이나 이름이 몇 곳에 더 있는지 */
export const markWords = ({ scope, name, label, same }) => [`${scope === 'name' ? `이름 ‘${excerpt(name, 40)}’` : `‘${excerpt(name, 40)}’의 값`} 표시함${label ? `, 종류 ${label}` : ''}`,
  same.count ? `${scope === 'name' ? '같은 이름으로 저장된 곳' : '저장소에 같은 값이 있는 곳'} ${count(same.count)}` : `${scope === 'name' ? '이 이름은' : '같은 값은'} 다른 곳에 없음`];
