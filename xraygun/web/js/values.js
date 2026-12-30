/* 앱에 입력한 시험 값: 이름이나 형식으로 알아볼 수 없는 값도 원문과 변형(인코딩, 해시)으로 찾게 등록. 저장소 탭에서 민감 표시한 값과 이름도 여기에 나옴. 값은 이 PC에만 저장.
   쓰는 곳은 기기 탭. const view = valuesView(); 끝낼 때 view.destroy() */
import { get, post, remove } from './api.js';
import { clear, draw, el, setText } from './dom.js';
import { count, list } from './format.js';
import { itemHash, refHash } from './links.js';
import { confirmDialog, copyButton, emptyState, errorState, loadingState, toast } from './ui.js';

export function valuesView() {
  let data = null, error = '', busy = false, gone = false;
  const value = el('input', { type: 'text', id: 'val-value', autocomplete: 'off', spellcheck: 'false', required: true, placeholder: '예: 로그인에 쓴 비밀번호' });
  const label = el('input', { type: 'text', id: 'val-label', autocomplete: 'off', placeholder: '비우면 모양으로 추정', list: 'val-kinds' }), kinds = el('datalist', { id: 'val-kinds' });
  const said = el('p', { class: 'why', role: 'alert' }), save = el('button', { type: 'submit', class: 'btn pri' }, '등록');
  const form = el('form', { class: 'card fm', on: { submit: add } }, el('div', { class: 'fm-r' }, el('label', { class: 'field' }, el('span', null, '값'), value), el('label', { class: 'field' }, el('span', null, '종류 (선택)'), label, kinds), save), said);
  const host = el('div');
  const node = el('section', { id: 'dv-values', 'aria-label': '시험 값' }, el('div', { class: 'sec-h' }, el('h2', null, '앱에 입력한 시험 값')),
    el('p', { class: 'lead' }, '앱마다 변수 이름이 달라도 값을 알면 찾을 수 있음. 앱에 입력한 비밀번호, 계좌번호, 이름을 등록하면 저장소와 로그, 통신에서 원문과 URL 인코딩, Base64, 16진수, 해시로 바뀐 값까지 찾음'),
    el('p', { class: 'lead' }, '앱이 통신이나 후킹 기록에서 password, access_token처럼 분명한 이름으로 주고받은 값은 자동으로 목록에 들어감. 값은 이 PC에만 저장'), form, host);

  /* 이 값이 근거로 나온 점검 항목. 누르면 그 항목이 열림 */
  function foundIn(one) {
    const places = [...new Map(list(one.found && one.found.places).map((place) => [place.item, place])).values()];
    return [places.length ? places.map((place, i) => [i ? ', ' : '', el('a', { class: 'link m id', href: itemHash(place.item), 'data-tip': place.title, 'data-key': `${one.id} ${place.item}` }, place.item)]) : el('span', { class: 'dim' }, '아직 찾지 못함'), places.length > 0 && el('span', { class: 'dim' }, ` 근거 ${count(one.found.count)}건`)];
  }

  /* 저장소 탭에서 열이나 키의 이름으로 표시한 자리. 누르면 그 자리가 열림 */
  const markTable = (marks) => [el('h3', { class: 'sec-h' }, '이름으로 표시한 곳', el('span', { class: 'dim' }, '저장소 탭에서 민감 표시한 열과 키. 값이 바뀌어도 계속 표시')),
    el('div', { class: 'ev' }, el('table', { class: 'g', 'aria-label': '이름으로 표시한 곳' }, el('colgroup', null, ['30%', '14%', '', '12%', '88px'].map((width) => el('col', width ? { style: { width } } : null))),
      el('thead', null, el('tr', null, ['이름', '종류', '파일', '지금 값', ''].map((name) => el('th', { scope: 'col' }, name || el('span', { class: 'offscreen' }, '해제'))))),
      el('tbody', null, marks.map((one) => el('tr', null, el('td', { class: 'm' }, el('a', { class: 'link', href: refHash({ tab: 'stores', path: one.path, key: one.name }), 'data-key': `open ${one.id}` }, one.name)), el('td', null, one.label || el('span', { class: 'dim' }, '-')), el('td', { class: 'm' }, one.path),
        el('td', null, one.count ? `${count(one.count)}개` : el('span', { class: 'dim' }, '없음')), el('td', null, el('button', { type: 'button', class: 'link', 'data-key': `drop ${one.id}`, on: { click: () => send(() => remove(`/api/values/${encodeURIComponent(one.id)}`), '표시 해제') } }, '해제')))))))];

  function paint() {
    save.disabled = busy;
    draw(kinds, list(data && data.labels), () => list(data && data.labels).map((text) => el('option', { value: text })));
    draw(host, [data, error], () => {
      if (!data) return error ? errorState('등록한 시험 값을 읽지 못함', error, read) : loadingState('등록한 값을 읽는 중');
      const rows = list(data.values), marks = list(data.marks);
      if (!rows.length && !marks.length) return emptyState('등록한 시험 값 없음', '실제 고객의 값이 아닌 시험 계정의 값만 등록');
      return [rows.length > 0 && el('div', { class: 'ev' }, el('table', { class: 'g', 'aria-label': '값으로 찾는 목록' }, el('colgroup', null, ['30%', '14%', '24%', '', '88px'].map((width) => el('col', width ? { style: { width } } : null))),
        el('thead', null, el('tr', null, ['값', '종류', '알게 된 곳', '찾은 곳', ''].map((name) => el('th', { scope: 'col' }, name || el('span', { class: 'offscreen' }, '삭제'))))),
        el('tbody', null, rows.map((one) => el('tr', null, el('td', { class: 'm' }, el('mark', null, one.value), ' ', copyButton(one.value)), el('td', null, one.label || el('span', { class: 'dim' }, '-')),
          el('td', null, one.source === 'learned' ? one.origin : one.source === 'config' ? '프로젝트 파일' : one.marked ? '저장소에서 민감 표시' : '직접 등록'), el('td', null, foundIn(one)),
          el('td', null, one.removable && el('button', { type: 'button', class: 'link', 'data-key': `drop ${one.id}`, on: { click: () => drop(one) } }, '삭제'))))))), marks.length > 0 && markTable(marks)];
    });
  }

  async function read() {
    try { data = await get('/api/values'); error = ''; } catch (problem) { error = problem.message; }
    if (!gone) paint();
  }

  async function send(work, done) {
    busy = true;
    setText(said, '');
    paint();
    try { await work(); toast(done); } catch (problem) { setText(said, problem.message); }
    busy = false;
    if (!gone) await read();
  }

  async function add(event) {
    event.preventDefault();
    if (!value.value) return;
    await send(async () => { await post('/api/values', { value: value.value, label: label.value.trim() }); value.value = label.value = ''; value.focus(); }, '시험 값 등록, 저장소와 로그를 다시 점검');
  }

  async function drop(one) {
    if (await confirmDialog({ title: '시험 값 삭제', body: [one.value, '이 값으로 찾은 근거는 다음 점검부터 빠짐'], yes: '삭제', danger: true })) await send(() => remove(`/api/values/${encodeURIComponent(one.id)}`), '시험 값 삭제');
  }

  read();
  return { node, update(changes) { if (changes && changes.has('values')) read(); }, destroy() { gone = true; clear(host); } };
}
