/* 보고서 탭: 넣을 내용을 고르고, 저장될 파일을 받는 사람이 보는 모양으로 미리 본 뒤 저장.
   미리보기는 서버가 만든 Markdown 을 그대로 읽어 그림. 앱이 만든 값이 섞인 글이므로 HTML 로 해석하지 않고 요소를 하나씩 만듦 */
import { $, $$, draw, el, fill, icon, setText } from '../dom.js';
import { bytes, clock, count, statusOf } from '../format.js';
import { store } from '../state.js';
import { command, dot, errorState, loadingState, segmented, splitPanes, toast } from '../ui.js';

export const id = 'report', title = '보고서';

/* 넣을 내용의 id 와 이름. 서버의 report.SECTIONS 와 같은 표 */
export const SECTIONS = { summary: '취약점 요약', fail: '취약점 설명과 근거', review: '사람이 확인할 항목', checklist: '수동 점검표', pass: '양호·해당없음 항목', manual: '직접 확인한 저장소', items: '전체 항목 결과표',
  environment: '점검 환경과 앱 파일', hooks: '후킹 관찰', traffic: '통신 기록 요약', dumps: '덤프 목록', history: '판정 기록', evidence: '증적 원문' };
const ALL = Object.keys(SECTIONS), DEFAULT_PORT = '8765', KEY = 'xraygun-report-sections';
const FILES = { md: ['xraygun-report.md', 'text/markdown;charset=utf-8'], json: ['xraygun-snapshot.json', 'application/json'] };
const WARNING = '비밀번호, 토큰, 개인정보가 원문으로 들어감. 전달하기 전에 받는 사람 확인.';
const CODE_LIMIT = 20000, JSON_LIMIT = 60000, SLICE = 12, WIDE = 7;      // 코드 칸과 JSON 의 글자 수, 한 번에 그리는 시간(ms), 가로로 넘기는 표의 열 수

/* ───── Markdown 읽기 ───── */
const FENCE = /^(`{3,})([\w-]*)$/, HEADING = /^(#{1,6}) (.*)$/, RULE = /^\|(?:\s*:?-+:?\s*\|)+\s*$/, ITEM = /^(-|\d{1,9}\.) (.*)$/, LINK = /^\[((?:\\.|[^\\[\]])*)\]\(([^()\s]*)\)/;

/* 표 한 줄을 칸으로 나눔. 칸 안의 세로줄은 \| 로 적혀 있음 */
const cells = (line) => line.replace(/^\|/, '').replace(/\|\s*$/, '').split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll('\\|', '|'));

/* 줄 안의 표기: 코드, 굵은 글씨, 링크, 역슬래시. 글자 그대로인 부분은 문자열로 돌려줌 */
export function inline(text) {
  const out = [], stack = [out];
  const add = (part) => { const to = stack.at(-1); if (typeof part === 'string' && typeof to.at(-1) === 'string') to[to.length - 1] += part; else to.push(part); };
  let at = 0;
  while (at < text.length) {
    const rest = text.slice(at, at + 2), char = text[at];
    if (char === '\\' && /[!-/:-@[-`{-~]/.test(text[at + 1] || '')) { add(text[at + 1]); at += 2; continue; }
    if (char === '`') {
      let size = 1;
      while (text[at + size] === '`') size += 1;
      const end = closing(text, at + size, size);
      if (end < 0) { add(text.slice(at, at + size)); at += size; continue; }
      const code = text.slice(at + size, end);
      add({ code: /^ .* $/s.test(code) && code.trim() ? code.slice(1, -1) : code });
      at = end + size;
      continue;
    }
    if (rest === '**') {
      if (stack.length > 1) { const bold = stack.pop(); add({ bold }); } else if (text.indexOf('**', at + 2) > 0) stack.push([]); else add('**');
      at += 2;
      continue;
    }
    const link = char === '[' && LINK.exec(text.slice(at, at + 2000));
    if (link) { add({ href: link[2], text: inline(link[1]) }); at += link[0].length; continue; }
    const next = text.slice(at + 1).search(/[\\`*[]/);
    add(next < 0 ? text.slice(at) : text.slice(at, at + 1 + next));
    at = next < 0 ? text.length : at + 1 + next;
  }
  if (stack.length > 1) { const open = stack.pop(); add('**'); for (const part of open) add(part); }
  return out;
}

/* 같은 길이의 역따옴표 묶음이 다시 나오는 자리 */
function closing(text, from, size) {
  const runs = /`+/g;
  runs.lastIndex = from;
  for (let run = runs.exec(text); run; run = runs.exec(text)) if (run[0].length === size) return run.index;
  return -1;
}

/* 블록 목록: 제목, 문단, 목록, 인용, 표, 코드. 보고서가 쓰는 표기만 다루고 모르는 표기는 문단으로 둠 */
export function parse(text) {
  const lines = Array.isArray(text) ? text : String(text).split('\n'), out = [];
  let at = 0;
  const starts = (line, next) => FENCE.test(line) || HEADING.test(line) || line.startsWith('>') || ITEM.test(line) || (line.startsWith('|') && RULE.test(next || ''));
  while (at < lines.length) {
    const line = lines[at], fence = FENCE.exec(line), heading = HEADING.exec(line), item = ITEM.exec(line);
    if (!line.trim()) { at += 1; continue; }
    if (fence) {
      const body = [];
      for (at += 1; at < lines.length && lines[at] !== fence[1]; at += 1) body.push(lines[at]);
      at += 1;
      out.push({ type: 'code', lang: fence[2], text: body.join('\n') });
    } else if (heading) { out.push({ type: 'heading', level: heading[1].length, parts: inline(heading[2]) }); at += 1; } else if (line.startsWith('>')) {
      const body = [];
      for (; at < lines.length && lines[at].startsWith('>'); at += 1) body.push(lines[at].replace(/^> ?/, ''));
      out.push({ type: 'quote', blocks: parse(body) });
    } else if (line.startsWith('|') && RULE.test(lines[at + 1] || '')) {
      const head = cells(line).map(inline), rows = [];
      for (at += 2; at < lines.length && lines[at].trim() && !starts(lines[at]); at += 1) rows.push(cells(lines[at]).map(inline));      // 빈 줄 없이 이어진 글은 표의 한 줄 (Markdown 규칙)
      out.push({ type: 'table', head, rows });
    } else if (item) {
      const ordered = item[1] !== '-', items = [];
      for (let one = item; one && (one[1] !== '-') === ordered; one = at < lines.length ? ITEM.exec(lines[at]) : null) {
        const inside = [];
        for (at += 1; at < lines.length && /^ {2,}\S/.test(lines[at]); at += 1) inside.push(lines[at].replace(/^ {2,3}/, ''));
        items.push({ parts: inline(one[2]), blocks: parse(inside) });
      }
      out.push({ type: 'list', ordered, first: ordered ? parseInt(item[1], 10) : null, items });
    } else {
      const parts = [];
      do {
        if (parts.length) parts.push(lines[at - 1].endsWith('  ') ? { br: true } : ' ');
        parts.push(...inline(lines[at].trim()));
        at += 1;
      } while (at < lines.length && lines[at].trim() && !starts(lines[at], lines[at + 1]));
      out.push({ type: 'text', parts });
    }
  }
  return out;
}

/* ───── 종이에 그리기 ───── */
/* 표에서 굵게 적은 코드는 원문이 그대로 노출된 값 */
const words = (parts, table = false) => parts.map((part) => {
  if (typeof part === 'string') return part;
  if (part.br) return el('br');
  if (part.code !== undefined) return el('code', null, part.code);
  if (part.href !== undefined) return el('a', { class: 'link', href: part.href, target: '_blank', rel: 'noopener noreferrer' }, words(part.text));
  return table && part.bold.length && part.bold.every((one) => one.code !== undefined) ? el('mark', null, words(part.bold)) : el('b', null, words(part.bold));
});

const WORD = /^\S{1,28}$/;              // 점검 항목 번호나 상태처럼 짧은 한 낱말. 줄을 나누지 않음
const SEVERE = /^(.*) (\(심각도 (.)\))$/s;
function heading({ level, parts }) {
  const last = parts.at(-1), found = typeof last === 'string' ? SEVERE.exec(last) : null;
  return el(`h${level}`, null, found ? [words([...parts.slice(0, -1), found[1]]), ' ', el('span', { class: ['sev', found[3] === '상' && 's0'] }, found[2])] : words(parts));
}

function table({ head, rows }) {
  const text = (parts) => parts.map((part) => (typeof part === 'string' ? part : part.bold ? text(part.bold) : '')).join('').trim(), number = head.map((_, i) => rows.length > 0 && rows.every((row) => /^[\d,.]*$/.test(text(row[i] || [])) && (row[i] || []).every((part) => typeof part === 'string')));
  const shown = head.map((cell) => text(cell) === '노출된 값');
  const node = el('table', { class: ['pt', `c${head.length}`] }, el('thead', null, el('tr', null, head.map((cell, i) => el('th', { scope: 'col', class: number[i] ? 'num' : null }, words(cell))))),
    el('tbody', null, rows.map((row) => el('tr', null, head.map((_, i) => el('td', { class: number[i] ? 'num' : WORD.test(text(row[i] || [])) ? 'w' : null }, words((row[i] || []).map((part) => (shown[i] && part.code !== undefined ? { bold: [part] } : part)), true)))))));
  return head.length > WIDE ? el('div', { class: 'wide', tabIndex: 0, role: 'region', 'aria-label': `${text(head[0])} 표, 가로로 넘겨 보기` }, node) : el('div', { class: 'fit' }, node);
}

function block(one) {
  if (one.type === 'heading') return heading(one);
  if (one.type === 'table') return table(one);
  if (one.type === 'quote') return el('blockquote', null, one.blocks.map(block));
  if (one.type === 'code') return [el('pre', { 'data-lang': one.lang || null }, one.text.slice(0, CODE_LIMIT)), one.text.length > CODE_LIMIT && el('p', { class: 'dim' }, `앞의 ${count(CODE_LIMIT)}자만 표시. 저장한 파일에는 전체 ${count(one.text.length)}자가 들어감`)];
  if (one.type === 'list') return el(one.ordered ? 'ol' : 'ul', { start: one.ordered && one.first !== 1 ? one.first : null }, one.items.map((item) => el('li', null, words(item.parts), item.blocks.map(block))));
  return el('p', null, words(one.parts));
}

const pause = () => new Promise((resolve) => { setTimeout(resolve, 0); });

/* 긴 보고서도 화면이 멈추지 않도록 조금씩 나눠 그림. 새로 만들기 시작하면 그리던 것은 멈춤 */
async function paint(paper, blocks, mine) {
  let part = null, start = performance.now();
  for (const one of blocks) {
    if (!part || (one.type === 'heading' && one.level <= 3)) paper.append(part = el('section'));
    part.append(...[block(one)].flat().filter(Boolean));
    if (performance.now() - start < SLICE) continue;
    await pause();
    if (mine !== turn) return false;
    start = performance.now();
  }
  return true;
}

/* ───── 상태 ───── */
let root = null, turn = 0, timer = 0, stop = null, saving = false;
let format = 'md', chosen = remembered();
let made = null;             // 마지막 미리보기: {format, sections, text, at, verdicts, paper, heads}
let state = 'load', fault = '';
let unfolded = false;        // 넣을 내용을 펼쳤는지. 파일 형식을 바꾸거나 다른 탭을 보고 와도 유지

function remembered() {
  try { const saved = String(localStorage.getItem(KEY) || '').split(',').filter((key) => SECTIONS[key]); return new Set(saved.length ? saved : ALL); } catch { return new Set(ALL); }
}
function remember() {
  try { if (chosen.size === ALL.length) localStorage.removeItem(KEY); else localStorage.setItem(KEY, picked().join(',')); } catch { /* 저장이 막힌 브라우저에서는 이번 화면에만 적용 */ }
}

const picked = () => ALL.filter((key) => chosen.has(key));
const query = () => (chosen.size === ALL.length ? '' : `?sections=${picked().join(',')}`);
const verdicts = () => new Map([...store.items.values()].map((item) => [item.id, `${statusOf(item)} ${item.state.note_manual ? item.state.note : ''}`]));
export const changed = (before, now) => [...now].filter(([key, value]) => before.get(key) !== value).length;

async function read(signal) {
  const response = await fetch(format === 'md' ? `/api/report.md${query()}` : '/api/snapshot', { signal, cache: 'no-store' }), text = await response.text();
  if (response.ok) return text;
  let detail = '';
  try { detail = String(JSON.parse(text).detail || ''); } catch { /* 본문이 JSON 이 아닌 오류 */ }
  throw new Error(detail || `서버 응답 ${response.status}`);
}

/* 미리보기를 새로 만듦. 저장할 때 받은 글이 있으면 그 글로 그려 파일과 화면이 같게 함 */
async function make(given = null) {
  const mine = turn += 1, now = { format, sections: query(), at: new Date(), verdicts: verdicts() };
  clearTimeout(timer);
  if (stop) stop.abort();
  stop = new AbortController();
  state = 'load';
  drawPage();
  try {
    now.text = given ?? await read(stop.signal);
    if (mine !== turn) return;
    now.paper = el('article', { class: ['paper', format], 'aria-label': '보고서 미리보기' });
    const blocks = format === 'md' ? parse(now.text) : [], again = Boolean(made && made.done && made.format === format && made.sections === now.sections);
    now.heads = blocks.filter((one) => one.type === 'heading' && one.level === 2).map((one) => one.parts.map((part) => (typeof part === 'string' ? part : part.code || '')).join(''));
    const show = () => { made = now; state = 'done'; drawPage(); };
    if (!again) show();
    if (format === 'json') paintJson(now); else now.done = await paint(now.paper, blocks, mine);
    if (!again || !now.done) return;
    // 같은 내용을 다시 만들 때는 다 그린 뒤에 바꿔 읽던 자리를 지킴
    const spot = reading();
    show();
    if (spot) back(spot);
  } catch (error) {
    if (mine !== turn || error.name === 'AbortError') return;
    state = 'error';
    fault = error instanceof TypeError ? '서버에 연결할 수 없음' : error.message;
    drawPage();
  }
}

function paintJson(now) {
  let pretty = now.text;
  try { pretty = JSON.stringify(JSON.parse(now.text), null, 2); } catch { /* 서버가 준 글을 그대로 보임 */ }
  if (pretty.length > JSON_LIMIT) now.paper.append(el('p', { class: 'dim' }, `앞의 ${count(JSON_LIMIT)}자만 표시. 저장한 파일에는 전체가 들어감`));
  now.paper.append(el('pre', null, pretty.slice(0, JSON_LIMIT)));
  now.done = true;
}

/* 읽던 제목과 그 제목에서 내려온 거리 */
function reading() {
  if (!root) return null;
  const host = $('#rp-w', root), edge = host.getBoundingClientRect().top, parts = $$('section', made.paper), at = parts.findLastIndex((part) => part.getBoundingClientRect().top <= edge), part = parts[at];
  return part ? { name: part.firstChild.textContent, at, away: edge - part.getBoundingClientRect().top } : { top: host.scrollTop };
}

function back({ name, at, away, top }) {
  const host = $('#rp-w', root), parts = $$('section', made.paper), part = name === undefined ? null : parts.find((one) => one.firstChild.textContent === name) || parts[at];
  if (!part) { host.scrollTop = top || 0; return; }
  part.style.setProperty('content-visibility', 'visible');      // 그려야 실제 높이를 알 수 있음
  host.scrollTop += part.getBoundingClientRect().top - host.getBoundingClientRect().top + away;
}

const later = () => { clearTimeout(timer); timer = setTimeout(make, 250); };

/* 누른 시점의 내용을 새로 받아 저장하고, 미리보기도 같은 내용으로 바꿈 */
async function save() {
  if (saving) return;
  const kind = format, [name, type] = FILES[kind];
  saving = true;
  drawSide();
  try {
    const text = await read(), file = new Blob([text], { type }), url = URL.createObjectURL(file), link = el('a', { download: name });
    link.setAttribute('href', url);
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    toast(`${name} 저장, ${bytes(file.size)}`);
    if (kind === format) make(text);
  } catch (error) { toast(`보고서 저장 실패: ${error instanceof TypeError ? '서버에 연결할 수 없음' : error.message}`); } finally { saving = false; if (root) drawSide(); }
}

/* ───── 그리기 ───── */
const line = () => ['xraygun report --format md -o xraygun-report.md', chosen.size < ALL.length && `--sections ${picked().join(',')}`, window.location.port !== DEFAULT_PORT && `--server ${window.location.origin}`].filter(Boolean).join(' ');

/* 넣을 내용: 몇 개를 골랐는지만 보이다가 펼치면 고름 */
const picker = () => el('details', { class: 'fold', id: 'rp-pick', open: unfolded, on: { toggle: (event) => { unfolded = event.target.open; } } }, el('summary', { 'data-key': 'pick' }, icon('car', 12, 'car'), el('span')),
  el('div', { class: 'fold-b' }, ALL.map((key) => el('label', { class: 'chk' }, el('input', { type: 'checkbox', 'data-key': key, on: { change: (event) => pick(key, event.target) } }), SECTIONS[key])),
    el('button', { type: 'button', class: 'link', id: 'rp-all', on: { click: () => { chosen = new Set(ALL); picking(); $('#rp-pick summary', root).focus(); } } }, '모두 선택')));

function drawSide() {
  const whole = chosen.size === ALL.length;
  draw($('#rp-parts', root), format, () => (format === 'json' ? el('p', { class: 'note-t' }, '지금 점검 상태 전체를 그대로 담음. 다른 도구에서 읽거나 상태를 보관할 때 사용')
    : picker()));
  for (const box of $$('#rp-parts input', root)) box.checked = chosen.has(box.dataset.key);
  if (format === 'md') { setText($('#rp-pick summary span', root), whole ? `넣을 내용 ${ALL.length}개 모두` : `넣을 내용 ${ALL.length}개 중 ${chosen.size}개`); $('#rp-all', root).hidden = whole; }
  const button = $('#rp-save', root);
  button.disabled = saving;
  setText(button, saving ? '저장하는 중' : format === 'md' ? '보고서 저장' : '점검 상태 저장');
  draw($('#rp-cmd', root), format === 'md' ? line() : '', () => format === 'md' && [el('p', { class: 'say' }, '같은 보고서를 만드는 명령'), command(line())]);
}

function pick(key, box) {
  if (box.checked) chosen.add(key); else if (chosen.size > 1) chosen.delete(key); else { box.checked = true; toast('넣을 내용은 하나 이상 필요'); return; }
  picking();
}

function picking() {
  remember();
  drawSide();
  later();
}

/* 위쪽 줄: 언제 만든 미리보기인지, 그 뒤 바뀐 판정이 있는지, 제목으로 이동 */
function drawBar() {
  if (!root) return;
  const old = made && state === 'done' ? changed(made.verdicts, verdicts()) : 0, heads = (made && made.heads) || [];
  $('#rp-bar', root).classList.toggle('old', old > 0);
  draw($('#rp-bar', root), [state, made && [made.at, made.format, made.text.length], old, heads], () => [
    state === 'load' ? el('span', { role: 'status' }, '미리보기 만드는 중') : state === 'error' ? el('span', null, '미리보기 없음')
      : old ? [dot('warn'), el('b', { role: 'status' }, `미리보기를 만든 뒤 판정이나 비고 ${count(old)}개가 바뀜`)] : el('span', null, `${clock(made.at)}에 만든 미리보기, ${bytes(new Blob([made.text]).size)}`),
    el('span', { class: 'r' }, heads.length > 1 && el('select', { 'aria-label': '제목으로 이동', 'data-key': 'go', on: { change: jump } }, el('option', { value: '' }, '제목으로 이동'), heads.map((name, i) => el('option', { value: i }, name))),
      el('button', { type: 'button', class: 'btn', 'data-key': 'make', on: { click: () => make() } }, '다시 만들기')),
  ]);
}

function jump(event) {
  const at = event.target.value, target = at === '' ? null : $$('h2', made.paper)[at];
  event.target.value = '';
  if (target) $('#rp-w', root).scrollTop += target.getBoundingClientRect().top - $('#rp-w', root).getBoundingClientRect().top + 24;      // 제목 위의 여백은 일부만 남김
}

function drawPage() {
  if (!root) return;
  const host = $('#rp-w', root);
  drawBar();
  host.setAttribute('aria-busy', String(state === 'load'));
  if (state === 'error') fill(host, el('div', { class: 'paper-n' }, errorState('보고서를 만들지 못함', fault, () => make())));
  else if (state === 'load') { if (!made) fill(host, el('div', { class: 'paper-n' }, loadingState('보고서를 만드는 중'))); } else if (made.paper.parentNode !== host) { fill(host, made.paper); host.scrollTop = 0; }
}

/* ───── 탭 ───── */
export const keys = [{ show: ['S'], label: '저장', on: { KeyS: save } }, { show: ['R'], label: '미리보기 다시 만들기', on: { KeyR: () => make() } }];

export function mount(node) {
  const kind = segmented({ label: '파일 형식', options: [['md', 'Markdown'], ['json', 'JSON']], value: format, full: true, onChange: (next) => { format = next; made = null; drawSide(); make(); } });
  const side = el('div', { class: 'rp-s scroll', 'data-scroll': 'side' }, el('h2', null, '파일 형식'), kind.node, el('div', { id: 'rp-parts' }), el('button', { type: 'button', class: 'btn pri', id: 'rp-save', 'aria-keyshortcuts': 'S', on: { click: save } }), el('p', { class: 'warn-t' }, WARNING), el('div', { id: 'rp-cmd' }));
  const page = el('div', { class: 'rp-m' }, el('div', { class: 'tb', id: 'rp-bar' }), el('div', { class: 'paper-w scroll', id: 'rp-w', tabIndex: 0, role: 'region', 'aria-label': '미리보기', 'data-scroll': 'paper' }));
  node.append(root = splitPanes({ name: 'report', left: side, main: page, leftWidth: 320, leftLabel: '보고서 설정' }));
  root.dataset.scroll = 'page';                      // 좁은 창에서는 이 칸이 스크롤됨
  drawSide();
  if (made && made.done && made.format === format && made.sections === query()) { state = 'done'; drawPage(); } else make();
}

export function update(changes) {
  if (changes.has('conn') && store.conn === 'connected' && state === 'error') make();
  else if (changes.has('items') || changes.has('snapshot')) drawBar();
}

export function unmount() {
  clearTimeout(timer);
  if (state === 'load' && stop) { stop.abort(); turn += 1; }
  root = null;
}
