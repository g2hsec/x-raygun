/* 근거의 ref 를 해당 탭의 위치로 연결하고, 증적 파일 주소를 안전하게 만듦 */
import { el } from './dom.js';
import { isManual } from './format.js';
import { formatHash } from './router.js';
import { store } from './state.js';

const LABEL = { stores: '저장소에서 보기', hooks: '후킹에서 보기', flows: '요청 보기', dumps: '덤프에서 보기' };
const IMAGE = /\.(png|jpe?g|gif|webp)$/i;

/* ref 의 화면 주소. 소스 코드 위치(code)는 열 화면이 없으므로 null */
export function refHash(ref) {
  if (!ref || typeof ref !== 'object') return null;
  if (ref.tab === 'stores') return formatHash('stores', [], { path: ref.path, table: ref.table, key: ref.key, row: ref.row, col: ref.col });
  if (ref.tab === 'hooks') return ref.ref ? formatHash('hooks', [ref.ref]) : null;
  if (ref.tab === 'flows') return ref.id ? formatHash('traffic', [ref.id]) : null;
  if (ref.tab === 'dumps') return formatHash('dump', [ref.id], { file: ref.file, address: ref.address });
  return null;
}

export const refLabel = (ref) => (ref && LABEL[ref.tab]) || '';

export function follow(ref) {
  const hash = refHash(ref);
  if (hash) window.location.hash = hash;
  return hash !== null;
}

/* 근거 줄 끝의 이동 링크. 이동할 곳이 없으면 null */
export function refLink(ref, label = refLabel(ref)) {
  const hash = refHash(ref);
  return hash ? el('a', { class: 'link', href: hash }, label) : null;
}

/* 항목이 지금 있는 탭: 사람이 확인하는 항목은 수동 점검표, 나머지는 취약점 */
export const itemTab = (id) => (isManual(store.items.get(id)) ? 'checklist' : 'vulns');
export const itemHash = (id) => formatHash(itemTab(id), [id]);
export const itemLink = (id) => el('a', { class: 'link m id', href: itemHash(id) }, id);

/* 증적 파일 주소: 같은 서버의 /evidence/ 아래만 허용. 앱이 정한 파일 이름이 다른 주소로 바뀌지 않게 경로를 조각별로 변환 */
export function evidenceUrl(file) {
  const raw = String((file && file.path) || (typeof file === 'string' ? file : '')).replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = raw.split('/');
  if (!raw || parts.some((part) => part === '' || part === '.' || part === '..') || /^[a-z][a-z0-9+.-]*:/i.test(raw)) return null;
  return `/evidence/${parts.map(encodeURIComponent).join('/')}`;
}

export const isImage = (path) => IMAGE.test(String(path || ''));
