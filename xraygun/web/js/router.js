/* 화면 위치와 주소의 변환: #/vulns/STORAGE-01, #/stores?path=shared_prefs%2Fauth.xml&key=user_pw */
export const DEFAULT_TAB = 'stores';

const decode = (text) => { try { return decodeURIComponent(text); } catch { return text; } };

export function parseHash(hash) {
  const [path, query = ''] = String(hash || '').replace(/^#\/?/, '').split(/\?(.*)/s);
  const [tab, ...rest] = path.split('/').filter((part) => part !== '').map(decode);
  return { tab: tab || DEFAULT_TAB, path: rest, query: Object.fromEntries(new URLSearchParams(query)) };
}

export function formatHash(tab, path = [], query = {}) {
  const parts = [tab, ...path].filter((part) => part !== null && part !== undefined && part !== '').map((part) => encodeURIComponent(String(part)));
  const used = Object.entries(query).filter(([, value]) => value !== null && value !== undefined && value !== '');
  const tail = used.length ? `?${new URLSearchParams(used.map(([key, value]) => [key, String(value)]))}` : '';
  return `#/${parts.join('/')}${tail}`;
}

/* 이동. replace 는 목록에서 위아래로 옮길 때처럼 뒤로 가기에 남기지 않을 이동에 사용 */
export function go(tab, path = [], query = {}, { replace = false } = {}) {
  const hash = formatHash(tab, path, query);
  if (hash === window.location.hash) return;
  if (!replace) { window.location.hash = hash; return; }
  window.history.replaceState(null, '', hash);
  window.dispatchEvent(new HashChangeEvent('hashchange'));
}

/* 이미 연 내용에 주소만 맞춤. 화면은 다시 그리지 않음 */
export function place(tab, path = [], query = {}) {
  const hash = formatHash(tab, path, query);
  if (hash !== window.location.hash) window.history.replaceState(null, '', hash);
}
