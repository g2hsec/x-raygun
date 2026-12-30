/* 서버 요청. 화면을 연 주소와 같은 서버의 /api 만 호출 */
export class ApiError extends Error {
  constructor(message, status = 0, issues = []) {
    super(message);
    this.name = 'ApiError';
    this.status = status;      // 409(판정 고정), 422(스크립트 검사 실패) 등을 호출한 쪽에서 구분
    this.issues = issues;      // 422 의 줄별 검사 결과 [{level, line, message}]
  }
}

async function send(method, path, body, signal, plain = false) {
  let response;
  try {
    response = await fetch(path, { method, signal, headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (error) {
    if (error.name === 'AbortError') throw error;
    throw new ApiError('서버에 연결할 수 없음');
  }
  const text = await response.text();
  if (plain && response.ok) return text;
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (response.ok) return data;
  const detail = data && data.detail;
  const message = typeof detail === 'string' ? detail : detail ? JSON.stringify(detail) : `서버 응답 ${response.status}`;
  throw new ApiError(message, response.status, data && Array.isArray(data.issues) ? data.issues.filter((i) => i && typeof i === 'object') : []);
}

export const get = (path, { signal } = {}) => send('GET', path, undefined, signal);
/* 글 그대로 오는 응답: 스크립트 원문 */
export const getText = (path, { signal } = {}) => send('GET', path, undefined, signal, true);
export const post = (path, body, { signal } = {}) => send('POST', path, body, signal);
export const remove = (path, { signal } = {}) => send('DELETE', path, undefined, signal);
/* 주소 뒤 조건: 값이 없는 것은 빼고 붙임 */
export function withQuery(path, params) {
  const used = Object.entries(params).filter(([, value]) => value !== null && value !== undefined && value !== '');
  return used.length ? `${path}?${new URLSearchParams(used.map(([key, value]) => [key, String(value)]))}` : path;
}
