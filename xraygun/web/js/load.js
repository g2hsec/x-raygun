/* 전체 상태에 들어 있지 않은 목록을 따로 읽음: 저장소 목록, 덤프 목록, 최근 호출과 요청 */
import { get, withQuery } from './api.js';
import { addFlows, addHookEvents, notice, store, subscribe, touch } from './state.js';

const PAGE = 200;
let storesRev = null, storesBusy = false, dumpEnd = null;

/* 저장소 목록. 읽는 사이 또 바뀌면 한 번 더 읽음 */
export async function loadStores() {
  if (storesBusy || !store.storesStatus) return;
  storesBusy = true;
  try {
    for (let asked = null; asked !== (store.storesStatus || {}).rev;) {
      asked = (store.storesStatus || {}).rev;
      storesRev = asked;
      store.stores = await get('/api/stores');
      store.storesError = null;
    }
  } catch (error) {
    store.storesError = error.message;
    notice(`저장소 목록 읽기 실패: ${error.message}`, 'warn');
  } finally { storesBusy = false; }
  touch('stores');
}

export async function loadDumps() {
  const asked = store.dumps;
  try {
    const { dumps, ...status } = await get('/api/dumps');
    store.dumpList = Array.isArray(dumps) ? dumps : [];
    if (store.dumps === asked) store.dumps = status;       // 기다리는 사이 도착한 이벤트가 더 새로움
    store.dumpsError = null;
  } catch (error) {
    store.dumpsError = error.message;
    notice(`덤프 목록 읽기 실패: ${error.message}`, 'warn');
  }
  touch('dumps');
}

export async function loadFlows({ offset = 0 } = {}) {
  try {
    const found = await get(withQuery('/api/flows', { limit: PAGE, offset: offset || null }));
    addFlows(found.flows, found.total);
  } catch (error) { notice(`트래픽 목록 읽기 실패: ${error.message}`, 'warn'); }
}

export async function loadSessions() {
  try { store.sessions = await get('/api/flows/sessions'); touch('flows'); } catch (error) { notice(`캡처 세션 읽기 실패: ${error.message}`, 'warn'); }
}

async function loadHookEvents() {
  try { addHookEvents((await get(withQuery('/api/hooks/events', { limit: PAGE }))).events); } catch (error) { notice(`후킹 기록 읽기 실패: ${error.message}`, 'warn'); }
}

const endOf = (dumps) => (dumps && dumps.run && dumps.run.finished ? `${dumps.run.started} ${dumps.run.finished} ${dumps.run.dump || ''}` : null);

/* 전체 상태를 받을 때마다 목록을 다시 읽고, 그 뒤에는 바뀐 것만 읽음 */
export function follow() {
  subscribe(['snapshot', 'stores', 'dumps'], (changes) => {
    const fresh = changes.has('snapshot');
    if (fresh) {
      dumpEnd = endOf(store.dumps);
      loadStores();
      if (store.dumps) loadDumps();
      if (store.hooks && store.hooks.enabled !== false) loadHookEvents();
      if (store.traffic) { loadFlows(); loadSessions(); }
      return;
    }
    if (changes.has('stores') && store.storesStatus && store.storesStatus.rev !== storesRev) loadStores();
    if (changes.has('dumps') && endOf(store.dumps) !== dumpEnd) { dumpEnd = endOf(store.dumps); loadDumps(); }
  });
}
