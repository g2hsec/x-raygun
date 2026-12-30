/* 실시간 연결. 끊기면 1, 2, 4, 8, 10초 간격으로 다시 연결하고, 연결될 때마다 서버가 보내는 전체 상태로 맞춤 */
import { applyEvent, notice, store, touch } from './state.js';

const FIRST_DELAY = 1000, LAST_DELAY = 10000;
let socket = null, timer = 0, delay = FIRST_DELAY, before = false;

function setConnection(state, retryAt = null) {
  store.conn = state;
  store.retryAt = retryAt;
  touch('conn');
}

function retry() {
  if (timer) return;
  setConnection('reconnecting', Date.now() + delay);
  timer = setTimeout(() => { timer = 0; connect(); }, delay);
  delay = Math.min(delay * 2, LAST_DELAY);
}

export function connect() {
  if (socket && socket.readyState <= WebSocket.OPEN) return;
  if (store.conn !== 'reconnecting') setConnection('connecting');
  try {
    socket = new WebSocket(`${window.location.protocol === 'https:' ? 'wss' : 'ws'}://${window.location.host}/ws`);
  } catch { socket = null; retry(); return; }
  const current = socket;
  current.addEventListener('open', () => {
    delay = FIRST_DELAY;
    setConnection('connected');
    if (before) notice('서버에 다시 연결됨, 전체 상태를 새로 받음');
    before = true;
  });
  current.addEventListener('message', (message) => {
    let event = null;
    try { event = JSON.parse(message.data); } catch { return; }
    applyEvent(event);
  });
  current.addEventListener('close', () => {
    if (socket === current) socket = null;
    if (store.conn === 'connected') notice(`서버 연결 끊김, ${delay / 1000}초 뒤 다시 연결`, 'warn');
    retry();
  });
}

/* 기다리지 않고 바로 연결 */
export function reconnectNow() {
  clearTimeout(timer);
  timer = 0;
  delay = FIRST_DELAY;
  connect();
}
