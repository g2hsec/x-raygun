/* 여러 화면에서 함께 쓰는 실행 */
import { post } from './api.js';
import { notice, runningAll, store, touch } from './state.js';
import { toast } from './ui.js';

const setAsked = (asked) => { store.asked = asked; touch('summary'); };

/* 자동 점검을 할 수 있는 모든 항목을 다시 점검. 직접 고정한 판정은 바뀌지 않음 */
export async function runAll() {
  if (store.asked || runningAll()) return;
  setAsked(true);
  try {
    await post('/api/run-all');
    toast('전체 점검 시작, 끝난 항목부터 화면에 반영');
  } catch (error) {
    notice(`전체 점검 요청 실패: ${error.message}`, 'error');
    toast(`전체 점검을 시작하지 못함: ${error.message}`);
  }
  setTimeout(() => setAsked(false), 1000);      // 서버의 진행 상태가 도착하기 전에 두 번 눌리는 것을 막음
}
