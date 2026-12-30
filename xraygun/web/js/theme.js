/* 화면 색: 고른 것을 브라우저에 기억. 첫 화면이 다른 색으로 번쩍이지 않도록 본문보다 먼저 실행 */
(() => {
  let saved = '';
  try { saved = localStorage.getItem('xraygun-theme') || ''; } catch { /* 저장이 막힌 브라우저에서는 처음 색으로 시작 */ }
  document.documentElement.dataset.theme = saved === 'light' ? 'light' : 'dark';
})();
