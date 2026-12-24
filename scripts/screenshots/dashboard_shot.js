// x-raygun 대시보드 화면 캡처 + 헤드리스 점검 (Node Playwright / Chromium).
// 사전 조건: xraygun serve --demo android --port 8861   (포트는 임의, 아래 URL 인자와 일치)
// 사용법:    node scripts/screenshots/dashboard_shot.js <out_dir> [url] [expected_rows]
//   예:      node scripts/screenshots/dashboard_shot.js docs/screenshots http://127.0.0.1:8861/ 98
// 동작: 1440x900 @2x 로 접속 → 항목 표 <expected_rows> 행과 진행률 타일 대기 → 스케줄러 결과 유입 12초 대기 →
//       기기 배지(#device) 표시·문구 확인 → 취약(심각도 상 우선) 항목 상세 패널 열기 →
//       후킹·트래픽 서비스가 있으면(상단 칩 #hook-state / #traffic-state) 트래픽 패널로 전환해 HTTP 플로우 상세를 연 채 dashboard-dark.png →
//       테마 전환(data-theme=light 확인) → 후킹 패널(이벤트 표·스크립트 칩)로 전환해 dashboard-light.png →
//       (서비스가 없으면 두 장 모두 로그 패널 상태로 캡처) → 플러그인 행 펼침(.check-toggle → .check-detail .kv) →
//       이미지 증적이 있는 항목의 갤러리(#evidence-files) 썸네일 로드·클릭(새 창 /evidence/ 200) →
//       취약 항목 재선택 후 수동 판정(양호)으로 잠금 → 재점검 버튼 → 확인 대화상자 수락 → ?unlock=true 요청·고정 해제 확인
//       (대화상자 문구 기대값 = 서버가 내려준 /static/app.js 의 CONFIRM_UNLOCK 상수).
// 종료 코드: 0 정상 / 2 점검 실패(콘솔 error·warning, 실패 요청, HTTP 400 이상, CSP 위반, 가로 넘침, 기기 배지·플러그인 행·갤러리·
//       잠금 재점검 흐름·후킹/트래픽 패널 실패) / 1 예외.
const { chromium } = require('playwright');
const path = require('path');

const OUT = process.argv[2] || 'docs/screenshots';
const URL = process.argv[3] || 'http://127.0.0.1:8861/';
const EXPECTED_ROWS = Number(process.argv[4] || 98);
// 잠금 재점검 확인 대화상자 문구는 사본을 두지 않고 서버가 내려준 /static/app.js 의 상수를 기대값으로 사용 (app.js 문구 변경 시 불일치 없음;
// 문구 자체와 README §5.1 인용은 tests/test_web_static.py 가 고정·대조).
const CONFIRM_UNLOCK_RX = /const CONFIRM_UNLOCK = '([^']*)';/;

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2,
    colorScheme: 'dark', locale: 'ko-KR', timezoneId: 'Asia/Seoul',
  });
  const page = await ctx.newPage();
  const problems = [];
  const dialogs = [];
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViolations.push(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile || ''}:${e.lineNumber || ''}`);
    });
  });
  page.on('console', (m) => {
    if (m.type() === 'error' || m.type() === 'warning') problems.push(`[console.${m.type()}] ${m.text()}`);
  });
  page.on('pageerror', (e) => problems.push(`[pageerror] ${e.message}`));
  page.on('requestfailed', (r) => problems.push(`[requestfailed] ${r.url()} ${(r.failure() || {}).errorText || ''}`));
  page.on('response', (r) => { if (r.status() >= 400) problems.push(`[http ${r.status()}] ${r.url()}`); });
  page.on('dialog', async (d) => { dialogs.push(d.message()); await d.accept(); });

  await page.goto(URL, { waitUntil: 'networkidle' });
  await page.waitForFunction((n) =>
    document.querySelectorAll('#items-body tr[data-id]').length === n &&
    document.querySelector('#kpi-progress-value').textContent.trim() !== '0%' &&
    !/^0 \/ 0/.test(document.querySelector('#kpi-progress-sub').textContent.trim()),
  EXPECTED_ROWS, { timeout: 60000 });
  // 스케줄러(주기 점검) 결과가 WebSocket 으로 유입될 시간을 준다.
  await page.waitForTimeout(12000);
  await page.waitForFunction(() => !document.querySelector('#items-body .badge.st-running'), null, { timeout: 30000 })
    .catch(() => problems.push('[note] rows still in running state after 30s'));

  // 기기 배지: 엔진의 기기 감시 결과 (시뮬레이션 백엔드는 "시뮬레이션", 실기기는 연결/해제). 숨김이거나 문구가 비면 실패.
  await page.waitForFunction(() => !document.getElementById('device').hidden &&
    document.getElementById('device-text').textContent.trim().length > 0, null, { timeout: 30000 })
    .catch(() => problems.push('[device] badge hidden or empty'));
  const device = await page.evaluate(() => ({
    text: document.getElementById('device-text').textContent.trim(),
    state: document.getElementById('device').dataset.state,
    title: document.getElementById('device').title,
  }));
  console.log('device badge:', JSON.stringify(device));
  if (!/^(demo|connected|disconnected)$/.test(device.state || '')) problems.push(`[device] unexpected state ${device.state}`);

  const info = await page.evaluate(() => ({
    rows: document.querySelectorAll('#items-body tr[data-id]').length,
    progress: document.querySelector('#kpi-progress-value').textContent.trim(),
    progressSub: document.querySelector('#kpi-progress-sub').textContent.trim(),
    fail: document.querySelector('#kpi-fail-value').textContent.trim(),
    conn: document.querySelector('#conn').dataset.state,
    logCount: document.querySelector('#log-count').textContent.trim(),
  }));
  console.log('page state:', JSON.stringify(info));

  // 취약 행(심각도 상 우선) 선택 → 상세 패널.
  const failRows = page.locator('#items-body tr[data-id]', { has: page.locator('.badge.st-fail') });
  const n = await failRows.count();
  if (n === 0) throw new Error('no 취약 row found');
  let target = failRows.first();
  for (let i = 0; i < n; i++) {
    const txt = await failRows.nth(i).innerText();
    if (/\t상\t|\s상\s/.test(txt)) { target = failRows.nth(i); break; }
  }
  const failId = await target.getAttribute('data-id');
  await target.scrollIntoViewIfNeeded();
  await target.click();
  await page.waitForSelector('#detail:not([hidden])', { timeout: 10000 });
  await page.waitForFunction((id) => document.querySelector('#detail-id').textContent.trim() === id, failId, { timeout: 10000 });
  await page.waitForTimeout(600);
  console.log('detail open for', failId, 'theme:', await page.evaluate(() => document.documentElement.dataset.theme || 'system(dark)'));

  // 후킹·트래픽 패널 (서비스가 켜진 서버에서만; 스냅샷 hooks / traffic 가 null 이면 로그 패널 그대로 캡처)
  const services = await page.evaluate(() => ({ hooks: Boolean(window.xraygun.hooks()), traffic: Boolean(window.xraygun.flows().stats) }));
  console.log('services:', JSON.stringify(services));
  if (services.traffic) {
    await page.waitForFunction(() => window.xraygun.flows().rows.length > 0, null, { timeout: 60000 })
      .catch(() => problems.push('[flows] no flow rows received'));
    await page.evaluate(() => window.xraygun.setPane('flows'));
    await page.waitForSelector('#flows-rows tr[data-flow]', { timeout: 10000 }).catch(() => problems.push('[flows] rows not rendered'));
    const flowId = await page.evaluate(() => {
      const r = window.xraygun.flows().rows.find((x) => x.kind === 'http' && x.method && x.sensitive) || window.xraygun.flows().rows.find((x) => x.kind === 'http');
      return r ? r.id : null;
    });
    if (flowId) {
      await page.click(`#flows-rows tr[data-flow="${flowId}"]`);
      await page.waitForFunction(() => !document.getElementById('flow-detail').hidden && document.querySelectorAll('#flow-detail h4').length >= 7, null, { timeout: 10000 })
        .catch(() => problems.push('[flows] flow detail did not open'));
    } else {
      problems.push('[flows] no http flow row');
    }
    console.log('flows pane:', await page.evaluate(() => document.getElementById('fl-count').textContent), 'detail:', flowId);
  }
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(OUT, 'dashboard-dark.png') });
  await page.click('#theme-toggle');
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light', null, { timeout: 5000 });
  if (services.hooks) {
    await page.waitForFunction(() => window.xraygun.hooks().state === 'attached', null, { timeout: 60000 })
      .catch(() => problems.push('[hooks] session not attached'));
    await page.evaluate(() => window.xraygun.setPane('hooks'));
    await page.waitForSelector('#hooks-events tr[data-seq]', { timeout: 30000 }).catch(() => problems.push('[hooks] no hook event rows'));
    const hookInfo = await page.evaluate(() => ({
      status: document.getElementById('hooks-status').textContent, chips: document.querySelectorAll('#hooks-chips .chip').length,
      rows: document.querySelectorAll('#hooks-events tr[data-seq]').length, chip: document.getElementById('hook-state-text').textContent,
    }));
    console.log('hooks pane:', JSON.stringify(hookInfo));
    if (/null/.test(hookInfo.status)) problems.push('[hooks] status line renders null');
  }
  await page.waitForTimeout(600);
  console.log('theme after toggle:', await page.evaluate(() => document.documentElement.dataset.theme));
  await page.screenshot({ path: path.join(OUT, 'dashboard-light.png') });
  if (services.hooks || services.traffic) await page.evaluate(() => window.xraygun.setPane('log'));

  // 레이아웃: 가로 넘침(문서 폭·개별 요소) 점검.
  const overflow = await page.evaluate(() => {
    const out = [];
    const de = document.documentElement;
    if (de.scrollWidth > de.clientWidth) out.push(`document scrollWidth=${de.scrollWidth} > clientWidth=${de.clientWidth}`);
    for (const el of document.querySelectorAll('body *')) {
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > window.innerWidth + 1) out.push(`${el.tagName.toLowerCase()}#${el.id || ''}.${(el.className || '').toString().split(' ')[0]} right=${Math.round(r.right)}`);
      if (out.length > 8) break;
    }
    return out;
  });
  if (overflow.length) problems.push(`[overflow] ${overflow.join(' | ')}`);

  // 플러그인 행 펼침: 상세 패널의 첫 .check-toggle 클릭 → .check-detail .kv (data 키/값) 표시.
  const toggle = page.locator('#detail .check-toggle').first();
  if (await toggle.count() === 0) {
    problems.push('[check] no per-check toggle in detail panel');
  } else {
    const checkName = await toggle.getAttribute('data-check');
    await toggle.click();
    await page.waitForSelector('#detail .check-detail .kv', { timeout: 10000 })
      .catch(() => problems.push(`[check] per-check detail did not expand (${checkName})`));
    const keys = await page.evaluate(() => Array.from(document.querySelectorAll('#detail .check-detail .kv dt')).map((d) => d.textContent));
    console.log('per-check row expanded:', checkName, 'data keys:', JSON.stringify(keys));
  }

  // 증적 갤러리: 이미지 증적(files)이 있는 항목을 골라 썸네일 로드(/evidence/ 200)와 새 창 열기를 확인.
  const galleryId = await page.evaluate(() => {
    for (const [id, it] of window.xraygun.state.items) {
      if (Array.isArray(it.files) && it.files.some((f) => /\.(png|jpe?g|gif|webp)$/i.test(f.path))) return id;
    }
    return null;
  });
  if (!galleryId) {
    problems.push('[note] no item with image evidence (gallery not exercised)');
  } else {
    await page.evaluate((id) => window.xraygun.select(id), galleryId);
    await page.waitForFunction((id) => document.querySelector('#detail-id').textContent.trim() === id &&
      !document.getElementById('evidence-files').hidden, galleryId, { timeout: 10000 })
      .catch(() => problems.push(`[gallery] evidence-files not shown for ${galleryId}`));
    await page.waitForFunction(() => {
      const imgs = Array.from(document.querySelectorAll('#evidence-files img'));
      return imgs.length > 0 && imgs.every((i) => i.complete && i.naturalWidth > 0);
    }, null, { timeout: 30000 }).catch(() => problems.push('[gallery] thumbnails did not load'));
    const thumbs = await page.evaluate(() => Array.from(document.querySelectorAll('#evidence-files figure a')).map((a) => a.getAttribute('href')));
    const missing = await page.locator('#evidence-files .evidence-missing').count();
    if (missing) problems.push(`[gallery] ${missing} missing-file placeholders`);
    const [popup] = await Promise.all([
      ctx.waitForEvent('page', { timeout: 10000 }).catch(() => null),
      page.click('#evidence-files figure a'),
    ]);
    let popupStatus = null;
    if (popup) {
      await popup.waitForLoadState('load').catch(() => {});
      const resp = await page.request.get(popup.url());
      popupStatus = resp.status();
      if (popupStatus !== 200 || !/^image\//.test(resp.headers()['content-type'] || '')) problems.push(`[gallery] popup ${popup.url()} status ${popupStatus}`);
      await popup.close();
    } else {
      problems.push('[gallery] thumbnail click did not open a new page');
    }
    console.log('gallery:', galleryId, 'thumbnails', thumbs.length, 'first', thumbs[0], 'popup status', popupStatus);
    // 잠금 재점검 흐름을 위해 취약 항목을 다시 선택.
    await page.evaluate((id) => window.xraygun.select(id), failId);
    await page.waitForFunction((id) => document.querySelector('#detail-id').textContent.trim() === id, failId, { timeout: 10000 });
  }

  // 잠금 재점검 흐름: 수동 판정(양호) → 고정 표시 → 재점검 → 확인 대화상자 수락 → ?unlock=true → 고정 해제.
  const appJs = await page.request.get(new globalThis.URL('/static/app.js', URL).toString());
  const confirmMatch = CONFIRM_UNLOCK_RX.exec(appJs.ok() ? await appJs.text() : '');
  const confirmUnlock = confirmMatch ? confirmMatch[1] : null;
  if (!confirmUnlock) problems.push(`[rerun] CONFIRM_UNLOCK not found in /static/app.js (status ${appJs.status()})`);
  await page.click('.verdict[data-status="pass"]');
  await page.waitForFunction(() => !document.querySelector('#detail-lock').hidden, null, { timeout: 10000 });
  const unlockReq = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes(`/api/items/${failId}/run?unlock=true`), { timeout: 10000 });
  await page.click('#btn-rerun');
  const req = await unlockReq;
  const res = await req.response();
  console.log('unlock rerun request:', req.url(), 'status', res && res.status());
  if (!res || res.status() !== 200) problems.push(`[rerun] unexpected status ${res && res.status()}`);
  if (dialogs.length !== 1 || dialogs[0] !== confirmUnlock) {
    problems.push(`[rerun] confirm dialog mismatch: ${JSON.stringify(dialogs)} (expected ${JSON.stringify(confirmUnlock)})`);
  }
  await page.waitForFunction(() => /잠금 해제 후 재점검 요청 전송/.test(document.querySelector('#detail-msg').textContent), null, { timeout: 10000 })
    .catch(() => problems.push('[rerun] detail message not shown'));
  await page.waitForFunction(() => document.querySelector('#detail-lock').hidden, null, { timeout: 30000 })
    .catch(() => problems.push('[rerun] lock indicator still visible after unlock rerun'));
  console.log('lock indicator hidden after rerun:', await page.evaluate(() => document.querySelector('#detail-lock').hidden),
    '| status now:', await page.evaluate(() => document.querySelector('#detail-status').textContent.trim()));

  const csp = await page.evaluate(() => window.__cspViolations);
  if (csp.length) problems.push(`[csp] ${csp.join(' | ')}`);
  console.log('csp violations:', csp.length, '| horizontal overflow:', overflow.length ? overflow : 'none');
  console.log('problems:', problems.length ? problems : 'none');
  await browser.close();
  process.exit(problems.filter((p) => !p.startsWith('[note]')).length ? 2 : 0);
})().catch((e) => { console.error('FAILED:', e); process.exit(1); });
