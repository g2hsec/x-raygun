/* 대시보드의 탭을 주소로 하나씩 열어 화면을 저장하고, 여는 동안 생긴 문제를 확인.
   준비: xraygun serve --demo android --port 8861 (iOS 는 --demo ios). 값이 원문으로 찍히므로 시뮬레이션에서만 사용
   실행: node scripts/screenshots/dashboard_shot.js <저장 폴더> [주소] [--only overview,stores] [--size 1600x1000] [--scale 2]
   예:   node scripts/screenshots/dashboard_shot.js docs/screenshots http://127.0.0.1:8861/
   결과: <저장 폴더>/dashboard-<이름>.png. 이름은 아래 SCREENS 의 순서대로 stores table manual overview vuln checklist hooks traffic dump report device
   종료 코드: 0 정상, 1 실행 실패, 2 화면 문제(콘솔 오류와 경고, 실패한 요청, 콘텐츠 보안 정책 위반, 가로 넘침, 내용이 나오지 않은 탭)
   필요한 것: Node 20.10 이상, Chrome 이나 Edge (다른 곳에 있으면 환경 변수 CHROME 에 실행 파일 경로). 설치할 패키지 없음 */
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// 자료가 더 있는 쪽을 찍기 위해 저장소의 표는 표시된 값이 있는 DB 의 표를 먼저 고름
const TABLE = `(() => {
  const found = window.xraygun.store.stores.stores.flatMap((store) => store.files.flatMap((file) => (file.tables || []).map((table) => ({ store, table }))));
  const best = found.find(({ store, table }) => store.kind === 'db' && table.exposed) || found.find(({ table }) => table.exposed) || found[0];
  return best ? '/' + encodeURIComponent(best.store.id) + '/' + encodeURIComponent(best.table.id) : '';
})()`;
// 트래픽은 값이 드러난 요청 가운데 본문을 보내는 POST 를 먼저 고름. 맨 위의 요청은 소켓 통신처럼 내용이 없을 수 있음
const REQUEST = `(() => {
  const found = window.xraygun.store.flows.filter((flow) => flow.sensitive), best = found.findLast((flow) => flow.method === 'POST') || found[0];
  return best ? '/' + encodeURIComponent(best.id) : '';
})()`;
const HOOKS = "(!window.xraygun.store.hooks || window.xraygun.store.hooks.enabled === false || window.xraygun.store.hookEvents.length > 0)";
const FLOWS = "(!window.xraygun.store.traffic || window.xraygun.store.traffic.enabled === false || window.xraygun.store.flows.length > 0)";
/* 이름 → [주소, 내용이 나온 것으로 보는 조건, 주소 뒤에 붙일 값을 구하는 식 (없으면 생략)] */
const SCREENS = {
  stores: ['#/stores/all', "document.querySelector('.t-stores tr[data-i] td')"],
  table: ['#/stores', "document.querySelector('.t-stores .dbm tr[data-i] td')", TABLE],
  manual: ['#/stores/manual', "document.querySelector('.t-stores .ways tbody tr')"],
  overview: ['#/overview', "document.querySelector('#ov-map a')"],
  vuln: ['#/vulns', "document.querySelector('#vd-tail') && document.querySelector('.t-vulns h1')"],
  checklist: ['#/checklist', "document.querySelector('#cl [data-id]') && document.querySelector('.t-checklist h1')"],
  hooks: ['#/hooks', "document.querySelector('.t-hooks tr[data-i], .t-hooks .grid-none')"],
  traffic: ['#/traffic', "document.querySelector('.t-traffic tr[data-i], .t-traffic .grid-none')", REQUEST],
  dump: ['#/dump', "document.querySelector('#dp-kinds button, #dp-kinds a') && document.querySelector('#dp-form').childElementCount"],
  report: ['#/report', "document.querySelector('.t-report h1, .t-report h2')"],
  device: ['#/device', "document.querySelector('.t-device h2')"],
};

function options(args) {
  const named = {}, plain = [];
  for (let i = 0; i < args.length; i += 1) if (args[i].startsWith('--')) named[args[i].slice(2)] = args[i += 1]; else plain.push(args[i]);
  const names = named.only ? named.only.split(',') : Object.keys(SCREENS), size = /^(\d+)x(\d+)$/.exec(named.size || '1600x1000'), unknown = [...names.filter((name) => !SCREENS[name]), ...Object.keys(named).filter((name) => !['only', 'size', 'scale'].includes(name)).map((name) => `--${name}`)];
  if (!plain[0] || !size || unknown.length) throw new Error(`${unknown.length ? `알 수 없는 이름: ${unknown.join(', ')}. ` : ''}사용법은 이 파일의 첫머리 참고`);
  return { folder: plain[0], url: new URL(plain[1] || 'http://127.0.0.1:8861/').href, names, width: Number(size[1]), height: Number(size[2]), scale: Number(named.scale) || 2 };
}

function findBrowser() {
  const folders = [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA].filter(Boolean);
  const places = [process.env.CHROME, ...folders.map((one) => path.join(one, 'Google/Chrome/Application/chrome.exe')), ...folders.map((one) => path.join(one, 'Microsoft/Edge/Application/msedge.exe')),
    ...(process.env.PATH || '').split(path.delimiter).flatMap((one) => ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].map((name) => path.join(one, name))),
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'];
  const found = places.find((one) => one && fs.existsSync(one));
  if (!found) throw new Error('Chrome, Edge 를 찾지 못함. 환경 변수 CHROME 에 실행 파일 경로를 적고 다시 실행');
  return found;
}

const sleep = (ms) => new Promise((done) => { setTimeout(done, ms); });

async function until(check, label, seconds = 60) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(150)) { const got = await check(); if (got) return got; }
  throw new Error(`${seconds}초 안에 끝나지 않음: ${label}`);
}

/* 브라우저의 첫 탭에 연결. 명령은 send, 식의 값은 js, 그동안 생긴 문제는 problems */
async function openPage(port) {
  const target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((one) => one.type === 'page');
  const socket = new WebSocket(target.webSocketDebuggerUrl), waiting = new Map(), problems = [];
  let number = 0;
  await new Promise((done, failed) => { socket.addEventListener('open', done, { once: true }); socket.addEventListener('error', () => failed(new Error('브라우저에 연결하지 못함')), { once: true }); });
  const notes = {
    'Runtime.exceptionThrown': (p) => `예외 ${(p.exceptionDetails.exception || {}).description || p.exceptionDetails.text}`,
    'Runtime.consoleAPICalled': (p) => ['error', 'warning', 'assert'].includes(p.type) && `콘솔 ${p.type} ${p.args.map((one) => one.value ?? one.description).join(' ')}`,
    'Log.entryAdded': (p) => ['error', 'warning'].includes(p.entry.level) && `${p.entry.text} ${p.entry.url || ''}`,
    'Network.loadingFailed': (p) => !p.canceled && `요청 실패 ${p.errorText} ${p.blockedReason || ''}`,
    'Network.responseReceived': (p) => p.response.status >= 400 && `HTTP ${p.response.status} ${p.response.url}`,
  };
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data), wait = waiting.get(message.id);
    if (wait) { waiting.delete(message.id); if (message.error) wait.failed(new Error(message.error.message)); else wait.done(message.result); return; }
    const problem = notes[message.method] && notes[message.method](message.params);
    if (problem) problems.push(problem);
  });
  const send = (method, params = {}) => new Promise((done, failed) => { waiting.set(number += 1, { done, failed }); socket.send(JSON.stringify({ id: number, method, params })); });
  const js = async (expression) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (exceptionDetails) throw new Error((exceptionDetails.exception || {}).description || exceptionDetails.text);
    return result.value;
  };
  return { send, js, problems };
}

const OVERFLOW = `(() => {
  const wide = document.documentElement.scrollWidth - document.documentElement.clientWidth;
  return wide > 0 ? ['문서가 ' + wide + 'px 넘침', ...[...document.querySelectorAll('#top, #main, #bar, #main > *')].filter((node) => node.getBoundingClientRect().right > innerWidth + 1).map((node) => node.id || node.className)].join(', ') : '';
})()`;

async function capture({ send, js, problems }, { folder, url, names, width, height, scale }) {
  for (const part of ['Runtime', 'Log', 'Page', 'Network']) await send(`${part}.enable`);
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
  await send('Emulation.setTimezoneOverride', { timezoneId: 'Asia/Seoul' });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: "window.refused = []; document.addEventListener('securitypolicyviolation', (event) => window.refused.push(event.violatedDirective + ' ' + event.blockedURI));" });
  await send('Page.navigate', { url });
  await until(() => js('Boolean(window.xraygun && window.xraygun.store.ready)'), '첫 화면');
  await until(() => js("window.xraygun.store.run.left === 0 && [...window.xraygun.store.items.values()].some((item) => !['pending', 'running'].includes(item.state.status))"), '시작할 때의 점검', 180);
  for (const [name, code] of [['후킹 기록', HOOKS], ['트래픽 기록', FLOWS], ['저장소 읽기', "window.xraygun.store.stores && window.xraygun.store.stores.state !== 'reading'"]]) await until(() => js(`Boolean(${code})`), name).catch((error) => problems.push(error.message));
  for (const name of names) {
    const [address, shown, more] = SCREENS[name];
    await js(`void (location.hash = ${JSON.stringify(address + (more ? await js(more) : ''))})`);
    await until(() => js(`Boolean(${shown})`), `${name} 화면`, 30).catch((error) => problems.push(error.message));
    await sleep(1200);
    const wide = await js(OVERFLOW), file = path.join(folder, `dashboard-${name}.png`);
    if (wide) problems.push(`${name}: ${wide}`);
    fs.writeFileSync(file, Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
    console.log(file);
  }
  problems.push(...(await js('window.refused')).map((one) => `콘텐츠 보안 정책 위반 ${one}`));
}

async function main() {
  const wanted = options(process.argv.slice(2)), program = findBrowser();
  fs.mkdirSync(wanted.folder, { recursive: true });
  // Chrome 은 이 폴더 아래에 경로가 108바이트보다 짧아야 하는 소켓을 만듦 (Windows 제외)
  const profile = fs.mkdtempSync(path.join(process.platform !== 'win32' && os.tmpdir().length > 60 ? '/tmp' : os.tmpdir(), 'xr-shot-')), ready = path.join(profile, 'DevToolsActivePort');
  const browser = spawn(program, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--lang=ko-KR', '--no-first-run', '--disable-gpu', '--disable-extensions', '--disable-background-networking', '--disable-sync', '--disable-component-update', 'about:blank'], { stdio: 'ignore' });
  const closed = new Promise((done) => { browser.once('exit', done); browser.once('error', done); });
  try {
    const port = await until(() => fs.existsSync(ready) && fs.readFileSync(ready, 'utf8').split('\n')[0], '브라우저 시작', 30), page = await openPage(port);
    await capture(page, wanted);
    page.send('Browser.close').catch(() => {});
    if (page.problems.length) console.error(`문제 ${page.problems.length}건\n${[...new Set(page.problems)].join('\n')}`);
    return page.problems.length ? 2 : 0;
  } finally {
    await Promise.race([closed, sleep(5000)]);
    browser.kill();
    await Promise.race([closed, sleep(5000)]);
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}

if (typeof WebSocket === 'undefined' && !process.execArgv.includes('--experimental-websocket')) {
  process.exit(spawnSync(process.execPath, ['--experimental-websocket', __filename, ...process.argv.slice(2)], { stdio: 'inherit' }).status ?? 1);        // Node 20, 21 은 이 선택을 켜야 WebSocket 이 있음
}
main().then((code) => process.exit(code), (error) => { console.error(`실행 실패: ${error.message}`); process.exit(1); });
