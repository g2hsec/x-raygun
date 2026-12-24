// SVG → PNG 변환 (Playwright / Chromium 렌더링). tui_shot.py 가 만든 TUI SVG 를 2배 해상도 PNG 로 저장한다.
// 사용법: node scripts/screenshots/svg2png.js <in.svg> <out.png> [scale=2]
// 전제:   CJK 고정폭 글꼴 설치 (Noto Sans Mono CJK KR) — 출력에 Chromium 이 실제 적용한 font-family 를 표시한다.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const [svgPath, pngPath, scaleArg] = process.argv.slice(2);
const scale = Number(scaleArg || 2);

(async () => {
  const svg = fs.readFileSync(svgPath, 'utf8');
  let m = svg.match(/<svg[^>]*\swidth="([\d.]+)"[^>]*\sheight="([\d.]+)"/);
  if (!m) { const vb = svg.match(/viewBox="[\d.]+\s+[\d.]+\s+([\d.]+)\s+([\d.]+)"/); if (vb) m = vb; }
  if (!m) throw new Error('svg width/height/viewBox not found');
  const width = Math.ceil(Number(m[1]));
  const height = Math.ceil(Number(m[2]));
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: scale });
  await page.goto('file://' + path.resolve(svgPath));
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(300);
  const fontInfo = await page.evaluate(() => {
    const t = document.querySelector('text');
    return t ? getComputedStyle(t).fontFamily : 'no <text>';
  });
  console.log(`svg ${width}x${height} scale ${scale} font-family: ${fontInfo}`);
  await page.screenshot({ path: pngPath, clip: { x: 0, y: 0, width, height } });
  await browser.close();
  console.log('written', pngPath);
})().catch((e) => { console.error('FAILED:', e); process.exit(1); });
