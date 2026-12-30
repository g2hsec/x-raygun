// @xraygun name: random_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: CRYPTO-08
// @xraygun tests: MASTG-TEST-0349, MASTG-TEST-0311
// @xraygun autorun: true
// @xraygun priority: 22
// @xraygun bridges: none
// @xraygun params: {"rate": 10, "max_events": 200, "app_only": true, "swift_rng": true, "backtrace_frames": 8}
// @xraygun description: rand/random/*rand48 등 비보안 난수 API 와 arc4random/SecRandomCopyBytes/CCRandomGenerateBytes·Swift SystemRandomNumberGenerator 호출 관측, 호출 모듈(앱 바이너리·내장 프레임워크·시스템) 기록
// @xraygun version: 1
//
// MASTG-TEST-0349 (runtime use of insecure random APIs, MASTG-DEMO-0074 frida-trace list). Each call site is reported once and the total
// is capped at max_events; with app_only the system-framework callers (UIKit animation jitter and the like) are not counted, so only the
// app executable and its embedded frameworks decide CRYPTO-08. Random values are never recorded. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const MAX = Number(P.max_events || 200);
  const APP_ONLY = P.app_only !== false;
  const SWIFT = P.swift_rng !== false;
  const BT = Number(P.backtrace_frames || 8);
  const INSECURE = ["rand", "random", "srand", "srandom", "rand_r", "drand48", "erand48", "lrand48", "nrand48", "mrand48", "jrand48", "srand48", "seed48"];
  const SECURE_HOT = ["arc4random", "arc4random_uniform"];
  const SECURE = ["arc4random_buf", "SecRandomCopyBytes", "CCRandomGenerateBytes"];
  const JS_TID = Process.getCurrentThreadId();
  const moduleCache = {};
  let sent = 0, systemSkipped = 0;
  let hooked = 0, failed = 0;

  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  if (!appDir) { xr.progress("unsupported", { detail: "앱 번들 경로 확인 불가 → 호출 모듈 구분 불가" }); return; }

  function exportOf(mod, name) {
    let p = null;
    try { const m = mod ? Process.findModuleByName(mod) : null; p = m ? m.findExportByName(name) : null; } catch (e) { p = null; }
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function callerModule(addr) {
    const key = addr.toString();
    if (moduleCache[key] !== undefined) return moduleCache[key];
    let info = { name: "?", app: false };
    try {
      const m = Process.findModuleByAddress(addr);
      if (m) info = { name: m.name, app: m.path.indexOf(appDir) === 0 };
    } catch (e) { /* 모듈 미상 */ }
    if (Object.keys(moduleCache).length < 4096) moduleCache[key] = info;
    return info;
  }
  function reportCall(api, tag, ctx, returnAddress) {
    if (sent >= MAX || !returnAddress) return;
    const caller = callerModule(returnAddress);
    if (APP_ONLY && !caller.app) {
      systemSkipped++;
      if (systemSkipped === 1) xr.log("info", "시스템 프레임워크의 난수 호출은 집계 제외 (app_only=true)");
      return;
    }
    if (!xr.once("site:" + api + ":" + returnAddress.toString())) return;
    if (!xr.ratelimit("random", RATE)) return;
    sent++;
    if (sent === MAX) xr.log("info", "난수 호출 증적 상한 도달 (" + MAX + "건) → 이후 호출 지점은 기록 생략");
    xr.evidence(api, ["caller=" + caller.name], { tags: [tag], test: "MASTG-TEST-0349", items: ["CRYPTO-08"], module: caller.name, backtrace: xr.bt(ctx, BT),
      extra: { app_module: caller.app } });
  }
  function attachHot(mod, name, tag) {
    // 고빈도 함수: onEnter 만 사용하고 호출 지점 캐시로 바로 반환한다
    const target = exportOf(mod, name);
    if (!target) { xr.log("debug", "내보내기 미발견: " + name); return; }
    try {
      xr.attach(target, {
        onEnter: function () {
          if (this.threadId === JS_TID) return;
          try { reportCall(name, tag, this.context, this.returnAddress); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", name + " 콜백 오류: " + e); }
        }
      });
      hooked++;
      xr.applied(name);
    } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); }
  }
  INSECURE.forEach(function (name) { attachHot("libsystem_c.dylib", name, "insecure-random"); });
  SECURE_HOT.forEach(function (name) { attachHot("libsystem_c.dylib", name, "secure-random"); });
  SECURE.forEach(function (name) {
    // 저빈도 보안 난수 API 는 프리루드 xr.cHook (전역 내보내기 검색, 호출 뒤 관측) 사용
    const l = xr.cHook(null, name, function (args, ret, ctx) { reportCall(name, "secure-random", ctx.context, ctx.returnAddress); });
    if (l) hooked++;
  });

  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "난수 API 내보내기 미발견" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  if (SWIFT) {
    // Swift SystemRandomNumberGenerator.next() 는 보안 난수 (arc4random 기반). 심볼 탐색은 시작 지연을 피해 뒤로 미룬다
    setTimeout(function () {
      try {
        const matches = new ApiResolver("swift").enumerateMatches("functions:*!*SystemRandomNumberGenerator*next*").slice(0, 8);
        let n = 0;
        matches.forEach(function (m) {
          try {
            xr.attach(m.address, {
              onEnter: function () {
                if (this.threadId === JS_TID) return;
                try { reportCall("SystemRandomNumberGenerator.next", "secure-random", this.context, this.returnAddress); } catch (e) { /* 관측 실패 무시 */ }
              }
            });
            n++;
          } catch (e) { /* 일부 심볼은 후킹 불가 */ }
        });
        if (n > 0) { hooked += n; xr.log("info", "Swift SystemRandomNumberGenerator 후킹 " + n + "건"); report(); }
      } catch (e) { xr.log("debug", "Swift 심볼 탐색 불가: " + e); }
    }, 1500);
  }

  xr.require(["rand", "random", "srand", "srandom", "rand_r", "drand48", "erand48", "lrand48", "nrand48", "mrand48", "jrand48", "srand48", "seed48"]);
  report();
})();
