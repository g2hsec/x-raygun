// @xraygun name: enforced_update_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: CODE-04
// @xraygun tests: MASTG-TEST-0384, MASTG-TEST-0383
// @xraygun autorun: true
// @xraygun priority: 64
// @xraygun bridges: objc
// @xraygun params: {"rate": 5, "update_url_patterns": ["itunes[.]apple[.]com/.*lookup", "/(app|mobile|ios)?[_-]?version", "force[_-]?update", "min(imum)?[_-]?version", "update[_-]?check"], "backtrace_frames": 6}
// @xraygun description: iTunes lookup·버전 확인 요청, App Store 이동(itms-apps·apps.apple.com·SKStoreProductViewController) 관측 (앱 코드의 CFBundleShortVersionString·CFBundleVersion 조회는 로그만)
// @xraygun version: 1
//
// MASTG-TEST-0384 (runtime use of enforced updating APIs; the network half is flow.update). Only version reads of the main bundle made by
// the app's own modules count, so framework reads of the bundle version do not credit the app. Version-check requests are recognised by
// update_url_patterns (iTunes lookup and common update endpoints); App Store redirects by scheme and host. Whether the update is enforced
// (blocking alert, re-check on foreground) needs operator interaction and response tampering. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 5);
  const BT = Number(P.backtrace_frames || 6);
  const PATTERNS = (Array.isArray(P.update_url_patterns) ? P.update_url_patterns : []).map(function (p) {
    try { return new RegExp(String(p), "i"); } catch (e) { xr.log("warn", "update_url_patterns 정규식 오류: " + xr.trunc(String(p), 60)); return null; }
  }).filter(function (r) { return r !== null; });
  const STORE_RX = /^(itms-apps|itms|itms-appss):|^https?:[/][/](apps|itunes)[.]apple[.]com[/]/i;
  const VERSION_KEYS = { CFBundleShortVersionString: true, CFBundleVersion: true };
  const JS_TID = Process.getCurrentThreadId();
  const moduleCache = {};
  const depth = {};
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function guard(label, fn) {
    return function () {
      if (this && this.threadId === JS_TID) return undefined;
      try { return fn.apply(this, arguments); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", label + " 콜백 오류: " + e); }
      return undefined;
    };
  }
  const attachedImps = {};
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) return false;
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) return false;
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) return true;
      const out = {};
      if (callbacks.onEnter) out.onEnter = guard(cls + " " + sel, callbacks.onEnter);
      if (callbacks.onLeave) out.onLeave = guard(cls + " " + sel, callbacks.onLeave);
      xr.attach(imp, out);
      attachedImps[key] = true;
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function fromApp(addr) {
    if (!addr || !appDir) return false;
    const k = addr.toString();
    if (moduleCache[k] !== undefined) return moduleCache[k];
    let ok = false;
    try { const m = Process.findModuleByAddress(addr); ok = m !== null && m.path.indexOf(appDir) === 0; } catch (e) { ok = false; }
    if (Object.keys(moduleCache).length < 4096) moduleCache[k] = ok;
    return ok;
  }
  function maskUrl(url) {
    const s = String(url || "");
    if (xr.mask === "off") return xr.trunc(s, 160);
    const q = s.indexOf("?");
    const base = (q >= 0 ? s.slice(0, q) : s).split("#")[0];
    // 마스킹 사용 시 경로의 24자 이상 토큰형 구간(재설정·인증 링크의 토큰)은 길이만 남긴다
    const path = base.replace(/[A-Za-z0-9_~.%-]{24,}/g, function (seg) { return /^[a-z0-9.-]+$/.test(seg) && seg.indexOf(".") > 0 ? seg : "<masked:" + seg.length + ">"; });
    let shown = xr.maskLike(xr.trunc(path, 160));
    if (q >= 0) {
      const names = s.slice(q + 1).split("#")[0].split("&").map(function (kv) { return kv.split("=")[0]; }).filter(function (k) { return k.length > 0; });
      shown += "?" + names.slice(0, 12).map(function (k) { return xr.maskLike(xr.trunc(k, 40)) + "=*"; }).join("&");
    }
    return shown;
  }
  function emit(api, args, tags, ctx) {
    if (!xr.ratelimit("update", RATE)) return;
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0384", items: ["CODE-04"], backtrace: xr.bt(ctx, BT) });
  }

  // ---------------------------------------------------------------- 앱 코드의 버전 조회 (메인 번들)
  let mainBundle = "";
  try { mainBundle = ObjC.classes.NSBundle.mainBundle().handle.toString(); } catch (e) { mainBundle = ""; }
  objcAttach("NSBundle", "- objectForInfoDictionaryKey:", {
    onEnter: function (args) {
      if (args[0].toString() !== mainBundle || !fromApp(this.returnAddress) || args[2].isNull()) return;
      const key = new ObjC.Object(args[2]).toString();
      if (!VERSION_KEYS[key] || !xr.once("version:" + key + ":" + this.returnAddress.toString())) return;
      // 자체 버전 조회는 업데이트 확인 근거가 아니다 (거의 모든 앱이 한다): 로그만 남기고 증적은 lookup·store-redirect 만 (SEM-05)
      xr.log("info", "앱 자체 버전 조회: -[NSBundle objectForInfoDictionaryKey:] key=" + key + " (업데이트 확인 근거 아님, 버전 확인 요청·스토어 이동만 집계)");
    }
  });

  // ---------------------------------------------------------------- 버전 확인 요청 (iTunes lookup·업데이트 엔드포인트)
  function lookupCheck(api, reqPtr, ctx) {
    if (!reqPtr || reqPtr.isNull()) return;
    const u = new ObjC.Object(reqPtr).URL();
    if (u === null) return;
    const url = u.absoluteString().toString();
    const hit = PATTERNS.some(function (r) { return r.test(url); });
    if (!hit || !xr.once("lookup:" + url.split("?")[0])) return;
    const tags = ["lookup"];
    emit(api, [maskUrl(url)], tags, ctx);
  }
  ["NSURLSessionTask", "__NSCFURLSessionTask", "__NSCFLocalSessionTask", "__NSCFLocalDataTask", "__NSCFLocalDownloadTask"].forEach(function (cls) {
    objcAttach(cls, "- resume", {
      onEnter: function (args) {
        depth[this.threadId] = (depth[this.threadId] || 0) + 1;
        if (depth[this.threadId] !== 1) return;
        const task = new ObjC.Object(args[0]);
        let req = task.currentRequest();
        if (req === null) req = task.originalRequest();
        if (req !== null) lookupCheck("-[NSURLSessionTask resume]", req.handle, this.context);
      },
      onLeave: function () { const d = (depth[this.threadId] || 1) - 1; if (d <= 0) delete depth[this.threadId]; else depth[this.threadId] = d; }
    });
  });

  // ---------------------------------------------------------------- App Store 이동
  function storeOpen(api, urlPtr, ctx) {
    if (urlPtr.isNull()) return;
    const url = new ObjC.Object(urlPtr).absoluteString().toString();
    if (!STORE_RX.test(url)) return;
    emit(api, [maskUrl(url)], ["store-redirect", "undetermined"], ctx);       // 평가·리뷰 링크도 스토어로 이동한다: 업데이트 확인의 근거로 세지 않는다
  }
  objcAttach("UIApplication", "- openURL:options:completionHandler:", { onEnter: function (args) { storeOpen("-[UIApplication openURL:options:completionHandler:]", args[2], this.context); } });
  objcAttach("UIApplication", "- openURL:", { onEnter: function (args) { storeOpen("-[UIApplication openURL:]", args[2], this.context); } });
  // 프리루드 xr.objcHook: 앱 내 App Store 시트 (호출 뒤 관측)
  const sk = xr.objcHook("SKStoreProductViewController", "- loadProductWithParameters:completionBlock:", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID) return;
    let id = "?";
    try { const v = new ObjC.Object(a[2]).objectForKey_("id"); if (v !== null) id = v.toString(); } catch (e) { id = "?"; }
    emit("-[SKStoreProductViewController loadProductWithParameters:completionBlock:]", ["itemIdentifier=" + xr.trunc(id, 20)], ["store-redirect", "undetermined"], ctx.context);
  });
  if (sk) hooked++;

  // ---------------------------------------------------------------- 업데이트 라이브러리 존재 확인 (Harpy·Siren)
  setTimeout(guard("libraries", function () {
    if (ObjC.classes.Harpy) xr.log("info", "업데이트 확인 라이브러리 식별: Harpy");
    try {
      const n = new ApiResolver("swift").enumerateMatches("functions:*Siren*!*").length;
      if (n > 0) xr.log("info", "업데이트 확인 라이브러리 식별: Siren (Swift 심볼 " + n + "개)");
    } catch (e) { xr.log("debug", "Swift 심볼 탐색 불가: " + e); }
  }), 1500);

  if (hooked === 0) xr.progress("unsupported", { detail: "Foundation·UIKit 업데이트 관련 API 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
