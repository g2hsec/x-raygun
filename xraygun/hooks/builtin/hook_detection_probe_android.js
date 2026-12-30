// @xraygun name: hook_detection_probe_android
// @xraygun platforms: android
// @xraygun mode: probe
// @xraygun items: RESILIENCE-10, RESILIENCE-19
// @xraygun tests: MASTG-TEST-0341
// @xraygun autorun: false
// @xraygun run_last: true
// @xraygun priority: 90
// @xraygun bridges: java
// @xraygun timeout: 120
// @xraygun params: {"targets": ["android.accounts.AccountManager.getPassword", "android.accounts.AccountManager.getAuthToken", "android.accounts.AccountManager.peekAuthToken", "java.security.KeyStore.getKey", "java.security.KeyStore.getCertificate", "java.security.KeyStore.getEntry", "javax.crypto.Cipher.doFinal", "android.database.sqlite.SQLiteDatabase.rawQuery", "android.database.sqlite.SQLiteDatabase.query", "android.database.sqlite.SQLiteDatabase.execSQL", "android.database.sqlite.SQLiteDatabase.insert", "androidx.security.crypto.EncryptedSharedPreferences.getString", "androidx.security.crypto.EncryptedSharedPreferences$Editor.putString", "android.security.keystore.KeyGenParameterSpec$Builder.setUserAuthenticationRequired"], "rate": 20}
// @xraygun description: 후킹 탐지 프로브: MASTG 민감 API 목록을 후킹해 콜백 수신 시 인자·반환의 길이·해시 기록 (마스킹 미사용 시 원문 포함), API 별 1회 finding(fail) 송신 (세션 종료 반응은 서비스 신호로 판정)
// @xraygun version: 1
//
// MASTG-TEST-0341 (runtime use of hook detection techniques, MASTG-DEMO-0106/0107). Loaded last and only on operator action or
// hook.probe auto_load: an app with hook detection may terminate the whole session, which hook.probe reads as a pass. The event
// carries argument and return lengths and a sha256 prefix, plus the values themselves when mask_mode is off.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const DEFAULT_TARGETS = ["javax.crypto.Cipher.doFinal", "java.security.KeyStore.getKey", "android.database.sqlite.SQLiteDatabase.rawQuery"];
  const targets = Array.isArray(P.targets) && P.targets.length > 0 ? P.targets.map(String) : DEFAULT_TARGETS;
  let hooked = 0, failed = 0;

  function lenOf(v) {
    if (v === null || v === undefined) return 0;
    if (typeof v === "string") return v.length;
    if (typeof v === "number" || typeof v === "boolean") return 1;
    if (typeof v.length === "number") return v.length;
    try { if (typeof v.size === "function") return Number(v.size()); } catch (e) { /* not a collection */ }
    return -1;
  }
  function textOf(v) {
    // mask off 에서만: 문자열은 그대로, 바이트 배열은 16진, 그 밖은 문자열 표현
    try {
      if (v === null || v === undefined || typeof v !== "object" || typeof v.length !== "number") return xr.trunc(xr.str(v), 120);
      const out = [];
      for (let i = 0; i < Math.min(v.length, 48); i++) out.push(typeof v[i] === "number" ? ("0" + (v[i] & 0xff).toString(16)).slice(-2) : xr.str(v[i]) + " ");
      return xr.trunc(out.join(""), 120);
    } catch (e) { return "?"; }
  }
  function hashOf(v) {
    try {
      if (v === null || v === undefined) return null;
      if (typeof v === "string") return String(xr.hash(v) || "").slice(0, 12);
      if (typeof v.length === "number") {
        const u = new Uint8Array(v.length);
        for (let i = 0; i < v.length; i++) u[i] = Number(v[i]) & 0xff;
        return String(xr.hash(u.buffer) || "").slice(0, 12);
      }
    } catch (e) { /* opaque object */ }
    return null;
  }
  function callback(api, args, ret) {
    if (!xr.ratelimit("probe", RATE)) return;
    const info = { arg_lens: Array.prototype.map.call(args, lenOf), ret_len: lenOf(ret), ret_sha256: hashOf(ret) };
    if (xr.mask === "off") { info.arg_text = Array.prototype.map.call(args, textOf); info.ret_text = textOf(ret); }
    xr.evidence(api, [], { tags: ["probe-callback"], test: "MASTG-TEST-0341", items: ["RESILIENCE-10"], extra: info });
    if (xr.once("finding:" + api)) {
      xr.finding("fail", "민감 API " + api + " 후킹 성공, 콜백 데이터 수신 → 런타임 무결성 검증 부재",
        { test: "MASTG-TEST-0341", api: api, items: ["RESILIENCE-10"] });
    }
  }

  Java.perform(function () {
    targets.forEach(function (t) {
      const i = t.lastIndexOf(".");
      if (i <= 0) { failed++; xr.log("warn", "대상 형식 오류: " + t); return; }
      const clsName = t.slice(0, i), method = t.slice(i + 1);
      const cls = xr.javaUse(clsName);
      if (!cls || typeof cls[method] === "undefined") { failed++; xr.log("debug", "프로브 대상 미발견: " + t); return; }
      let n = 0;
      try { n = xr.hookAll(cls, method, function (args, ret) { callback(t, args, ret); }); } catch (e) { xr.log("warn", "후킹 실패: " + t + " (" + e + ")"); }
      if (n > 0) hooked++; else failed++;
    });
    if (hooked === 0) xr.progress("unsupported", { detail: "프로브 대상 API 미발견 (" + failed + "종)" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
