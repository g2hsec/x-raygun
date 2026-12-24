// @xraygun name: custom_demo
// @xraygun platforms: android, ios
// @xraygun mode: custom
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287
// @xraygun autorun: true
// @xraygun bridges: auto
// @xraygun params: {"keys": ["auth_token", "refresh_token", "password", "saved_password"]}
// @xraygun description: 데모 사용자 스크립트: 민감 키 저장 호출을 관측하고 STORAGE-01 에 review 판정 메시지를 보낸다 (hooks/ 자동 연결 예시)
// @xraygun version: 1
//
// Example of an operator script dropped into hooks/: it observes one storage API per platform, records the key names and sends a
// verdict message for the item named in the header (auto-bound to a hook.observe row by the engine).
(function () {
  const P = xr.params || {};
  const KEYS = Array.isArray(P.keys) ? P.keys.map(String) : ["auth_token", "refresh_token", "password"];

  function report(api, key) {
    xr.evidence(api, [String(key)], { tags: ["prefs-write"], test: "MASTG-TEST-0287", items: ["STORAGE-01"] });
    if (xr.once("verdict")) {
      xr.verdict("STORAGE-01", "review", "사용자 스크립트 관측: 민감 키 " + key + " 저장 호출 → 저장 값 암호화 여부 수동 확인",
        { test: "MASTG-TEST-0287", evidence: [api + "(" + key + ")"] });
    }
  }

  if (xr.platform === "android") {
    Java.perform(function () {
      const Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
      if (!Editor) { xr.progress("unsupported", { detail: "SharedPreferences Editor 클래스 미발견" }); return; }
      const n = xr.hookAll(Editor, "putString", function (args) {
        if (KEYS.indexOf(String(args[0])) >= 0) report("android.app.SharedPreferencesImpl$EditorImpl.putString", args[0]);
      });
      xr.progress("hooked", { hooked: n > 0 ? 1 : 0, failed: n > 0 ? 0 : 1 });
    });
  } else if (ObjC.available) {
    const listener = xr.objcHook("NSUserDefaults", "- setObject:forKey:", function (args) {
      const key = xr.objcStr(args[3]);
      if (KEYS.indexOf(key) >= 0) report("-[NSUserDefaults setObject:forKey:]", key);
    });
    xr.progress("hooked", { hooked: listener ? 1 : 0, failed: listener ? 0 : 1 });
  } else {
    xr.progress("unsupported", { detail: "지원 런타임 없음" });
  }
})();
