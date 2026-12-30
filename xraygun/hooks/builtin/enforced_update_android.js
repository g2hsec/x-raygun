// @xraygun name: enforced_update_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: CODE-04
// @xraygun tests: MASTG-TEST-0382
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"rescan_seconds": 10, "max_rescans": 12, "rate": 10, "backtrace_frames": 6}
// @xraygun description: Play Core AppUpdateManager(getAppUpdateInfo·startUpdateFlow·completeUpdate)·AppUpdateInfo 응답 필드·AppUpdateOptions 유형, 스토어 이동 Intent(market://·play.google.com) 관측 (자체 버전 조회 getPackageInfo 는 로그만)
// @xraygun version: 1
//
// Hook side of MASTG-TEST-0382 (runtime use of enforced updating APIs; the network side is flow.update). AppUpdateManager is an
// interface whose implementation is obfuscated, so implementors are discovered with Java.enumerateMethods and from
// AppUpdateManagerFactory.create, rescanned every rescan_seconds. Response fields are decoded to their constant names. Whether the
// update is enforced (blocking UI, re-check on resume) needs operator interaction and is judged by the row text, not here. Reading the
// app's own versionName (getPackageInfo) is not an update check (nearly every app does it): it is logged, not sent as evidence (SEM-05).
(function () {
  const P = xr.params || {};
  const RESCAN = Number(P.rescan_seconds === undefined ? 10 : P.rescan_seconds);
  const MAX_RESCANS = Number(P.max_rescans || 12);
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 6);
  const PKG = String(xr.package || "");
  const AVAILABILITY = { "0": "UNKNOWN", "1": "UPDATE_NOT_AVAILABLE", "2": "UPDATE_AVAILABLE", "3": "DEVELOPER_TRIGGERED_UPDATE_IN_PROGRESS" };
  const INSTALL = { "0": "UNKNOWN", "1": "PENDING", "2": "DOWNLOADING", "3": "INSTALLING", "4": "INSTALLED", "5": "FAILED", "6": "CANCELED", "10": "REQUIRES_UI_INTENT", "11": "DOWNLOADED" };
  const TYPE = { "0": "FLEXIBLE", "1": "IMMEDIATE" };
  const RESULT = { "-1": "RESULT_OK", "0": "RESULT_CANCELED", "1": "RESULT_IN_APP_UPDATE_FAILED" };
  const MANAGER_METHODS = ["getAppUpdateInfo", "startUpdateFlowForResult", "startUpdateFlow", "completeUpdate", "registerListener"];
  const STORE_RX = /^market:\/\/|play\.google\.com\/store\/apps|^amzn:\/\/apps|^appmarket:\/\/|onestore\.co\.kr|^samsungapps:\/\/|galaxystore/i;
  const hookedClasses = {};
  const updateRequestCodes = {};
  let rescans = 0;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function decode(table, v) { return (table[String(v)] || "code") + " (" + v + ")"; }
  function update(api, args, ret, extraTags) {
    if (!xr.ratelimit("update", RATE)) return;
    const tags = ["in-app-update"].concat(extraTags || []);
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0382", items: ["CODE-04"], backtrace: xr.bt(undefined, BT) });
  }
  function hookManagerClass(name, cls) {
    if (hookedClasses[name]) return;
    hookedClasses[name] = true;
    let n = 0;
    MANAGER_METHODS.forEach(function (m) {
      if (typeof cls[m] === "undefined") return;
      const ok = javaHook(cls, m, function (args, ret) {
        const shown = [];
        for (let i = 0; i < args.length && i < 4; i++) {
          const a = args[i];
          if (typeof a === "number") { shown.push(String(a)); if (m === "startUpdateFlowForResult") updateRequestCodes[String(a)] = true; }
          else if (typeof a === "string" || typeof a === "boolean") shown.push(String(a));
          else if (a != null && a.appUpdateType) { try { shown.push("type=" + decode(TYPE, a.appUpdateType())); } catch (e) { shown.push("options"); } }
          else shown.push(a == null ? "null" : "arg" + i);
        }
        update("com.google.android.play.core.appupdate.AppUpdateManager." + m, shown, ret == null ? "null" : "task");
      });
      if (ok) n++;
    });
    xr.log("info", "AppUpdateManager 구현 클래스 후킹: " + name + " (메서드 " + n + "개)");
  }
  function scan() {
    try {
      Java.enumerateMethods("com.google.android.play.core.appupdate.*!getAppUpdateInfo/u").forEach(function (group) {
        group.classes.forEach(function (c) {
          if (hookedClasses[c.name]) return;
          let cls = null;
          try { cls = Java.ClassFactory.get(group.loader).use(c.name); } catch (e) { cls = null; }
          if (cls === null) { try { cls = Java.use(c.name); } catch (e) { cls = null; } }
          if (cls === null) return;
          try { if (cls.class.isInterface()) return; } catch (e) { return; }
          hookManagerClass(c.name, cls);
        });
      });
    } catch (e) { /* enumerateMethods unavailable or no match */ }
  }
  function storeRedirect(api, intent) {
    let uri = null, action = "";
    try { const d = intent == null ? null : intent.getData(); uri = d == null ? null : String(d.toString()); } catch (e) { uri = null; }
    if (uri == null || !STORE_RX.test(uri)) return;
    try { action = xr.str(intent.getAction()); } catch (e) { action = ""; }
    xr.evidence(api, [xr.maskLike(xr.trunc(uri, 120)), "action=" + action], { tags: ["store-redirect", "undetermined"], test: "MASTG-TEST-0382", items: ["CODE-04"], backtrace: xr.bt(undefined, BT) });
  }

  Java.perform(function () {
    const APM = xr.javaUse("android.app.ApplicationPackageManager");
    if (!APM) { xr.progress("unsupported", { detail: "android.app.ApplicationPackageManager 클래스 미발견" }); return; }
    javaHook(APM, "getPackageInfo", function (args, ret) {
      let pkg = "";
      try { pkg = typeof args[0] === "string" ? String(args[0]) : String(args[0].getPackageName()); } catch (e) { pkg = xr.str(args[0]); }
      if (PKG && pkg !== PKG) return;
      if (!xr.once("ownVersionRead")) return;
      let version = "?";
      try { version = String(ret.versionName.value) + " (" + String(ret.getLongVersionCode()) + ")"; } catch (e) { try { version = String(ret.versionName.value); } catch (e2) { version = "?"; } }
      xr.log("info", "앱 자체 버전 조회: PackageManager.getPackageInfo(" + pkg + ") → " + version + " (업데이트 확인 근거 아님, In-App Update API·버전 확인 요청만 집계)");
    });

    const Factory = xr.javaUse("com.google.android.play.core.appupdate.AppUpdateManagerFactory");
    if (Factory) {
      javaHook(Factory, "create", function (args, ret) {
        update("com.google.android.play.core.appupdate.AppUpdateManagerFactory.create", [], ret == null ? "null" : "manager");
        if (ret == null) return;
        try {
          const name = String(ret.getClass().getName());
          let cls = null;
          try { cls = Java.use(name); } catch (e) { cls = Java.ClassFactory.get(ret.getClass().getClassLoader()).use(name); }
          hookManagerClass(name, cls);
        } catch (e) { xr.log("warn", "AppUpdateManager 구현 클래스 접근 실패: " + e); }
      });
    } else {
      xr.log("info", "Play Core AppUpdateManagerFactory 미발견 → In-App Update 미사용 추정, 버전 조회·스토어 이동만 관측");
    }
    const Info = xr.javaUse("com.google.android.play.core.appupdate.AppUpdateInfo");
    if (Info) {
      ["updateAvailability", "installStatus", "availableVersionCode", "updatePriority", "clientVersionStalenessDays", "isUpdateTypeAllowed"].forEach(function (m) {
        if (typeof Info[m] === "undefined") return;
        javaHook(Info, m, function (args, ret) {
          let shown = xr.str(ret);
          if (m === "updateAvailability") shown = decode(AVAILABILITY, ret);
          else if (m === "installStatus") shown = decode(INSTALL, ret);
          const argsOut = [];
          if (m === "isUpdateTypeAllowed") { try { argsOut.push(typeof args[0] === "number" ? "type=" + decode(TYPE, args[0]) : "type=" + decode(TYPE, args[0].appUpdateType())); } catch (e) { argsOut.push("options"); } }
          update("com.google.android.play.core.appupdate.AppUpdateInfo." + m, argsOut, shown);
        });
      });
    }
    const Options = xr.javaUse("com.google.android.play.core.appupdate.AppUpdateOptions");
    if (Options) {
      ["newBuilder", "defaultOptions"].forEach(function (m) {
        if (typeof Options[m] === "undefined") return;
        javaHook(Options, m, function (args) { update("com.google.android.play.core.appupdate.AppUpdateOptions." + m, ["type=" + decode(TYPE, args[0])], "options"); });
      });
    }

    const Activity = xr.javaUse("android.app.Activity");
    try {
      const ov = Activity.startActivityForResult.overload("android.content.Intent", "int", "android.os.Bundle");
      ov.implementation = function (intent, requestCode, options) {
        const ret = ov.call(this, intent, requestCode, options);
        try { storeRedirect("android.app.Activity.startActivity", intent); } catch (e) { xr.log("warn", "startActivity 관측 오류: " + e); }
        return ret;
      };
      hooked++;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: Activity.startActivityForResult (" + e + ")"); }
    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    try {
      const ov = ContextImpl.startActivity.overload("android.content.Intent", "android.os.Bundle");
      ov.implementation = function (intent, options) {
        const ret = ov.call(this, intent, options);
        try { storeRedirect("android.content.Context.startActivity", intent); } catch (e) { xr.log("warn", "Context.startActivity 관측 오류: " + e); }
        return ret;
      };
      hooked++;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: ContextImpl.startActivity (" + e + ")"); }
    javaHook(Activity, "dispatchActivityResult", function (args) {
      if (typeof args[1] !== "number" || !updateRequestCodes[String(args[1])]) return;
      update("android.app.Activity.onActivityResult", ["requestCode=" + args[1], "resultCode=" + decode(RESULT, args[2])], "update_flow_result");
    });

    scan();
    if (RESCAN > 0) {
      const timer = setInterval(function () {
        rescans++;
        if (rescans > MAX_RESCANS) { clearInterval(timer); return; }
        try { Java.perform(scan); } catch (e) { xr.log("debug", "재탐색 실패: " + e); }
      }, RESCAN * 1000);
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
