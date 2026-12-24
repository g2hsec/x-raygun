// @xraygun name: permissions_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PRIVACY-01
// @xraygun tests: MASTG-TEST-0254, MASTG-TEST-0255, MASTG-TEST-0256, MASTG-TEST-0257
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"sdk_prefixes": ["com.google.", "com.facebook.", "com.appsflyer.", "com.adjust.", "com.amplitude.", "com.mixpanel.", "io.branch.", "io.sentry.", "com.onesignal.", "com.braze.", "com.segment."], "rate": 20, "backtrace_frames": 8}
// @xraygun description: 런타임 권한 요청(Activity.requestPermissions·ActivityCompat·ActivityResultContracts 경로)·shouldShowRequestPermissionRationale·checkSelfPermission·onRequestPermissionsResult 결과 관측, 백트레이스 기반 앱/SDK 호출 주체 구분
// @xraygun version: 1
//
// Evidence for PRIVACY-01 (MASTG-TEST-0255/0256/0257 are placeholders). Every request path ends in Activity.requestPermissions or
// in startActivityForResult with android.content.pm.action.REQUEST_PERMISSIONS, so both are hooked (the second suppressed right after
// the first); the first non-framework frame of the Java stack names the caller and is tagged sdk-caller when it is outside the app
// package or matches sdk_prefixes. Results arrive through Activity.dispatchRequestPermissionsResult. Nothing is altered.
(function () {
  const P = xr.params || {};
  const SDK_PREFIXES = (Array.isArray(P.sdk_prefixes) ? P.sdk_prefixes : ["com.google.", "com.facebook.", "com.appsflyer.", "com.adjust.", "com.amplitude.", "com.mixpanel.",
    "io.branch.", "io.sentry.", "com.onesignal.", "com.braze.", "com.segment."]).map(String);
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 8);
  const PKG = String(xr.package || "");
  const ACTION = "android.content.pm.action.REQUEST_PERMISSIONS";
  const EXTRA_NAMES = "android.content.pm.extra.REQUEST_PERMISSIONS_NAMES";
  const EXTRA_RESULTS = "android.content.pm.extra.REQUEST_PERMISSIONS_RESULTS";
  const FRAMEWORK_RX = /^(android\.|androidx\.|com\.android\.|java\.|javax\.|kotlin|dalvik\.|libcore\.|sun\.)/;
  const requestAt = {};      // tid → Date.now() of the last Activity.requestPermissions (the intent path follows immediately)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function caller(frames) {
    // first frame outside the framework; "sdk" when it is not the app package or matches sdk_prefixes
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^at\s+/, "");
      if (!f || FRAMEWORK_RX.test(f)) continue;
      const cls = f.replace(/\(.*$/, "").replace(/\.[^.]*$/, "");
      const isSdk = SDK_PREFIXES.some(function (p) { return cls.indexOf(p) === 0; }) || (PKG !== "" && cls.indexOf(PKG) !== 0);
      return { cls: cls, sdk: isSdk };
    }
    return { cls: "?", sdk: false };
  }
  function names(v) {
    try { return v == null ? [] : Array.prototype.map.call(v, function (p) { return String(p).replace(/^android\.permission\./, ""); }); } catch (e) { return [xr.str(v)]; }
  }
  function report(api, args, extraTags, ret) {
    if (!xr.ratelimit("permission", RATE)) return;
    const frames = xr.bt(undefined, BT);
    const who = caller(frames);
    const tags = extraTags.concat(who.sdk ? ["sdk-caller"] : []);
    xr.evidence(api, args.concat(["caller=" + who.cls]), { ret: ret, tags: tags, items: ["PRIVACY-01"], backtrace: frames });
  }

  Java.perform(function () {
    const Activity = xr.javaUse("android.app.Activity");
    if (!Activity || typeof Activity.requestPermissions === "undefined") { xr.progress("unsupported", { detail: "Activity.requestPermissions 미지원 (API 23 미만)" }); }
    if (Activity && typeof Activity.requestPermissions !== "undefined") {
      javaHook(Activity, "requestPermissions", function (args) {
        requestAt[Process.getCurrentThreadId()] = Date.now();
        report("android.app.Activity.requestPermissions", ["permissions=" + names(args[0]).join(","), "requestCode=" + xr.str(args[1])], ["permission-request"]);
      });
    }
    if (Activity) {
      try {
        const ov = Activity.startActivityForResult.overload("android.content.Intent", "int", "android.os.Bundle");
        ov.implementation = function (intent, requestCode, options) {
          const ret = ov.call(this, intent, requestCode, options);
          try {
            if (intent != null && String(intent.getAction()) === ACTION) {
              const t = requestAt[Process.getCurrentThreadId()];
              if (t === undefined || Date.now() - t >= 50) {
                let perms = [];
                try { perms = names(intent.getStringArrayExtra(EXTRA_NAMES)); } catch (e) { perms = []; }
                report("android.app.Activity.startActivityForResult", ["action=REQUEST_PERMISSIONS", "permissions=" + perms.join(","), "requestCode=" + requestCode], ["permission-request"]);
              }
            }
          } catch (e) { xr.log("warn", "startActivityForResult 관측 오류: " + e); }
          return ret;
        };
        hooked++;
      } catch (e) { failed++; xr.log("warn", "후킹 실패: Activity.startActivityForResult (" + e + ")"); }
      if (typeof Activity.shouldShowRequestPermissionRationale !== "undefined") {
        javaHook(Activity, "shouldShowRequestPermissionRationale", function (args, ret) {
          report("android.app.Activity.shouldShowRequestPermissionRationale", ["permission=" + names([args[0]]).join("")], ["rationale"], String(ret));
        });
      }
      if (typeof Activity.dispatchRequestPermissionsResult !== "undefined") {
        javaHook(Activity, "dispatchRequestPermissionsResult", function (args) {
          const data = args[1];
          let perms = [], results = [];
          try { perms = names(data.getStringArrayExtra(EXTRA_NAMES)); } catch (e) { perms = []; }
          try { results = Array.prototype.map.call(data.getIntArrayExtra(EXTRA_RESULTS), function (r) { return Number(r) === 0 ? "GRANTED" : "DENIED"; }); } catch (e) { results = []; }
          report("android.app.Activity.onRequestPermissionsResult", ["requestCode=" + xr.str(args[0]), "permissions=" + perms.join(","), "results=" + results.join(",")], ["permission-request"]);
        });
      }
    }
    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    if (ContextImpl && typeof ContextImpl.checkSelfPermission !== "undefined") {
      javaHook(ContextImpl, "checkSelfPermission", function (args, ret) {
        const perm = names([args[0]]).join("");
        if (!xr.once("check:" + perm)) return;
        report("android.content.Context.checkSelfPermission", ["permission=" + perm], [], Number(ret) === 0 ? "PERMISSION_GRANTED" : "PERMISSION_DENIED");
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
