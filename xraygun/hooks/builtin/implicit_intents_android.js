// @xraygun name: implicit_intents_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-07
// @xraygun tests: MASTG-TEST-0372, MASTG-TEST-0374, MASTG-TEST-0381
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"rate": 30, "backtrace_frames": 6}
// @xraygun description: startActivity·startService·bindService·sendBroadcast(수신 권한 유무)·PendingIntent 생성(FLAG_MUTABLE) 호출의 action·component·extra 관측, 암시적·명시적·민감 추정 extra 태그
// @xraygun version: 1
//
// MASTG-TECH-0164 (sniffing implicit intents and broadcasts) supporting the static MASTG-TEST-0372/0374/0381. Extras are reported as
// key=value, or by key name only unless mask_mode is off; an intent without component and package is implicit, a broadcast without receiver
// permission is tagged no-permission, a PendingIntent with FLAG_MUTABLE (or neither mutability flag below targetSdk 31) mutable-pi.
// While the targetSdk is not known (0) the flag argument says so, and the checklist row asks for a manual check.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 30);
  const BT = Number(P.backtrace_frames || 6);
  const FLAG_IMMUTABLE = 0x4000000, FLAG_MUTABLE = 0x2000000;
  const SENSITIVE_KEY_RX = /pass(word|wd)?|pwd|secret|token|auth|session|cred|card|cvv|otp|pin\b|ssn|api[_-]?key|account|email|phone|address|birth|주민|계좌|비밀번호|카드|전화|이메일/i;
  let targetSdk = 0;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function appTargetSdk() {
    // spawn 직후에는 Application 이 아직 없어 읽지 못한다 → 알게 될 때까지 쓰는 시점에 다시 읽는다
    if (targetSdk > 0) return targetSdk;
    try {
      const app = Java.use("android.app.ActivityThread").currentApplication();
      if (app != null) targetSdk = Number(app.getApplicationInfo().targetSdkVersion.value) || 0;
    } catch (e) { targetSdk = 0; }
    return targetSdk;
  }
  function extraText(extras, key) {
    try { return xr.trunc(xr.str(extras.get(key)), 80); } catch (e) { return "?"; }
  }
  function describe(intent) {
    const d = { action: "null", component: "null", pkg: "null", keys: [], extras: [], sensitive: false, explicit: false, data: "" };
    if (intent == null) return d;
    try { d.action = xr.str(intent.getAction()); } catch (e) { /* ignore */ }
    try { const c = intent.getComponent(); if (c != null) d.component = String(c.flattenToShortString()); } catch (e) { /* ignore */ }
    try { const p = intent.getPackage(); if (p != null) d.pkg = String(p); } catch (e) { /* ignore */ }
    try {
      const extras = intent.getExtras();
      if (extras != null) {
        const it = extras.keySet().iterator();
        while (it.hasNext() && d.keys.length < 24) {
          const k = String(it.next());
          d.keys.push(k);
          d.extras.push(xr.mask === "off" ? k + "=" + extraText(extras, k) : k);
          if (SENSITIVE_KEY_RX.test(k)) d.sensitive = true;
        }
      }
    } catch (e) { /* ignore */ }
    try { const u = intent.getData(); if (u != null) d.data = xr.mask === "off" ? xr.trunc(String(u.toString()), 160) : xr.maskLike(xr.trunc(String(u.toString()).replace(/\?.*$/, "?…"), 80)); } catch (e) { /* ignore */ }
    d.explicit = d.component !== "null" || d.pkg !== "null";
    return d;
  }
  function tagsFor(d, extra) {
    const tags = [d.explicit ? "explicit" : "implicit"];
    if (d.sensitive) tags.push("sensitive-extra");
    return tags.concat(extra || []);
  }
  function report(api, d, extraArgs, extraTags) {
    const tags = tagsFor(d, extraTags);
    // 다른 태그가 없는 명시적 Intent 는 판정에 쓰이지 않는다: 상한을 따로 두어 SDK 의 명시적 호출이 암시적 Intent 를 밀어내지 않게 한다
    if (!xr.ratelimit(d.explicit && tags.length === 1 ? "intentExplicit" : "intent", RATE)) return;
    const extras = xr.argList("extras=", d.extras);
    const args = ["action=" + d.action, "component=" + d.component, "package=" + d.pkg, extras[0], "data=" + d.data].concat(extraArgs || [], extras.slice(1));
    const interesting = tags.indexOf("implicit") >= 0 || tags.indexOf("mutable-pi") >= 0;
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0372", items: ["PLATFORM-07"], backtrace: interesting ? xr.bt(undefined, BT) : [] });
  }
  function permissionArg(args) {
    for (let i = 1; i < args.length; i++) { if (typeof args[i] === "string") return args[i]; }
    return null;
  }

  Java.perform(function () {
    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    if (!ContextImpl) { xr.progress("unsupported", { detail: "android.app.ContextImpl 클래스 미발견" }); return; }

    const Activity = xr.javaUse("android.app.Activity");
    try {
      const ov = Activity.startActivityForResult.overload("android.content.Intent", "int", "android.os.Bundle");
      ov.implementation = function (intent, requestCode, options) {
        const ret = ov.call(this, intent, requestCode, options);
        try { report("android.app.Activity.startActivity", describe(intent), ["requestCode=" + requestCode]); } catch (e) { xr.log("warn", "startActivity 관측 오류: " + e); }
        return ret;
      };
      hooked++;
      xr.applied("android.app.Activity.startActivityForResult");
    } catch (e) { failed++; xr.log("warn", "후킹 실패: Activity.startActivityForResult (" + e + ")"); }
    javaHook(Activity, "startActivities", function (args) {
      const intents = args[0];
      try { for (let i = 0; intents != null && i < intents.length && i < 8; i++) report("android.app.Activity.startActivities", describe(intents[i]), ["index=" + i]); } catch (e) { /* ignore */ }
    });
    try {
      const ov = ContextImpl.startActivity.overload("android.content.Intent", "android.os.Bundle");
      ov.implementation = function (intent, options) {
        const ret = ov.call(this, intent, options);
        try { report("android.content.Context.startActivity", describe(intent), []); } catch (e) { xr.log("warn", "Context.startActivity 관측 오류: " + e); }
        return ret;
      };
      hooked++;
      xr.applied("android.app.ContextImpl.startActivity");
    } catch (e) { failed++; xr.log("warn", "후킹 실패: ContextImpl.startActivity (" + e + ")"); }
    ["startService", "startForegroundService"].forEach(function (m) {
      javaHook(ContextImpl, m, function (args) { report("android.content.Context." + m, describe(args[0]), []); });
    });
    javaHook(ContextImpl, "bindService", function (args) {
      let flags = "?";
      for (let i = 1; i < args.length; i++) { if (typeof args[i] === "number") { flags = "0x" + args[i].toString(16); break; } }
      report("android.content.Context.bindService", describe(args[0]), ["flags=" + flags]);
    });
    ["sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast", "sendStickyOrderedBroadcast"].forEach(function (m) {
      if (typeof ContextImpl[m] === "undefined") return;
      javaHook(ContextImpl, m, function (args) {
        const d = describe(args[0]);
        const permission = permissionArg(args);
        const extraTags = (!d.explicit && permission == null) ? ["no-permission"] : [];
        report("android.content.Context." + m, d, ["receiverPermission=" + (permission == null ? "null" : permission)], extraTags);
      });
    });
    const LocalBroadcastManager = xr.javaUse("androidx.localbroadcastmanager.content.LocalBroadcastManager");
    if (LocalBroadcastManager) {
      ["sendBroadcast", "sendBroadcastSync"].forEach(function (m) {
        javaHook(LocalBroadcastManager, m, function (args) {
          const d = describe(args[0]);
          d.explicit = true;      // in-process delivery, never leaves the app
          report("androidx.localbroadcastmanager.content.LocalBroadcastManager." + m, d, ["local=true"]);
        });
      });
    }

    const PendingIntent = xr.javaUse("android.app.PendingIntent");
    ["getActivity", "getActivities", "getService", "getForegroundService", "getBroadcast"].forEach(function (m) {
      if (typeof PendingIntent[m] === "undefined") return;
      javaHook(PendingIntent, m, function (args) {
        const flags = Number(args[3]), sdk = appTargetSdk();
        const mutable = (flags & FLAG_MUTABLE) !== 0 || ((flags & FLAG_IMMUTABLE) === 0 && sdk > 0 && sdk < 31);
        let intent = args[2];
        try { if (m === "getActivities" && intent != null && intent.length !== undefined) intent = intent.length ? intent[intent.length - 1] : null; } catch (e) { /* ignore */ }
        const flagNames = [];
        if (flags & FLAG_IMMUTABLE) flagNames.push("FLAG_IMMUTABLE");
        if (flags & FLAG_MUTABLE) flagNames.push("FLAG_MUTABLE");
        if (!flagNames.length) flagNames.push("no-mutability-flag(targetSdk=" + sdk + ")");
        report("android.app.PendingIntent." + m, describe(intent), ["flags=0x" + flags.toString(16) + " " + flagNames.join("|"), "requestCode=" + xr.str(args[1])],
          mutable ? ["mutable-pi"] : []);
      });
    });
    xr.require(["android.app.Activity.startActivityForResult", "android.app.Activity.startActivities"]
      .concat(["startActivity", "startService", "bindService", "sendBroadcast", "sendOrderedBroadcast"].map(function (m) { return "android.app.ContextImpl." + m; }))
      .concat(["getActivity", "getActivities", "getService", "getBroadcast"].map(function (m) { return "android.app.PendingIntent." + m; })));
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
