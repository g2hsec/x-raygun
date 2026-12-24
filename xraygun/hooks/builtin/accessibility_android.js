// @xraygun name: accessibility_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-16, PLATFORM-15
// @xraygun tests: MASTG-TEST-0404
// @xraygun autorun: true
// @xraygun priority: 55
// @xraygun bridges: java
// @xraygun params: {"sensitive_hints": ["password", "pin", "otp", "card", "계좌", "주민"], "dump_delay_ms": 1500, "max_views": 400, "backtrace_frames": 6}
// @xraygun description: View.setAccessibilityDataSensitive·setFilterTouchesWhenObscured·Window.setHideOverlayWindows 호출과 Activity.onResume 후 UI 스레드 뷰 계층 수집(클래스·id·hint·inputType·접근성 민감 설정, 텍스트 미수집) 관측
// @xraygun version: 1
//
// MASTG-TEST-0404 (runtime verification of accessibility data sensitivity, MASTG-DEMO-0160) with overlay-protection evidence for
// PLATFORM-15. dump_delay_ms after every Activity resume the view tree below getWindow().getDecorView() is walked on the UI thread
// (Handler.post) and written as view_hierarchy_<activity>_<ts>.json; getText() of input fields is never read. A view whose input type
// is a password variation or whose id/hint matches sensitive_hints and whose isAccessibilityDataSensitive() is false is tagged
// sensitive-view-not-protected. isAccessibilityDataSensitive exists from API 34; below that the walk still runs and events carry
// unsupported. Compose exposes one AndroidComposeView whose semantics tree is not walkable this way (noted in the summary row).
(function () {
  const P = xr.params || {};
  const HINTS = (Array.isArray(P.sensitive_hints) && P.sensitive_hints.length ? P.sensitive_hints : ["password", "pin", "otp", "card", "계좌", "주민"])
    .map(function (h) { return String(h).toLowerCase(); });
  const DELAY = Number(P.dump_delay_ms === undefined ? 1500 : P.dump_delay_ms);
  const MAX_VIEWS = Number(P.max_views || 400);
  const BT = Number(P.backtrace_frames || 6);
  const A11Y_MODE = { "0": "ACCESSIBILITY_DATA_SENSITIVE_AUTO", "1": "ACCESSIBILITY_DATA_SENSITIVE_YES", "2": "ACCESSIBILITY_DATA_SENSITIVE_NO" };
  const TYPE_MASK_CLASS = 0x0f, TYPE_MASK_VARIATION = 0xff0;
  const pending = [];
  let apiLevel = Number(xr.apiLevel || 0), supported = false, Runner = null, lastDump = {};
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function viewId(view) {
    try {
      const id = Number(view.getId());
      if (id <= 0) return "no_id";
      try { return String(view.getResources().getResourceEntryName(id)); } catch (e) { return "0x" + id.toString(16); }
    } catch (e) { return "?"; }
  }
  function className(obj) {
    try { return String(obj.getClass().getName()); } catch (e) { return "?"; }
  }
  function inputTypeText(type) {
    const cls = type & TYPE_MASK_CLASS, variation = type & TYPE_MASK_VARIATION;
    if (cls === 1 && (variation === 0x80 || variation === 0xe0)) return "TEXT_PASSWORD";
    if (cls === 1 && variation === 0x90) return "TEXT_VISIBLE_PASSWORD";
    if (cls === 2 && variation === 0x10) return "NUMBER_PASSWORD";
    return cls === 0 ? "TYPE_NULL" : "class=" + cls + " variation=0x" + variation.toString(16);
  }
  function isPasswordType(type) {
    const cls = type & TYPE_MASK_CLASS, variation = type & TYPE_MASK_VARIATION;
    return (cls === 1 && (variation === 0x80 || variation === 0xe0 || variation === 0x90)) || (cls === 2 && variation === 0x10);
  }
  function hintTokens(text) {
    return String(text == null ? "" : text).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9가-힣]+/)
      .filter(function (t) { return t.length > 0; });
  }
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;     // postcard·keycard 는 카드 필드가 아니다 (RT-10)
  function tokenMatches(token, hint) {
    if (/[가-힣]/.test(hint)) return token.indexOf(hint) >= 0;
    if (token === hint) return true;
    if (hint.length < 3 || token.length <= hint.length) return false;
    if (CARD_WORDS[hint]) return token.indexOf(hint) === 0 || CARD_COMPOUND_RX.test(token);
    return token.slice(0, hint.length) === hint || token.slice(-hint.length) === hint;
  }
  function sensitiveByHint(id, hint) {
    // 토큰 경계 일치 (text_fields_android 와 같은 규칙): shipping_address 는 pin 이 아니다 (SEM-11)
    const tokens = hintTokens(id + " " + hint);
    return HINTS.some(function (h) { return h.length > 0 && tokens.some(function (t) { return tokenMatches(t, h); }); });
  }
  function setting(api, view, extraArgs, tags, items) {
    const args = [className(view), "id=" + viewId(view)].concat(extraArgs || []);
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0404", items: items, backtrace: xr.bt(undefined, BT) });
  }
  function mainThread(fn) {
    try {
      if (Runner === null) {
        Runner = Java.registerClass({ name: "com.xraygun.hooks.A11yWalkRunnable", implements: [Java.use("java.lang.Runnable")],
          methods: { run: function () { const f = pending.shift(); if (f) { try { f(); } catch (e) { xr.log("warn", "뷰 계층 수집 오류: " + e); } } } } });
      }
      pending.push(fn);
      const Handler = Java.use("android.os.Handler"), Looper = Java.use("android.os.Looper");
      const handler = Handler.$new.overload("android.os.Looper").call(Handler, Looper.getMainLooper());
      handler.post(Runner.$new());
      return true;
    } catch (e) {
      pending.length = 0;
      try { Java.scheduleOnMainThread(fn); return true; } catch (e2) { xr.log("warn", "UI 스레드 예약 실패: " + e2); return false; }
    }
  }
  function walk(root, rows, state) {
    if (root == null || rows.length >= MAX_VIEWS) return;
    const TextView = Java.use("android.widget.TextView"), ViewGroup = Java.use("android.view.ViewGroup");
    const cls = className(root);
    if (cls.indexOf("AndroidComposeView") >= 0) state.compose = true;
    const row = { cls: cls, id: viewId(root), hint: "", inputType: "", password: false, a11ySensitive: null, filterTouches: false, importantForA11y: null };
    try { row.filterTouches = root.getFilterTouchesWhenObscured() === true; } catch (e) { /* ignore */ }
    try { row.importantForA11y = root.isImportantForAccessibility() === true; } catch (e) { /* ignore */ }
    if (supported) { try { row.a11ySensitive = root.isAccessibilityDataSensitive() === true; } catch (e) { row.a11ySensitive = null; } }
    let isText = false;
    try { isText = TextView.class.isInstance(root); } catch (e) { isText = false; }
    if (isText) {
      try {
        const tv = Java.cast(root, TextView);
        const type = Number(tv.getInputType());
        row.inputType = inputTypeText(type);
        row.password = isPasswordType(type);
        const h = tv.getHint();
        row.hint = h == null ? "" : xr.maskLike(xr.trunc(String(h.toString()), 60));
      } catch (e) { /* ignore */ }
    }
    row.sensitive = row.password || sensitiveByHint(row.id, row.hint);
    rows.push(row);
    let isGroup = false;
    try { isGroup = ViewGroup.class.isInstance(root); } catch (e) { isGroup = false; }
    if (!isGroup) return;
    try {
      const group = Java.cast(root, ViewGroup);
      const n = Number(group.getChildCount());
      for (let i = 0; i < n && rows.length < MAX_VIEWS; i++) walk(group.getChildAt(i), rows, state);
    } catch (e) { /* ignore */ }
  }
  function dump(activity) {
    const name = className(activity);
    const rows = [], state = { compose: false };
    try { walk(activity.getWindow().getDecorView(), rows, state); } catch (e) { xr.log("warn", "뷰 계층 접근 실패: " + name + " (" + e + ")"); return; }
    const sensitive = rows.filter(function (r) { return r.sensitive; });
    const unprotected = supported ? sensitive.filter(function (r) { return r.a11ySensitive !== true; }) : [];
    const text = JSON.stringify({ activity: name, apiLevel: apiLevel, compose: state.compose, views: rows }, null, 1);
    const digest = xr.hash(text) || text;
    if (lastDump[name] === digest) return;
    lastDump[name] = digest;
    const stamp = Date.now();
    xr.send("file", { name: "view_hierarchy_" + name.replace(/[^A-Za-z0-9._-]/g, "_").slice(-40) + "_" + stamp + ".json", mime: "application/json", size: text.length,
      items: ["PLATFORM-16"], note: "Activity 재개 " + DELAY + "ms 후 뷰 계층 (텍스트 미수집)", extra: { text: text } });
    const summaryTags = supported ? ["hierarchy"] : ["hierarchy", "unsupported"];
    const summary = [name, "views=" + rows.length, "sensitiveViews=" + sensitive.length, "unprotected=" + unprotected.length, "apiLevel=" + apiLevel,
      "compose=" + state.compose];
    xr.evidence("android.view.View.hierarchy", summary, { tags: summaryTags, test: "MASTG-TEST-0404", items: ["PLATFORM-16"] });
    unprotected.slice(0, 16).forEach(function (r) {
      const args = [name, r.cls, "id=" + r.id, "hint=" + r.hint, "inputType=" + r.inputType, "accessibilityDataSensitive=false", "filterTouchesWhenObscured=" + r.filterTouches];
      xr.evidence("android.view.View.isAccessibilityDataSensitive", args, { tags: ["hierarchy", "sensitive-view-not-protected"], test: "MASTG-TEST-0404", items: ["PLATFORM-16"] });
    });
    if (supported) {
      sensitive.filter(function (r) { return r.a11ySensitive === true; }).slice(0, 16).forEach(function (r) {
        const args = [name, r.cls, "id=" + r.id, "hint=" + r.hint, "inputType=" + r.inputType, "accessibilityDataSensitive=true"];
        xr.evidence("android.view.View.isAccessibilityDataSensitive", args, { tags: ["hierarchy"], test: "MASTG-TEST-0404", items: ["PLATFORM-16"] });
      });
    }
  }

  Java.perform(function () {
    const View = xr.javaUse("android.view.View");
    if (!View) { xr.progress("unsupported", { detail: "android.view.View 클래스 미발견" }); return; }
    if (!apiLevel) { try { apiLevel = Number(Java.use("android.os.Build$VERSION").SDK_INT.value); } catch (e) { apiLevel = 0; } }
    supported = apiLevel >= 34 && typeof View.setAccessibilityDataSensitive !== "undefined";
    if (!supported) xr.progress("unsupported", { detail: "isAccessibilityDataSensitive 는 API 34 이상 (현재 " + (apiLevel || "?") + ") → 뷰 계층 수집만 수행" });
    if (supported) {
      javaHook(View, "setAccessibilityDataSensitive", function (args, ret, self) {
        const mode = String(args[0]);
        setting("android.view.View.setAccessibilityDataSensitive", self, ["mode=" + (A11Y_MODE[mode] || mode)], ["a11y-setting"], ["PLATFORM-16"]);
      });
    }
    javaHook(View, "setFilterTouchesWhenObscured", function (args, ret, self) {
      const on = args[0] === true;
      setting("android.view.View.setFilterTouchesWhenObscured", self, ["enabled=" + on], on ? ["overlay-protection"] : [], ["PLATFORM-15"]);
    });
    const Window = xr.javaUse("android.view.Window");
    if (Window && typeof Window.setHideOverlayWindows !== "undefined") {
      javaHook(Window, "setHideOverlayWindows", function (args, ret, self) {
        const on = args[0] === true;
        let activity = "?";
        try { activity = className(self.getContext()); } catch (e) { activity = "?"; }
        xr.evidence("android.view.Window.setHideOverlayWindows", [activity, "hide=" + on], { tags: on ? ["overlay-protection"] : [], test: "MASTG-TEST-0404", items: ["PLATFORM-15"],
          backtrace: xr.bt(undefined, BT) });
      });
    }
    const Instrumentation = xr.javaUse("android.app.Instrumentation");
    javaHook(Instrumentation, "callActivityOnResume", function (args) {
      let activity = null;
      try { activity = Java.retain(args[0]); } catch (e) { activity = null; }
      if (activity === null) return;
      setTimeout(function () {
        try {
          Java.perform(function () {
            mainThread(function () { try { dump(activity); } finally { try { activity.$dispose(); } catch (e) { /* ignore */ } } });
          });
        } catch (e) { xr.log("debug", "뷰 계층 수집 예약 실패: " + e); }
      }, DELAY);
    });
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
