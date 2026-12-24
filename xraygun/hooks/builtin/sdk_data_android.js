// @xraygun name: sdk_data_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PRIVACY-09
// @xraygun tests: MASTG-TEST-0319
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"sdk_methods": [], "pii_markers": [], "rate": 20, "backtrace_frames": 6}
// @xraygun description: Firebase Analytics/Crashlytics·AppsFlyer·Adjust·Amplitude·Mixpanel·Branch·Sentry·Facebook·Segment·OneSignal·Braze SDK 의 식별·이벤트·사용자 속성 API 인자(마스킹) 관측, 개인정보 패턴·입력 마커 태그, sdk_methods 확장
// @xraygun version: 1
//
// MASTG-TEST-0319 (runtime use of SDK APIs known to handle sensitive user data, MASTG-DEMO-0081 extended to common SDKs). Bundle, Map
// and JSONObject arguments are rendered as key=value pairs; a value that matches a personal-data shape or sits under a personal-data
// key is tagged pii-pattern, a value containing one of params.pii_markers (the operator's test inputs, e.g. the test account e-mail)
// is replaced by <marker:k> and tagged marker. sdk_methods adds "fully.qualified.Class!method" entries. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const MARKERS = (Array.isArray(P.pii_markers) ? P.pii_markers : []).map(String).filter(function (m) { return m.length >= 4; });
  const EXTRA = Array.isArray(P.sdk_methods) ? P.sdk_methods.map(String) : [];
  const PII_VALUE_RX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b\d{6}-[1-4]\d{6}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|\+\d{1,3}[- ]?\d{6,12}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b(19|20)\d{2}[-.\/](0[1-9]|1[0-2])[-.\/](0[1-9]|[12]\d|3[01])\b|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;
  const PII_KEY_RX = /e-?mail|phone|mobile|tel\b|first_?name|last_?name|full_?name|user_?name|\bname\b|gender|birth|\bdob\b|\bage\b|address|zip|postal|\bssn\b|national|passport|이름|이메일|전화|생년월일|주소|성별/i;
  const SDKS = [
    ["com.google.firebase.analytics.FirebaseAnalytics", ["setUserId", "setUserProperty", "logEvent", "setDefaultEventParameters"]],
    ["com.google.firebase.crashlytics.FirebaseCrashlytics", ["setUserId", "setCustomKey", "log", "recordException"]],
    ["com.appsflyer.AppsFlyerLib", ["setCustomerUserId", "logEvent", "trackEvent", "setUserEmails", "setAdditionalData", "setPhoneNumber"]],
    ["com.adjust.sdk.Adjust", ["trackEvent", "addSessionCallbackParameter", "addSessionPartnerParameter", "addGlobalCallbackParameter", "addGlobalPartnerParameter"]],
    ["com.adjust.sdk.AdjustEvent", ["addCallbackParameter", "addPartnerParameter"]],
    ["com.amplitude.api.AmplitudeClient", ["setUserId", "logEvent", "setUserProperties", "identify"]],
    ["com.amplitude.android.Amplitude", ["setUserId", "track", "identify"]],
    ["com.mixpanel.android.mpmetrics.MixpanelAPI", ["identify", "track", "trackMap", "registerSuperProperties", "alias"]],
    ["com.mixpanel.android.mpmetrics.MixpanelAPI$PeopleImpl", ["set", "setMap", "identify", "setOnce"]],
    ["io.branch.referral.Branch", ["setIdentity", "setRequestMetadata", "logEvent"]],
    ["io.sentry.Sentry", ["setUser", "setTag", "setExtra", "captureMessage"]],
    ["io.sentry.Scope", ["setUser", "setTag", "setExtra"]],
    ["com.facebook.appevents.AppEventsLogger", ["logEvent", "setUserID", "setUserData", "logPurchase"]],
    ["com.segment.analytics.Analytics", ["identify", "track", "screen", "alias"]],
    ["com.onesignal.OneSignal", ["setEmail", "setSMSNumber", "sendTag", "sendTags", "login"]],
    ["com.braze.Braze", ["changeUser", "logCustomEvent"]],
    ["com.braze.BrazeUser", ["setEmail", "setPhoneNumber", "setFirstName", "setLastName", "setDateOfBirth", "setCustomUserAttribute"]],
    ["com.clevertap.android.sdk.CleverTapAPI", ["onUserLogin", "pushEvent", "pushProfile"]],
    ["com.google.android.gms.analytics.Tracker", ["send", "set"]]
  ];
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function maskValue(text, flags) {
    let s = String(text);
    for (let i = 0; i < MARKERS.length; i++) {
      if (s.indexOf(MARKERS[i]) >= 0) { flags.marker = true; s = s.split(MARKERS[i]).join("<marker:" + (i + 1) + ">"); }
    }
    if (PII_VALUE_RX.test(s)) flags.pii = true;
    return xr.maskLike(xr.trunc(s, 80));
  }
  function renderPairs(keys, getter, flags) {
    const pairs = [];
    for (let i = 0; i < keys.length && i < 12; i++) {
      const k = String(keys[i]);
      let v = null;
      try { v = getter(k); } catch (e) { v = "?"; }
      if (PII_KEY_RX.test(k) && v != null && String(v).length > 0) flags.pii = true;
      pairs.push(k + "=" + (v == null ? "null" : maskValue(typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? v : xr.str(v), flags)));
    }
    return pairs.join(", ");
  }
  function render(v, flags) {
    if (v == null) return "null";
    if (typeof v === "string") return maskValue(v, flags);
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    let cls = "";
    try { cls = String(v.getClass().getName()); } catch (e) { cls = ""; }
    try {
      if (/Bundle$/.test(cls) || /^java\.util\..*Map$|HashMap$|TreeMap$/.test(cls)) {
        const keys = [];
        const it = v.keySet().iterator();
        while (it.hasNext() && keys.length < 12) keys.push(String(it.next()));
        return cls.replace(/^.*\./, "") + "{" + renderPairs(keys, function (k) { return v.get(k); }, flags) + "}";
      }
      if (cls === "org.json.JSONObject") {
        const keys = [];
        const it = v.keys();
        while (it.hasNext() && keys.length < 12) keys.push(String(it.next()));
        return "JSONObject{" + renderPairs(keys, function (k) { return v.opt(k); }, flags) + "}";
      }
    } catch (e) { /* fall through */ }
    return maskValue(xr.str(v), flags);
  }
  function sdkCall(api, args) {
    if (!xr.ratelimit("sdk", RATE)) return;
    const flags = { pii: false, marker: false };
    const shown = [];
    for (let i = 0; i < args.length && i < 6; i++) shown.push(render(args[i], flags));
    const tags = ["sdk-call"];
    if (flags.pii) tags.push("pii-pattern");
    if (flags.marker) tags.push("marker");
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0319", items: ["PRIVACY-09"], backtrace: tags.length > 1 ? xr.bt(undefined, BT) : [] });
  }

  Java.perform(function () {
    const found = [];
    SDKS.forEach(function (entry) {
      const cls = xr.javaUse(entry[0]);
      if (!cls) return;
      let n = 0;
      entry[1].forEach(function (m) {
        if (typeof cls[m] === "undefined") return;
        if (javaHook(cls, m, function (args) { sdkCall(entry[0] + "." + m, args); })) n++;
      });
      found.push(entry[0].replace(/^.*\./, "") + "(" + n + ")");
    });
    EXTRA.forEach(function (spec) {
      const at = spec.indexOf("!");
      if (at <= 0) { xr.log("warn", "sdk_methods 형식 오류 (형식: 패키지.클래스 + 느낌표 + 메서드명): " + spec); return; }
      const clsName = spec.substring(0, at), m = spec.substring(at + 1);
      const cls = xr.javaUse(clsName);
      if (!cls) { xr.log("warn", "sdk_methods 클래스 미발견: " + clsName); return; }
      if (javaHook(cls, m, function (args) { sdkCall(clsName + "." + m, args); })) found.push(clsName.replace(/^.*\./, "") + "." + m);
    });
    if (found.length) xr.log("info", "SDK 식별: " + found.join(", ") + (MARKERS.length ? " (입력 마커 " + MARKERS.length + "개)" : ""));
    else xr.progress("unsupported", { detail: "알려진 분석·추적 SDK 클래스 미발견 → sdk_methods 파라미터로 대상 지정" });
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
