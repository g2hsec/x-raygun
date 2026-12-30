// @xraygun name: sdk_data_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PRIVACY-09
// @xraygun tests: MASTG-TEST-0319
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"sdk_methods": [], "pii_markers": [], "rate": 20, "backtrace_frames": 6}
// @xraygun description: Firebase Analytics/Crashlytics·AppsFlyer·Adjust·Amplitude·Mixpanel·Branch·Sentry·Facebook·Segment·OneSignal·Braze SDK 의 식별·이벤트·사용자 속성 API 인자 관측, 개인정보 패턴·입력 마커 태그, sdk_methods 확장
// @xraygun version: 1
//
// MASTG-TEST-0319 (runtime use of SDK APIs known to handle sensitive user data, MASTG-DEMO-0081 extended to common SDKs). Bundle, Map
// and JSONObject arguments are rendered as key=value pairs; a value that matches a personal-data shape or sits under a personal-data
// key is tagged pii-pattern (a date counts only as a birth date and a dotted quad only as an IP address, by the name of the key or method:
// release dates and versions look the same; 16 digits count as a card number only with an issuer prefix and a valid check digit, or by the
// name: order numbers and timestamps look the same), such a card number or a named resident number is also tagged id-number (no store
// declaration covers it: PRIVACY-09 fails on it), a value containing one of params.pii_markers (the operator's test inputs, e.g. the
// test account e-mail) is tagged marker and, unless mask_mode is off, replaced by <marker:k>. sdk_methods adds "fully.qualified.Class!method" entries. Nothing
// is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const MARKERS = (Array.isArray(P.pii_markers) ? P.pii_markers : []).map(String).filter(function (m) { return m.length >= 4; });
  const EXTRA = Array.isArray(P.sdk_methods) ? P.sdk_methods.map(String) : [];
  const PII_VALUE_RX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b01[016789]-?\d{3,4}-?\d{4}\b|\+\d{1,3}[- ]?\d{6,12}\b/;
  const DATE_RX = /\b(19|20)\d{2}[-.\/](0[1-9]|1[0-2])[-.\/](0[1-9]|[12]\d|3[01])\b/, DATE_ONLY_RX = /^\s*(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\s*$/;
  const BIRTH_RX = /birth|(^|[^a-z])(dob|b_?day|brdt|brthdy|born)([^a-z]|$)|생년월일|생일/i;
  const IPV4_RX = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/, IP_NAME_RX = /(^|[^a-z])((client|user|remote|public|wan|my)_?)?ip(v[46])?(_?addr(ess)?)?([^a-z]|$)|remote_?addr|x[_-]?forwarded[_-]?for|아이피/i;
  const PII_KEY_RX = /e-?mail|phone|mobile|tel\b|first_?name|last_?name|full_?name|user_?name|\bname\b|gender|birth|(^|[^a-z])dob([^a-z]|$)|\bage\b|address|zip|postal|\bssn\b|national|passport|이름|이메일|전화|생년월일|주소|성별/i;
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
  function spaced(s) { return String(s).replace(/([a-z0-9])([A-Z])/g, "$1_$2"); }      // userDob → user_Dob
  function shaped(s, name) {
    // name: 값의 이름 (키, 메서드). 날짜와 점으로 나눈 네 숫자는 이름이나 문장이 생년월일·IP 주소를 말할 때만 개인정보로 본다 (배포일·버전 번호도 같은 모양)
    const words = spaced(String(name || "") + " " + s);
    return PII_VALUE_RX.test(s) || xr.value.numbered(s, name) || (BIRTH_RX.test(words) && (DATE_RX.test(s) || DATE_ONLY_RX.test(s))) || (IP_NAME_RX.test(words) && !/version|build/i.test(words) && IPV4_RX.test(s));
  }
  function maskValue(text, flags, name) {
    let s = String(text);
    if (xr.value.numbered(s, name)) flags.number = true;      // 등록한 번호도 센다: 마커로 바꾸기 전에 본다
    for (let i = 0; i < MARKERS.length; i++) {
      if (s.indexOf(MARKERS[i]) >= 0) { flags.marker = true; s = s.split(MARKERS[i]).join("<marker:" + (i + 1) + ">"); }
    }
    if (shaped(s, name)) flags.pii = true;
    else flags.note = flags.note || xr.value.doubt(s, name);
    return xr.trunc(xr.mask === "off" ? String(text) : xr.maskLike(s), 80);      // 가린 뒤에 자른다: 잘린 값은 형태가 깨져 가려지지 않는다
  }
  function maskObject(v, flags, name) {
    // Bundle·Map·JSONObject 의 값은 java.lang.Object 래퍼로 온다. xr.str 은 표시용으로 가린 문자열이라 판단에 쓰지 않는다
    let text = xr.javaText(v);
    if (text === null) {
      try { text = typeof v.toString === "function" && v.toString !== Object.prototype.toString ? String(v.toString()) : JSON.stringify(v); } catch (e) { text = "<unprintable>"; }
    }
    return maskValue(String(text).slice(0, 4096), flags, name);
  }
  function renderPairs(keys, getter, flags) {
    const pairs = [];
    for (let i = 0; i < keys.length && i < 12; i++) {
      const k = String(keys[i]);
      let v = null;
      try { v = getter(k); } catch (e) { v = "?"; }
      if ((PII_KEY_RX.test(k) || PII_KEY_RX.test(spaced(k))) && v != null && String(v).length > 0) flags.pii = true;
      pairs.push(k + "=" + (v == null ? "null" : (typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? maskValue(v, flags, k) : maskObject(v, flags, k))));
    }
    return pairs.join(", ");
  }
  function classOf(v) {
    // 인자 타입이 인터페이스(java.util.Map)이면 래퍼에 getClass 가 없다 → Object 로 바꿔 실제 클래스를 읽는다. 배열·long 처럼 래퍼가 아닌 값은 바꾸지 않는다
    const o = v.getClass || !("$className" in v || "$h" in v) ? v : Java.cast(v, Java.use("java.lang.Object"));
    return String(o.getClass().getName());
  }
  function render(v, flags, name) {
    if (v == null) return "null";
    if (typeof v === "string") return maskValue(v, flags, name);
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    let cls = "";
    try { cls = classOf(v); } catch (e) { cls = ""; }
    try {
      if (/Bundle$/.test(cls) || /^java\.util\..*Map$|HashMap$|TreeMap$/.test(cls) || v.$className === "java.util.Map") {
        const keys = [];
        const it = v.keySet().iterator();
        while (it.hasNext() && keys.length < 12) keys.push(String(it.next()));
        return (cls || "Map").replace(/^.*\./, "") + "{" + renderPairs(keys, function (k) { return v.get(k); }, flags) + "}";
      }
      if (cls === "org.json.JSONObject") {
        const keys = [];
        const it = v.keys();
        while (it.hasNext() && keys.length < 12) keys.push(String(it.next()));
        return "JSONObject{" + renderPairs(keys, function (k) { return v.opt(k); }, flags) + "}";
      }
    } catch (e) { /* fall through */ }
    return maskObject(v, flags, name);
  }
  function sdkCall(api, args) {
    if (!xr.ratelimit("sdk", RATE)) return;
    const flags = { pii: false, marker: false, number: false };
    const shown = [];
    const method = api.replace(/^.*[.]/, ""), key = typeof args[0] === "string" && args[0].length <= 64 ? args[0] : "";      // setUserProperty(이름, 값) 형태
    for (let i = 0; i < args.length && i < 6; i++) shown.push(render(args[i], flags, i === 0 ? method : method + " " + key));
    const tags = ["sdk-call"];
    if (flags.pii) tags.push("pii-pattern");
    if (flags.marker) tags.push("marker");
    if (flags.number) tags.push("id-number");
    xr.evidence(api, shown.concat(!flags.pii && flags.note ? [flags.note] : []), { tags: tags, test: "MASTG-TEST-0319", items: ["PRIVACY-09"], backtrace: tags.length > 1 ? xr.bt(undefined, BT) : [] });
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
    // 호스트는 마지막 progress 만 보여 준다: 걸린 훅이 없으면 그 이유와 조치를 마지막 메시지에 싣는다
    if (found.length === 0) {
      xr.progress("unsupported", { detail: "알려진 분석·추적 SDK 클래스 미발견" + (EXTRA.length ? ", sdk_methods 지정 " + EXTRA.length + "건 미적용 → 클래스·메서드 이름 확인"
        : " → sdk_methods 파라미터로 대상 지정") });
      return;
    }
    xr.log("info", "SDK 식별: " + found.join(", ") + (MARKERS.length ? " (입력 마커 " + MARKERS.length + "개)" : ""));
    if (hooked === 0) {
      xr.progress("hooked", { hooked: 0, failed: failed, detail: "SDK 클래스는 있으나 관측 대상 메서드 미적용(" + xr.trunc(found.join(", ").replace(/\(\d+\)/g, ""), 80) + ") → sdk_methods 파라미터로 대상 지정" });
      return;
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
