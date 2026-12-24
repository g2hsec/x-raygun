// @xraygun name: sdk_data_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PRIVACY-09
// @xraygun tests: MASTG-TEST-0281
// @xraygun autorun: true
// @xraygun priority: 82
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "pii_markers": [], "sdk_methods": [], "max_keys": 16, "rescan_seconds": [3, 15], "backtrace_frames": 4}
// @xraygun description: 제3자 SDK 식별·이벤트 API(Firebase·Crashlytics·AppsFlyer·Adjust·Amplitude·Mixpanel·Branch·Sentry·Facebook·Segment·OneSignal·Braze·CleverTap·GA) 호출과 전달 키·값(마스킹) 관측, 개인정보 패턴·입력 마커 태그
// @xraygun version: 1
//
// iOS counterpart of MASTG-TEST-0319 (covered by MASTG-TEST-0206/0281 in the standards file): identification and event APIs of common
// analytics, attribution and crash SDKs are hooked through their ObjC classes; object arguments are found from the method type encoding
// (primitive arguments are never read as objects) and rendered as masked key=value pairs. A value or key that looks like personal data
// is tagged pii-pattern; an operator test value listed in pii_markers is replaced by <marker:k> and tagged marker. sdk_methods adds
// entries in the form "Class!- selector:" or "Class!+ selector:". Swift-only SDK facades are not ObjC-visible: their presence is logged.
// Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const MAX_KEYS = Number(P.max_keys || 16);
  const RESCAN = (Array.isArray(P.rescan_seconds) ? P.rescan_seconds : [3, 15]).map(Number).filter(function (s) { return s > 0; });
  const BT = Number(P.backtrace_frames || 4);
  const MARKERS = (Array.isArray(P.pii_markers) ? P.pii_markers : []).map(String).filter(function (m) { return m.length >= 4; });
  const PII_VALUE_RX = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b01[016789]-?\d{3,4}-?\d{4}\b|\+?\b\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{4}\b|\b\d{6}-?[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;
  const PII_KEY_RX = /e-?mail|phone|mobile|first_?name|last_?name|full_?name|user_?name|birth|dob|address|gender|zip|postal|ssn|rrn|card|account_?no|주민|전화|이메일|이름|주소|생년/i;
  const SDK = [
    ["FIRAnalytics", ["+ setUserID:", "+ setUserPropertyString:forName:", "+ logEventWithName:parameters:", "+ setDefaultEventParameters:",
      "+ initiateOnDeviceConversionMeasurementWithEmailAddress:", "+ initiateOnDeviceConversionMeasurementWithPhoneNumber:"]],
    ["FIRCrashlytics", ["- setUserID:", "- setCustomValue:forKey:", "- setCustomKeysAndValues:", "- log:", "- recordError:", "- recordError:userInfo:"]],
    ["AppsFlyerLib", ["- setCustomerUserID:", "- logEvent:withValues:", "- setUserEmails:withCryptType:", "- logEventWithEventName:eventValues:completionHandler:", "- setAdditionalData:"]],
    ["Adjust", ["+ trackEvent:", "+ addSessionCallbackParameter:value:", "+ addGlobalCallbackParameter:forKey:"]],
    ["ADJEvent", ["- addCallbackParameter:value:", "- addPartnerParameter:value:"]],
    ["Amplitude", ["- setUserId:", "- logEvent:withEventProperties:", "- setUserProperties:", "- identify:"]],
    ["Mixpanel", ["- identify:", "- track:properties:", "- registerSuperProperties:"]],
    ["MixpanelPeople", ["- set:", "- set:to:"]],
    ["Branch", ["- setIdentity:", "- userCompletedAction:withState:"]],
    ["SentrySDK", ["+ setUser:", "+ captureMessage:"]],
    ["SentryUser", ["- setEmail:", "- setUsername:", "- setIpAddress:"]],
    ["FBSDKAppEvents", ["+ logEvent:parameters:", "- logEvent:parameters:", "+ setUserID:", "- setUserID:", "+ setUserData:forType:",
      "+ setUserEmail:firstName:lastName:phone:dateOfBirth:gender:city:state:zip:country:"]],
    ["SEGAnalytics", ["- identify:traits:", "- track:properties:", "- screen:properties:"]],
    ["OneSignal", ["+ setExternalUserId:", "+ sendTag:value:", "+ sendTags:", "+ setEmail:", "+ login:"]],
    ["Appboy", ["- changeUser:"]],
    ["ABKUser", ["- setEmail:", "- setFirstName:", "- setLastName:", "- setPhone:"]],
    ["CleverTap", ["- onUserLogin:", "- recordEvent:withProps:", "- profilePush:"]],
    ["GAITrackerImpl", ["- send:", "- set:value:"]]
  ];
  const JS_TID = Process.getCurrentThreadId();
  const pending = [];
  const attachedImps = {};
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function guard(label, fn) {
    return function () {
      if (this && this.threadId === JS_TID) return undefined;
      try { return fn.apply(this, arguments); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", label + " 콜백 오류: " + e); }
      return undefined;
    };
  }

  // ---------------------------------------------------------------- 메서드 타입 인코딩 → 객체 인자 위치 (원시값 인자는 읽지 않음)
  function objectArgIndexes(encoding) {
    const out = [];
    let i = 0, index = -1;
    function skipType() {
      while (i < encoding.length && "rnNoORV".indexOf(encoding.charAt(i)) >= 0) i++;
      const c = encoding.charAt(i);
      if (c === "^") { i++; skipType(); return "pointer"; }
      if (c === "{" || c === "(" || c === "[") {
        const close = c === "{" ? "}" : (c === "(" ? ")" : "]");
        let depth = 0;
        for (; i < encoding.length; i++) {
          const ch = encoding.charAt(i);
          if (ch === c) depth++;
          else if (ch === close) { depth--; if (depth === 0) { i++; break; } }
        }
        return "aggregate";
      }
      if (c === "@") {
        i++;
        if (encoding.charAt(i) === "?") { i++; return "block"; }
        if (encoding.charAt(i) === String.fromCharCode(34)) { const end = encoding.indexOf(String.fromCharCode(34), i + 1); i = end < 0 ? encoding.length : end + 1; }
        return "object";
      }
      if (c === "b") { i++; while (/[0-9]/.test(encoding.charAt(i))) i++; return "bitfield"; }
      i++;
      return "scalar";
    }
    while (i < encoding.length) {
      const kind = skipType();
      while (i < encoding.length && /[0-9-]/.test(encoding.charAt(i))) i++;
      if (index >= 0 && kind === "object") out.push(index);
      index++;
    }
    // 반환값 다음부터 0 = self, 1 = _cmd, 2 이상 = 인자 (Interceptor args 위치와 같다)
    return out.filter(function (n) { return n >= 2; });
  }
  function methodEncoding(klass, sel) {
    const api = ObjC.api;
    const isClass = sel.charAt(0) === "+";
    const s = ObjC.selector(sel.slice(2));
    const m = isClass ? api.class_getClassMethod(klass.handle, s) : api.class_getInstanceMethod(klass.handle, s);
    return m.isNull() ? null : api.method_getTypeEncoding(m).readCString();
  }

  // ---------------------------------------------------------------- 인자 렌더링·개인정보 판단
  function applyMarkers(text, state) {
    let out = text;
    MARKERS.forEach(function (m, k) {
      if (out.indexOf(m) >= 0) { out = out.split(m).join("<marker:" + (k + 1) + ">"); state.marker = true; }
    });
    return out;
  }
  function render(obj, state, depthLeft, sensitiveKey) {
    if (obj === null) return "nil";
    const cls = obj.$className;
    if (obj.respondsToSelector_(ObjC.selector("allKeys"))) {
      const keys = obj.allKeys();
      const n = Math.min(Number(keys.count()), MAX_KEYS);
      const parts = [];
      for (let i = 0; i < n; i++) {
        const k = keys.objectAtIndex_(i);
        const ks = k.toString();
        const piiKey = PII_KEY_RX.test(ks);
        if (piiKey) state.pii = true;
        const v = obj.objectForKey_(k);
        parts.push(xr.trunc(ks, 40) + "=" + (depthLeft > 0 ? render(v, state, depthLeft - 1, piiKey) : (v === null ? "nil" : v.$className)));
      }
      return "{" + parts.join(", ") + (Number(keys.count()) > n ? ", …" : "") + "}";
    }
    if (obj.respondsToSelector_(ObjC.selector("objectAtIndex:")) && obj.respondsToSelector_(ObjC.selector("count"))) {
      const n = Math.min(Number(obj.count()), 8);
      const items = [];
      for (let i = 0; i < n; i++) items.push(depthLeft > 0 ? render(obj.objectAtIndex_(i), state, depthLeft - 1, sensitiveKey) : "…");
      return "[" + items.join(", ") + "]";
    }
    if (/String|Number|URL|Date|UUID/.test(cls) || obj.isKindOfClass_(ObjC.classes.NSString)) {
      // 입력 마커는 <marker:k> 로 바꾸고, 개인정보 키의 값이나 개인정보 형태의 값은 전체를 가린다
      const value = applyMarkers(xr.trunc(obj.toString(), 200), state);
      if (PII_VALUE_RX.test(value)) state.pii = true;
      if (sensitiveKey || PII_VALUE_RX.test(value)) return value.indexOf("<marker:") >= 0 ? value.replace(/[^<>]+(?=<marker:|$)/g, function (s) { return s.length > 0 ? "<masked:" + s.length + ">" : s; }) : "<masked:" + value.length + ">";
      return xr.maskLike(value);
    }
    return "<" + cls + ">";
  }
  function sdkCall(api, args, objIdx, ctx) {
    const state = { pii: false, marker: false };
    const shown = [];
    objIdx.slice(0, 10).forEach(function (i) {
      const p = args[i];
      if (p.isNull()) { shown.push("nil"); return; }
      try { shown.push(xr.trunc(render(new ObjC.Object(p), state, 2), 400)); } catch (e) { shown.push("<unreadable>"); }
    });
    if (!xr.ratelimit("sdk", RATE)) return;
    const tags = ["sdk-call"];
    if (state.pii) tags.push("pii-pattern");
    if (state.marker) tags.push("marker");
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0281", items: ["PRIVACY-09"], backtrace: xr.bt(ctx, BT) });
  }

  // ---------------------------------------------------------------- 후킹 (클래스 미로드 시 지연 재시도)
  function hookMethod(cls, sel) {
    const klass = ObjC.classes[cls];
    if (!klass) { pending.push([cls, sel]); return; }
    const method = klass[sel];
    if (!method) { xr.log("debug", "SDK 셀렉터 미발견: " + cls + " " + sel); return; }
    let enc = null;
    try { enc = methodEncoding(klass, sel); } catch (e) { enc = null; }
    const objIdx = enc === null ? [] : objectArgIndexes(enc);
    const imp = method.implementation;
    const key = imp.toString() + "|" + sel;
    if (attachedImps[key]) return;
    const api = (sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]";
    try {
      Interceptor.attach(imp, { onEnter: guard(api, function (args) { sdkCall(api, args, objIdx, this.context); }) });
      attachedImps[key] = true;
      hooked++;
      if (xr.once("sdk:" + cls)) xr.log("info", "SDK 식별: " + cls);
    } catch (e) { failed++; xr.log("warn", api + " 후킹 실패: " + e); }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "알려진 SDK 클래스 미발견 (Swift 전용 SDK 는 후킹 범위 밖)" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  SDK.forEach(function (entry) { entry[1].forEach(function (sel) { hookMethod(entry[0], sel); }); });
  (Array.isArray(P.sdk_methods) ? P.sdk_methods : []).forEach(function (spec) {
    const m = /^([^!]+)!([-+] \S+)$/.exec(String(spec));
    if (m) hookMethod(m[1], m[2]); else xr.log("warn", "sdk_methods 형식 오류 (클래스·셀렉터 구분자 누락) → 무시: " + xr.trunc(String(spec), 80));
  });
  RESCAN.forEach(function (sec) {
    setTimeout(guard("rescan", function () {
      const again = pending.splice(0, pending.length);
      const before = hooked;
      again.forEach(function (p) { hookMethod(p[0], p[1]); });
      if (hooked !== before) report();
    }), sec * 1000);
  });
  // Swift 전용 SDK (ObjC 미노출) 존재 기록: 관측 공백 안내
  setTimeout(guard("swift_sdks", function () {
    const found = [];
    ["AmplitudeSwift", "Segment", "BrazeKit", "Mixpanel"].forEach(function (mod) {
      try { if (new ApiResolver("swift").enumerateMatches("functions:*" + mod + "*!*track*").length > 0) found.push(mod); } catch (e) { /* Swift 런타임 없음 */ }
    });
    if (found.length > 0) xr.log("warn", "Swift 전용 SDK 심볼 발견: " + found.join(",") + " → ObjC 후킹 범위 밖, 트래픽 증적(flow.sensitive)으로 확인");
  }), 2000);

  report();
})();
