// @xraygun name: text_fields_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-11
// @xraygun tests: MASTG-TEST-0314, MASTG-TEST-0347, MASTG-TEST-0313, MASTG-TEST-0346
// @xraygun autorun: true
// @xraygun priority: 60
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "sensitive_hints": ["password", "pin", "otp", "card", "cvv", "cvc", "카드", "계좌", "주민", "비밀번호"], "backtrace_frames": 4}
// @xraygun description: UITextField·UITextView 포커스 획득·해제 시 isSecureTextEntry·autocorrection·spellChecking·textContentType·placeholder·식별자 수집, 키보드 캐시 대상·민감 필드 마스킹 해제·보안 입력 토글 관측 (입력값은 길이·패턴만)
// @xraygun version: 1
//
// MASTG-TEST-0314 (runtime monitoring of text fields eligible for keyboard caching, MASTG-DEMO-0077) and MASTG-TEST-0347 (runtime use of
// APIs hiding sensitive data in text input fields, MASTG-DEMO-0113). A field is cache-eligible when it is not a secure text entry and
// autocorrection is not disabled; it is sensitive when its placeholder, accessibility identifier or label, or textContentType matches a
// secret hint of sensitive_hints, when it is a secure entry, or when its text matches a secret shape. A card field (a card word of
// sensitive_hints, card/cvv/cvc/카드 by default, on token boundaries or a creditCard textContentType, with neither a secret hint nor a
// secret textContentType) is not sensitive by its hint since card numbers are customarily displayed: without a secure entry it is tagged
// card-field (review), the condition text_fields_android uses for a card field without a password input type. The secure-entry toggle
// event never carries card-field, as the show-password toggle on Android carries unmasked-toggle without it, and a card field whose text
// matches a secret shape still counts as sensitive. The typed text itself is never sent (length and matched shape only). SwiftUI fields
// render into UITextField subclasses where UIKit backs them; fields never focused are not seen.
// Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 4);
  const HINTS = (Array.isArray(P.sensitive_hints) ? P.sensitive_hints : []).map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  const SECRET_CONTENT_RX = /password|one-?time|otp|security|pin/i;
  const CARD_CONTENT_RX = /credit|cc-|card/i;
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;
  const AUTOCORRECTION = { 0: "default", 1: "no", 2: "yes" };
  const SHAPES = [["card", /\b(?:\d{4}[- ]?){3}\d{4}\b/], ["rrn", /\b\d{6}-?[1-4]\d{6}\b/], ["phone", /\b01[016789]-?\d{3,4}-?\d{4}\b/],
    ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/], ["jwt", /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/]];
  const JS_TID = Process.getCurrentThreadId();
  const kindCache = {};     // class name → true(텍스트 입력) | false
  let fieldClasses = [];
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
      Interceptor.attach(imp, out);
      attachedImps[key] = true;
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function textInput(obj) {
    // 공유 구현(UIResponder)에 걸린 경우를 대비해 텍스트 입력 클래스만 통과시킨다
    const name = obj.$className;
    if (kindCache[name] !== undefined) return kindCache[name];
    let ok = false;
    for (const c of fieldClasses) { if (obj.isKindOfClass_(c)) { ok = true; break; } }
    kindCache[name] = ok;
    return ok;
  }
  function str(v) { try { return v === null || v === undefined ? "" : v.toString(); } catch (e) { return ""; } }
  function hintTokens(text) {
    return String(text == null ? "" : text).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9가-힣]+/)
      .filter(function (t) { return t.length > 0; });
  }
  function tokenMatches(token, hint) {
    if (/[가-힣]/.test(hint)) return token.indexOf(hint) >= 0;
    if (token === hint) return true;
    if (hint.length < 3 || token.length <= hint.length) return false;
    if (CARD_WORDS[hint]) return token.indexOf(hint) === 0 || CARD_COMPOUND_RX.test(token);     // postcard·keycard 는 카드 필드가 아니다
    return token.slice(0, hint.length) === hint || token.slice(-hint.length) === hint;
  }
  function hintKind(text, contentType) {
    // 토큰 경계 일치 (text_fields_android 와 같은 규칙): "Shipping address"·"cart.spinner.value" 는 pin 이 아니고 pincode·userPin·otpCode 는 맞는다;
    // 카드 번호 필드(힌트·textContentType creditCard*)는 표시가 관례라 별도 종류(card) 로 두고 민감 필드로 세지 않는다 (RT-10, 표시 태그는 fieldEvent 의 card-field)
    const tokens = hintTokens(text);
    let kind = null;
    HINTS.forEach(function (h) {
      if (h.length === 0 || !tokens.some(function (t) { return tokenMatches(t, h); })) return;
      if (CARD_WORDS[h]) { if (kind === null) kind = "card"; } else kind = "secret";
    });
    if (contentType) {
      if (CARD_CONTENT_RX.test(contentType)) { if (kind === null) kind = "card"; }
      else if (SECRET_CONTENT_RX.test(contentType)) kind = "secret";
    }
    return kind;
  }
  function prop(obj, sel) { try { return obj.respondsToSelector_(ObjC.selector(sel)) ? obj[sel]() : null; } catch (e) { return null; } }
  function describe(obj, withText) {
    const d = {
      cls: obj.$className,
      secure: !!prop(obj, "isSecureTextEntry"),
      autocorrection: Number(prop(obj, "autocorrectionType") || 0),
      spellChecking: Number(prop(obj, "spellCheckingType") || 0),
      contentType: str(prop(obj, "textContentType")),
      keyboard: Number(prop(obj, "keyboardType") || 0),
      placeholder: str(prop(obj, "placeholder")),
      identifier: str(prop(obj, "accessibilityIdentifier")),
      label: str(prop(obj, "accessibilityLabel")),
      length: -1,
      shape: null
    };
    if (withText) {
      const t = str(prop(obj, "text"));
      d.length = t.length;
      for (const s of SHAPES) { if (s[1].test(t)) { d.shape = s[0]; break; } }
    }
    d.hintKind = hintKind(d.placeholder + " " + d.identifier + " " + d.label, d.contentType);
    d.hinted = d.hintKind === "secret";
    return d;
  }
  function fieldEvent(api, d, ctx) {
    const cacheEligible = !d.secure && d.autocorrection !== 1;
    const sensitive = d.hinted || d.secure || d.shape !== null;
    const tags = ["text-field"];
    if (d.secure) tags.push("secure");
    if (cacheEligible) tags.push("cache-eligible");
    if (d.hintKind === "card" && !d.secure) tags.push("card-field");    // 카드 번호 필드: 표시는 관례, 자동 완성·캐시 설정 확인 (text_fields_android 와 같은 조건)
    if (sensitive) tags.push("sensitive-field");
    if (sensitive && cacheEligible) tags.push("sensitive-field-cache-eligible");
    if (sensitive && !d.secure) tags.push("sensitive-field-unmasked");
    const sig = [d.cls, d.identifier, d.placeholder, d.secure, d.autocorrection, d.contentType, d.shape].join("|");
    if (!xr.once("field:" + sig) || !xr.ratelimit("field", RATE)) return;
    const shown = ["class=" + d.cls, "id=" + xr.maskLike(xr.trunc(d.identifier || "-", 60)), "placeholder=" + xr.maskLike(xr.trunc(d.placeholder || "-", 60)),
      "secure=" + d.secure, "autocorrection=" + (AUTOCORRECTION[d.autocorrection] || d.autocorrection), "spellChecking=" + (AUTOCORRECTION[d.spellChecking] || d.spellChecking),
      "contentType=" + (d.contentType || "-"), "keyboard=" + d.keyboard, "textLen=" + d.length, "shape=" + (d.shape || "-"), "hint=" + (d.hintKind || "-")];
    const test = cacheEligible ? "MASTG-TEST-0314" : "MASTG-TEST-0347";
    xr.evidence(api, shown, { tags: tags, test: test, items: ["PLATFORM-11"], backtrace: xr.bt(ctx, BT) });
  }

  ["UITextField", "UITextView", "UISearchTextField"].forEach(function (name) { const c = ObjC.classes[name]; if (c) fieldClasses.push(c); });
  if (fieldClasses.length === 0) { xr.progress("unsupported", { detail: "UIKit 텍스트 입력 클래스 미로드" }); return; }
  ["UITextField", "UITextView"].forEach(function (cls) {
    objcAttach(cls, "- becomeFirstResponder", {
      onEnter: function (args) { this.self = args[0]; },
      onLeave: function (retval) {
        if ((retval.toInt32() & 0xff) === 0) return;
        const obj = new ObjC.Object(this.self);
        if (!textInput(obj)) return;
        fieldEvent("-[" + obj.$className + " becomeFirstResponder]", describe(obj, false), this.context);
      }
    });
    objcAttach(cls, "- resignFirstResponder", {
      onEnter: function (args) {
        const obj = new ObjC.Object(args[0]);
        if (!textInput(obj)) return;
        fieldEvent("-[" + obj.$className + " resignFirstResponder]", describe(obj, true), this.context);
      }
    });
    objcAttach(cls, "- setSecureTextEntry:", {
      onEnter: function (args) {
        const obj = new ObjC.Object(args[0]);
        if (!textInput(obj)) return;
        const wasSecure = !!prop(obj, "isSecureTextEntry");
        const nowSecure = (args[2].toInt32() & 0xff) !== 0;
        if (!wasSecure || nowSecure || !xr.ratelimit("toggle", 2)) return;
        const d = describe(obj, false);
        const tags = ["text-field", "unmask-toggle"];
        if (d.hinted) tags.push("sensitive-field");
        const shown = ["class=" + d.cls, "id=" + xr.maskLike(xr.trunc(d.identifier || "-", 60)), "placeholder=" + xr.maskLike(xr.trunc(d.placeholder || "-", 60)), "secure=YES→NO"];
        xr.evidence("-[" + d.cls + " setSecureTextEntry:]", shown, { tags: tags, test: "MASTG-TEST-0347", items: ["PLATFORM-11"], backtrace: xr.bt(this.context, BT) });
      }
    });
  });

  if (hooked === 0) xr.progress("unsupported", { detail: "텍스트 입력 응답자 메서드 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
