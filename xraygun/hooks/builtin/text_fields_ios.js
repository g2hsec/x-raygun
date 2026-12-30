// @xraygun name: text_fields_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-11
// @xraygun tests: MASTG-TEST-0314, MASTG-TEST-0347, MASTG-TEST-0313, MASTG-TEST-0346
// @xraygun autorun: true
// @xraygun priority: 60
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "sensitive_hints": ["password", "pin", "otp", "card", "cvv", "cvc", "카드", "계좌", "주민", "비밀번호"], "backtrace_frames": 4}
// @xraygun description: UITextField·UITextView 포커스 획득·해제 시 isSecureTextEntry·autocorrection·spellChecking·textContentType·placeholder·식별자 수집, 키보드 캐시 대상·비밀 필드 마스킹 해제·보안 입력 토글 관측 (마스킹 사용 시 입력값은 길이·패턴만)
// @xraygun version: 1
//
// MASTG-TEST-0314 (runtime monitoring of text fields eligible for keyboard caching, MASTG-DEMO-0077) and MASTG-TEST-0347 (runtime use of
// APIs hiding sensitive data in text input fields, MASTG-DEMO-0113). A field is cache-eligible when it is not a secure text entry and
// autocorrection is not disabled; it is sensitive when its placeholder, accessibility identifier or label, or textContentType matches a
// secret hint of sensitive_hints (password, PIN, OTP, resident number), when it is a secure entry, or when its text is a resident number
// by the rule of xr.value.numbers (order and corporate registration numbers look the same). A field that asks only for an account number or
// the front part of a resident number, and one whose text is an e-mail address, a phone number, a card number or a JWT, is personal-field
// (review): MASTG-TEST-0347 does not ask to hide a user name or an e-mail address. A field for a one-time code (OTP, 인증번호 or the
// one-time-code content type), which is short-lived and customarily shown, is one-time-code (review) unless its text names a password: the
// content type is also set on password fields to stop autofill. A card field (a card word of
// sensitive_hints, card/cvv/cvc/카드 by default, on token boundaries or a creditCard textContentType, with neither a secret hint nor a
// secret textContentType) is not sensitive by its hint since card numbers are customarily displayed: without a secure entry it is tagged
// card-field (review), the condition text_fields_android uses for a card field without a password input type. The secure-entry toggle
// event never carries card-field, as the show-password toggle on Android carries unmasked-toggle without it. A field that was a secure entry
// on screen before (focused, or switched by the toggle) and is not one now is showing its text on request: unmask-toggle (review), as on
// Android, instead of the two failing tags. Unless mask_mode is off the
// typed text itself is never sent (length and matched shape only). SwiftUI fields render into UITextField subclasses where UIKit backs
// them; fields never focused are not seen. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 4);
  const HINTS = (Array.isArray(P.sensitive_hints) ? P.sensitive_hints : []).map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  const SECRET_CONTENT_RX = /password|one-?time|otp|security|pin/i, CODE_CONTENT_RX = /one-?time|otp/i;
  const CARD_CONTENT_RX = /credit|cc-|card/i;
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;
  // pin 은 다른 낱말에도 흔하다(pinterest·ping·pinned·pinyin·spin): 알려진 합성어만 비밀 낱말로 본다
  const PIN_RX = /^(?:[mteiu]|(?:set|new|old|current|change|reset|repeat|re|confirm|verify|enter|input|user|my|login|edit|text|txt|edt?|et|tv|app|lock|device|sim|usim|card|bank|account|access|mobile|transfer|atm|upi|sms|secret|security|wallet|payment|pay|transaction|txn){0,2})pins?(?:code|numbers?|num|no|input|user|field|text|edit|view|box|value|entry|pad|digits?|lock|login|confirm){0,2}\d{0,2}$/;
  const NOT_RESIDENT_RX = /(^|[^가])입주민|거주민|원주민(?!등록|번호|[앞뒤뒷])/g;      // 주민등록번호가 아닌 '주민' (회원주민번호·가입주민번호는 주민번호다)
  // 다른 값을 받는 필드의 낱말. OTHER 는 그 값의 이름이고, ABOUT 은 비밀 낱말 뒤에서만 다른 값을 뜻한다(핀 제목, 비밀번호 길이)
  const OTHER_FIELD_RX = /^(?:hints?|e?mails?|names?|questions?|search|zip|zipcode|postal|address|url)$|메일|이름|성명|질문|힌트|우편|검색|주소/;
  const ABOUT_FIELD_RX = /^(?:titles?|memo|notes?|comments?|desc|description|length|label|nickname)$|길이|별명|별칭|제목|메모|내용|의견|설명|비고/;
  const CODE_RX = /one[-_ ]?time(?:[-_ ]?(?:pass(?:word|code)|code|pin))?|일회용 *(?:비밀번호)?|인증 *번호/ig;      // OTP 를 풀어 쓴 이름
  const SEARCH_RX = /^search$|검색/, LINK_RX = /^(?:for|to|from|via|by|of|on|in|at|with)$/, BREAK_RX = /[\x28\x5b:;,!?\n]|[.]\s/;
  const AUTOCORRECTION = { 0: "default", 1: "no", 2: "yes" };
  const SHAPES = [["phone", /\b01[016789]-?\d{3,4}-?\d{4}\b/],
    ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/], ["jwt", /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/]];
  const JS_TID = Process.getCurrentThreadId();
  const kindCache = {};     // class name → true(텍스트 입력) | false
  const secured = [];       // 화면에서 보안 입력이던 필드 (fieldKey, 최근 것이 뒤)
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
      xr.attach(imp, out);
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
    // 띄어 쓴 번호 이름(주민 등록 번호, 계좌 번호)은 한 낱말로 붙이고, 영문과 한글이 붙은 이름(PIN번호·간편PIN)은 나눈다.
    // 점검자가 정한 힌트에 영문과 한글이 붙은 낱말(IC카드비번)이 있으면 그 낱말은 나누지 않는다
    const words = String(text == null ? "" : text).replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/주민 *(등록)? *번호/g, "주민$1번호").replace(/주민 +(?=[앞뒤뒷])/g, "주민").replace(/비밀 +번호/g, "비밀번호").replace(/계좌 +(?=[가-힣])/g, "계좌")
      .toLowerCase().split(/[^a-z0-9가-힣]+/);
    return words.map(function (w) {
      const whole = HINTS.some(function (h) { return /[a-z0-9][가-힣]|[가-힣][a-z0-9]/.test(h) && w.indexOf(h) >= 0; });
      return whole ? w : w.replace(/([a-z0-9])(?=[가-힣])/g, "$1 ").replace(/([가-힣])(?=[a-z0-9])/g, "$1 ");
    }).join(" ").split(" ").filter(function (t) { return t.length > 0; });
  }
  function tokenMatches(token, hint) {
    if (hint === "주민") return /주민(?:등록|번호|[앞뒤뒷])/.test(token.replace(NOT_RESIDENT_RX, "$1 "));      // 주민 의견·주민투표는 주민등록번호가 아니다
    if (hint === "계좌") return /계좌(?:번호|입력|를|$)/.test(token);                                       // 계좌 별칭·계좌에 표시할 내용은 계좌번호가 아니다
    if (/[가-힣]/.test(hint)) return token.indexOf(hint) >= 0;
    if (hint === "pin") return PIN_RX.test(token);
    if (token === hint) return true;
    if (hint.length < 3 || token.length <= hint.length) return false;
    if (CARD_WORDS[hint]) return token.indexOf(hint) === 0 || CARD_COMPOUND_RX.test(token);     // postcard·keycard 는 카드 필드가 아니다
    return token.slice(0, hint.length) === hint || token.slice(-hint.length) === hint;
  }
  function fieldValue(text) {
    // 문구가 말하는 값. 낱말이 여럿이면 뒤의 것이 필드의 값이다(email_password 는 비밀번호, 비밀번호 재설정 메일은 메일 주소). 전치사·괄호·쉼표 뒤는
    // 앞부분을 꾸미는 말이므로 앞부분에서 값이 정해지면 판단에 쓰지 않는다(OTP sent to your email, 주민등록번호 (이름과 일치))
    const out = { kind: null, secret: false, other: false };
    let done = false;
    String(text == null ? "" : text).replace(/주민 *[\x28\/·] *(?=사업자|법인|외국인)/g, "주민번호 ").split(BREAK_RX).forEach(function (part) {
      let otp = false;
      done = done || out.kind !== null;
      hintTokens(part).forEach(function (token) {
        let rest = null;      // 비밀 낱말이 든 토큰에서 그 낱말 뒤의 글자 (비밀번호힌트 → 힌트)
        HINTS.forEach(function (h) {
          if (CARD_WORDS[h] || !tokenMatches(token, h)) return;
          const tail = /[가-힣]/.test(h) ? token.slice(token.lastIndexOf(h) + h.length) : "";
          if (rest === null || tail.length < rest.length) rest = tail;
        });
        const word = rest === null ? token : rest, other = OTHER_FIELD_RX.test(word);
        if (rest !== null) out.secret = true;
        if (other) out.other = true;
        if (SEARCH_RX.test(word)) { out.kind = "other"; done = true; }
        if (done) return;
        if (LINK_RX.test(token)) { done = out.kind !== null; return; }
        if (rest !== null) { out.kind = "secret"; otp = token.indexOf("otp") >= 0; }
        // OTP 를 '이메일로' 보냈다는 말은 메일 주소를 받는다는 뜻이 아니다
        if (other ? !(otp && /메일[로에]/.test(word)) : out.kind === "secret" && ABOUT_FIELD_RX.test(word)) out.kind = "other";
      });
    });
    return out;
  }
  function namedKind(name, shown) {
    // 화면에 보이는 문구가 이름보다 먼저다. 둘이 엇갈리면(이름은 메일, 문구는 '메일로 받은 비밀번호') 비밀 필드로 단정하지 않는다
    const id = fieldValue(name), hint = fieldValue(shown);
    if (hint.kind === "secret" ? id.kind !== "other" || !(id.secret || hint.other) : hint.kind === null && id.kind === "secret") return "secret";
    const card = hintTokens(name + " " + shown).some(function (t) { return HINTS.some(function (h) { return CARD_WORDS[h] === 1 && tokenMatches(t, h); }); });
    return card ? "card" : null;
  }
  function codeField(name, shown) {
    // 비밀 필드로 본 필드가 일회용 번호를 받는지. 그 낱말을 다른 값의 낱말로 바꿔 읽어, 뒤의 낱말이 값을 정하는 fieldValue 의 규칙을 그대로 쓴다
    // (비밀번호 재설정 OTP 는 일회용 번호, OTP 비밀번호는 비밀번호). 화면의 문구가 이름보다 먼저다
    function kind(text) {
      return fieldValue(String(text).replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(CODE_RX, " address ").replace(/[a-z]+/ig, function (w) { return /^otp|otp$/i.test(w) ? "address" : w; })).kind;
    }
    const hint = kind(shown);
    return (hint === null ? kind(name) : hint) === "other";
  }
  function hintKind(name, shown, contentType) {
    // 토큰 경계 일치 (text_fields_android 와 같은 규칙): "Shipping address"·"cart.spinner.value"·"Pinterest" 는 pin 이 아니고 pincode·userPin·otpCode 는 맞는다;
    // 카드 번호 필드(힌트·textContentType creditCard*)는 표시가 관례라 별도 종류(card) 로 두고 민감 필드로 세지 않는다 (RT-10, 표시 태그는 fieldEvent 의 card-field)
    let kind = namedKind(name, shown);
    if (contentType) {
      if (CARD_CONTENT_RX.test(contentType)) { if (kind === null) kind = "card"; }
      else if (SECRET_CONTENT_RX.test(contentType)) kind = "secret";
    }
    return kind;
  }
  function personalOnly(d) {
    // 비밀 필드로 본 근거가 계좌번호나 주민등록번호 앞자리뿐인지: 이체 화면은 계좌번호를 보이는 것이 관례이고, 앞자리는 생년월일이다 (text_fields_android 와 같은 규칙)
    function strip(text) { return text.replace(/계좌(?: *번호)?/g, " ").replace(/주민 *(?:등록)? *(?:번호)? *앞(?![\s\S]*[뒤뒷])/g, " "); }
    return hintKind(strip(d.identifier), strip(d.placeholder + "\n" + d.label), d.contentType) !== "secret";
  }
  function codeOnly(d) {
    // 일회용 번호를 받는 필드인지. 비밀번호 필드에도 자동 완성을 막으려고 oneTimeCode 를 지정하므로 문구와 이름이 비밀번호이면 아니다
    const shown = d.placeholder + "\n" + d.label;
    if (CODE_CONTENT_RX.test(d.contentType) && namedKind(d.identifier, shown) !== "secret") return true;
    return (CODE_CONTENT_RX.test(d.contentType) || !SECRET_CONTENT_RX.test(d.contentType)) && codeField(d.identifier, shown);
  }
  function fieldKey(obj) { return obj.handle + "|" + obj.$className + "|" + str(prop(obj, "accessibilityIdentifier")); }
  function rememberSecure(key) {
    const at = secured.indexOf(key);
    if (at >= 0) secured.splice(at, 1);
    secured.push(key);
    if (secured.length > 256) secured.shift();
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
      text: "",
      shape: null
    };
    if (withText) {
      const t = str(prop(obj, "text"));
      d.length = t.length;
      if (xr.mask === "off") d.text = t;
      // 주문번호·법인등록번호도 카드번호·주민등록번호와 모양이 같다: 필드의 이름과 번호의 규칙으로 확인한다
      const numbers = xr.value.numbers(t, d.identifier + " " + d.placeholder + " " + d.label, true), sure = numbers.find(function (n) { return n.sure; });
      if (sure !== undefined) d.shape = sure.kind;
      for (const s of SHAPES) { if (d.shape === null && s[1].test(t)) d.shape = s[0]; }
      if (d.shape === null) d.note = (numbers.find(function (n) { return n.note !== ""; }) || {}).note;
    }
    d.hintKind = hintKind(d.identifier, d.placeholder + "\n" + d.label, d.contentType);
    d.code = d.hintKind === "secret" && codeOnly(d);
    d.hinted = d.hintKind === "secret" && !d.code && !personalOnly(d);
    d.key = fieldKey(obj);
    return d;
  }
  function fieldEvent(api, d, ctx) {
    const cacheEligible = !d.secure && d.autocorrection !== 1;
    const sensitive = d.hinted || d.secure || d.shape === "rrn";
    if (d.secure) rememberSecure(d.key);
    const toggled = sensitive && !d.secure && secured.indexOf(d.key) >= 0;      // 가려져 있던 필드를 사용자가 표시로 바꾼 상태
    const tags = ["text-field"];
    if (d.secure) tags.push("secure");
    if (cacheEligible) tags.push("cache-eligible");
    if (d.hintKind === "card" && !d.secure) tags.push("card-field");    // 카드 번호 필드: 표시는 관례, 자동 완성·캐시 설정 확인 (text_fields_android 와 같은 조건)
    else if (!sensitive && d.code) tags.push("one-time-code");
    else if (!sensitive && (d.hintKind === "secret" || d.shape !== null)) tags.push("personal-field");    // 계좌번호, 주민등록번호 앞자리, 이메일·전화번호·카드번호·JWT 가 적힌 필드
    if (sensitive) tags.push("sensitive-field");
    if (toggled) tags.push("unmask-toggle");
    if (sensitive && !toggled && cacheEligible) tags.push("sensitive-field-cache-eligible");
    if (sensitive && !toggled && !d.secure) tags.push("sensitive-field-unmasked");
    const sig = [d.cls, d.identifier, d.placeholder, d.secure, toggled, d.autocorrection, d.contentType, d.shape, d.note].join("|");
    if (!xr.once("field:" + sig) || !xr.ratelimit("field", RATE)) return;
    const shown = ["class=" + d.cls, "id=" + xr.maskLike(xr.trunc(d.identifier || "-", 60)), "placeholder=" + xr.maskLike(xr.trunc(d.placeholder || "-", 60)),
      "secure=" + d.secure, "autocorrection=" + (AUTOCORRECTION[d.autocorrection] || d.autocorrection), "spellChecking=" + (AUTOCORRECTION[d.spellChecking] || d.spellChecking),
      "contentType=" + (d.contentType || "-"), "keyboard=" + d.keyboard, "textLen=" + d.length, "shape=" + (d.shape || "-"), "hint=" + (d.hintKind || "-")].concat(d.text ? ["text=" + xr.trunc(d.text, 60)] : [], d.note ? [d.note] : []);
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
        if (!wasSecure || nowSecure) return;
        if (prop(obj, "window") !== null) rememberSecure(fieldKey(obj));      // 화면에 나오기 전에 끈 것은 표시 전환이 아니라 가림을 없앤 것이다
        if (!xr.ratelimit("toggle", 2)) return;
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
