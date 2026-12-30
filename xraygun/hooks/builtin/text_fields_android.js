// @xraygun name: text_fields_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-11
// @xraygun tests: MASTG-TEST-0258, MASTG-TEST-0316
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"sensitive_hints": ["password", "pin", "otp", "card", "cvv", "cvc", "카드", "계좌", "주민", "비밀번호"], "rate": 20, "backtrace_frames": 4}
// @xraygun description: TextView.setInputType(비밀번호 변형·NO_SUGGESTIONS 해석)·setHint·setTransformationMethod(마스킹 해제)·setImportantForAutofill·setCustomSelectionActionModeCallback 호출을 뷰 id·hint 와 함께 관측
// @xraygun version: 1
//
// Evidence for the static MASTG-TEST-0258/0316 (keyboard caching, authentication data in text fields). setInputType(int, boolean) is
// the private overload every path ends in (XML attributes in the constructor and the public setter), so XML-declared fields are seen
// too; the hint arrives after the constructor's setInputType, hence the setHint hook. A field without android:inputType never reaches
// setInputType: such a view is remembered in onAttachedToWindow and read again on the UI thread CHECK_DELAY ms later, because code often
// masks it only after it is attached. For the same reason setInputType and setHint never tag unmasked themselves: they start the same
// check, so a field that is never attached stays at review. A field masked by its transformation method alone is cache-eligible (review:
// hidden on screen, but the keyboard sees a plain text type). Hints match on token boundaries (shipping and pinterest are not pin; userPin,
// setpin and otpCode are). A secret field (password/pin/otp/주민) without a password input type is tagged unmasked, unless its text says
// that it holds something else (e-mail, name, search, postal code, password hint) or it asks only for an account number or the front part of
// a resident number, which screens customarily show (personal-field, review): the last word names the value (email_password is a
// password, 비밀번호 재설정 메일 is an address), the hint counts before the id, and an e-mail or URI input type cancels only a field whose hint
// does not name a secret. A field for a one-time code (OTP, 인증번호), which is short-lived and customarily shown, is one-time-code (review)
// unless a later word of the same text names a password (OTP 비밀번호). A card field (card/cvv/cvc/카드, all default hints) without a
// password type is card-field (review). A
// VISIBLE_PASSWORD variation, a replaced transformation or a plain type set on a password field that is already on screen (show-password
// toggle) is unmasked-toggle (review) (SEM-11); a plain type set before the field is shown removed the masking and is judged like any
// other field. TextInputLayout takes the hint of its child and clears it, so a hint that names a secret is remembered from setHint.
// Jetpack Compose text fields are not widgets and stay invisible.
(function () {
  const P = xr.params || {};
  const HINTS = (Array.isArray(P.sensitive_hints) && P.sensitive_hints.length ? P.sensitive_hints : ["password", "pin", "otp", "card", "cvv", "cvc", "카드", "계좌", "주민", "비밀번호"])
    .map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 4);
  const TYPE_MASK_CLASS = 0x0f, TYPE_MASK_VARIATION = 0xff0, TYPE_CLASS_TEXT = 1, TYPE_CLASS_NUMBER = 2;
  const VAR_TEXT_PASSWORD = 0x80, VAR_TEXT_VISIBLE_PASSWORD = 0x90, VAR_TEXT_WEB_PASSWORD = 0xe0, VAR_NUMBER_PASSWORD = 0x10, FLAG_NO_SUGGESTIONS = 0x80000;
  const OTHER_TEXT = { 16: 1, 32: 1, 112: 1, 208: 1 };      // URI·메일·우편 주소·웹 메일 변형. 사람 이름(0x60)은 레이아웃 편집기의 기본값이라 근거가 아니다
  const AUTOFILL = { "0": "IMPORTANT_FOR_AUTOFILL_AUTO", "1": "IMPORTANT_FOR_AUTOFILL_YES", "2": "IMPORTANT_FOR_AUTOFILL_NO", "4": "IMPORTANT_FOR_AUTOFILL_YES_EXCLUDE_DESCENDANTS",
    "8": "IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS" };
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;     // postcard·keycard 는 카드 필드가 아니다 (RT-10)
  // pin 은 다른 낱말에도 흔하다(pinterest·ping·pinned·pinyin·spin): 알려진 합성어만 비밀 낱말로 본다
  const PIN_RX = /^(?:[mteiu]|(?:set|new|old|current|change|reset|repeat|re|confirm|verify|enter|input|user|my|login|edit|text|txt|edt?|et|tv|app|lock|device|sim|usim|card|bank|account|access|mobile|transfer|atm|upi|sms|secret|security|wallet|payment|pay|transaction|txn){0,2})pins?(?:code|numbers?|num|no|input|user|field|text|edit|view|box|value|entry|pad|digits?|lock|login|confirm){0,2}\d{0,2}$/;
  const NOT_RESIDENT_RX = /(^|[^가])입주민|거주민|원주민(?!등록|번호|[앞뒤뒷])/g;      // 주민등록번호가 아닌 '주민' (회원주민번호·가입주민번호는 주민번호다)
  // 다른 값을 받는 필드의 낱말. OTHER 는 그 값의 이름이고, ABOUT 은 비밀 낱말 뒤에서만 다른 값을 뜻한다(핀 제목, 비밀번호 길이)
  const OTHER_FIELD_RX = /^(?:hints?|e?mails?|names?|questions?|search|zip|zipcode|postal|address|url)$|메일|이름|성명|질문|힌트|우편|검색|주소/;
  const ABOUT_FIELD_RX = /^(?:titles?|memo|notes?|comments?|desc|description|length|label|nickname)$|길이|별명|별칭|제목|메모|내용|의견|설명|비고/;
  const CODE_RX = /one[-_ ]?time(?:[-_ ]?(?:pass(?:word|code)|code|pin))?|일회용 *(?:비밀번호)?|인증 *번호/ig;      // OTP 를 풀어 쓴 이름
  const SEARCH_RX = /^search$|검색/, LINK_RX = /^(?:for|to|from|via|by|of|on|in|at|with)$/, BREAK_RX = /[\x28\x5b:;,!?\n]|[.]\s/;
  // pincode 는 인도 등에서 우편번호이기도 하다: 배송지 낱말이 없고 확인·변경·잠금 해제처럼 비밀번호에만 하는 동작이 있으면 비밀번호다
  const PASSCODE_RX = /^(?:confirm|new|old|current|set|setup|reset|re|reenter|repeat|log|login|lock|unlock|wallet|card|atm|upi|u?sim|bank|security|secret)(?:pincode)?$/;
  const POSTAL_RX = /^(?:address|addr|delivery|deliver|shipping|area|city|state|district|location|postal|zip)$/;
  // identityHashCode(TextView) → { password: 가림 필드, masked: 비밀번호 변환 적용 이력, hintReported, judged: 판단 완료, attachedAt: 화면에 붙은 시각,
  // tags·stack: setInputType·setHint 때의 것 }
  const views = {};
  const viewOrder = [];
  const hints = {}, hintOrder = [];      // identityHashCode → 비밀 추정 힌트. TextInputLayout 은 자식의 힌트를 가져가고 setHint(null) 을 부른다
  const CHECK_DELAY = 1500, CHECK_RATE = RATE * 2;      // 붙은 필드를 다시 읽기까지의 ms, 초당 확인 상한 (붙잡아 두는 뷰의 수도 제한)
  const TOGGLE_AFTER = 500;      // 붙은 지 이만큼 지난 뒤의 변경만 사용자가 누른 표시 전환으로 본다 (그 전은 화면을 만드는 코드)
  const waiting = {};        // identityHashCode → 확인 대기 중
  const pending = [];
  let Runner = null, handler = null, PasswordMethod = null;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function identity(obj) {
    try { return String(obj.hashCode()); } catch (e) { return "0"; }
  }
  function remember(key, state) {
    if (views[key] === undefined) { viewOrder.push(key); if (viewOrder.length > 256) { const old = viewOrder.shift(); delete views[old]; } }
    views[key] = state;
  }
  function decode(type) {
    const cls = type & TYPE_MASK_CLASS, variation = type & TYPE_MASK_VARIATION;
    const out = { names: [], password: false, visible: false, other: cls === TYPE_CLASS_TEXT && OTHER_TEXT[variation] === 1, noSuggestions: (type & FLAG_NO_SUGGESTIONS) !== 0 };
    if (cls === TYPE_CLASS_TEXT) {
      out.names.push("TYPE_CLASS_TEXT");
      if (variation === VAR_TEXT_PASSWORD) { out.names.push("TYPE_TEXT_VARIATION_PASSWORD"); out.password = true; }
      else if (variation === VAR_TEXT_WEB_PASSWORD) { out.names.push("TYPE_TEXT_VARIATION_WEB_PASSWORD"); out.password = true; }
      else if (variation === VAR_TEXT_VISIBLE_PASSWORD) { out.names.push("TYPE_TEXT_VARIATION_VISIBLE_PASSWORD"); out.visible = true; }
    } else if (cls === TYPE_CLASS_NUMBER) {
      out.names.push("TYPE_CLASS_NUMBER");
      if (variation === VAR_NUMBER_PASSWORD) { out.names.push("TYPE_NUMBER_VARIATION_PASSWORD"); out.password = true; }
    } else {
      out.names.push("class=" + cls);
    }
    if (out.noSuggestions) out.names.push("TYPE_TEXT_FLAG_NO_SUGGESTIONS");
    return out;
  }
  function classOf(obj) {
    // 인자 타입이 인터페이스(TransformationMethod·Callback)이면 래퍼에 getClass 가 없다 → Object 로 바꿔 실제 클래스를 읽는다
    try { return obj == null ? "null" : String(Java.cast(obj, Java.use("java.lang.Object")).getClass().getName()); } catch (e) { return "?"; }
  }
  function masks(method, name) {
    if (/PasswordTransformationMethod/.test(name)) return true;
    try { return method != null && PasswordMethod !== null && PasswordMethod.class.isInstance(method); } catch (e) { return false; }
  }
  function viewInfo(view) {
    const info = { id: "no_id", hint: "", cls: "?" };
    try { info.cls = String(view.getClass().getName()); } catch (e) { /* ignore */ }
    try {
      const id = Number(view.getId());
      if (id > 0) { try { info.id = String(view.getResources().getResourceEntryName(id)); } catch (e2) { info.id = "0x" + id.toString(16); } }
    } catch (e) { /* ignore */ }
    try { const h = view.getHint(); if (h != null) info.hint = String(h.toString()); } catch (e) { /* ignore */ }
    if (info.hint === "") info.hint = hints[identity(view)] || "";
    return info;
  }
  function rememberHint(key, text) {
    if (hints[key] === undefined) { hintOrder.push(key); if (hintOrder.length > 256) delete hints[hintOrder.shift()]; }
    hints[key] = text;
  }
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
    if (CARD_WORDS[hint]) return token.indexOf(hint) === 0 || CARD_COMPOUND_RX.test(token);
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
  // 토큰 경계 일치: shipping·pinterest 는 pin 이 아니고 pincode·userPin·otpCode 는 맞는다. 카드 번호 필드는 별도 종류 (SEM-11)
  function hintKind(info) { return namedKind(info.id, info.hint); }
  function sensitiveByHint(info) { return hintKind(info) !== null; }
  function report(api, info, extra, tags, stack) {
    const args = [info.cls, "id=" + info.id, "hint=" + xr.maskLike(xr.trunc(info.hint, 60))].concat(extra || []);
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0316", items: ["PLATFORM-11"], backtrace: stack || (tags.indexOf("unmasked") >= 0 ? xr.bt(undefined, BT) : []) });
  }
  function fieldTags(d, kind, info) {
    const tags = ["input-type"];
    if (d.password) tags.push("password");
    if (d.noSuggestions) tags.push("no-suggestions");
    if (d.visible) tags.push("unmasked-toggle");                       // 표시 선택(VISIBLE_PASSWORD): 키보드 캐시는 막히고 화면 표시만 → 검토
    else if (kind === "secret" && !d.password && !otherType(d, info) && !postalCode(info)) tags.push(personalOnly(info) ? "personal-field" : codeField(info.id, info.hint) ? "one-time-code" : "unmasked");    // 비밀 추정 필드가 마스킹 없는 입력 유형
    else if (kind === "card" && !d.password) tags.push("card-field");    // 카드 번호 필드: 표시는 관례, 자동 완성·캐시 설정 확인
    return tags;
  }
  function onInputType(view, type) {
    if (!xr.ratelimit("input-type", RATE)) return;
    const d = decode(type), info = viewInfo(view), key = identity(view);
    const kind = hintKind(info), before = views[key];
    // 화면에 떠 있는 비밀번호 필드를 일반 유형으로 바꾼 것은 표시 전환이다. 화면에 나오기 전에 바꾼 것(숫자 자판을 쓰려고 유형을 덮어씀)은 가림을 없앤 것이다
    const shownAt = before === undefined ? undefined : before.attachedAt;
    if (!d.password && before !== undefined && (before.password || before.masked) && shownAt !== undefined && Date.now() - shownAt >= TOGGLE_AFTER) d.visible = true;
    const tags = fieldTags(d, kind, info), at = tags.indexOf("unmasked");
    // 생성자와 화면 코드는 마스킹을 이 호출 뒤에 설정하기도 한다 → 여기서는 unmasked 로 쓰지 않고 화면에 붙은 뒤의 상태로 판단한다 (checkField)
    if (at >= 0) tags.splice(at, 1);
    const stack = at >= 0 ? xr.bt(undefined, BT) : [];
    remember(key, { password: d.password, masked: d.password && before !== undefined && before.masked, hintReported: kind !== null, judged: d.password || d.visible,
      attachedAt: shownAt, tags: tags, stack: stack });
    report("android.widget.TextView.setInputType", info, ["inputType=0x" + type.toString(16) + " " + d.names.join("|"), "sensitiveHint=" + String(kind)], tags, stack);
    checkLater(view);
  }
  function checkLater(view) {
    // 이미 화면에 있는 필드 (아직 아니면 onAttachedToWindow 에서 확인한다)
    try { if (view.isAttachedToWindow()) onAttached(view); } catch (e) { /* ignore */ }
  }
  function otherType(d, info) {
    // 메일·URL 입력 유형은 이름만으로 추정한 필드에서만 다른 값의 근거다: 화면 문구가 비밀번호이면 유형을 잘못 고른 것이다
    return d.other && fieldValue(info.hint).kind !== "secret";
  }
  function postalCode(info) {
    // 필드의 유일한 근거가 pincode 이고 우편번호일 수 있으면 비밀번호로 단정하지 않는다
    if (hintKind({ id: info.id.replace(/pin[ _-]?code/ig, " "), hint: info.hint.replace(/pin[ _-]?code/ig, " ") }) !== null) return false;
    const text = info.id + " " + info.hint, tokens = hintTokens(text);
    if (tokens.some(function (t) { return POSTAL_RX.test(t); })) return true;
    return !/pin[ _-]?code[ _-]?view/i.test(text) && !tokens.some(function (t) { return PASSCODE_RX.test(t); });
  }
  function personalOnly(info) {
    // 비밀 필드로 본 근거가 계좌번호나 주민등록번호 앞자리뿐인지: 이체 화면은 계좌번호를 보이는 것이 관례이고, 앞자리는 생년월일이다
    function strip(text) {
      return text.replace(/계좌(?: *번호)?/g, " ").replace(/주민 *(?:등록)? *(?:번호)? *앞(?![\s\S]*[뒤뒷])/g, " ");
    }
    return hintKind({ id: strip(info.id), hint: strip(info.hint) }) !== "secret";
  }
  function checkField(view, key) {
    // 화면에 붙은 입력 필드의 지금 상태. 가림 여부를 확인할 수 없으면 unmasked 로 단정하지 않는다
    const state = views[key];
    if (state !== undefined && state.judged) return;
    const type = Number(view.getInputType());
    if ((type & TYPE_MASK_CLASS) === 0) return;
    const d = decode(type), info = viewInfo(view), kind = hintKind(info);
    let method = null, name = "?";
    try { method = view.getTransformationMethod(); name = classOf(method); } catch (e) { name = "?"; }
    const hidden = masks(method, name);
    if (kind === null && !d.password && !hidden) return;      // 힌트가 나중에 정해질 수 있다: setHint 나 다시 붙을 때 확인
    remember(key, { password: d.password || hidden, masked: hidden || (state !== undefined && state.masked), hintReported: true, judged: true, attachedAt: Date.now() - CHECK_DELAY });
    if (d.password) return;
    const tags = fieldTags(d, kind, info), at = tags.indexOf("unmasked");
    if (hidden && !d.visible) {
      if (at >= 0) tags.splice(at, 1);
      tags.push(d.noSuggestions ? "password" : "cache-eligible");      // 화면은 가렸지만 입력 유형은 일반 텍스트라 키보드가 학습할 수 있다
    } else if (at >= 0) {
      if (state !== undefined && state.masked) tags[at] = "unmasked-toggle";
      else if (name !== "null" && !/^(android|androidx)[.]/.test(name)) tags.splice(at, 1);      // 앱이 만든 변환은 글자를 가리는지 알 수 없다
    }
    if (state !== undefined && state.tags && tags.every(function (t) { return state.tags.indexOf(t) >= 0; })) return;      // setInputType 에서 이미 남긴 내용
    report("android.widget.TextView.onAttachedToWindow", info, ["inputType=0x" + type.toString(16) + " " + d.names.join("|"), "method=" + name, "sensitiveHint=" + String(kind)], tags,
      (state !== undefined && state.stack) || []);
  }
  // A Runnable still queued on the main looper would run after its native code is gone and crash the app.
  xr.onRelease(function () { pending.length = 0; if (handler !== null) handler.removeCallbacksAndMessages(null); });
  function mainThread(fn) {
    try {
      if (Runner === null) {
        Runner = Java.registerClass({ name: "com.xraygun.hooks.FieldCheckRunnable", implements: [Java.use("java.lang.Runnable")],
          methods: { run: function () { const f = pending.shift(); if (f) { try { f(); } catch (e) { xr.log("warn", "입력 필드 확인 오류: " + e); } } } } });
      }
      if (handler === null) {
        const Handler = Java.use("android.os.Handler"), Looper = Java.use("android.os.Looper");
        handler = Handler.$new.overload("android.os.Looper").call(Handler, Looper.getMainLooper());
      }
      pending.push(fn);
      handler.post(Runner.$new());
      return true;
    } catch (e) {
      const at = pending.indexOf(fn);
      if (at >= 0) pending.splice(at, 1);
      try { Java.scheduleOnMainThread(fn); return true; } catch (e2) { xr.log("warn", "UI 스레드 예약 실패: " + e2); return false; }
    }
  }
  function onAttached(self) {
    if ((Number(self.getInputType()) & TYPE_MASK_CLASS) === 0) return;      // 라벨·버튼 (목록 화면에서 가장 많다)
    const key = identity(self), state = views[key];
    if (state !== undefined && state.attachedAt === undefined) state.attachedAt = Date.now();
    if (waiting[key] || (state !== undefined && state.judged)) return;
    if (!xr.ratelimit("attached", CHECK_RATE)) return;
    const view = Java.retain(self);
    waiting[key] = true;
    setTimeout(function () {
      let queued = false;
      try {
        Java.perform(function () {
          queued = mainThread(function () { delete waiting[key]; try { checkField(view, key); } finally { try { view.$dispose(); } catch (e) { /* ignore */ } } });
        });
      } catch (e) { xr.log("debug", "입력 필드 확인 예약 실패: " + e); }
      if (!queued) delete waiting[key];
    }, CHECK_DELAY);
  }

  Java.perform(function () {
    const TextView = xr.javaUse("android.widget.TextView");
    if (!TextView) { xr.progress("unsupported", { detail: "android.widget.TextView 클래스 미발견" }); return; }
    PasswordMethod = xr.javaUse("android.text.method.PasswordTransformationMethod");
    let target = null;
    try { target = TextView.setInputType.overload("int", "boolean"); } catch (e) { target = null; }
    if (target === null) { try { target = TextView.setInputType.overload("int"); } catch (e) { target = null; } }
    if (target !== null) {
      try {
        target.implementation = function () {
          const ret = target.apply(this, arguments);
          try { onInputType(this, Number(arguments[0])); } catch (e) { xr.log("warn", "setInputType 관측 오류: " + e); }
          return ret;
        };
        hooked++;
      } catch (e) { failed++; xr.log("warn", "후킹 실패: setInputType (" + e + ")"); }
    } else {
      failed++;
    }
    javaHook(TextView, "onAttachedToWindow", function (args, ret, self) { onAttached(self); });
    javaHook(TextView, "setHint", function (args, ret, self) {
      const key = identity(self), state = views[key];
      if (state === undefined || !state.judged) checkLater(self);      // 화면에 있는 필드의 힌트가 확인 뒤에 정해진 경우
      if (args[0] == null) return;
      const info = viewInfo(self), kind = hintKind(info);
      if (kind === "secret") rememberHint(key, info.hint); else if (info.hint !== "") delete hints[key];
      if (kind === null || !state || state.password || state.hintReported) return;
      state.hintReported = true;
      if (kind === "secret") state.stack = xr.bt(undefined, BT);
      const tags = kind === "card" ? ["input-type", "card-field"] : ["input-type"];
      state.tags = (state.tags || []).concat(tags);
      report("android.widget.TextView.setHint", info, ["sensitiveHint=" + kind, "passwordType=false"], tags, state.stack);
    });
    javaHook(TextView, "setTransformationMethod", function (args, ret, self) {
      const key = identity(self), state = views[key], name = classOf(args[0]);
      const tags = ["input-type"];
      if (masks(args[0], name)) {
        tags.push("password");
        if (state) { state.password = true; state.masked = true; } else remember(key, { password: true, masked: true, hintReported: false, judged: false });
      } else if (!state || !state.password) {
        return;
      } else if (name === "null" || (name !== "?" && state.masked)) {
        tags.push("unmasked-toggle");      // 비밀번호 필드의 표시 전환 (show password): 검토
      } else if (name !== "?") {
        return;                             // 생성자가 비밀번호 변환보다 먼저 거는 한 줄 표시용 변환: 아직 가린 적이 없다
      }
      report("android.widget.TextView.setTransformationMethod", viewInfo(self), ["method=" + name], tags);
    });
    javaHook(TextView, "setCustomSelectionActionModeCallback", function (args, ret, self) {
      report("android.widget.TextView.setCustomSelectionActionModeCallback", viewInfo(self), ["callback=" + classOf(args[0])], ["input-type"]);
    });
    const View = xr.javaUse("android.view.View"), EditText = xr.javaUse("android.widget.EditText");
    if (View && EditText && typeof View.setImportantForAutofill !== "undefined") {
      javaHook(View, "setImportantForAutofill", function (args, ret, self) {
        // 프레임워크는 라벨·버튼·대화상자 제목에도 기본값을 넣는다: 입력 필드만 기록
        let field = null;
        try { if (EditText.class.isInstance(self)) field = Java.cast(self, TextView); } catch (e) { field = null; }
        if (field === null) return;
        const mode = String(args[0]);
        report("android.view.View.setImportantForAutofill", viewInfo(field), ["mode=" + (AUTOFILL[mode] || mode)], ["input-type"]);
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
