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
// too; the hint arrives after the constructor's setInputType, hence the setHint hook. Hints match on token boundaries (shipping is not
// pin; pincode, userPin, otpCode are). A secret field (password/pin/otp/계좌/주민) without a password input type is tagged unmasked; a card
// field (card/cvv/cvc/카드, all default hints) without a password type is card-field (review); a VISIBLE_PASSWORD variation or a
// replaced transformation on a password field (show-password toggle) is unmasked-toggle (review) (SEM-11). Jetpack Compose text
// fields are not widgets and stay invisible to this script.
(function () {
  const P = xr.params || {};
  const HINTS = (Array.isArray(P.sensitive_hints) && P.sensitive_hints.length ? P.sensitive_hints : ["password", "pin", "otp", "card", "cvv", "cvc", "카드", "계좌", "주민", "비밀번호"])
    .map(function (h) { return String(h).toLowerCase(); });
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 4);
  const TYPE_MASK_CLASS = 0x0f, TYPE_MASK_VARIATION = 0xff0, TYPE_CLASS_TEXT = 1, TYPE_CLASS_NUMBER = 2;
  const VAR_TEXT_PASSWORD = 0x80, VAR_TEXT_VISIBLE_PASSWORD = 0x90, VAR_TEXT_WEB_PASSWORD = 0xe0, VAR_NUMBER_PASSWORD = 0x10, FLAG_NO_SUGGESTIONS = 0x80000;
  const AUTOFILL = { "0": "IMPORTANT_FOR_AUTOFILL_AUTO", "1": "IMPORTANT_FOR_AUTOFILL_YES", "2": "IMPORTANT_FOR_AUTOFILL_NO", "4": "IMPORTANT_FOR_AUTOFILL_YES_EXCLUDE_DESCENDANTS",
    "8": "IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS" };
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;     // postcard·keycard 는 카드 필드가 아니다 (RT-10)
  const views = {};          // identityHashCode(TextView) → { password: bool, hintReported: bool }
  const viewOrder = [];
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
    const out = { names: [], password: false, visible: false, noSuggestions: (type & FLAG_NO_SUGGESTIONS) !== 0 };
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
  function viewInfo(view) {
    const info = { id: "no_id", hint: "", cls: "?" };
    try { info.cls = String(view.getClass().getName()); } catch (e) { /* ignore */ }
    try {
      const id = Number(view.getId());
      if (id > 0) { try { info.id = String(view.getResources().getResourceEntryName(id)); } catch (e2) { info.id = "0x" + id.toString(16); } }
    } catch (e) { /* ignore */ }
    try { const h = view.getHint(); if (h != null) info.hint = String(h.toString()); } catch (e) { /* ignore */ }
    return info;
  }
  function hintTokens(text) {
    return String(text == null ? "" : text).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9가-힣]+/)
      .filter(function (t) { return t.length > 0; });
  }
  function tokenMatches(token, hint) {
    if (/[가-힣]/.test(hint)) return token.indexOf(hint) >= 0;
    if (token === hint) return true;
    if (hint.length < 3 || token.length <= hint.length) return false;
    if (CARD_WORDS[hint]) return token.indexOf(hint) === 0 || CARD_COMPOUND_RX.test(token);
    return token.slice(0, hint.length) === hint || token.slice(-hint.length) === hint;
  }
  function hintKind(info) {
    // 토큰 경계 일치: shipping 은 pin 이 아니고 pincode·userPin·otpCode 는 맞는다. 카드 번호 필드는 별도 종류 (SEM-11)
    const tokens = hintTokens(info.id + " " + info.hint);
    let kind = null;
    HINTS.forEach(function (h) {
      if (h.length === 0 || !tokens.some(function (t) { return tokenMatches(t, h); })) return;
      if (CARD_WORDS[h]) { if (kind === null) kind = "card"; } else kind = "secret";
    });
    return kind;
  }
  function sensitiveByHint(info) { return hintKind(info) !== null; }
  function report(api, info, extra, tags) {
    const args = [info.cls, "id=" + info.id, "hint=" + xr.maskLike(xr.trunc(info.hint, 60))].concat(extra || []);
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0316", items: ["PLATFORM-11"], backtrace: tags.indexOf("unmasked") >= 0 ? xr.bt(undefined, BT) : [] });
  }
  function onInputType(view, type) {
    if (!xr.ratelimit("input-type", RATE)) return;
    const d = decode(type), info = viewInfo(view), key = identity(view);
    const kind = hintKind(info);
    const tags = ["input-type"];
    if (d.password) tags.push("password");
    if (d.noSuggestions) tags.push("no-suggestions");
    if (d.visible) tags.push("unmasked-toggle");                       // 표시 선택(VISIBLE_PASSWORD): 키보드 캐시는 막히고 화면 표시만 → 검토
    else if (kind === "secret" && !d.password) tags.push("unmasked");    // 비밀 추정 필드가 마스킹 없는 입력 유형
    else if (kind === "card" && !d.password) tags.push("card-field");    // 카드 번호 필드: 표시는 관례, 자동 완성·캐시 설정 확인
    remember(key, { password: d.password, hintReported: kind !== null });
    report("android.widget.TextView.setInputType", info, ["inputType=0x" + type.toString(16) + " " + d.names.join("|"), "sensitiveHint=" + String(kind)], tags);
  }

  Java.perform(function () {
    const TextView = xr.javaUse("android.widget.TextView");
    if (!TextView) { xr.progress("unsupported", { detail: "android.widget.TextView 클래스 미발견" }); return; }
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
    javaHook(TextView, "setHint", function (args, ret, self) {
      const key = identity(self), state = views[key];
      if (!state || state.password || state.hintReported) return;
      const info = viewInfo(self);
      const kind = hintKind(info);
      if (kind === null) return;
      state.hintReported = true;
      report("android.widget.TextView.setHint", info, ["sensitiveHint=" + kind, "passwordType=false"], ["input-type", kind === "card" ? "card-field" : "unmasked"]);
    });
    javaHook(TextView, "setTransformationMethod", function (args, ret, self) {
      const state = views[identity(self)];
      let name = "null";
      try { name = args[0] == null ? "null" : String(args[0].getClass().getName()); } catch (e) { name = "?"; }
      const isPassword = /PasswordTransformationMethod/.test(name);
      const tags = ["input-type"];
      if (isPassword) tags.push("password");
      else if (state && state.password) tags.push("unmasked-toggle");      // 비밀번호 필드의 표시 전환 (show password): 검토
      else return;
      report("android.widget.TextView.setTransformationMethod", viewInfo(self), ["method=" + name], tags);
    });
    javaHook(TextView, "setCustomSelectionActionModeCallback", function (args, ret, self) {
      let name = "null";
      try { name = args[0] == null ? "null" : String(args[0].getClass().getName()); } catch (e) { name = "?"; }
      report("android.widget.TextView.setCustomSelectionActionModeCallback", viewInfo(self), ["callback=" + name], ["input-type"]);
    });
    const View = xr.javaUse("android.view.View");
    if (View && typeof View.setImportantForAutofill !== "undefined") {
      javaHook(View, "setImportantForAutofill", function (args, ret, self) {
        let field = null;
        try { if (TextView.class.isInstance(self)) field = Java.cast(self, TextView); } catch (e) { field = null; }
        if (field === null) return;
        const mode = String(args[0]);
        report("android.view.View.setImportantForAutofill", viewInfo(field), ["mode=" + (AUTOFILL[mode] || mode)], ["input-type"]);
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
