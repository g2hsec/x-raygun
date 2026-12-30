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
// (Handler.post) and written as view_hierarchy_<activity>_<ts>.json; getText() of input fields is never read. A password field whose
// isAccessibilityDataSensitive() is false and whose text is shown without a password transformation is tagged sensitive-view-not-protected:
// TextView hands accessibility services the text it displays, so a masked field gives dots only. A masked password field and a view that
// only its id/hint calls sensitive (sensitive_hints; a settings row named change_password holds no secret) are tagged
// sensitive-view-unconfirmed (review). Buttons, image views, progress bars and card-shaped containers (CardView) hold no secret text, so their
// id/hint does not count, and the word card names a card number only in an input field or next to number/no/cvv/expiry (card_view and
// card_title are layout names). The walk records at most max_views views; a larger screen is reported as truncated.
// isAccessibilityDataSensitive exists from API 34; below that the walk still runs and events carry unsupported. Compose exposes one
// AndroidComposeView whose semantics tree is not walkable this way (noted in the summary row).
(function () {
  const P = xr.params || {};
  const HINTS = (Array.isArray(P.sensitive_hints) && P.sensitive_hints.length ? P.sensitive_hints : ["password", "pin", "otp", "card", "계좌", "주민"])
    .map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  const DELAY = Number(P.dump_delay_ms === undefined ? 1500 : P.dump_delay_ms);
  const MAX_VIEWS = Number(P.max_views || 400);
  const BT = Number(P.backtrace_frames || 6);
  const A11Y_MODE = { "0": "ACCESSIBILITY_DATA_SENSITIVE_AUTO", "1": "ACCESSIBILITY_DATA_SENSITIVE_YES", "2": "ACCESSIBILITY_DATA_SENSITIVE_NO" };
  const TYPE_MASK_CLASS = 0x0f, TYPE_MASK_VARIATION = 0xff0;
  const pending = [];
  let apiLevel = Number(xr.apiLevel || 0), supported = false, Runner = null, handler = null, lastDump = {};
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
  const CARD_WORDS = { card: 1, cvv: 1, cvc: 1, "카드": 1 };
  const CARD_COMPOUND_RX = /^(credit|debit|bank|payment|gift|pay)card$/;     // postcard·keycard 는 카드 필드가 아니다 (RT-10)
  const CARD_NUMBER_RX = /^(?:(?:credit|debit|bank|payment|gift|pay)?card)?(?:numbers?|num|no|cvv2?|cvc2?|pan|expiry|exp|expiration)$|번호/;
  // pin 은 다른 낱말에도 흔하다(pinterest·ping·pinned·pinyin·spin): 알려진 합성어만 비밀 낱말로 본다
  const PIN_RX = /^(?:[mteiu]|(?:set|new|old|current|change|reset|repeat|re|confirm|verify|enter|input|user|my|login|edit|text|txt|edt?|et|tv|app|lock|device|sim|usim|card|bank|account|access|mobile|transfer|atm|upi|sms|secret|security|wallet|payment|pay|transaction|txn){0,2})pins?(?:code|numbers?|num|no|input|user|field|text|edit|view|box|value|entry|pad|digits?|lock|login|confirm){0,2}\d{0,2}$/;
  const NOT_RESIDENT_RX = /(^|[^가])입주민|거주민|원주민(?!등록|번호|[앞뒤뒷])/g;      // 주민등록번호가 아닌 '주민' (회원주민번호·가입주민번호는 주민번호다)
  // 다른 값을 받는 필드의 낱말. OTHER 는 그 값의 이름이고, ABOUT 은 비밀 낱말 뒤에서만 다른 값을 뜻한다(핀 제목, 비밀번호 길이)
  const OTHER_FIELD_RX = /^(?:hints?|e?mails?|names?|questions?|search|zip|zipcode|postal|address|url)$|메일|이름|성명|질문|힌트|우편|검색|주소/;
  const ABOUT_FIELD_RX = /^(?:titles?|memo|notes?|comments?|desc|description|length|label|nickname)$|길이|별명|별칭|제목|메모|내용|의견|설명|비고/;
  const SEARCH_RX = /^search$|검색/, LINK_RX = /^(?:for|to|from|via|by|of|on|in|at|with)$/, BREAK_RX = /[\x28\x5b:;,!?\n]|[.]\s/;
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
  function sensitiveByHint(id, hint, input) {
    // 토큰 경계 일치 (text_fields_android 와 같은 규칙): shipping_address 는 pin 이 아니다 (SEM-11). card 는 카드 모양 화면 요소의 이름이기도 하다(card_view·card_title)
    const kind = namedKind(id, hint);
    if (kind !== "card") return kind !== null;
    return input || hintTokens(id + " " + hint).some(function (t) { return CARD_NUMBER_RX.test(t); });
  }
  function isControl(view, cls) {
    // 버튼(체크박스·스위치 포함)·아이콘·진행 막대·CardView 는 비밀 값을 담지 않는다: set_pin·forgot_password·비밀번호 표시 아이콘·password_strength 의
    // 이름만으로 민감 뷰로 세지 않는다
    if (/CardView$/.test(cls)) return true;
    return ["android.widget.Button", "android.widget.ImageView", "android.widget.ProgressBar"].some(function (name) {
      try { return Java.use(name).class.isInstance(view); } catch (e) { return false; }
    });
  }
  function masks(method) {
    if (method == null) return false;
    const object = Java.cast(method, Java.use("java.lang.Object"));      // 인터페이스의 래퍼에는 getClass 가 없다
    return /PasswordTransformationMethod/.test(className(object)) || Java.use("android.text.method.PasswordTransformationMethod").class.isInstance(object);
  }
  function setting(api, view, extraArgs, tags, items) {
    const args = [className(view), "id=" + viewId(view)].concat(extraArgs || []);
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0404", items: items, backtrace: xr.bt(undefined, BT) });
  }
  // A Runnable still queued on the main looper would run after its native code is gone and crash the app.
  xr.onRelease(function () { pending.length = 0; if (handler !== null) handler.removeCallbacksAndMessages(null); });
  function mainThread(fn) {
    try {
      if (Runner === null) {
        Runner = Java.registerClass({ name: "com.xraygun.hooks.A11yWalkRunnable", implements: [Java.use("java.lang.Runnable")],
          methods: { run: function () { const f = pending.shift(); if (f) { try { f(); } catch (e) { xr.log("warn", "뷰 계층 수집 오류: " + e); } } } } });
      }
      if (handler === null) {
        const Handler = Java.use("android.os.Handler"), Looper = Java.use("android.os.Looper");
        handler = Handler.$new.overload("android.os.Looper").call(Handler, Looper.getMainLooper());
      }
      pending.push(fn);
      handler.post(Runner.$new());
      return true;
    } catch (e) {
      pending.length = 0;
      try { Java.scheduleOnMainThread(fn); return true; } catch (e2) { xr.log("warn", "UI 스레드 예약 실패: " + e2); return false; }
    }
  }
  function walk(root, rows, state) {
    if (root == null) return;
    const TextView = Java.use("android.widget.TextView"), ViewGroup = Java.use("android.view.ViewGroup");
    const cls = className(root);
    if (cls.indexOf("AndroidComposeView") >= 0) state.compose = true;
    const row = { cls: cls, id: viewId(root), hint: "", inputType: "", password: false, plainText: false, a11ySensitive: null, filterTouches: false, importantForA11y: null };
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
        row.hint = h == null ? "" : xr.trunc(String(h.toString()), 60);
        // 접근성 서비스에는 화면에 표시한 글자를 준다: 가림 변환이 걸린 비밀번호는 점으로 보인다. 변환을 읽지 못하면 가리지 않았다고 단정하지 않는다
        if (row.password) row.plainText = !masks(tv.getTransformationMethod());
      } catch (e) { /* ignore */ }
    }
    row.sensitive = row.password || (sensitiveByHint(row.id, xr.redact(row.hint), row.inputType !== "" && row.inputType !== "TYPE_NULL") && !isControl(root, cls));
    row.hint = xr.maskLike(row.hint);
    rows.push(row);
    let isGroup = false;
    try { isGroup = ViewGroup.class.isInstance(root); } catch (e) { isGroup = false; }
    if (!isGroup) return;
    try {
      const group = Java.cast(root, ViewGroup);
      const n = Number(group.getChildCount());
      for (let i = 0; i < n; i++) {
        if (rows.length >= MAX_VIEWS) { state.truncated = true; break; }      // 보지 못한 뷰가 있다는 것을 요약에 남긴다
        walk(group.getChildAt(i), rows, state);
      }
    } catch (e) { /* ignore */ }
  }
  function dump(activity) {
    const name = className(activity);
    const rows = [], state = { compose: false, truncated: false };
    try { walk(activity.getWindow().getDecorView(), rows, state); } catch (e) { xr.log("warn", "뷰 계층 접근 실패: " + name + " (" + e + ")"); return; }
    const sensitive = rows.filter(function (r) { return r.sensitive; });
    const unprotected = supported ? sensitive.filter(function (r) { return r.a11ySensitive !== true; }) : [];
    const text = JSON.stringify({ activity: name, apiLevel: apiLevel, compose: state.compose, truncated: state.truncated, views: rows }, null, 1);
    // 변화 판단은 가린 힌트로 한다 (표시 방식과 무관하게 같은 기록 수)
    const basis = JSON.stringify({ activity: name, apiLevel: apiLevel, compose: state.compose, views: rows }, function (k, v) { return k === "hint" ? xr.redact(v) : v; }, 1);
    const digest = xr.hash(basis) || basis;
    if (lastDump[name] === digest) return;
    lastDump[name] = digest;
    const stamp = Date.now();
    xr.send("file", { name: "view_hierarchy_" + name.replace(/[^A-Za-z0-9._-]/g, "_").slice(-40) + "_" + stamp + ".json", mime: "application/json", size: text.length,
      items: ["PLATFORM-16"], note: "Activity 재개 " + DELAY + "ms 후 뷰 계층 (텍스트 미수집)", extra: { text: text } });
    const summaryTags = supported ? ["hierarchy"] : ["hierarchy", "unsupported"];
    const summary = [name, "views=" + rows.length, "sensitiveViews=" + sensitive.length, "unprotected=" + unprotected.length, "apiLevel=" + apiLevel,
      "compose=" + state.compose].concat(state.truncated ? ["truncated=true (상한 " + MAX_VIEWS + "개, 나머지 뷰 미확인)"] : []);
    xr.evidence("android.view.View.hierarchy", summary, { tags: summaryTags, test: "MASTG-TEST-0404", items: ["PLATFORM-16"] });
    unprotected.slice(0, 16).forEach(function (r) {
      const exposed = r.password && r.plainText;
      const args = [name, r.cls, "id=" + r.id, "hint=" + r.hint, "inputType=" + r.inputType, "accessibilityDataSensitive=false", "filterTouchesWhenObscured=" + r.filterTouches]
        .concat(exposed ? ["가리지 않은 비밀번호 필드, 접근성 서비스에 글자가 그대로 전달됨"] : []);
      xr.evidence("android.view.View.isAccessibilityDataSensitive", args, { tags: ["hierarchy", exposed ? "sensitive-view-not-protected" : "sensitive-view-unconfirmed"],
        test: "MASTG-TEST-0404", items: ["PLATFORM-16"] });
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
