// @xraygun name: notifications_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-12
// @xraygun tests: MASTG-TEST-0315
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"rate": 20, "backtrace_frames": 6}
// @xraygun description: NotificationManager.notify·NotificationManagerCompat.notify 호출 시 제목·본문·bigText·subText·visibility·publicVersion 관측, 민감 패턴 태그
// @xraygun version: 1
//
// Runtime mirror of MASTG-TEST-0315 (sensitive data in notifications). The lock screen hides the content only for VISIBILITY_SECRET or
// VISIBILITY_PRIVATE with a publicVersion, so a sensitive pattern is tagged sensitive unless one of those applies (private-visibility).
// Phone numbers and e-mail addresses (a courier, a help desk, another user), order numbers and point balances are not sensitive; an account
// number needs a word that says so. A number after a secret name counts unless it is a date or carries a unit (비밀번호 2026년부터 변경), and a
// balance counts when it is an amount of money other than zero and not a condition (잔액 0원, 잔액 1,000원 이상).
// NotificationManagerCompat delegates to NotificationManager, so the platform event right after a Compat event is suppressed.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const VISIBILITY = { "-1": "SECRET", "0": "PRIVATE", "1": "PUBLIC" };
  // 인증번호·계좌처럼 이름 바로 뒤에 숫자를 적은 글과, 이름=값
  const NUMBERED_RX = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|auth(?:orization)?|session|cookie|otp|pin|api[_-]?key|비밀번호|주민|계좌|인증번호|verification code|one[- ]time)[\x22\x27]?\s*[:=]?\s*(\S*\d{4,8}\S*)/gi;
  const SECRET_NAME_RX = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|session|cookie|api[_-]?key|비밀번호)$/i;
  const COUNTED_RX = /^\D*(?:(?:19|20)\d{2}[-.\/]\d{1,2}[-.\/]\d{1,2}(?!\d)|\d[\d,]*(?:년|월|일|회|건|명|개|번째|자리|포인트))/, WON_RX = /^\D*\d[\d,]*원/;      // 날짜, 단위가 붙은 수
  const PHONE_RX = /\b(?:01[016789]-?\d{3,4}-?\d{4}|0\d{1,2}-\d{3,4}-\d{4})\b/g;      // 배송·상담 안내의 전화번호
  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}/g;
  const ACCOUNT_RX = /\b\d{2,6}-\d{2,6}-\d{4,8}\b/, ACCOUNT_WORD_RX = /계좌|account/i, ACCOUNT_RUN_RX = /(?:계좌번호|account number)\D{0,20}\d[\d\-]{7,}/i;
  // 잔액과 그 뒤의 글. 포인트의 잔액(1,000P)과 조건(1,000원 이상)은 금액의 노출이 아니다
  const BALANCE_RX = /(?:잔액|balance)\D{0,20}?([$\u20a9\u20ac\u00a3\u00a5]?)\s?(\d[\d,.]*)(.{0,10})/gi;
  const MONEY_RX = /^\s*(?:원|won|krw|usd|eur|jpy|달러|유로|엔)/i, NOT_BALANCE_RX = /^\s*(?:p|pt|pts|points?|포인트)(?![a-z])|^\s*(?:원|won)?\s*(?:이상|이하|미만|초과)/i;
  const compatAt = {};     // tid → Date.now() of the last NotificationManagerCompat.notify
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function extrasText(n, key) {
    try {
      const extras = n.extras.value;
      if (extras == null) return null;
      const v = extras.getCharSequence(key);
      return v == null ? null : String(v.toString());
    } catch (e) { return null; }
  }
  function balance(body) {
    for (const m of body.matchAll(BALANCE_RX)) {
      const digits = m[2].replace(/\D/g, "");
      if (Number(digits) > 0 && !NOT_BALANCE_RX.test(m[3]) && !COUNTED_RX.test(m[2] + m[3]) && (m[1] !== "" || digits.length >= 4 || MONEY_RX.test(m[3]))) return true;
    }
    return false;
  }
  function sensitiveText(body) {
    const text = body.replace(PHONE_RX, " ").replace(EMAIL_RX, " ");
    for (const m of body.replace(EMAIL_RX, " ").matchAll(NUMBERED_RX)) { if (!xr.value.MASK_RUN_RX.test(m[1]) && !COUNTED_RX.test(m[1]) && !WON_RX.test(m[1])) return true; }
    return xr.value.evident(text, "") || xr.value.paired(body, SECRET_NAME_RX, 1) || (ACCOUNT_RX.test(text) && ACCOUNT_WORD_RX.test(text)) || ACCOUNT_RUN_RX.test(text) || balance(body);
  }
  function mask(s) { return s == null ? "null" : xr.maskLike(xr.trunc(s, 80)); }
  function report(api, id, tag, n) {
    if (n == null) return;
    const title = extrasText(n, "android.title"), text = extrasText(n, "android.text"), big = extrasText(n, "android.bigText"), sub = extrasText(n, "android.subText");
    const body = [title, text, big, sub].filter(function (s) { return s != null; }).join(" | ");
    let visibility = 0;
    try { visibility = Number(n.visibility.value); } catch (e) { visibility = 0; }
    let hasPublic = false;
    try { hasPublic = n.publicVersion.value != null; } catch (e) { hasPublic = false; }
    let channel = "";
    try { channel = xr.str(n.getChannelId()); } catch (e) { channel = ""; }
    const sensitive = sensitiveText(body), bare = body.replace(PHONE_RX, " ");
    const note = sensitive ? "" : xr.value.doubt(bare, "", SECRET_NAME_RX) || (ACCOUNT_RX.test(bare) ? "계좌번호 형식, 주문·운송장 번호일 수 있음" : "") ||
      (body.search(EMAIL_RX) >= 0 ? "이메일 주소, 누구의 주소인지 확인" : "");
    const hidden = visibility === -1 || (visibility === 0 && hasPublic);
    const tags = ["notification"];
    if (sensitive && !hidden) tags.push("sensitive");
    if (hidden) tags.push("private-visibility");
    const args = ["id=" + (tag != null ? xr.str(tag) + ":" : "") + id, "title=" + mask(title), "text=" + mask(text), "bigText=" + mask(big), "subText=" + mask(sub),
      "visibility=" + (VISIBILITY[String(visibility)] || visibility), "publicVersion=" + hasPublic, "channel=" + channel].concat(note ? [note] : []);
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0315", items: ["PLATFORM-12"], backtrace: sensitive ? xr.bt(undefined, BT) : [] });
  }
  function onNotify(api, args) {
    if (!xr.ratelimit("notify", RATE)) return;
    if (args.length === 2) report(api, String(args[0]), null, args[1]);
    else if (args.length >= 3) report(api, String(args[1]), args[0], args[2]);
  }

  Java.perform(function () {
    const NotificationManager = xr.javaUse("android.app.NotificationManager");
    if (!NotificationManager) { xr.progress("unsupported", { detail: "android.app.NotificationManager 클래스 미발견" }); return; }
    javaHook(NotificationManager, "notify", function (args) {
      const t = compatAt[Process.getCurrentThreadId()];
      if (t !== undefined && Date.now() - t < 50) return;
      onNotify("android.app.NotificationManager.notify", args);
    });
    const Compat = xr.javaUse("androidx.core.app.NotificationManagerCompat");
    if (Compat) {
      javaHook(Compat, "notify", function (args) {
        compatAt[Process.getCurrentThreadId()] = Date.now();
        onNotify("androidx.core.app.NotificationManagerCompat.notify", args);
      });
    }
    xr.require(["android.app.NotificationManager.notify"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
