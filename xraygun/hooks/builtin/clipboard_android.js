// @xraygun name: clipboard_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-03
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"poll_seconds": 5, "backtrace_frames": 6}
// @xraygun description: ClipboardManager.setPrimaryClip/setText/clearPrimaryClip 호출과 ClipData 텍스트·IS_SENSITIVE extra 관측, 주기적 PrimaryClipDescription 변화 감시
// @xraygun version: 1
//
// MASWE-0030 (Android has no MASTG dynamic clipboard test; the iOS counterpart is MASTG-TEST-0277). The hook sees every write the app
// performs even on API 29+ where adb cannot read the clipboard; the text (masked in-script unless mask_mode is off) is tagged sensitive when
// it matches a secret shape (order numbers, public wallet addresses, dates and short tokens of a shared link are not secrets: xr.value.copied).
// An e-mail address, a mobile number or a bare 6-8 digit number alone does not say whose value it is (help desk, invite code): it is tagged
// contact-or-code (review) unless the label or a name in the text says that it is a secret.
// poll_seconds > 0 additionally watches getPrimaryClipDescription (label, mime, timestamp, never the content) for
// changes this script did not record itself. Nothing is altered.
(function () {
  const P = xr.params || {};
  const POLL = Number(P.poll_seconds === undefined ? 5 : P.poll_seconds);
  const BT = Number(P.backtrace_frames || 6);
  const IS_SENSITIVE_KEY = "android.content.extra.IS_SENSITIVE";
  const CONTACT_RX = new RegExp("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\\.[A-Za-z]{2,}|" + xr.value.PHONE_RX.source, "g");
  const CONTACT_NOTE = "연락처나 숫자뿐인 글, 누구의 어떤 값인지 확인";
  const textAt = {};        // tid → Date.now() of the last setText (setText delegates to setPrimaryClip)
  let lastWriteAt = 0, lastDescKey = null, pollFailures = 0, pollTimer = null;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function sensitiveFlag(desc) {
    try {
      if (desc == null) return false;
      const extras = desc.getExtras();
      return extras != null && extras.getBoolean(IS_SENSITIVE_KEY) === true;
    } catch (e) { return false; }
  }
  function clipText(clip) {
    const parts = [];
    try {
      const n = Number(clip.getItemCount());
      for (let i = 0; i < Math.min(n, 4); i++) {
        const item = clip.getItemAt(i);
        let text = null;
        try { text = item.getText(); } catch (e) { text = null; }
        if (text != null) { parts.push(String(text.toString())); continue; }
        let uri = null;
        try { uri = item.getUri(); } catch (e) { uri = null; }
        if (uri != null) { parts.push("uri:" + String(uri.toString())); continue; }
        let intent = null;
        try { intent = item.getIntent(); } catch (e) { intent = null; }
        if (intent != null) { parts.push("intent:" + xr.str(intent.getAction())); continue; }
        parts.push("<empty>");
      }
    } catch (e) { parts.push("?"); }
    return parts;
  }
  function labelOf(desc) {
    try { return desc == null ? "" : xr.str(desc.getLabel()); } catch (e) { return ""; }
  }
  function contactOrCode(text, label) {
    // 민감하다고 본 근거가 이메일 주소·휴대폰 번호나 여섯~여덟 자리 숫자뿐인지. 연락처의 자리에 비밀번호로 볼 수 있는 글을 넣어, password=kim@demo.test 처럼
    // 비밀값의 이름과 함께 적은 것은 그대로 민감하게 둔다
    const rest = text.replace(CONTACT_RX, "Ab9#x");
    return (/^\d{6,8}$/.test(rest) || !xr.value.copied(rest)) && !xr.value.copied(label + ": " + rest);
  }
  function report(api, texts, desc) {
    lastWriteAt = Date.now();
    const joined = texts.join(" | ");
    const flag = sensitiveFlag(desc);
    const tags = ["clipboard"];
    const found = xr.value.copied(joined), contact = found && contactOrCode(joined, labelOf(desc)), note = contact ? CONTACT_NOTE : found ? "" : xr.value.copiedDoubt(joined);
    if (found) tags.push(contact ? "contact-or-code" : "sensitive");
    if (flag) tags.push("is-sensitive-flag");
    const args = ["label=" + labelOf(desc), xr.maskLike(xr.trunc(joined, 160)), "items=" + texts.length, "isSensitive=" + flag].concat(note ? [note] : []);
    xr.evidence(api, args, { tags: tags, items: ["PLATFORM-03"], backtrace: xr.bt(undefined, BT) });
  }

  Java.perform(function () {
    const ClipboardManager = xr.javaUse("android.content.ClipboardManager");
    if (!ClipboardManager) { xr.progress("unsupported", { detail: "android.content.ClipboardManager 클래스 미발견" }); return; }
    javaHook(ClipboardManager, "setPrimaryClip", function (args) {
      const t = textAt[Process.getCurrentThreadId()];
      if (t !== undefined && Date.now() - t < 50) return;
      const clip = args[0];
      if (clip == null) return;
      let desc = null;
      try { desc = clip.getDescription(); } catch (e) { desc = null; }
      report("android.content.ClipboardManager.setPrimaryClip", clipText(clip), desc);
    });
    javaHook(ClipboardManager, "setText", function (args) {
      textAt[Process.getCurrentThreadId()] = Date.now();
      let text = "null";
      try { text = args[0] == null ? "null" : String(args[0].toString()); } catch (e) { text = xr.str(args[0]); }
      report("android.content.ClipboardManager.setText", [text], null);
    });
    javaHook(ClipboardManager, "clearPrimaryClip", function () {
      lastWriteAt = Date.now();
      xr.evidence("android.content.ClipboardManager.clearPrimaryClip", [], { tags: ["clipboard"], items: ["PLATFORM-03"] });
    });

    function poll() {
      try {
        const ActivityThread = Java.use("android.app.ActivityThread");
        const app = ActivityThread.currentApplication();
        if (app == null) return;
        const cm = Java.cast(app.getSystemService("clipboard"), ClipboardManager);
        if (!cm.hasPrimaryClip()) { lastDescKey = ""; return; }
        const desc = cm.getPrimaryClipDescription();
        if (desc == null) return;
        let ts = 0;
        try { ts = Number(desc.getTimestamp()); } catch (e) { ts = 0; }
        const mimes = [];
        try { const n = Number(desc.getMimeTypeCount()); for (let i = 0; i < n && i < 4; i++) mimes.push(String(desc.getMimeType(i))); } catch (e) { /* ignore */ }
        const label = labelOf(desc);
        const key = ts + "|" + label + "|" + mimes.join(",");
        if (key === lastDescKey) return;
        const first = lastDescKey === null;
        lastDescKey = key;
        if (first || Date.now() - lastWriteAt < 2000) return;    // startup baseline, or a write this script already recorded
        const flag = sensitiveFlag(desc);
        const tags = ["clipboard"];
        if (flag) tags.push("is-sensitive-flag");
        const args = ["label=" + label, "mime=" + mimes.join(","), "timestamp=" + ts, "isSensitive=" + flag];
        xr.evidence("android.content.ClipboardManager.getPrimaryClipDescription", args, { tags: tags, items: ["PLATFORM-03"] });
        pollFailures = 0;
      } catch (e) {
        pollFailures++;
        if (pollFailures === 3) {
          xr.log("warn", "클립보드 설명 조회 실패 3회 → 주기 감시 중지 (" + xr.trunc(String(e), 80) + ")");
          if (pollTimer !== null) clearInterval(pollTimer);
        }
      }
    }
    if (POLL > 0) {
      pollTimer = setInterval(function () { try { Java.perform(poll); } catch (e) { /* VM not ready */ } }, POLL * 1000);
    }
    xr.require(["android.content.ClipboardManager.setPrimaryClip"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
