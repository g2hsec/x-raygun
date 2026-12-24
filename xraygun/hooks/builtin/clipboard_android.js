// @xraygun name: clipboard_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-03
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"poll_seconds": 5, "backtrace_frames": 6}
// @xraygun description: ClipboardManager.setPrimaryClip/setText/clearPrimaryClip 호출과 ClipData 텍스트(마스킹)·IS_SENSITIVE extra 관측, 주기적 PrimaryClipDescription 변화 감시
// @xraygun version: 1
//
// MASWE-0030 (Android has no MASTG dynamic clipboard test; the iOS counterpart is MASTG-TEST-0277). The hook sees every write the app
// performs even on API 29+ where adb cannot read the clipboard; the text is masked in-script and tagged sensitive when it matches a
// secret shape. poll_seconds > 0 additionally watches getPrimaryClipDescription (label, mime, timestamp, never the content) for
// changes this script did not record itself. Nothing is altered.
(function () {
  const P = xr.params || {};
  const POLL = Number(P.poll_seconds === undefined ? 5 : P.poll_seconds);
  const BT = Number(P.backtrace_frames || 6);
  const IS_SENSITIVE_KEY = "android.content.extra.IS_SENSITIVE";
  const SENSITIVE_RX = /(pass(word|wd|phrase)?|pwd|secret|token|auth(orization)?|session|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민|계좌|인증번호)[\x22\x27]?\s*[:=]\s*\S+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|^[A-Za-z0-9+\/=]{32,}$|^\d{6,8}$/i;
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
  function report(api, texts, desc) {
    lastWriteAt = Date.now();
    const joined = texts.join(" | ");
    const flag = sensitiveFlag(desc);
    const tags = ["clipboard"];
    if (SENSITIVE_RX.test(joined) || xr.maskLike(joined) !== joined) tags.push("sensitive");
    if (flag) tags.push("is-sensitive-flag");
    const args = ["label=" + labelOf(desc), xr.maskLike(xr.trunc(joined, 160)), "items=" + texts.length, "isSensitive=" + flag];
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
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
