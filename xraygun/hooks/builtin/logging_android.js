// @xraygun name: logging_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-07, RESILIENCE-13
// @xraygun tests: MASTG-TEST-0203
// @xraygun autorun: true
// @xraygun priority: 30
// @xraygun bridges: java
// @xraygun params: {"rate": 50, "native_log": true, "backtrace_frames": 6, "pii_markers": []}
// @xraygun description: android.util.Log·java.util.logging·System.out/err·printStackTrace·Timber·__android_log_print 호출 관측, 민감 패턴·상세 로그 태그
// @xraygun version: 1
//
// MASTG-TEST-0203 (runtime use of logging APIs). Messages are masked in-script (xr.maskLike, then the value of every secret-like
// key=value pair is replaced by <masked:N>) and again by the collector. A message is tagged sensitive (STORAGE-07) when it carries a
// JWT/Bearer/card/RRN, a secret-like key=value pair whose value looks like a secret (8+ chars, not a state word such as success or
// null), a pii_markers value, or another masked pattern (phone number); a plain e-mail address is pii-candidate (review). Internal
// paths, endpoints and version/build strings are tagged verbose (RESILIENCE-13).
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 50);
  const NATIVE = P.native_log !== false;
  const BT = Number(P.backtrace_frames || 6);
  const STRONG_RX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b/;
  const PAIR_VALUE_RX = /(pass(?:word|wd|phrase)?|pwd|secret|token|auth(?:orization)?|session|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민|계좌)[\x22\x27]?\s*[:=]\s*[\x22\x27]?([^\s\x22\x27,;&]+)/gi;
  const VALUE_STOPLIST_RX = /^(null|nil|none|undefined|true|false|yes|no|ok|success|successful|fail|failed|failure|error|expired|expiring|refreshed|refresh|pending|valid|invalid|enabled|disabled|on|off|default|empty|missing|required|optional|set|unset|present|absent|\*+|x+|\d{1,3}|<(?:masked|marker):\d+>)$/i;
  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}/;
  const MARKERS = (Array.isArray(P.pii_markers) ? P.pii_markers : []).map(function (m) { return String(m).toLowerCase(); }).filter(function (m) { return m.length >= 4; });
  const VERBOSE_RX = /\/data\/(data|user)\/|\/storage\/|\/sdcard\/|https?:\/\/[^\s\x22\x27]+|\b(version|build|debug|sdk|endpoint|stacktrace|exception)\b|\bv?\d+\.\d+\.\d+\b/i;
  // 비밀 키=값의 값 부분 (session=…, otp=…, pin: …, cookie: …): 값은 길이만 남기고 보내지 않는다 (이미 가린 자리표시자는 그대로)
  const SECRET_PAIR_RX = /(^|[^A-Za-z0-9])((?:pass(?:word|wd|phrase)?|pwd|pw|secret|token|auth(?:orization)?|session(?:[_-]?id)?|sid|cookie|otp|pin|api[_-]?key|private[_-]?key|cred(?:ential)?s?|비밀번호|주민|계좌)[\x22\x27]?\s*[:=]\s*[\x22\x27]?)([^\s\x22\x27,;&]+)/gi;
  const PLACEHOLDER_RX = /^<(?:masked|marker):\d+>$/;
  const javaLogAt = {};   // tid -> Date.now() of the last Java-level log (suppresses the duplicate native event)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function hideSecrets(s) {
    return String(s).replace(SECRET_PAIR_RX, function (m, lead, key, value) {
      return PLACEHOLDER_RX.test(value) ? m : lead + key + "<masked:" + value.length + ">";
    });
  }
  function secretPairValue(raw) {
    // 비밀 키=값 쌍은 값 쪽으로 판단한다: 8자 이상이고 상태어(null·success·refreshed 등)·자리표시자가 아닐 때만 민감
    // (auth=success, session=null, token: refreshed 같은 흔한 로그는 제외, SEM-10)
    const rx = new RegExp(PAIR_VALUE_RX.source, "gi");
    let m;
    while ((m = rx.exec(raw)) !== null) { if (m[2].length >= 8 && !VALUE_STOPLIST_RX.test(m[2])) return true; }
    return false;
  }
  function tagsFor(text) {
    const raw = text == null ? "" : String(text);
    const tags = ["log"];
    const lower = raw.toLowerCase();
    const marker = MARKERS.some(function (mk) { return lower.indexOf(mk) >= 0; });
    const withoutEmails = raw.replace(new RegExp(EMAIL_RX.source, "g"), "");
    // 이메일은 입력 마커(pii_markers, 운영자의 시험 신원)와 일치할 때만 민감; 그 밖(고객 지원 주소 등)은 검토 후보 (pii-candidate)
    if (marker || STRONG_RX.test(raw) || secretPairValue(raw) || xr.maskLike(withoutEmails) !== withoutEmails) tags.push("sensitive");
    else if (EMAIL_RX.test(raw)) tags.push("pii-candidate");
    if (marker) tags.push("marker");
    if (VERBOSE_RX.test(raw)) tags.push("verbose");
    return tags;
  }
  function report(api, tag, text, extraTags) {
    if (!xr.ratelimit("log", RATE)) return;
    javaLogAt[Process.getCurrentThreadId()] = Date.now();
    const tags = tagsFor(text).concat(extraTags || []);
    const items = tags.indexOf("verbose") >= 0 ? [] : ["STORAGE-07"];
    xr.evidence(api, [xr.str(tag), hideSecrets(xr.maskLike(xr.trunc(text == null ? "null" : String(text), 200)))], {
      tags: tags, test: "MASTG-TEST-0203", items: items,
      backtrace: tags.indexOf("sensitive") >= 0 ? xr.bt(undefined, BT) : [] });
  }

  Java.perform(function () {
    const Log = xr.javaUse("android.util.Log");
    if (!Log) { xr.progress("unsupported", { detail: "android.util.Log 클래스 미발견" }); return; }
    ["v", "d", "i", "w", "e", "wtf"].forEach(function (level) {
      javaHook(Log, level, function (args) {
        // overloads: (tag, msg), (tag, msg, Throwable), (tag, Throwable)
        const tag = args[0];
        let msg = args.length > 1 ? args[1] : null;
        if (msg != null && typeof msg !== "string") { try { msg = String(msg.toString()); } catch (e) { msg = xr.str(msg); } }
        report("android.util.Log." + level, tag, msg, []);
      });
    });
    javaHook(Log, "println", function (args) {
      // (int priority, String tag, String msg)
      report("android.util.Log.println", args[1], args[2], []);
    });

    const Logger = xr.javaUse("java.util.logging.Logger");
    if (Logger) {
      ["log", "info", "warning", "severe", "fine", "finer", "finest", "config"].forEach(function (m) {
        javaHook(Logger, m, function (args, ret, self) {
          let name = "logger";
          try { name = String(self.getName()); } catch (e) { /* anonymous logger */ }
          const text = args.length > 1 && typeof args[1] === "string" ? args[1] : args[0];
          report("java.util.logging.Logger." + m, name, text == null ? "null" : String(text), []);
        });
      });
    }

    const System = xr.javaUse("java.lang.System");
    const PrintStream = xr.javaUse("java.io.PrintStream");
    if (System && PrintStream) {
      function isStdStream(self) {
        try { return self.equals(System.out.value) || self.equals(System.err.value); } catch (e) { return false; }
      }
      ["println", "print"].forEach(function (m) {
        javaHook(PrintStream, m, function (args, ret, self) {
          if (args.length === 0 || !isStdStream(self)) return;
          let text = args[0];
          if (text != null && typeof text !== "string") { try { text = String(text.toString()); } catch (e) { text = xr.str(text); } }
          report("java.io.PrintStream." + m, "System.out/err", text, []);
        });
      });
    }

    const Throwable = xr.javaUse("java.lang.Throwable");
    javaHook(Throwable, "printStackTrace", function (args, ret, self) {
      if (args.length > 0) return;   // only the no-arg form writes to System.err
      let text = "Throwable";
      try { text = String(self.toString()); } catch (e) { /* ignore */ }
      report("java.lang.Throwable.printStackTrace", "System.err", text, ["verbose"]);
    });

    const Timber = xr.javaUse("timber.log.Timber$Tree");
    if (Timber) {
      javaHook(Timber, "log", function (args) {
        // log(int priority, String tag, String message, Throwable t)
        report("timber.log.Timber$Tree.log", args.length > 1 ? args[1] : "Timber", args.length > 2 ? args[2] : null, []);
      });
    }

    if (NATIVE) {
      const liblog = Process.findModuleByName("liblog.so");
      const target = liblog ? liblog.findExportByName("__android_log_print") : null;
      if (target) {
        try {
          Interceptor.attach(target, {
            onEnter: function (args) {
              // int __android_log_print(int prio, const char* tag, const char* fmt, ...): the Java Log API arrives here too
              const t = javaLogAt[this.threadId];
              if (t !== undefined && Date.now() - t < 50) return;
              let tag = "", fmt = "";
              try { tag = args[1].readUtf8String() || ""; fmt = args[2].readUtf8String() || ""; } catch (e) { return; }
              if (!xr.ratelimit("log", RATE)) return;
              const tags = tagsFor(fmt);
              xr.evidence("liblog.__android_log_print", ["prio=" + args[0].toInt32(), xr.trunc(tag, 40), xr.maskLike(xr.trunc(fmt, 200))],
                { tags: tags, test: "MASTG-TEST-0203", items: tags.indexOf("verbose") >= 0 ? [] : ["STORAGE-07"], module: "liblog.so" });
            }
          });
          hooked++;
        } catch (e) { failed++; xr.log("warn", "__android_log_print 후킹 실패: " + e); }
      } else {
        failed++;
      }
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
