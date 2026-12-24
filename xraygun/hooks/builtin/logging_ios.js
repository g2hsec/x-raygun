// @xraygun name: logging_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: STORAGE-07, RESILIENCE-13
// @xraygun tests: MASTG-TEST-0296, MASTG-TEST-0359
// @xraygun autorun: true
// @xraygun priority: 30
// @xraygun bridges: objc
// @xraygun params: {"rate": 30, "stdio": true, "pii_markers": []}
// @xraygun description: NSLog·os_log·stdout/stderr(write/fwrite/puts/printf)·CFShow 출력 관측, 민감 패턴·상세 로그·os_log 한정자 태그
// @xraygun version: 1
//
// MASTG-TEST-0296 (sensitive data in logs) and MASTG-TEST-0359 (implementation details in logs). Format strings and rendered text are
// masked in-script; variadic arguments are never decoded (arm64 stack varargs), so sensitivity is judged on the rendered or format text.
// sensitive = JWT/Bearer/card/RRN, a secret-like key=value pair whose value looks like a secret (8+ chars, not a state word), a
// pii_markers value or another masked pattern; a plain e-mail address is pii-candidate (review) (SEM-10).
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 30);
  const STDIO = P.stdio !== false;
  const STRONG_RX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b/;
  const PAIR_VALUE_RX = /(pass(?:word|wd|phrase)?|pwd|secret|token|auth(?:orization)?|session|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민|계좌)[\x22\x27]?\s*[:=]\s*[\x22\x27]?([^\s\x22\x27,;&]+)/gi;
  const VALUE_STOPLIST_RX = /^(null|nil|none|undefined|true|false|yes|no|ok|success|successful|fail|failed|failure|error|expired|expiring|refreshed|refresh|pending|valid|invalid|enabled|disabled|on|off|default|empty|missing|required|optional|set|unset|present|absent|\*+|x+|\d{1,3}|<(?:masked|marker):\d+>)$/i;
  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}/;
  const MARKERS = (Array.isArray(P.pii_markers) ? P.pii_markers : []).map(function (m) { return String(m).toLowerCase(); }).filter(function (m) { return m.length >= 4; });
  const VERBOSE_RX = /\/var\/mobile|\/private\/var|\/Containers\/|\.app\/|https?:\/\/[^\s\x22\x27]+|\b(version|build|debug|endpoint|stacktrace|exception|sdk)\b|\bv?\d+\.\d+\.\d+\b/i;
  // 비밀 키=값의 값 부분 (session=…, otp=…, pin: …, cookie: …): 값은 길이만 남기고 보내지 않는다 (이미 가린 자리표시자는 그대로)
  const SECRET_PAIR_RX = /(^|[^A-Za-z0-9])((?:pass(?:word|wd|phrase)?|pwd|pw|secret|token|auth(?:orization)?|session(?:[_-]?id)?|sid|cookie|otp|pin|api[_-]?key|private[_-]?key|cred(?:ential)?s?|비밀번호|주민|계좌)[\x22\x27]?\s*[:=]\s*[\x22\x27]?)([^\s\x22\x27,;&]+)/gi;
  const PLACEHOLDER_RX = /^<(?:masked|marker):\d+>$/;
  const LOG_TYPES = { 0: "default", 1: "info", 2: "debug", 16: "error", 17: "fault" };
  const recentHighLevel = {};   // tid -> Date.now() of an NSLog/os_log/fwrite call (its write(2) syscall is a duplicate)
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function exportOf(mod, name) {
    const m = mod ? Process.findModuleByName(mod) : null;
    let p = m ? m.findExportByName(name) : null;
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function attach(mod, name, callbacks) {
    const target = exportOf(mod, name);
    if (!target) { failed++; xr.log("debug", "내보내기 미발견: " + name); return; }
    try { Interceptor.attach(target, callbacks); hooked++; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); }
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
  function report(api, level, text, extraTags, extra) {
    if (text == null || String(text).trim().length === 0) return;
    if (!xr.ratelimit("log", RATE)) return;
    const tags = tagsFor(text).concat(extraTags || []);
    const body = { tags: tags, test: "MASTG-TEST-0296", items: tags.indexOf("verbose") >= 0 ? [] : ["STORAGE-07"] };
    if (extra) body.extra = extra;
    xr.evidence(api, [level, hideSecrets(xr.maskLike(xr.trunc(String(text), 200)))], body);
  }
  function markHighLevel(tid) { recentHighLevel[tid] = Date.now(); }
  function duplicateOfHighLevel(tid) { const t = recentHighLevel[tid]; return t !== undefined && Date.now() - t < 20; }
  function readText(ptr, n) {
    const len = Math.max(0, Math.min(n, 256));
    try { return ptr.readUtf8String(len) || ""; } catch (e) { try { return ptr.readCString(len) || ""; } catch (e2) { return ""; } }
  }

  ["NSLog", "NSLogv"].forEach(function (name) {
    attach("Foundation", name, {
      onEnter: function (args) {
        markHighLevel(this.threadId);
        report("Foundation." + name, "NSLog", xr.objcStr(args[0]), []);
      }
    });
  });
  attach("libsystem_trace.dylib", "_os_log_impl", {
    onEnter: function (args) {
      // _os_log_impl(dso, log, type, format, buf, size): NSLog forwards here, so its event is skipped as a duplicate
      if (duplicateOfHighLevel(this.threadId)) return;
      markHighLevel(this.threadId);
      const type = args[2].toInt32() & 0xff;
      const fmt = readText(args[3], 256);
      const extraTags = ["os-log"];
      if (type === 1 || type === 2) extraTags.push("verbose");
      // os_log qualifiers %{public}/%{private}: braces written as hex escapes (regex literal, no brace characters)
      const qualifiers = /%\x7b[^\x7d]*private[^\x7d]*\x7d/.test(fmt) ? "private" : (/%\x7b[^\x7d]*public[^\x7d]*\x7d/.test(fmt) ? "public" : "none");
      report("libsystem_trace._os_log_impl", LOG_TYPES[type] || ("type" + type), fmt, extraTags, { qualifiers: qualifiers });
    }
  });
  attach("CoreFoundation", "CFShow", {
    onEnter: function (args) { markHighLevel(this.threadId); report("CoreFoundation.CFShow", "stderr", xr.objcStr(args[0]), []); }
  });

  if (STDIO) {
    const stdoutp = exportOf("libsystem_c.dylib", "__stdoutp");
    const stderrp = exportOf("libsystem_c.dylib", "__stderrp");
    const stdoutPtr = stdoutp ? stdoutp.readPointer() : NULL;
    const stderrPtr = stderrp ? stderrp.readPointer() : NULL;
    attach("libsystem_c.dylib", "fwrite", {
      onEnter: function (args) {
        // fwrite(ptr, size, nitems, stream): only stdout/stderr (Swift print lands here)
        const stream = args[3];
        if (!(stream.equals(stdoutPtr) || stream.equals(stderrPtr))) return;
        markHighLevel(this.threadId);
        const n = args[1].toInt32() * args[2].toInt32();
        report("libsystem_c.fwrite", stream.equals(stderrPtr) ? "stderr" : "stdout", readText(args[0], n), []);
      }
    });
    attach("libsystem_c.dylib", "puts", {
      onEnter: function (args) { markHighLevel(this.threadId); report("libsystem_c.puts", "stdout", readText(args[0], 256), []); }
    });
    attach("libsystem_c.dylib", "printf", {
      onEnter: function (args) { markHighLevel(this.threadId); report("libsystem_c.printf", "stdout", readText(args[0], 256), []); }
    });
    attach("libsystem_kernel.dylib", "write", {
      onEnter: function (args) {
        const fd = args[0].toInt32();
        if (fd !== 1 && fd !== 2) return;
        if (duplicateOfHighLevel(this.threadId)) return;
        const n = args[2].toInt32();
        if (n <= 0) return;
        report("libsystem_kernel.write", fd === 1 ? "stdout" : "stderr", readText(args[1], n), []);
      }
    });
  }

  xr.progress("hooked", { hooked: hooked, failed: failed });
})();
