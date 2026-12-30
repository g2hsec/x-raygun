// @xraygun name: backup_eligible_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: STORAGE-09
// @xraygun tests: MASTG-TEST-0298, MASTG-TEST-0215
// @xraygun autorun: true
// @xraygun priority: 14
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "settle_ms": 2000, "lookup_interval_ms": 30000, "posix": true, "summary_seconds": 60, "backtrace_frames": 6, "pii_markers": [], "sensitive_hints": ["password", "secret", "token", "session", "cookie", "credential", "key", "wallet", "card", "비밀번호", "주민", "계좌"]}
// @xraygun description: 백업 대상 디렉터리(tmp·Library/Caches 제외) 기록 파일과 NSURLIsExcludedFromBackupKey 설정·조회(상위 디렉터리 포함), NSUbiquitousKeyValueStore 기록 관측, 읽을 수 있는 민감 값을 담은 기록 태그
// @xraygun version: 1
//
// MASTG-TEST-0298 (runtime monitoring of files eligible for backup; MASTG-DEMO-0067 hooks open). Writes under the data container
// outside tmp/ and Library/Caches/ are reported settle_ms after the write with the exclusion state of the file or of an excluded parent
// directory (read-only getResourceValue lookups on the script thread), so an exclusion set right after the write is honoured. Explicit
// setResourceValue(s) calls are reported as they happen; iCloud key-value store writes are tagged icloud-kvs. backup-sensitive needs a
// readable sensitive value in the written content; a file name, a path or a key name alone never sets it. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const SETTLE = Number(P.settle_ms === undefined ? 2000 : P.settle_ms);
  const LOOKUP_MS = Number(P.lookup_interval_ms || 30000);
  const POSIX = P.posix !== false;
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const HINTS = (Array.isArray(P.sensitive_hints) ? P.sensitive_hints : []).map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  const NAME_RX = /pass(word|wd|code)?|secret|token|session|cookie|credential|(api|private)_?key|wallet|keystore|(^|[^a-z])(pin|otp|cvv)([^a-z]|$)|비밀번호|주민|계좌/;
  const PAIR_NAME_RX = /(?:pass(?:word|wd|phrase|code)?|pwd|secret|token|session|cookie|credential|(?:api|private|secret)[_-]?key|pin|otp|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?)$/i;
  const PRIVATE_KEY_RX = /-----BEGIN (?:[A-Z]+ ){0,2}PRIVATE KEY-----/;
  const O_WRONLY = 0x1, O_RDWR = 0x2, O_APPEND = 0x8, O_CREAT = 0x200, O_TRUNC = 0x400;
  const WRITE_FLAGS = O_WRONLY | O_RDWR | O_APPEND | O_CREAT | O_TRUNC;
  const DIRS = { 5: "NSLibraryDirectory", 9: "NSDocumentDirectory", 13: "NSCachesDirectory", 14: "NSApplicationSupportDirectory" };
  const JS_TID = Process.getCurrentThreadId();
  const depth = {};          // tid → { n, t }
  const queue = {};          // path → { api, t, bt, sensitive }
  const flagCache = {};      // path → { v: true|false|null, t }
  const registry = {};       // rel path → { excluded, sensitive, api, n }
  const dirs = {};           // NSSearchPathDirectory 이름 → rel path
  const missing = [];
  const attachedImps = {};
  let drainTimer = null;
  let dirty = false;
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  // ---------------------------------------------------------------- 공통 헬퍼 (훅 본문 예외 차단, 스크립트 스레드 호출 제외)
  function guard(label, fn) {
    return function () {
      if (this && this.threadId === JS_TID) return undefined;
      try { return fn.apply(this, arguments); } catch (e) { if (xr.ratelimit("cb_error", 1)) xr.log("warn", label + " 콜백 오류: " + e); }
      return undefined;
    };
  }
  function listener(label, callbacks) {
    const out = {};
    if (callbacks.onEnter) out.onEnter = guard(label, callbacks.onEnter);
    if (callbacks.onLeave) out.onLeave = guard(label, callbacks.onLeave);
    return out;
  }
  function exportOf(mod, name) {
    let p = null;
    try { const m = mod ? Process.findModuleByName(mod) : null; p = m ? m.findExportByName(name) : null; } catch (e) { p = null; }
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function cAttach(mod, name, callbacks) {
    const target = exportOf(mod, name);
    if (!target) { xr.log("debug", "내보내기 미발견: " + name); return false; }
    try { xr.attach(target, listener(name, callbacks)); hooked++; xr.applied(name); return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
  }
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) { missing.push([cls, sel, callbacks]); return false; }
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) { xr.log("debug", "셀렉터 미발견: " + cls + " " + sel); return false; }
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) { xr.applied(cls, sel); return true; }
      xr.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      xr.applied(cls, sel);
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "파일 기록 API 후킹 대상 미발견 (" + failed + "종 실패)" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function retryMissing() {
    const again = missing.splice(0, missing.length);
    const before = hooked;
    again.forEach(function (m) { objcAttach(m[0], m[1], m[2]); });
    return hooked - before;
  }
  function raw(p, n) {
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 2048) ? s.slice(0, n || 2048) : s; } catch (e) { return null; }
  }
  function urlPath(p) {
    if (!p || p.isNull()) return null;
    try { const u = new ObjC.Object(p); return u.isFileURL() ? u.path().toString() : null; } catch (e) { return null; }
  }
  function withPool(fn) {
    let pool = null;
    try { pool = ObjC.classes.NSAutoreleasePool.alloc().init(); } catch (e) { pool = null; }
    try { return fn(); } finally { if (pool !== null) { try { pool.release(); } catch (e) { /* 풀 해제 실패 무시 */ } } }
  }
  function homeDir() {
    try {
      const f = exportOf("Foundation", "NSHomeDirectory");
      if (f) { const h = new NativeFunction(f, "pointer", [])(); if (!h.isNull()) return new ObjC.Object(h).toString(); }
    } catch (e) { /* 아래 대체 경로 */ }
    try { return Process.getHomeDir(); } catch (e) { return ""; }
  }
  function norm(path) { return String(path || "").replace(/^[/]private(?=[/]var[/])/, "").replace(/[/]+$/, ""); }
  const HOME = norm(withPool(homeDir));
  const GROUP_RX = /^[/](var|private[/]var)[/]mobile[/]Containers[/]Shared[/]AppGroup[/][^/]+/;
  function rootOf(p) {
    // 백업 단위가 되는 컨테이너 경로: 앱 데이터 컨테이너 또는 앱 그룹 공유 컨테이너 (그 밖은 null)
    if (HOME.length > 1 && p.indexOf(HOME + "/") === 0) return HOME;
    const m = GROUP_RX.exec(p);
    return m !== null && p.length > m[0].length ? m[0] : null;
  }
  function rel(path) {
    const p = norm(path), root = rootOf(p);
    if (root === null) return p === HOME ? "~" : p;
    return (root === HOME ? "~" : "[AppGroup]") + p.slice(root.length);
  }
  function eligible(p) {
    // MASTG 규칙: tmp/ 와 Library/Caches/ 는 백업 대상이 아니다
    const root = rootOf(p);
    if (root === null) return false;
    const r = p.slice(root.length);
    return !(r === "/tmp" || r.indexOf("/tmp/") === 0 || r === "/Library/Caches" || r.indexOf("/Library/Caches/") === 0);
  }
  function nameForm(s, whole) { return (whole ? String(s) : xr.value.withoutOtherTokens(s)).replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase(); }
  function sensitiveName(s, whole) {
    // 푸시·커서·위조 방지 토큰의 이름은 비밀 이름이 아니다. whole 이면 그 이름도 본다 (마스킹 사용 시 가릴 값)
    if (!s) return false;
    const low = nameForm(s, whole);
    if (NAME_RX.test(low)) return true;
    for (const h of HINTS) { if (low.indexOf(h) >= 0) return true; }
    return false;
  }
  function sensitiveText(s, name) {
    // 기록한 내용에 읽을 수 있는 민감 값이 있는지: 모양으로 아는 값, 이름=값(plist 의 key·string 짝 포함), 개인키, 비밀값의 이름을 붙인 파일에 값 하나만 적은 내용
    if (!s) return false;
    const text = String(s).replace(/<key>([^<]{1,64})<\/key>\s*<string>([^<]*)(?:<\/string>)?/g, "$1=$2 "), stem = String(name || "").replace(/\.\w+$/, "");
    return xr.value.evident(text, name) || xr.value.paired(text, PAIR_NAME_RX, 4) || PRIVATE_KEY_RX.test(text) ||
      (PAIR_NAME_RX.test(stem) && !/[\x7b\x7d<>\x22]/.test(text) && xr.value.looksSecret(text) && xr.value.credential(stem, text.trim()));
  }
  function contentHead(p, isString) {
    // 민감 판단 전용 앞부분 (전송하지 않음): NSString 원문 또는 NSData 의 ASCII 출력 가능 구간
    if (!p || p.isNull()) return "";
    try {
      if (isString) return raw(p, 512) || "";
      const d = new ObjC.Object(p);
      const n = Math.min(Number(d.length()), 512);
      if (n <= 0) return "";
      const u8 = new Uint8Array(d.bytes().readByteArray(n));
      let out = "", cur = "";
      for (let i = 0; i < u8.length; i++) {
        const c = u8[i];
        if (c >= 0x20 && c < 0x7f) cur += String.fromCharCode(c);
        else { if (cur.length >= 4) out += cur + " "; cur = ""; }
      }
      return out + (cur.length >= 4 ? cur : "");
    } catch (e) { return ""; }
  }
  function enterWrite(tid) {
    const d = depth[tid];
    if (d && Date.now() - d.t > 5000) delete depth[tid];
    const cur = depth[tid] || (depth[tid] = { n: 0, t: Date.now() });
    cur.n++;
    return cur.n === 1;
  }
  function leaveWrite(tid) { const d = depth[tid]; if (!d) return; d.n--; if (d.n <= 0) delete depth[tid]; }
  function nested(tid) { const d = depth[tid]; return d !== undefined && d.n > 0 && Date.now() - d.t <= 5000; }

  // ---------------------------------------------------------------- 제외 속성 조회 (스크립트 스레드, 상위 디렉터리 포함)
  function excludedFlag(path) {
    const c = flagCache[path];
    if (c && Date.now() - c.t < LOOKUP_MS) return c.v;
    const v = withPool(function () {
      const url = ObjC.classes.NSURL.fileURLWithPath_(path);
      const out = Memory.alloc(Process.pointerSize);
      out.writePointer(NULL);
      if (!url.getResourceValue_forKey_error_(out, "NSURLIsExcludedFromBackupKey", NULL)) return null;
      const value = out.readPointer();
      return value.isNull() ? false : !!new ObjC.Object(value).boolValue();
    });
    flagCache[path] = { v: v, t: Date.now() };
    return v;
  }
  function exclusionOf(path) {
    // 파일 자신 또는 컨테이너 아래 상위 디렉터리 중 하나라도 제외되면 백업되지 않는다
    const root = rootOf(path) || HOME;
    let p = path;
    for (let i = 0; i < 8 && p.length > root.length; i++) {
      const v = excludedFlag(p);
      if (v === true) return { excluded: true, at: p };
      if (v === null && i === 0) return { excluded: null, at: p };
      p = p.slice(0, p.lastIndexOf("/"));
    }
    return { excluded: false, at: path };
  }
  function record(api, path, excluded, sensitive, bt, extraArgs) {
    const r = rel(path);
    const prev = registry[r];
    registry[r] = { excluded: excluded, sensitive: sensitive || (prev ? prev.sensitive : false), api: api, n: prev ? prev.n + 1 : 1 };
    dirty = true;
    if (!xr.ratelimit("backup", RATE)) return;
    const tags = [];
    if (excluded === true) tags.push("excluded");
    else {
      tags.push("backup-eligible");
      if (registry[r].sensitive) tags.push("backup-sensitive");
    }
    xr.evidence(api, [xr.maskLike(xr.trunc(r, 160)), "excluded=" + excluded].concat(extraArgs || []), { tags: tags, test: "MASTG-TEST-0298", items: ["STORAGE-09"], backtrace: bt || [] });
  }
  function drain() {
    drainTimer = null;
    const now = Date.now();
    let pending = 0;
    Object.keys(queue).forEach(function (path) {
      const q = queue[path];
      if (now - q.t < SETTLE) { pending++; return; }
      delete queue[path];
      let state = null;
      try { state = exclusionOf(path); } catch (e) { state = null; }
      if (state === null || state.excluded === null) return;   // 파일 없음 (임시 파일 이동·삭제)
      const via = state.excluded && state.at !== path ? ["excludedBy=" + xr.maskLike(xr.trunc(rel(state.at), 120))] : [];
      record(q.api, path, state.excluded, q.sensitive, q.bt, via);
    });
    if (pending > 0) schedule();
  }
  function schedule() { if (drainTimer === null) drainTimer = setTimeout(guard("drain", drain), Math.max(200, SETTLE)); }
  function enqueue(api, path, sensitive, ctx) {
    if (!path) return;
    const p = norm(path);
    if (!eligible(p)) return;
    delete flagCache[p];                                     // 다시 만들어진 파일은 이전 파일의 제외 속성을 이어받지 않는다 → 새로 조회
    const q = queue[p];
    if (q !== undefined) { q.t = Date.now(); q.sensitive = q.sensitive || sensitive; return; }
    const prev = registry[rel(p)];
    if (!(prev && prev.excluded === true) && !xr.ratelimit("queue:" + p, 1)) return;      // 제외했던 파일의 재기록은 항상 다시 확인한다
    queue[p] = { api: api, t: Date.now(), bt: xr.bt(ctx, BT), sensitive: sensitive };
    schedule();
  }

  // ---------------------------------------------------------------- ObjC 기록 API
  function apiName(cls, sel) { return (sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]"; }
  function pathArg(i) { return function (args) { return raw(args[i], 2048); }; }
  function urlArg(i) { return function (args) { return urlPath(args[i]); }; }
  function objcWrite(cls, sel, pathOf, contentOf) {
    objcAttach(cls, sel, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        this.path = pathOf(args);
        this.sensitive = contentOf ? sensitiveText(contentOf(args), String(this.path || "").replace(/^.*\//, "")) : false;
      },
      onLeave: function (retval) {
        leaveWrite(this.threadId);
        if (this.top && this.path && (retval.toInt32() & 0xff) !== 0) enqueue(apiName(cls, sel), this.path, this.sensitive, this.context);
      }
    });
  }
  function dataSelf(args) { return contentHead(args[0], false); }
  function stringSelf(args) { return contentHead(args[0], true); }
  objcWrite("NSData", "- writeToFile:atomically:", pathArg(2), dataSelf);
  objcWrite("NSData", "- writeToFile:options:error:", pathArg(2), dataSelf);
  objcWrite("NSData", "- writeToURL:atomically:", urlArg(2), dataSelf);
  objcWrite("NSData", "- writeToURL:options:error:", urlArg(2), dataSelf);
  objcWrite("NSString", "- writeToFile:atomically:encoding:error:", pathArg(2), stringSelf);
  objcWrite("NSString", "- writeToURL:atomically:encoding:error:", urlArg(2), stringSelf);
  ["NSDictionary", "NSArray"].forEach(function (cls) {
    objcWrite(cls, "- writeToFile:atomically:", pathArg(2), stringSelf);
    objcWrite(cls, "- writeToURL:atomically:", urlArg(2), stringSelf);
    objcWrite(cls, "- writeToURL:error:", urlArg(2), stringSelf);
  });
  objcWrite("NSFileManager", "- createFileAtPath:contents:attributes:", pathArg(2), function (args) { return contentHead(args[3], false); });
  objcWrite("NSFileManager", "- copyItemAtPath:toPath:error:", pathArg(3), null);
  objcWrite("NSFileManager", "- moveItemAtPath:toPath:error:", pathArg(3), null);
  objcWrite("NSFileManager", "- copyItemAtURL:toURL:error:", urlArg(3), null);
  objcWrite("NSFileManager", "- moveItemAtURL:toURL:error:", urlArg(3), null);
  objcWrite("NSFileManager", "- replaceItemAtURL:withItemAtURL:backupItemName:options:resultingItemURL:error:", urlArg(2), null);
  objcWrite("NSKeyedArchiver", "+ archiveRootObject:toFile:", pathArg(3), null);
  objcAttach("NSFileHandle", "+ fileHandleForWritingAtPath:", {
    onEnter: function (args) { this.top = enterWrite(this.threadId); this.path = this.top ? raw(args[2], 2048) : null; },
    onLeave: function (retval) { leaveWrite(this.threadId); if (this.top && this.path && !retval.isNull()) enqueue("+[NSFileHandle fileHandleForWritingAtPath:]", this.path, false, this.context); }
  });
  objcAttach("NSFileManager", "- URLForDirectory:inDomain:appropriateForURL:create:error:", {
    onEnter: function (args) { this.dir = args[2].toInt32(); },
    onLeave: function (retval) {
      // 파일이 놓일 위치 (요약 파일에만 기록, 판정 증적 아님)
      const name = DIRS[this.dir];
      if (!name || retval.isNull()) return;
      const p = urlPath(retval);
      if (p && dirs[name] !== rel(p)) { dirs[name] = rel(p); dirty = true; }
    }
  });

  // ---------------------------------------------------------------- 제외 속성 설정·조회
  function boolOf(p) { if (!p || p.isNull()) return false; try { return !!new ObjC.Object(p).boolValue(); } catch (e) { return null; } }
  function noteExplicit(api, path, value, ctx) {
    if (!path || value === null) return;
    const p = norm(path);
    flagCache[p] = { v: value, t: Date.now() };
    if (rootOf(p) === null && p !== HOME) return;
    delete queue[p];
    record(api, p, value, false, xr.bt(ctx, BT), ["explicit=" + value]);
  }
  objcAttach("NSURL", "- setResourceValue:forKey:error:", {
    onEnter: function (args) {
      this.hit = raw(args[3], 64) === "NSURLIsExcludedFromBackupKey";
      if (!this.hit) return;
      this.value = boolOf(args[2]);
      this.path = urlPath(args[0]);
    },
    onLeave: function (retval) { if (this.hit && (retval.toInt32() & 0xff) !== 0) noteExplicit("-[NSURL setResourceValue:forKey:error:]", this.path, this.value, this.context); }
  });
  objcAttach("NSURL", "- setResourceValues:error:", {
    onEnter: function (args) {
      this.hit = false;
      try {
        if (args[2].isNull()) return;
        const v = new ObjC.Object(args[2]).objectForKey_("NSURLIsExcludedFromBackupKey");
        if (v === null) return;
        this.hit = true;
        this.value = !!v.boolValue();
        this.path = urlPath(args[0]);
      } catch (e) { this.hit = false; }
    },
    onLeave: function (retval) { if (this.hit && (retval.toInt32() & 0xff) !== 0) noteExplicit("-[NSURL setResourceValues:error:]", this.path, this.value, this.context); }
  });
  objcAttach("NSURL", "- getResourceValue:forKey:error:", {
    onEnter: function (args) {
      // 앱의 제외 속성 조회는 요약 파일에만 남긴다
      if (raw(args[3], 64) !== "NSURLIsExcludedFromBackupKey") return;
      const p = urlPath(args[0]);
      if (!p) return;
      const r = rel(p);
      const e = registry[r] || (registry[r] = { excluded: "unknown", sensitive: false, api: "getResourceValue", n: 0 });
      e.checked = true;
      dirty = true;
    }
  });

  // ---------------------------------------------------------------- NSUserDefaults (cfprefsd 가 대신 기록하므로 파일 기록 훅에 나타나지 않는다)
  function defaultsWrite(sel, keyIdx) {
    objcAttach("NSUserDefaults", sel, {
      onEnter: function (args) {
        if (!enterWrite(this.threadId)) return;
        const key = raw(args[keyIdx], 120) || "?";
        if (/^(com\.apple\.|Apple[A-Z]|NS[A-Z]|AK[A-Z]|WebKit)/.test(key) || !xr.once("defaults:" + key)) return;      // 시스템 프레임워크의 키 제외, 키마다 1회
        if (!xr.ratelimit("defaults", RATE)) return;
        xr.evidence("-[NSUserDefaults " + sel.slice(2) + "]", ["Library/Preferences", "key=" + xr.maskLike(xr.trunc(key, 60)), "excluded=false"],
          { tags: ["backup-eligible"], test: "MASTG-TEST-0298", items: ["STORAGE-09"], backtrace: xr.bt(this.context, BT) });
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  }
  ["- setObject:forKey:", "- setURL:forKey:", "- setBool:forKey:", "- setInteger:forKey:"].forEach(function (sel) { defaultsWrite(sel, 3); });
  ["- setFloat:forKey:", "- setDouble:forKey:"].forEach(function (sel) { defaultsWrite(sel, 2); });   // 실수 인자는 부동소수점 레지스터

  // ---------------------------------------------------------------- iCloud 키-값 저장소
  function kvsWrite(sel, keyIdx, valueIdx) {
    objcAttach("NSUbiquitousKeyValueStore", sel, {
      onEnter: function (args) {
        if (!xr.ratelimit("kvs", RATE)) return;
        const key = raw(args[keyIdx], 120) || "?";
        const value = valueIdx >= 0 ? (raw(args[valueIdx], 256) || "") : "";
        const tags = ["icloud-kvs"];
        const named = sensitiveName(key), flagged = value.length >= 4 && (sensitiveText(value, key) || (NAME_RX.test(nameForm(key)) && xr.value.credential(key, value)));
        if (flagged) tags.push("backup-sensitive");
        const note = flagged ? "" : xr.value.doubt(value, key, named);
        const shown = valueIdx < 0 ? "<primitive>" : (xr.mask !== "off" && (flagged || sensitiveName(key, true) || sensitiveName(value, true) || xr.looksSensitive(value)) ? "<masked:" + value.length + ">" : xr.maskLike(xr.trunc(value, 48)));
        xr.evidence("-[NSUbiquitousKeyValueStore " + sel.slice(2) + "]", ["key=" + xr.maskLike(xr.trunc(key, 60)), "value=" + shown].concat(note ? [note] : []),
          { tags: tags, test: "MASTG-TEST-0298", items: ["STORAGE-09"], backtrace: xr.bt(this.context, BT) });
      }
    });
  }
  ["- setObject:forKey:", "- setString:forKey:", "- setData:forKey:", "- setArray:forKey:", "- setDictionary:forKey:"].forEach(function (sel) { kvsWrite(sel, 3, 2); });
  ["- setBool:forKey:", "- setLongLong:forKey:"].forEach(function (sel) { kvsWrite(sel, 3, -1); });
  kvsWrite("- setDouble:forKey:", 2, -1);   // double 인자는 부동소수점 레지스터 → 키는 args[2]

  // ---------------------------------------------------------------- POSIX (ObjC 기록 내부 호출 제외)
  function posixWrite(api, pathPtr, flags, tid, ctx) {
    if ((flags & WRITE_FLAGS) === 0 || nested(tid)) return;
    let path;
    try { path = pathPtr.readUtf8String(); } catch (e) { return; }
    if (path && !/-(wal|shm|journal)$/.test(path)) enqueue(api, path, false, ctx);
  }
  if (POSIX) {
    cAttach("libsystem_kernel.dylib", "open", { onEnter: function (args) { posixWrite("open", args[0], args[1].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "openat", { onEnter: function (args) { posixWrite("openat", args[1], args[2].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_c.dylib", "fopen", {
      onEnter: function (args) {
        let mode = "";
        try { mode = args[1].readUtf8String() || ""; } catch (e) { mode = ""; }
        if (/[wa+]/.test(mode)) posixWrite("fopen(" + mode + ")", args[0], O_WRONLY, this.threadId, this.context);
      }
    });
    // 임시 파일을 쓴 뒤 이름을 바꿔 덮어쓰는 저장: 새 파일이므로 대상 경로의 제외 속성을 다시 확인한다
    ["rename", "renamex_np"].forEach(function (name) {
      cAttach("libsystem_kernel.dylib", name, { onEnter: function (args) { posixWrite(name, args[1], O_WRONLY, this.threadId, this.context); } });
    });
  }

  // ---------------------------------------------------------------- 최종 상태 요약 (주기 파일 증적)
  function utf8(text) {
    const out = [];
    for (let i = 0; i < text.length; i++) {
      let c = text.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
        const d = text.charCodeAt(i + 1);
        if (d >= 0xdc00 && d <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00); i++; }
      }
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out).buffer;
  }
  function sendSummary() {
    if (!dirty) return;
    dirty = false;
    const lines = Object.keys(registry).sort().map(function (r) {
      const e = registry[r];
      return xr.maskLike(r) + "\texcluded=" + e.excluded + (e.sensitive ? "\tsensitive_value" : "") + (e.checked ? "\tchecked" : "") + "\tapi=" + e.api;
    });
    const dirLines = Object.keys(dirs).sort().map(function (k) { return k + "\t" + xr.maskLike(dirs[k]); });
    xr.file("backup_eligible.txt", "text/plain", utf8("# 백업 대상 디렉터리 기록 파일과 제외 속성 최종 상태\n" + lines.join("\n") + "\n# 조회된 표준 디렉터리\n" + dirLines.join("\n") + "\n"),
      { note: "백업 대상 디렉터리 기록 파일과 NSURLIsExcludedFromBackupKey 최종 상태", items: ["STORAGE-09"], test: "MASTG-TEST-0298" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["NSData - writeToFile:options:error:", "NSData - writeToURL:options:error:", "NSFileManager - createFileAtPath:contents:attributes:",
    "NSURL - setResourceValue:forKey:error:", "NSUserDefaults - setObject:forKey:"]);
  if (POSIX) xr.require(["open", "openat", "fopen", "rename"]);
  report();
  function retry() { if (retryMissing() > 0) report(); }
  setTimeout(guard("retry", retry), 3000);
  setInterval(guard("retry", function () { if (missing.length > 0) retry(); }), 15000);      // 늦게 올라오는 프레임워크의 클래스
})();
