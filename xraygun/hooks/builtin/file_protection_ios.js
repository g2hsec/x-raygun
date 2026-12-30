// @xraygun name: file_protection_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: STORAGE-02
// @xraygun tests: MASTG-TEST-0299
// @xraygun autorun: true
// @xraygun priority: 12
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "settle_ms": 500, "lookup_interval_ms": 30000, "posix": true, "summary_seconds": 60, "backtrace_frames": 6}
// @xraygun description: 앱 기록 파일의 NSFileProtectionKey 수집: 기록 옵션 비트·속성 사전·Core Data 옵션·NSURL 자원 값·디렉터리 속성 지정과 기록 직후 attributesOfItemAtPath 조회로 보호 클래스 태그
// @xraygun version: 1
//
// Runtime variant of MASTG-TEST-0299 (data protection classes for files in private storage). Explicit classes (NSDataWritingOptions
// protection bits, NSFileProtectionKey attributes, NSPersistentStoreFileProtectionKey, NSURLFileProtectionKey, directory attributes) are
// reported at the call; every other observed write is followed by one read-only attributesOfItemAtPath:error: lookup, done later on the
// script thread (never on the app thread) at most once per path per lookup_interval_ms. Paths are shown relative to the data container
// (masked unless mask_mode is off); file contents are never read. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const SETTLE = Number(P.settle_ms === undefined ? 500 : P.settle_ms);
  const LOOKUP_MS = Number(P.lookup_interval_ms || 30000);
  const POSIX = P.posix !== false;
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const CLASS_TAG = { NSFileProtectionNone: "protection-none", NSFileProtectionComplete: "complete", NSFileProtectionCompleteUnlessOpen: "complete-unless-open",
    NSFileProtectionCompleteUntilFirstUserAuthentication: "until-first-auth" };
  // NSDataWritingOptions 보호 비트 (NSDataWritingFileProtectionMask = 0xf0000000)
  const OPTION_CLASS = { 1: "NSFileProtectionNone", 2: "NSFileProtectionComplete", 3: "NSFileProtectionCompleteUnlessOpen",
    4: "NSFileProtectionCompleteUntilFirstUserAuthentication", 5: "NSFileProtectionCompleteWhenUserInactive" };
  const O_CREAT = 0x200;
  const depth = {};         // tid → { n, t } ObjC 수준 기록 중첩 (내부 open 중복 제거)
  const queue = {};         // path → { api, t, bt } 조회 대기
  const lastLookup = {};    // path → Date.now()
  const registry = {};      // rel path → { cls, source, n }
  const missing = [];
  const attachedImps = {};
  let drainTimer = null;
  let dirty = false;
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }
  const JS_TID = Process.getCurrentThreadId();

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
  function norm(path) { return String(path || "").replace(/^[/]private(?=[/]var[/])/, ""); }
  const HOME = norm(withPool(homeDir));
  const GROUP_ROOT = "/var/mobile/Containers/Shared/AppGroup/";
  function inContainer(p) { return (HOME.length > 1 && p.indexOf(HOME) === 0) || p.indexOf(GROUP_ROOT) === 0; }
  function rel(path) {
    const p = norm(path);
    if (HOME.length > 1 && p.indexOf(HOME) === 0) return "~" + p.slice(HOME.length);
    if (p.indexOf(GROUP_ROOT) === 0) return "[AppGroup]/" + p.slice(GROUP_ROOT.length).replace(/^[^/]*[/]?/, "");
    return p;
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

  // ---------------------------------------------------------------- 보고·지연 조회
  function emit(api, path, cls, source, bt) {
    const p = norm(path);
    const r = rel(p);
    const prev = registry[r];
    registry[r] = { cls: cls, source: source, n: prev ? prev.n + 1 : 1 };
    dirty = true;
    if (!xr.ratelimit("protection", RATE)) return;
    const tag = CLASS_TAG[cls];
    const tags = tag ? [tag] : [];
    xr.evidence(api, [xr.maskLike(xr.trunc(r, 160)), "protection=" + cls, "source=" + source], { tags: tags, test: "MASTG-TEST-0299", items: ["STORAGE-02"], backtrace: bt || [] });
  }
  function lookupClass(path) {
    return withPool(function () {
      const attrs = ObjC.classes.NSFileManager.defaultManager().attributesOfItemAtPath_error_(path, NULL);
      if (attrs === null) return null;
      const v = attrs.objectForKey_("NSFileProtectionKey");
      return v === null ? "unknown" : v.toString();
    });
  }
  function drain() {
    drainTimer = null;
    const now = Date.now();
    let pending = 0;
    Object.keys(queue).forEach(function (path) {
      const q = queue[path];
      if (now - q.t < SETTLE) { pending++; return; }
      delete queue[path];
      let cls = null;
      try { cls = lookupClass(path); } catch (e) { cls = null; }
      if (cls === null) return;   // 파일 없음 (임시 파일 이동·삭제)
      emit(q.api, path, cls, "attributesOfItemAtPath", q.bt);
    });
    if (pending > 0) schedule();
  }
  function schedule() { if (drainTimer === null) drainTimer = setTimeout(guard("drain", drain), Math.max(100, SETTLE)); }
  function enqueue(api, path, ctx) {
    if (!path) return;
    const p = norm(path);
    if (!inContainer(p) || /-(wal|shm|journal)$/.test(p)) return;
    const now = Date.now();
    if (queue[p] !== undefined) { queue[p].t = now; return; }
    if (lastLookup[p] !== undefined && now - lastLookup[p] < LOOKUP_MS) return;
    lastLookup[p] = now;
    queue[p] = { api: api, t: now, bt: xr.bt(ctx, BT) };
    schedule();
  }
  function explicitClass(api, path, cls, source, ctx) {
    if (!path || !cls) return;
    const p = norm(path);
    if (!inContainer(p)) return;
    lastLookup[p] = Date.now();
    delete queue[p];
    emit(api, p, cls, source, xr.bt(ctx, BT));
  }
  function dictClass(p, key) {
    if (!p || p.isNull()) return null;
    try { const v = new ObjC.Object(p).objectForKey_(key); return v === null ? null : v.toString(); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- ObjC 기록 API
  function apiName(cls, sel) { return (sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]"; }
  function pathArg(i) { return function (args) { return raw(args[i], 2048); }; }
  function urlArg(i) { return function (args) { return urlPath(args[i]); }; }
  function plainWrite(cls, sel, pathOf) {
    objcAttach(cls, sel, {
      onEnter: function (args) { this.top = enterWrite(this.threadId); this.path = this.top ? pathOf(args) : null; },
      onLeave: function (retval) {
        leaveWrite(this.threadId);
        if (this.top && this.path && (retval.toInt32() & 0xff) !== 0) enqueue(apiName(cls, sel), this.path, this.context);
      }
    });
  }
  function optionWrite(cls, sel, pathOf) {
    objcAttach(cls, sel, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        this.path = this.top ? pathOf(args) : null;
        this.options = args[3].toUInt32();
      },
      onLeave: function (retval) {
        leaveWrite(this.threadId);
        if (!this.top || !this.path || (retval.toInt32() & 0xff) === 0) return;
        const cls2 = OPTION_CLASS[(this.options >>> 28) & 0xf];
        if (cls2) explicitClass(apiName(cls, sel), this.path, cls2, "writeOptions", this.context);
        else enqueue(apiName(cls, sel), this.path, this.context);
      }
    });
  }
  optionWrite("NSData", "- writeToFile:options:error:", pathArg(2));
  optionWrite("NSData", "- writeToURL:options:error:", urlArg(2));
  plainWrite("NSData", "- writeToFile:atomically:", pathArg(2));
  plainWrite("NSData", "- writeToURL:atomically:", urlArg(2));
  plainWrite("NSString", "- writeToFile:atomically:encoding:error:", pathArg(2));
  plainWrite("NSString", "- writeToURL:atomically:encoding:error:", urlArg(2));
  ["NSDictionary", "NSArray"].forEach(function (cls) {
    plainWrite(cls, "- writeToFile:atomically:", pathArg(2));
    plainWrite(cls, "- writeToURL:atomically:", urlArg(2));
    plainWrite(cls, "- writeToURL:error:", urlArg(2));
  });
  plainWrite("NSKeyedArchiver", "+ archiveRootObject:toFile:", pathArg(3));
  plainWrite("NSFileManager", "- copyItemAtPath:toPath:error:", pathArg(3));
  plainWrite("NSFileManager", "- moveItemAtPath:toPath:error:", pathArg(3));
  plainWrite("NSFileManager", "- copyItemAtURL:toURL:error:", urlArg(3));
  plainWrite("NSFileManager", "- moveItemAtURL:toURL:error:", urlArg(3));
  objcAttach("NSFileManager", "- createFileAtPath:contents:attributes:", {
    onEnter: function (args) {
      this.top = enterWrite(this.threadId);
      this.path = this.top ? raw(args[2], 2048) : null;
      this.cls = this.top ? dictClass(args[4], "NSFileProtectionKey") : null;
    },
    onLeave: function (retval) {
      leaveWrite(this.threadId);
      if (!this.top || !this.path || (retval.toInt32() & 0xff) === 0) return;
      if (this.cls) explicitClass("-[NSFileManager createFileAtPath:contents:attributes:]", this.path, this.cls, "attributes", this.context);
      else enqueue("-[NSFileManager createFileAtPath:contents:attributes:]", this.path, this.context);
    }
  });
  objcAttach("NSFileManager", "- setAttributes:ofItemAtPath:error:", {
    onEnter: function (args) { this.cls = dictClass(args[2], "NSFileProtectionKey"); this.path = this.cls ? raw(args[3], 2048) : null; },
    onLeave: function (retval) {
      if (this.cls && this.path && (retval.toInt32() & 0xff) !== 0) explicitClass("-[NSFileManager setAttributes:ofItemAtPath:error:]", this.path, this.cls, "setAttributes", this.context);
    }
  });
  [["- createDirectoryAtPath:withIntermediateDirectories:attributes:error:", false], ["- createDirectoryAtURL:withIntermediateDirectories:attributes:error:", true]].forEach(function (pair) {
    objcAttach("NSFileManager", pair[0], {
      onEnter: function (args) {
        this.cls = dictClass(args[4], "NSFileProtectionKey");
        this.path = this.cls ? (pair[1] ? urlPath(args[2]) : raw(args[2], 2048)) : null;
      },
      onLeave: function (retval) {
        // 디렉터리 보호 클래스는 이후 새 파일의 기본값이 된다
        if (this.cls && this.path && (retval.toInt32() & 0xff) !== 0) explicitClass(apiName("NSFileManager", pair[0]), this.path, this.cls, "directoryAttributes", this.context);
      }
    });
  });
  objcAttach("NSURL", "- setResourceValue:forKey:error:", {
    onEnter: function (args) {
      this.cls = null;
      if (raw(args[3], 64) !== "NSURLFileProtectionKey") return;
      this.cls = raw(args[2], 80);
      this.path = urlPath(args[0]);
    },
    onLeave: function (retval) {
      if (this.cls && this.path && (retval.toInt32() & 0xff) !== 0) explicitClass("-[NSURL setResourceValue:forKey:error:]", this.path, this.cls, "resourceValue", this.context);
    }
  });
  objcAttach("NSURL", "- setResourceValues:error:", {
    onEnter: function (args) { this.cls = dictClass(args[2], "NSURLFileProtectionKey"); this.path = this.cls ? urlPath(args[0]) : null; },
    onLeave: function (retval) {
      if (this.cls && this.path && (retval.toInt32() & 0xff) !== 0) explicitClass("-[NSURL setResourceValues:error:]", this.path, this.cls, "resourceValues", this.context);
    }
  });
  objcAttach("NSFileHandle", "+ fileHandleForWritingAtPath:", {
    onEnter: function (args) { this.top = enterWrite(this.threadId); this.path = this.top ? raw(args[2], 2048) : null; },
    onLeave: function (retval) { leaveWrite(this.threadId); if (this.top && this.path && !retval.isNull()) enqueue("+[NSFileHandle fileHandleForWritingAtPath:]", this.path, this.context); }
  });
  objcAttach("NSPersistentStoreCoordinator", "- addPersistentStoreWithType:configuration:URL:options:error:", {
    onEnter: function (args) { this.path = urlPath(args[4]); this.cls = dictClass(args[5], "NSPersistentStoreFileProtectionKey"); },
    onLeave: function (retval) {
      if (!this.path || retval.isNull()) return;
      const api = "-[NSPersistentStoreCoordinator addPersistentStoreWithType:configuration:URL:options:error:]";
      if (this.cls) explicitClass(api, this.path, this.cls, "storeOptions", this.context);
      else enqueue(api, this.path, this.context);
    }
  });

  // ---------------------------------------------------------------- POSIX 생성 (ObjC 기록 내부 호출 제외)
  function posixCreate(api, pathPtr, flags, tid, ctx) {
    if ((flags & O_CREAT) === 0 || nested(tid)) return;
    let path;
    try { path = pathPtr.readUtf8String(); } catch (e) { return; }
    if (path) enqueue(api, path, ctx);
  }
  if (POSIX) {
    cAttach("libsystem_kernel.dylib", "open", { onEnter: function (args) { posixCreate("open", args[0], args[1].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "openat", { onEnter: function (args) { posixCreate("openat", args[1], args[2].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "open_dprotected_np", {
      onEnter: function (args) { posixCreate("open_dprotected_np(class=" + args[2].toInt32() + ")", args[0], args[1].toInt32() | O_CREAT, this.threadId, this.context); }
    });
  }

  // ---------------------------------------------------------------- 보호 클래스 목록 (주기 파일 증적)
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
    const lines = Object.keys(registry).sort().map(function (r) { const e = registry[r]; return xr.maskLike(r) + "\t" + e.cls + "\tsource=" + e.source + "\tobserved=" + e.n; });
    xr.file("file_protection.txt", "text/plain", utf8("# 기록 파일별 NSFileProtectionKey (마지막 관측값)\n" + lines.join("\n") + "\n"),
      { note: "기록 파일별 데이터 보호 클래스 (마지막 관측값, objection ls 대조용)", items: ["STORAGE-02"], test: "MASTG-TEST-0299" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["NSData - writeToFile:options:error:", "NSData - writeToURL:options:error:", "NSString - writeToFile:atomically:encoding:error:", "NSFileManager - createFileAtPath:contents:attributes:",
    "NSFileManager - setAttributes:ofItemAtPath:error:"]);
  if (POSIX) xr.require(["open", "openat"]);
  report();
  function retry() { if (retryMissing() > 0) report(); }
  setTimeout(guard("retry", retry), 3000);
  setInterval(guard("retry", function () { if (missing.length > 0) retry(); }), 15000);      // 늦게 올라오는 프레임워크의 클래스
})();
