// @xraygun name: debugger_detection_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: RESILIENCE-18
// @xraygun tests: MASTG-TEST-0353
// @xraygun autorun: true
// @xraygun priority: 60
// @xraygun bridges: java
// @xraygun params: {"rate": 20, "backtrace_frames": 6}
// @xraygun description: 디버거 탐지 기법 호출 관측 (Debug.isDebuggerConnected/waitingForDebugger/threadCpuTimeNanos, ptrace, fork, /proc/self/status TracerPid 읽기, prctl, mDebugMode 리플렉션), 존재 기반 증적
// @xraygun version: 1
//
// MASTG-TEST-0353 (runtime use of debugging detection APIs, MASTG-DEMO-0115/0116, MASTG-KNOW-0028). The procfs part tracks the file
// descriptors (open/openat) and FILE pointers (fopen) of /proc/<pid>/status-like paths and scans the buffers returned by read/fgets
// for TracerPid, so the value the app compared is recorded; ptrace requests are decoded; fork is reported on the parent side only.
// Inline syscalls bypass the libc hooks (expected false negative). The script never changes a return value.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const PKG = String(xr.package || "");
  const PROC_RX = /^\/proc\/(self|\d+)\/(status|stat|wchan|cmdline|task\/\d+\/(status|stat))$|^\/proc\/net\/tcp6?$/;
  const PTRACE = { "0": "PTRACE_TRACEME", "16": "PTRACE_ATTACH", "17": "PTRACE_DETACH", "7": "PTRACE_CONT", "12": "PTRACE_GETREGS", "16896": "PTRACE_SEIZE" };
  const FRAMEWORK_RX = /^(android\.|androidx\.|com\.android\.|java\.|javax\.|kotlin|dalvik\.|libcore\.|sun\.|org\.chromium\.|com\.google\.android\.gms\.)/;
  const fdPaths = {};            // fd → procfs path (open/openat)
  const filePaths = {};          // FILE* → procfs path (fopen)
  const javaCheckAt = {};        // tid → Date.now() of the last Java-level check (suppresses the duplicate libc event)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function dbgCheck(api, args, kind, ret, frames) {
    if (!xr.ratelimit("dbg-check", RATE)) return;
    const tags = kind ? ["dbg-check", kind] : ["dbg-check"];
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0353", items: ["RESILIENCE-18"], backtrace: frames || xr.bt(undefined, BT) });
  }
  function appFrames(frames) {
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^at\s+/, "");
      if (PKG && f.indexOf(PKG) === 0) return true;
      if (!PKG && !FRAMEWORK_RX.test(f)) return true;
    }
    return false;
  }
  function scanBuffer(ptr, length, path, api) {
    let text = "";
    try { text = ptr.readUtf8String(Math.min(length, 4096)) || ""; } catch (e) { try { text = ptr.readCString(Math.min(length, 4096)) || ""; } catch (e2) { return; } }
    const m = /TracerPid:\s*(\d+)/.exec(text);
    if (m) { dbgCheck(api, [path, "TracerPid=" + m[1]], "dbg-check-procfs", "len=" + length, []); return; }
    if (/\/proc\/net\/tcp/.test(path)) {
      const jdwp = /:21FC\b/.test(text) || /:21FC /.test(text);
      dbgCheck(api, [path, jdwp ? "jdwp_port_8700_listed" : "scanned"], "dbg-check-procfs", "len=" + length, []);
    }
  }

  Java.perform(function () {
    const Debug = xr.javaUse("android.os.Debug");
    if (!Debug) { xr.progress("unsupported", { detail: "android.os.Debug 클래스 미발견" }); return; }
    ["isDebuggerConnected", "waitingForDebugger"].forEach(function (m) {
      javaHook(Debug, m, function (args, ret) { dbgCheck("android.os.Debug." + m, [], "dbg-check-api", String(ret)); });
    });
    javaHook(Debug, "threadCpuTimeNanos", function (args, ret) {
      if (!xr.ratelimit("timing", 2)) return;
      const frames = xr.bt(undefined, BT);
      if (!appFrames(frames)) return;
      dbgCheck("android.os.Debug.threadCpuTimeNanos", [], "dbg-check-timing", xr.str(ret), frames);
    });
    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    javaHook(ContextImpl, "getApplicationInfo", function (args, ret) {
      if (!xr.ratelimit("appinfo", 2)) return;
      const frames = xr.bt(undefined, 4);
      if (!appFrames(frames)) return;
      let debuggable = "?";
      try { debuggable = String((Number(ret.flags.value) & 2) !== 0); } catch (e) { debuggable = "?"; }
      dbgCheck("android.content.Context.getApplicationInfo", ["FLAG_DEBUGGABLE=" + debuggable], "dbg-check-api", "ApplicationInfo", frames);
    });
    const Class = xr.javaUse("java.lang.Class");
    javaHook(Class, "getDeclaredField", function (args, ret, self) {
      const name = String(args[0]);
      if (!/^(mDebugMode|mDebuggable|DEBUG_ENABLED|debugMode)$/.test(name)) return;
      let owner = "?";
      try { owner = String(self.getName()); } catch (e) { owner = "?"; }
      dbgCheck("java.lang.Class.getDeclaredField", [owner, name], "dbg-check-api", "field");
    });
    const File = xr.javaUse("java.io.File");
    javaHook(File, "$init", function (args) {
      let path = null;
      try {
        if (args.length === 1) path = String(args[0]);
        else if (typeof args[0] === "string") path = String(args[0]) + "/" + String(args[1]);
        else if (args[0] != null && args[0].getPath) path = String(args[0].getPath()) + "/" + String(args[1]);
      } catch (e) { path = null; }
      if (!path || !PROC_RX.test(path)) return;
      javaCheckAt[Process.getCurrentThreadId()] = Date.now();
      dbgCheck("java.io.File.$init", [path], "dbg-check-procfs", "constructed");
    });

    const libc = Process.findModuleByName("libc.so");
    function attach(name, callbacks) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try { Interceptor.attach(target, callbacks); hooked++; } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attach("ptrace", {
      onEnter: function (args) { this.request = args[0].toInt32(); this.pid = args[1].toInt32(); },
      onLeave: function (retval) {
        const r = String(this.request);
        dbgCheck("libc.ptrace", ["request=" + (PTRACE[r] || "request") + "(" + r + ")", "pid=" + this.pid], "dbg-check-ptrace", "ret=" + retval.toInt32(), []);
      }
    });
    attach("fork", {
      onLeave: function (retval) {
        const pid = retval.toInt32();
        if (pid <= 0 || !xr.ratelimit("fork", 2)) return;      // child side and failures are not reported
        dbgCheck("libc.fork", [], "dbg-check-fork", "child=" + pid, []);
      }
    });
    attach("prctl", {
      onEnter: function (args) { this.option = args[0].toInt32(); this.arg2 = args[1].toInt32(); },
      onLeave: function (retval) {
        if (this.option !== 4) return;      // PR_SET_DUMPABLE
        dbgCheck("libc.prctl", ["PR_SET_DUMPABLE", "value=" + this.arg2], "dbg-check-api", "ret=" + retval.toInt32(), []);
      }
    });
    function attachOpen(name, pathIndex) {
      attach(name, {
        onEnter: function (args) {
          this.path = null;
          let path = null;
          try { path = args[pathIndex].readUtf8String(); } catch (e) { return; }
          if (path && PROC_RX.test(path)) this.path = path;
        },
        onLeave: function (retval) {
          if (this.path == null) return;
          const fd = retval.toInt32();
          if (fd >= 0) fdPaths[fd] = this.path;
          const t = javaCheckAt[this.threadId];
          if (t !== undefined && Date.now() - t < 50) return;
          dbgCheck("libc." + name, [this.path], "dbg-check-procfs", "fd=" + fd, []);
        }
      });
    }
    attachOpen("open", 0);
    attachOpen("openat", 1);
    attach("read", {
      onEnter: function (args) {
        this.path = null;
        const fd = args[0].toInt32();
        const path = fdPaths[fd];
        if (path === undefined) return;
        this.path = path; this.buf = args[1];
      },
      onLeave: function (retval) {
        if (this.path == null) return;
        const n = retval.toInt32();
        if (n > 0) scanBuffer(this.buf, n, this.path, "libc.read");
      }
    });
    attach("close", {
      onEnter: function (args) { const fd = args[0].toInt32(); if (fdPaths[fd] !== undefined) delete fdPaths[fd]; }
    });
    attach("fopen", {
      onEnter: function (args) {
        this.path = null;
        let path = null;
        try { path = args[0].readUtf8String(); } catch (e) { return; }
        if (path && PROC_RX.test(path)) this.path = path;
      },
      onLeave: function (retval) {
        if (this.path == null) return;
        if (!retval.isNull()) filePaths[retval.toString()] = this.path;
        dbgCheck("libc.fopen", [this.path], "dbg-check-procfs", retval.isNull() ? "null" : "FILE", []);
      }
    });
    attach("fgets", {
      onEnter: function (args) {
        this.path = null;
        const path = filePaths[args[2].toString()];
        if (path === undefined) return;
        this.path = path; this.buf = args[0]; this.size = args[1].toInt32();
      },
      onLeave: function (retval) {
        if (this.path == null || retval.isNull()) return;
        scanBuffer(this.buf, this.size, this.path, "libc.fgets");
      }
    });
    attach("fclose", {
      onEnter: function (args) { const key = args[0].toString(); if (filePaths[key] !== undefined) delete filePaths[key]; }
    });
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
