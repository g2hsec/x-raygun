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
// Inline syscalls bypass the libc hooks (expected false negative). The script never changes a return value. The framework itself calls
// getApplicationInfo and threadCpuTimeNanos many times a second: the caller is looked up for at most CALLER_RATE calls a second and the
// rest are reported as not examined (progress detail), not as dropped evidence.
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
  const tracerLine = {};         // FILE* → 마지막 fgets 가 돌려준 TracerPid 행의 값
  const javaCheckAt = {};        // tid → Date.now() of the last Java-level check (suppresses the duplicate libc event)
  const CALLER_RATE = 25;        // 호출자 확인용 스택 수집의 API 별 초당 상한 (앱 스레드에서 스택을 만드는 비용 제한)
  const callerTokens = {};       // API → 남은 확인 횟수와 마지막 시각
  const unexamined = {};         // API → 호출자를 확인하지 못한 호출 수
  let unexaminedPending = false, installed = false;
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function dbgCheck(api, args, kind, ret, frames, general, addr) {
    // general: 디버거 탐지가 아닌 용도로도 쓰이는 호출, addr: libc 함수의 호출 지점. 앱의 로직이 불렀다고 볼 수 없는 호출(xr.generalCaller)과 함께
    // 증적은 남기되 탐지 로직 존재의 근거로는 세지 않는다 (undetermined)
    if (!xr.ratelimit(general ? "dbgGeneral" : "dbg-check", RATE)) return;
    const stack = frames || xr.bt(undefined, BT);
    const tags = kind ? ["dbg-check", kind] : ["dbg-check"];
    if (general || xr.generalCaller(stack, addr)) tags.push("undetermined");
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0353", items: ["RESILIENCE-18"], backtrace: stack });
  }
  // 상태 파일은 메모리·스레드 통계, stat·cmdline 은 CPU 시간·프로세스 이름, net/tcp 는 연결 목록을 읽을 때도 연다: 여는 것만으로는 TracerPid 비교가 아니다
  function generalProc(path) { return !/[/]wchan$/.test(path); }
  function appFrames(frames) {
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^at\s+/, "");
      if (PKG && f.indexOf(PKG) === 0) return true;
      if (!PKG && !FRAMEWORK_RX.test(f)) return true;
    }
    return false;
  }
  function progressUnexamined() {
    unexaminedPending = false;
    if (!installed) return;
    const shown = Object.keys(unexamined).map(function (api) { return api + " " + unexamined[api] + "건"; }).join(", ");
    xr.progress("hooked", { hooked: hooked, failed: failed, detail: "호출자 미확인: " + shown + " (초당 확인 상한 " + CALLER_RATE + "건 초과)" });
  }
  function examined(api) {
    const now = Date.now(), t = callerTokens[api] || (callerTokens[api] = { left: CALLER_RATE, last: now });
    t.left = Math.min(CALLER_RATE, t.left + (now - t.last) / 1000 * CALLER_RATE);
    t.last = now;
    if (t.left >= 1) { t.left -= 1; return true; }
    unexamined[api] = (unexamined[api] || 0) + 1;
    if (!unexaminedPending) { unexaminedPending = true; setTimeout(progressUnexamined, 30000); }
    return false;
  }
  function appCall(api, depth) {
    // 프레임워크도 자주 부르는 API: 앱의 호출로 확인한 것만 초당 2건 상한을 쓴다 (먼저 제한하면 프레임워크 호출이 앱의 호출을 밀어낸다)
    if (!examined(api)) return null;
    const frames = xr.bt(undefined, depth);
    return appFrames(frames) && xr.ratelimit("app:" + api, 2) ? frames : null;
  }
  function scanBuffer(ptr, length, path, api, addr) {
    // 읽은 내용에 TracerPid 가 있어도 비교 여부는 보이지 않는다 (undetermined). 행 단위로 읽다가 이 행에서 멈춘 경우는 fclose 에서 판단한다
    let text = "";
    try { text = ptr.readUtf8String(Math.min(length, 4096)) || ""; } catch (e) { try { text = ptr.readCString(Math.min(length, 4096)) || ""; } catch (e2) { return null; } }
    const m = /TracerPid:\s*(\d+)/.exec(text);
    if (m) { dbgCheck(api, [path, "TracerPid=" + m[1]], "dbg-check-procfs", "len=" + length, [], true, addr); return m[1]; }
    if (/\/proc\/net\/tcp/.test(path)) {
      const jdwp = /:21FC\b/.test(text) || /:21FC /.test(text);
      dbgCheck(api, [path, jdwp ? "jdwp_port_8700_listed" : "scanned"], "dbg-check-procfs", "len=" + length, [], true, addr);
    }
    return null;
  }

  Java.perform(function () {
    const Debug = xr.javaUse("android.os.Debug");
    if (!Debug) { xr.progress("unsupported", { detail: "android.os.Debug 클래스 미발견" }); return; }
    ["isDebuggerConnected", "waitingForDebugger"].forEach(function (m) {
      javaHook(Debug, m, function (args, ret) { dbgCheck("android.os.Debug." + m, [], "dbg-check-api", String(ret)); });
    });
    javaHook(Debug, "threadCpuTimeNanos", function (args, ret) {
      const frames = appCall("Debug.threadCpuTimeNanos", BT);
      if (frames === null) return;
      dbgCheck("android.os.Debug.threadCpuTimeNanos", [], "dbg-check-timing", xr.str(ret), frames, true);
    });
    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    javaHook(ContextImpl, "getApplicationInfo", function (args, ret) {
      const frames = appCall("Context.getApplicationInfo", 4);
      if (frames === null) return;
      let debuggable = "?";
      try { debuggable = String((Number(ret.flags.value) & 2) !== 0); } catch (e) { debuggable = "?"; }
      dbgCheck("android.content.Context.getApplicationInfo", ["FLAG_DEBUGGABLE=" + debuggable], "dbg-check-api", "ApplicationInfo", frames, true);      // 플래그 비교 여부는 보이지 않는다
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
      dbgCheck("java.io.File.$init", [path], "dbg-check-procfs", "constructed", undefined, generalProc(path));
    });

    const libc = Process.findModuleByName("libc.so");
    function attach(name, callbacks) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try { xr.attach(target, callbacks); hooked++; } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attach("ptrace", {
      onEnter: function (args) { this.request = args[0].toInt32(); this.pid = args[1].toInt32(); },
      onLeave: function (retval) {
        const r = String(this.request);
        dbgCheck("libc.ptrace", ["request=" + (PTRACE[r] || "request") + "(" + r + ")", "pid=" + this.pid], "dbg-check-ptrace", "ret=" + retval.toInt32(), [], false, this.returnAddress);
      }
    });
    attach("fork", {
      onLeave: function (retval) {
        const pid = retval.toInt32();
        if (pid <= 0 || !xr.ratelimit("fork", 2)) return;      // child side and failures are not reported
        dbgCheck("libc.fork", [], "dbg-check-fork", "child=" + pid, [], true);
      }
    });
    attach("prctl", {
      onEnter: function (args) { this.option = args[0].toInt32(); this.arg2 = args[1].toInt32(); },
      onLeave: function (retval) {
        if (this.option !== 4) return;      // PR_SET_DUMPABLE: 0 만 디버거 부착을 막는다
        dbgCheck("libc.prctl", ["PR_SET_DUMPABLE", "value=" + this.arg2], "dbg-check-api", "ret=" + retval.toInt32(), [], this.arg2 !== 0, this.returnAddress);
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
          dbgCheck("libc." + name, [this.path], "dbg-check-procfs", "fd=" + fd, [], generalProc(this.path), this.returnAddress);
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
        if (n > 0) scanBuffer(this.buf, n, this.path, "libc.read", this.returnAddress);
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
        dbgCheck("libc.fopen", [this.path], "dbg-check-procfs", retval.isNull() ? "null" : "FILE", [], generalProc(this.path), this.returnAddress);
      }
    });
    attach("fgets", {
      onEnter: function (args) {
        this.path = null;
        const path = filePaths[args[2].toString()];
        if (path === undefined) return;
        this.path = path; this.buf = args[0]; this.size = args[1].toInt32(); this.key = args[2].toString();
      },
      onLeave: function (retval) {
        if (this.path == null) return;
        delete tracerLine[this.key];
        if (retval.isNull()) return;
        const value = scanBuffer(this.buf, this.size, this.path, "libc.fgets", this.returnAddress);
        if (value !== null) tracerLine[this.key] = value;
      }
    });
    attach("fclose", {
      onEnter: function (args) {
        const key = args[0].toString(), path = filePaths[key], value = tracerLine[key];
        if (path === undefined) return;
        delete filePaths[key]; delete tracerLine[key];
        // TracerPid 행까지만 읽고 닫았다: 이 값을 찾던 코드다 (메모리 통계는 뒤의 행을 계속 읽는다)
        if (value !== undefined) dbgCheck("libc.fclose", [path, "TracerPid=" + value, "TracerPid 행에서 읽기 중단"], "dbg-check-procfs", "closed", [], false, this.returnAddress);
      }
    });
    xr.progress("hooked", { hooked: hooked, failed: failed });
    installed = true;
  });
})();
