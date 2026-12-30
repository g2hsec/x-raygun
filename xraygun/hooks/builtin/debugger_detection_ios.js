// @xraygun name: debugger_detection_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: RESILIENCE-18
// @xraygun tests: MASTG-TEST-0402, MASTG-TEST-0401
// @xraygun autorun: true
// @xraygun priority: 74
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "exclude_callers": "FIRCLS|Crashlytics|PLCrash|Sentry|Bugsnag|KSCrash|Instabug|MSCrashes|MSACCrashes|Embrace|Datadog|NewRelic|Raygun|DDTTYLogger|Lumberjack", "backtrace_frames": 6}
// @xraygun description: 디버거 탐지 호출 관측: ptrace(PT_DENY_ATTACH 등)·syscall(SYS_ptrace)·dlsym 으로 찾은 ptrace, sysctl KERN_PROC_PID 의 P_TRACED 확인, getppid, 예외 포트 조회·설정, isatty (크래시 리포터 호출은 집계 제외)
// @xraygun version: 1
//
// MASTG-TEST-0402 (runtime use of debugging detection APIs; MASTG-KNOW-0085). ptrace is observed and never blocked: a PT_DENY_ATTACH
// issued by the app takes effect as usual. sysctl KERN_PROC_PID queries for the own pid are reported with the P_TRACED bit read from the
// returned kinfo_proc (Frida is not a ptrace tracer, so it reads false). getppid, exception-port and isatty checks count only when made by
// the app's own modules; callers whose symbol matches exclude_callers (crash reporters and loggers that probe for a debugger for their own
// reasons) are logged once and not counted. Inline svc 0x80 syscalls are invisible (expected false negative). Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 6);
  let EXCLUDE = null;
  try { EXCLUDE = P.exclude_callers ? new RegExp(String(P.exclude_callers)) : null; } catch (e) { EXCLUDE = null; }
  const PT_REQUEST = { 0: "PT_TRACE_ME", 1: "PT_READ_I", 7: "PT_CONTINUE", 8: "PT_KILL", 10: "PT_ATTACH", 11: "PT_DETACH", 13: "PT_SIGEXC", 14: "PT_ATTACHEXC", 31: "PT_DENY_ATTACH" };
  const DLSYM_NAMES = { ptrace: "dbg-check-ptrace-dlsym", sysctl: "dbg-check", getppid: "dbg-check", task_get_exception_ports: "dbg-check", isatty: "dbg-check", syscall: "dbg-check" };
  const P_TRACED = 0x800;
  const JS_TID = Process.getCurrentThreadId();
  const moduleCache = {};
  const symbolCache = {};
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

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
    try { xr.attach(target, listener(name, callbacks)); hooked++; return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
  }
  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function fromApp(addr) {
    if (!addr || !appDir) return false;
    const k = addr.toString();
    if (moduleCache[k] !== undefined) return moduleCache[k];
    let ok = false;
    try { const m = Process.findModuleByAddress(addr); ok = m !== null && m.path.indexOf(appDir) === 0; } catch (e) { ok = false; }
    if (Object.keys(moduleCache).length < 4096) moduleCache[k] = ok;
    return ok;
  }
  function excluded(addr) {
    // 크래시 리포터·로거의 디버거 확인: 호출 지점의 심볼·모듈 이름으로 구분한다. 심볼이 지워진 정적 사본은 가려낼 수 없어 report 가 근거에서 뺀다
    if (EXCLUDE === null || !addr) return false;
    const k = addr.toString();
    if (symbolCache[k] !== undefined) return symbolCache[k];
    let hit = false;
    try { const s = DebugSymbol.fromAddress(addr); hit = EXCLUDE.test(String(s.name || "")) || EXCLUDE.test(String(s.moduleName || "")); } catch (e) { hit = false; }
    if (Object.keys(symbolCache).length < 1024) symbolCache[k] = hit;
    if (hit && xr.once("excluded:" + k)) xr.log("info", "디버거 확인 호출을 크래시 리포터·로거 호출로 판단 → 집계 제외 (" + xr.trunc(DebugSymbol.fromAddress(addr).toString(), 120) + ")");
    return hit;
  }
  function report(api, tag, args, ctx, retAddr) {
    if (!xr.once("site:" + api + ":" + (retAddr ? retAddr.toString() : "?") + ":" + args.join("|")) || !xr.ratelimit("dbg", RATE)) return;
    const tags = ["dbg-check"];
    if (tag !== "dbg-check") tags.push(tag);
    // 앱 모듈 밖·이름이 알려진 SDK 의 호출과 다른 용도로도 쓰는 API(예외 포트·isatty·getppid, ptrace 외의 dlsym)는 탐지 로직 존재의 근거로 세지 않는다.
    // P_TRACED 확인은 크래시 리포터도 시작할 때 하므로 앱 실행 파일의 이름 있는 함수가 부른 것만 센다 (배포 빌드에서는 구분할 수 없다)
    if (!fromApp(retAddr) || xr.sdkCaller(retAddr) || /^(isatty|task_|getppid)/.test(api) || (api === "dlsym" && args[0] !== "symbol=ptrace") ||
        (/^sysctl/.test(api) && !xr.namedCaller(retAddr))) tags.push("undetermined");
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0402", items: ["RESILIENCE-18"], backtrace: xr.bt(ctx, BT) });
  }

  // ---------------------------------------------------------------- ptrace (직접·syscall·dlsym)
  cAttach("libsystem_kernel.dylib", "ptrace", {
    onEnter: function (args) { this.req = args[0].toInt32(); },
    onLeave: function (retval) {
      if (excluded(this.returnAddress)) return;
      report("ptrace", "dbg-check-ptrace", ["request=" + (PT_REQUEST[this.req] || this.req), "ret=" + retval.toInt32()], this.context, this.returnAddress);
    }
  });
  cAttach("libsystem_kernel.dylib", "syscall", {
    onEnter: function (args) { this.nr = args[0].toInt32(); this.req = args[1].toInt32(); },
    onLeave: function (retval) {
      // SYS_ptrace = 26
      if (this.nr !== 26 || excluded(this.returnAddress)) return;
      report("syscall(SYS_ptrace)", "dbg-check-ptrace", ["request=" + (PT_REQUEST[this.req] || this.req), "ret=" + retval.toInt32()], this.context, this.returnAddress);
    }
  });
  cAttach("libdyld.dylib", "dlsym", {
    onEnter: function (args) {
      this.sym = null;
      if (args[1].isNull()) return;
      let n = null;
      try { n = args[1].readCString(); } catch (e) { n = null; }
      if (n !== null && DLSYM_NAMES[n] !== undefined) this.sym = n;
    },
    onLeave: function (retval) {
      if (this.sym === null || !fromApp(this.returnAddress) || excluded(this.returnAddress)) return;
      report("dlsym", DLSYM_NAMES[this.sym], ["symbol=" + this.sym, "found=" + !retval.isNull()], this.context, this.returnAddress);
    }
  });

  // ---------------------------------------------------------------- sysctl KERN_PROC_PID → P_TRACED
  cAttach("libsystem_c.dylib", "sysctl", {
    onEnter: function (args) {
      this.hit = false;
      if (args[0].isNull() || args[1].toInt32() < 4) return;
      // CTL_KERN(1), KERN_PROC(14), KERN_PROC_PID(1), pid
      if (args[0].readS32() === 1 && args[0].add(4).readS32() === 14 && args[0].add(8).readS32() === 1) {
        this.hit = true;
        this.pid = args[0].add(12).readS32();
        this.old = args[2];
      }
    },
    onLeave: function (retval) {
      if (!this.hit || excluded(this.returnAddress)) return;
      let traced = "?";
      // kinfo_proc.kp_proc.p_flag (64비트 오프셋 32)
      try { if (retval.toInt32() === 0 && !this.old.isNull()) traced = String((this.old.add(32).readS32() & P_TRACED) !== 0); } catch (e) { traced = "?"; }
      report("sysctl(KERN_PROC_PID)", "dbg-check-sysctl", ["pid=" + (this.pid === Process.id ? "self" : this.pid), "P_TRACED=" + traced], this.context, this.returnAddress);
    }
  });

  // ---------------------------------------------------------------- getppid·예외 포트·isatty (앱 모듈 호출만)
  cAttach("libsystem_kernel.dylib", "getppid", {
    onLeave: function (retval) {
      if (!fromApp(this.returnAddress) || excluded(this.returnAddress)) return;
      report("getppid", "dbg-check-getppid", ["ppid=" + retval.toInt32()], this.context, this.returnAddress);
    }
  });
  ["task_get_exception_ports", "task_set_exception_ports", "task_swap_exception_ports"].forEach(function (name) {
    cAttach("libsystem_kernel.dylib", name, {
      onEnter: function (args) { this.mask = args[1].toUInt32(); },
      onLeave: function (retval) {
        if (!fromApp(this.returnAddress) || excluded(this.returnAddress)) return;
        report(name, "dbg-check-exception-ports", ["mask=0x" + (this.mask >>> 0).toString(16), "kr=" + retval.toInt32()], this.context, this.returnAddress);
      }
    });
  });
  cAttach("libsystem_c.dylib", "isatty", {
    onEnter: function (args) { this.fd = args[0].toInt32(); },
    onLeave: function (retval) {
      if (!fromApp(this.returnAddress) || excluded(this.returnAddress)) return;
      report("isatty", "dbg-check", ["fd=" + this.fd, "ret=" + retval.toInt32()], this.context, this.returnAddress);
    }
  });

  // ---------------------------------------------------------------- 탐지 라이브러리 (IOSSecuritySuite)
  setTimeout(guard("libraries", function () {
    try {
      const matches = new ApiResolver("swift").enumerateMatches("functions:*!*IOSSecuritySuite*amIDebugged*").slice(0, 8);
      matches.forEach(function (m) {
        try {
          xr.attach(m.address, listener("IOSSecuritySuite", {
            onLeave: function (retval) { report("IOSSecuritySuite.amIDebugged", "dbg-check", ["result=" + ((retval.toInt32() & 1) !== 0)], this.context, m.address); }
          }));
          hooked++;
        } catch (e) { /* 일부 심볼은 후킹 불가 */ }
      });
      if (matches.length > 0) xr.log("info", "디버거 탐지 라이브러리 식별: IOSSecuritySuite (" + matches.length + " 심볼)");
    } catch (e) { xr.log("debug", "Swift 심볼 탐색 불가: " + e); }
  }), 1500);

  if (hooked === 0) xr.progress("unsupported", { detail: "디버거 탐지 관측 대상 API 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
