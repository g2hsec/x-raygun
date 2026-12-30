// @xraygun name: jailbreak_detection_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: RESILIENCE-02
// @xraygun tests: MASTG-TEST-0241, MASTG-TEST-0240
// @xraygun autorun: true
// @xraygun priority: 70
// @xraygun bridges: objc
// @xraygun params: {"rate": 20, "extra_paths": [], "extra_schemes": [], "summary_seconds": 60, "backtrace_frames": 6}
// @xraygun description: 탈옥 탐지 기법 호출 관측: 탈옥 경로 파일 검사(NSFileManager·stat·access·open 등), URL 스킴 canOpenURL, fork·spawn, 샌드박스 밖 쓰기, dyld 이미지·환경 변수 검사, 후킹 라이브러리 dlopen·dlsym, 프로세스 목록 sysctl, 심볼릭 링크, Frida 포트 연결
// @xraygun version: 1
//
// MASTG-TEST-0241 (runtime use of jailbreak detection techniques; MASTG-KNOW-0084 path list plus rootless additions and extra_paths).
// Every probe is reported with the API, the checked target and the caller backtrace, tagged jb-check plus the technique tag; library
// level checks (DTTJailbreakDetection, IOSSecuritySuite) are reported with their result. Return values are recorded as observed; nothing
// is altered (the bypass is a separate technique script). Inline syscalls and Swift-only string builders stay invisible (expected false
// negatives). A periodic file lists the distinct checks seen.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const PATHS = ["/Applications/Cydia.app", "/Applications/blackra1n.app", "/Applications/FakeCarrier.app", "/Applications/Icy.app", "/Applications/IntelliScreen.app",
    "/Applications/MxTube.app", "/Applications/RockApp.app", "/Applications/SBSettings.app", "/Applications/WinterBoard.app", "/Applications/Sileo.app",
    "/Applications/Zebra.app", "/Applications/Filza.app", "/Applications/Installer.app", "/Library/MobileSubstrate", "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist", "/Library/MobileSubstrate/DynamicLibraries/Veency.plist", "/Library/Frameworks/CydiaSubstrate.framework",
    "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist", "/System/Library/LaunchDaemons/com.ikey.bbot.plist", "/bin/bash", "/bin/sh", "/etc/apt",
    "/etc/ssh/sshd_config", "/private/var/lib/apt", "/private/var/lib/cydia", "/private/var/mobile/Library/SBSettings/Themes", "/private/var/stash",
    "/private/var/tmp/cydia.log", "/var/tmp/cydia.log", "/usr/bin/sshd", "/usr/sbin/sshd", "/usr/libexec/sftp-server", "/usr/libexec/ssh-keysign",
    "/usr/sbin/frida-server", "/usr/bin/cycript", "/usr/local/bin/cycript", "/usr/lib/libcycript.dylib", "/var/cache/apt", "/var/lib/apt", "/var/lib/cydia",
    "/var/log/syslog", "/var/jb", "/usr/libexec/cydia", "/.installed_unc0ver", "/.bootstrapped_electra", "/usr/lib/libjailbreak.dylib", "/usr/lib/TweakInject",
    "/usr/lib/libsubstitute.dylib", "/usr/lib/substitute-loader.dylib", "/usr/lib/ellekit", "/var/binpack", "/etc/apt/sources.list.d"];
  const SYMLINK_PATHS = ["/Applications", "/Library/Ringtones", "/Library/Wallpaper", "/usr/arm-apple-darwin9", "/usr/include", "/usr/libexec", "/usr/share", "/var/stash"];
  const SCHEMES = ["cydia", "sileo", "zbra", "zebra", "filza", "undecimus", "activator", "installer", "santander"];
  const HOOK_LIB_RX = /substrate|substitute|ellekit|libhooker|tweakinject|cycript|frida|sslkillswitch|shadow|liberty|flyjb|choicy/i;
  const HOOK_SYMBOLS = { MSHookFunction: true, MSHookMessageEx: true, MSFindSymbol: true, MSGetImageByName: true, LHHookFunctions: true, SubHookFunction: true,
    LHStrError: true, LHPatchMemory: true };
  const PREBOOT_JB_RX = /^[/]private[/]preboot[/][^/]+[/]jb-/;
  const JS_TID = Process.getCurrentThreadId();
  const exact = {};
  (PATHS.concat(Array.isArray(P.extra_paths) ? P.extra_paths.map(String) : [])).forEach(function (p) { exact[p] = true; exact[p.replace(/^[/]private(?=[/]var[/])/, "")] = true; });
  const symlink = {};
  SYMLINK_PATHS.forEach(function (p) { symlink[p] = true; });
  const schemes = {};
  (SCHEMES.concat(Array.isArray(P.extra_schemes) ? P.extra_schemes.map(String) : [])).forEach(function (s) { schemes[s.toLowerCase()] = true; });
  const depth = {};
  const moduleCache = {};
  const checks = {};        // summary key → count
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
    try { xr.attach(target, listener(name, callbacks)); hooked++; return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
  }
  const attachedImps = {};
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) return false;
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) return false;
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) return true;
      xr.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function enter(tid) { depth[tid] = (depth[tid] || 0) + 1; return depth[tid] === 1; }
  function leave(tid) { const d = (depth[tid] || 1) - 1; if (d <= 0) delete depth[tid]; else depth[tid] = d; }
  function nested(tid) { return (depth[tid] || 0) > 0; }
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
  function homeDir() { try { return String(Process.getHomeDir() || "").replace(/^[/]private(?=[/]var[/])/, ""); } catch (e) { return ""; } }
  const HOME = homeDir();

  // ---------------------------------------------------------------- 판별
  function jbPath(path) {
    if (!path || path.charAt(0) !== "/") return false;
    if (path.indexOf("/Containers/") >= 0 || (path.indexOf("/System/Library/") === 0 && path.indexOf("/System/Library/LaunchDaemons/") !== 0)) return false;
    const p = path.replace(/[/]+$/, "");
    if (exact[p]) return true;
    if (p.indexOf("/var/jb/") === 0 || p.indexOf("/private/var/jb/") === 0 || PREBOOT_JB_RX.test(p)) return true;
    return p.indexOf("/Library/MobileSubstrate/") === 0 || p.indexOf("/Applications/Cydia.app/") === 0 || p.indexOf("/usr/lib/TweakInject/") === 0;
  }
  function outsideSandbox(path) {
    // 앱 컨테이너·App Group·번들·장치 파일 밖의 쓰기 시도 (샌드박스 쓰기 검사)
    const p = String(path || "").replace(/^[/]private(?=[/]var[/])/, "");
    if (p.charAt(0) !== "/" || p.indexOf("/dev/") === 0 || /frida/i.test(p)) return false;
    if (HOME.length > 1 && p.indexOf(HOME) === 0) return false;
    if (p.indexOf("/var/mobile/Containers/") === 0 || (appDir && p.indexOf(appDir.replace(/^[/]private(?=[/]var[/])/, "")) === 0)) return false;
    return true;
  }
  // 탐지 로직 존재의 근거로 세지 않는 호출 (undetermined): 앱 모듈 밖(시스템 프레임워크, 탈옥 기기의 트윅 로더)과 이름이 알려진 SDK 의 호출, 로더 이미지
  // 조회(크래시 리포터), 임시 디렉터리 기록, 심볼이 지워진 호출. 정적으로 링크된 광고·분석 SDK 도 여러 경로와 URL 스킴을 함께 조회하므로 검사의 수나
  // 종류로는 앱의 탐지 로직과 구분되지 않는다. 이름 있는 앱 함수나 알려진 탐지 라이브러리의 호출만 센다
  function generalCheck(technique, target, retAddr) {
    if (technique === "jb-check") return false;
    if (!fromApp(retAddr) || xr.sdkCaller(retAddr)) return true;
    if (technique === "jb-check-dyld" && target.indexOf("(app caller)") > 0) return true;
    if (technique === "jb-check-write" && /^([/]private)?([/]var)?[/]tmp[/]/.test(target)) return true;
    return !xr.namedCaller(retAddr);
  }
  function record(technique, api, target, ret, ctx, retAddr) {
    const general = generalCheck(technique, target, retAddr);
    const key = technique + "\t" + target + (general ? "\t(general)" : "");
    const first = checks[key] === undefined;
    checks[key] = (checks[key] || 0) + 1;
    dirty = true;
    if (!first || !xr.ratelimit("jb", RATE)) return;
    const tags = ["jb-check"];
    if (technique !== "jb-check") tags.push(technique);
    if (general) tags.push("undetermined");
    const shown = ["target=" + xr.maskLike(xr.trunc(target, 160))];
    if (ret !== undefined && ret !== null) shown.push("ret=" + ret);
    if (general && fromApp(retAddr) && !xr.namedCaller(retAddr) && !xr.sdkCaller(retAddr)) shown.push("caller=unidentified");
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0241", items: ["RESILIENCE-02"], backtrace: xr.bt(ctx, BT) });
  }
  function readPath(p) { try { return p.isNull() ? null : p.readUtf8String(); } catch (e) { return null; } }

  // ---------------------------------------------------------------- 파일 검사 (ObjC 수준, 내부 POSIX 호출은 중복 제외)
  function objcPathCheck(cls, sel, technique) {
    objcAttach(cls, sel, {
      onEnter: function (args) {
        this.top = enter(this.threadId);
        this.path = null;
        if (!this.top || args[2].isNull()) return;
        const path = new ObjC.Object(args[2]).toString();
        if (technique === "jb-check-symlink" ? symlink[path.replace(/[/]+$/, "")] === true : jbPath(path)) this.path = path;
      },
      onLeave: function (retval) {
        leave(this.threadId);
        if (this.path !== null) record(technique, "-[" + cls + " " + sel.slice(2) + "]", this.path, retval.isNull() ? "nil" : (sel.indexOf("Exists") > 0 || sel.indexOf("Readable") > 0 ? String((retval.toInt32() & 0xff) !== 0) : "object"), this.context, this.returnAddress);
      }
    });
  }
  ["- fileExistsAtPath:", "- fileExistsAtPath:isDirectory:", "- isReadableFileAtPath:", "- contentsOfDirectoryAtPath:error:", "- attributesOfItemAtPath:error:"].forEach(function (sel) {
    objcPathCheck("NSFileManager", sel, "jb-check-file");
  });
  objcPathCheck("NSFileManager", "- destinationOfSymbolicLinkAtPath:error:", "jb-check-symlink");
  ["+ bundleWithPath:", "- initWithPath:"].forEach(function (sel) { objcPathCheck("NSBundle", sel, "jb-check-dlopen"); });

  // ---------------------------------------------------------------- POSIX 파일 검사
  function posixCheck(name, pathIdx, technique) {
    cAttach("libsystem_kernel.dylib", name, {
      onEnter: function (args) {
        this.path = null;
        if (nested(this.threadId)) return;
        const path = readPath(args[pathIdx]);
        if (path === null) return;
        if (technique === "jb-check-symlink") { if (symlink[path.replace(/[/]+$/, "")]) this.path = path; }
        else if (jbPath(path)) this.path = path;
      },
      onLeave: function (retval) { if (this.path !== null) record(technique, name, this.path, retval.toInt32(), this.context, this.returnAddress); }
    });
  }
  ["stat", "stat64", "access", "statfs", "opendir"].forEach(function (name) { posixCheck(name, 0, "jb-check-file"); });
  posixCheck("faccessat", 1, "jb-check-file");
  posixCheck("lstat", 0, "jb-check-symlink");
  posixCheck("readlink", 0, "jb-check-symlink");
  cAttach("libsystem_c.dylib", "realpath$DARWIN_EXTSN", {
    onEnter: function (args) { const p = readPath(args[0]); this.path = p !== null && jbPath(p) ? p : null; },
    onLeave: function (retval) { if (this.path !== null) record("jb-check-file", "realpath", this.path, retval.isNull() ? "NULL" : "resolved", this.context, this.returnAddress); }
  });
  // open·fopen: 탈옥 경로 읽기 검사와 샌드박스 밖 쓰기 검사
  const O_WRONLY = 0x1, O_RDWR = 0x2, O_CREAT = 0x200;
  function openCheck(api, path, write, retText, ctx, retAddr) {
    if (path === null) return;
    if (write && outsideSandbox(path)) record("jb-check-write", api, path, retText, ctx, retAddr);
    else if (jbPath(path)) record("jb-check-file", api, path, retText, ctx, retAddr);
  }
  cAttach("libsystem_kernel.dylib", "open", {
    onEnter: function (args) {
      this.path = nested(this.threadId) ? null : readPath(args[0]);
      this.write = (args[1].toInt32() & (O_WRONLY | O_RDWR | O_CREAT)) !== 0;
    },
    onLeave: function (retval) { if (this.path !== null) openCheck("open", this.path, this.write, retval.toInt32(), this.context, this.returnAddress); }
  });
  cAttach("libsystem_c.dylib", "fopen", {
    onEnter: function (args) {
      this.path = nested(this.threadId) ? null : readPath(args[0]);
      let mode = "";
      try { mode = args[1].readUtf8String() || ""; } catch (e) { mode = ""; }
      this.write = /[wa+]/.test(mode);
    },
    onLeave: function (retval) { if (this.path !== null) openCheck("fopen", this.path, this.write, retval.isNull() ? "NULL" : "FILE", this.context, this.returnAddress); }
  });
  ["- writeToFile:atomically:encoding:error:", "- writeToFile:atomically:"].forEach(function (sel) {
    ["NSString", "NSData"].forEach(function (cls) {
      objcAttach(cls, sel, {
        onEnter: function (args) {
          this.top = enter(this.threadId);
          this.path = this.top && !args[2].isNull() ? new ObjC.Object(args[2]).toString() : null;
          if (this.path !== null && !outsideSandbox(this.path)) this.path = null;
        },
        onLeave: function (retval) {
          leave(this.threadId);
          if (this.path !== null) record("jb-check-write", "-[" + cls + " " + sel.slice(2) + "]", this.path, String((retval.toInt32() & 0xff) !== 0), this.context, this.returnAddress);
        }
      });
    });
  });

  // ---------------------------------------------------------------- URL 스킴·fork·spawn
  objcAttach("UIApplication", "- canOpenURL:", {
    onEnter: function (args) {
      this.url = null;
      if (args[2].isNull()) return;
      const s = new ObjC.Object(args[2]).absoluteString().toString();
      const scheme = s.split(":")[0].toLowerCase();
      if (schemes[scheme]) this.url = s;
    },
    onLeave: function (retval) { if (this.url !== null) record("jb-check-url", "-[UIApplication canOpenURL:]", this.url, String((retval.toInt32() & 0xff) !== 0), this.context, this.returnAddress); }
  });
  ["fork", "vfork"].forEach(function (name) {
    cAttach("libsystem_c.dylib", name, { onLeave: function (retval) { const r = retval.toInt32(); if (r !== 0) record("jb-check-fork", name, name + "()", r, this.context, this.returnAddress); } });
  });
  ["posix_spawn", "posix_spawnp"].forEach(function (name) {
    cAttach("libsystem_kernel.dylib", name, {
      onEnter: function (args) { this.path = readPath(args[1]); },
      onLeave: function (retval) { record("jb-check-fork", name, this.path || "?", retval.toInt32(), this.context, this.returnAddress); }
    });
  });
  ["system", "popen"].forEach(function (name) {
    cAttach("libsystem_c.dylib", name, {
      onEnter: function (args) { this.cmd = args[0].isNull() ? "NULL" : (readPath(args[0]) || "?"); },
      onLeave: function (retval) { record("jb-check-fork", name, xr.trunc(this.cmd, 80), name === "system" ? retval.toInt32() : (retval.isNull() ? "NULL" : "FILE"), this.context, this.returnAddress); }
    });
  });

  // ---------------------------------------------------------------- dyld 이미지·환경 변수·후킹 라이브러리
  ["_dyld_image_count", "_dyld_get_image_name", "_dyld_register_func_for_add_image"].forEach(function (name) {
    cAttach("libdyld.dylib", name, {
      onEnter: function () {
        // 시스템 프레임워크의 호출은 제외하고 앱 모듈 호출 지점만 기록
        if (!fromApp(this.returnAddress) || !xr.once("dyld:" + name + ":" + this.returnAddress.toString())) return;
        record("jb-check-dyld", name, name + " (app caller)", null, this.context, this.returnAddress);
      }
    });
  });
  cAttach("libsystem_c.dylib", "getenv", {
    onEnter: function (args) {
      const n = readPath(args[0]);
      this.name = n !== null && /^DYLD_/.test(n) ? n : null;
    },
    onLeave: function (retval) { if (this.name !== null) record("jb-check-dyld", "getenv", this.name, retval.isNull() ? "NULL" : "set", this.context, this.returnAddress); }
  });
  cAttach("libdyld.dylib", "dlopen", {
    onEnter: function (args) { const p = readPath(args[0]); this.path = p !== null && (HOOK_LIB_RX.test(p) || jbPath(p)) ? p : null; },
    onLeave: function (retval) { if (this.path !== null) record("jb-check-dlopen", "dlopen", this.path, retval.isNull() ? "NULL" : "handle", this.context, this.returnAddress); }
  });
  cAttach("libdyld.dylib", "dlsym", {
    onEnter: function (args) { const n = readPath(args[1]); this.sym = n !== null && HOOK_SYMBOLS[n] === true ? n : null; },
    onLeave: function (retval) { if (this.sym !== null) record("jb-check-dlopen", "dlsym", this.sym, retval.isNull() ? "NULL" : "found", this.context, this.returnAddress); }
  });

  // ---------------------------------------------------------------- 프로세스 목록 (sysctl KERN_PROC 전체·libproc)
  cAttach("libsystem_c.dylib", "sysctl", {
    onEnter: function (args) {
      this.hit = null;
      if (args[0].isNull() || args[1].toInt32() < 3) return;
      const mib = [args[0].readS32(), args[0].add(4).readS32(), args[0].add(8).readS32()];
      // CTL_KERN(1)·KERN_PROC(14)·KERN_PROC_PID(1) 는 디버거 검사이므로 제외, 그 외는 프로세스 목록 조회
      if (mib[0] === 1 && mib[1] === 14 && mib[2] !== 1) this.hit = "kern.proc." + mib[2];
    },
    onLeave: function (retval) { if (this.hit !== null) record("jb-check-sysctl", "sysctl", this.hit, retval.toInt32(), this.context, this.returnAddress); }
  });
  ["proc_listpids", "proc_listallpids"].forEach(function (name) {
    cAttach("libsystem_kernel.dylib", name, { onLeave: function (retval) { if (fromApp(this.returnAddress)) record("jb-check-sysctl", name, name + "()", retval.toInt32(), this.context, this.returnAddress); } });
  });

  // ---------------------------------------------------------------- Frida 기본 포트 연결 검사 (127.0.0.1:27042/27043)
  cAttach("libsystem_kernel.dylib", "connect", {
    onEnter: function (args) {
      const sa = args[1];
      if (sa.isNull()) return;
      const family = sa.add(1).readU8();
      const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
      if (port !== 27042 && port !== 27043) return;
      let host = "?";
      if (family === 2) { const b = new Uint8Array(sa.add(4).readByteArray(4)); host = b[0] + "." + b[1] + "." + b[2] + "." + b[3]; }
      else if (family === 30) host = "[ipv6]";
      if (host !== "127.0.0.1" && host !== "[ipv6]") return;
      this.target = host + ":" + port;
    },
    onLeave: function (retval) {
      if (this.target === undefined) return;
      const tags = ["frida-port-check"];
      if (generalCheck("frida-port-check", this.target, this.returnAddress)) tags.push("undetermined");
      checks["frida-port-check\t" + this.target] = (checks["frida-port-check\t" + this.target] || 0) + 1;
      dirty = true;
      if (!xr.ratelimit("jb", RATE)) return;
      xr.evidence("connect", ["target=" + this.target, "ret=" + retval.toInt32()], { tags: tags, test: "MASTG-TEST-0241", items: ["RESILIENCE-02"], backtrace: xr.bt(this.context, BT) });
    }
  });

  // ---------------------------------------------------------------- 탐지 라이브러리 (DTTJailbreakDetection·IOSSecuritySuite)
  const dtt = xr.objcHook("DTTJailbreakDetection", "+ isJailbroken", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID) return;
    record("jb-check", "+[DTTJailbreakDetection isJailbroken]", "library", String((ret.toInt32() & 0xff) !== 0), ctx.context);
  });
  if (dtt) hooked++;
  setTimeout(guard("libraries", function () {
    try {
      const matches = new ApiResolver("swift").enumerateMatches("functions:*!*IOSSecuritySuite*amIJailbroken*").slice(0, 8);
      matches.forEach(function (m) {
        try {
          xr.attach(m.address, listener("IOSSecuritySuite", { onLeave: function (retval) { record("jb-check", "IOSSecuritySuite.amIJailbroken", "library", String((retval.toInt32() & 1) !== 0), this.context, this.returnAddress); } }));
          hooked++;
        } catch (e) { /* 일부 심볼은 후킹 불가 */ }
      });
      if (matches.length > 0) xr.log("info", "탈옥 탐지 라이브러리 식별: IOSSecuritySuite (" + matches.length + " 심볼)");
    } catch (e) { xr.log("debug", "Swift 심볼 탐색 불가: " + e); }
  }), 1500);

  // ---------------------------------------------------------------- 검사 목록 요약 (주기 파일 증적)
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
    const lines = Object.keys(checks).sort().map(function (k) { return xr.maskLike(k) + "\tcount=" + checks[k]; });
    xr.file("jb_checks.txt", "text/plain", utf8("# 관측된 탈옥 탐지 검사 (기법·대상·횟수)\n" + lines.join("\n") + "\n"),
      { note: "세션 중 관측된 탈옥 탐지 기법별 검사 대상 목록", items: ["RESILIENCE-02"], test: "MASTG-TEST-0241" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  if (hooked === 0) xr.progress("unsupported", { detail: "탈옥 탐지 관측 대상 API 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
