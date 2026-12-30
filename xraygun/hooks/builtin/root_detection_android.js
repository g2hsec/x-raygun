// @xraygun name: root_detection_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: RESILIENCE-01
// @xraygun tests: MASTG-TEST-0325
// @xraygun autorun: true
// @xraygun priority: 60
// @xraygun bridges: java
// @xraygun params: {"extra_paths": [], "rate": 20, "backtrace_frames": 6}
// @xraygun description: 루팅 탐지 기법 호출 관측 (su·Magisk 경로 File/libc 검사, Runtime.exec, 시스템 속성, 루팅 관리 앱 조회, RootBeer), 존재 기반 증적
// @xraygun version: 1
//
// MASTG-TEST-0325 (runtime use of root detection techniques, MASTG-KNOW-0027 lists): presence-based evidence only. The hot File.$init
// and libc paths are filtered in JS against the known su/root path list before anything is sent. Nothing is bypassed.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const EXTRA = Array.isArray(P.extra_paths) ? P.extra_paths.map(String) : [];
  const ROOT_PATHS = ["/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/bin/failsafe/su", "/system/sd/xbin/su", "/data/local/su",
    "/data/local/xbin/su", "/data/local/bin/su", "/system/xbin/daemonsu", "/system/etc/init.d/99SuperSUDaemon",
    "/dev/com.koushikdutta.superuser.daemon/", "/system/app/Superuser.apk", "/system/app/Superuser", "/system/app/SuperSU", "/su/", "/sbin/.magisk",
    "/data/adb/magisk", "/data/adb/modules", "/data/adb/ksu", "/system/bin/.ext/.su", "/system/usr/we-need-root/", "/system/xbin/mu",
    "/system/xbin/busybox", "/system/bin/busybox", "/sbin/busybox", "/cache/magisk.log", "/system/etc/init.d/"].concat(EXTRA);
  const ROOT_PKGS = ["eu.chainfire.supersu", "com.noshufou.android.su", "com.koushikdutta.superuser", "com.topjohnwu.magisk",
    "com.thirdparty.superuser", "com.yellowes.su", "com.kingroot.kinguser", "com.kingo.root", "com.smedialink.oneclickroot",
    "com.zhiqupk.root.global", "com.alephzain.framaroot", "com.devadvance.rootcloak", "de.robv.android.xposed.installer",
    "com.saurik.substrate", "com.amphoras.hidemyroot", "com.formyhm.hideroot", "io.github.huskydg.magisk", "me.weishu.kernelsu"].join("|").replace(/\./g, "\\.");
  const ROOT_PKG_RX = new RegExp("^(" + ROOT_PKGS + ")|magisk|supersu|superuser|kingroot|rootcloak|xposed|hideroot|hidemyroot|kernelsu", "i");
  // 예전 설치 경로를 그대로 적어 둔 검사(/data/app/패키지-1/base.apk, 패키지-1.apk)만 정확한 이름으로 센다. 설치된 앱의 실제 경로(sourceDir)를 여는
  // 런처·백업 앱과 섞이지 않게 요즘 형식(/data/app/~~…)과 느슨한 이름은 넣지 않는다
  const ROOT_APK_RX = new RegExp("^/data/app/(" + ROOT_PKGS + ")-\\d(/|\\.apk$|$)");
  const OLD_APK_PATHS = !(Number(xr.apiLevel) >= 26);      // API 25 이하(또는 알 수 없음)에서는 이 형식이 실제 설치 경로다
  const EXEC_RX = /(^|[\s\/\x22\x27])(su|which\s+su|busybox|magisk|mount|id|getprop(\s+ro\.(debuggable|secure|build\.tags|build\.selinux|boot\.verifiedbootstate|boot\.flash\.locked))?)(\s|$|[\x22\x27])/;
  const PROP_RX = /^ro\.(debuggable|secure|build\.tags|build\.selinux|boot\.verifiedbootstate|boot\.flash\.locked|build\.type)$/;
  const javaCheckAt = {};   // tid -> Date.now() of the last Java-level check (suppresses the duplicate libc event)
  const GENERIC_WINDOW_MS = 2000;
  let specificAt = 0;       // Date.now() of the last specific indicator (su path, exec, property, root package, RootBeer, native)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function wrapOverloads(cls, method, onDone) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    try {
      cls[method].overloads.forEach(function (ov) {
        ov.implementation = function () {
          let ret, thrown = null;
          try { ret = ov.apply(this, arguments); } catch (e) { thrown = e; }
          try { onDone(Array.prototype.slice.call(arguments), ret, thrown, this); } catch (e2) { xr.log("warn", method + " 관측 오류: " + e2); }
          if (thrown !== null) throw thrown;
          return ret;
        };
      });
      hooked++;
      return true;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); return false; }
  }
  function isRootPath(path) {
    if (!path) return false;
    for (let i = 0; i < ROOT_PATHS.length; i++) {
      const p = ROOT_PATHS[i];
      if (path === p) return true;
      if (p.charAt(p.length - 1) === "/" && path.indexOf(p) === 0) return true;
      if (path.indexOf(p + "/") === 0) return true;
    }
    return ROOT_APK_RX.test(path);
  }
  function rootCheck(api, args, kind, ret, general, addr) {
    // general: 루팅 탐지가 아닌 용도로도 쓰이는 호출, addr: libc 함수의 호출 지점. 앱의 로직이 불렀다고 볼 수 없는 호출(xr.generalCaller)과 함께
    // 증적은 남기되 탐지 로직 존재의 근거로는 세지 않는다 (undetermined)
    if (OLD_APK_PATHS && ROOT_APK_RX.test(String(args[0]))) general = true;
    if (!xr.ratelimit(general ? "rootGeneral" : "root-check", RATE)) return;
    const stack = xr.bt(undefined, BT);
    const weak = general || xr.generalCaller(stack, addr);
    if (!weak && kind && kind !== "root-check-generic") specificAt = Date.now();
    const tags = kind ? ["root-check", kind] : ["root-check"];
    if (weak) tags.push("undetermined");
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0325", items: ["RESILIENCE-01"], backtrace: stack });
  }
  function generalExec(text) {
    // su·busybox·magisk 실행, 시스템 영역 재마운트, 루팅 판별용 속성(PROP_RX) 조회가 아니면 기기 정보·저장소 목록 조회에도 쓰인다
    if (/(^|[\s\/\x22\x27])(su|busybox|magisk)(\s|$|[\x22\x27])|(^|[\s\/\x22\x27])mount\s.*\bremount\b/.test(text)) return false;
    const key = /getprop\s+([\w.]+)/.exec(text);
    return key === null || generalProp(key[1]);
  }
  function generalProp(key) { return !PROP_RX.test(key) || key === "ro.build.type"; }      // 빌드 유형은 기기 정보로도 읽는다
  function genericCheck(api, args, ret) {
    // 범용 API(실행 프로세스·서비스 목록, PATH 조회)는 su·루팅 관리 앱 탐색에도 쓰이지만 포그라운드 확인 등 일반 용도가 훨씬 많다: 같은 2초 안에
    // 특정 지표(su 경로·exec·속성·패키지·RootBeer·native)가 있었을 때만 증적(root-check-generic), 아니면 로그 1줄 (SEM-06)
    if (!xr.ratelimit("generic:" + api, 1)) return;
    if (Date.now() - specificAt > GENERIC_WINDOW_MS) { xr.log("debug", api + " 호출 (2초 내 특정 루팅 지표 없음 → 미집계)"); return; }
    rootCheck(api, args, "root-check-generic", ret);
  }
  function markJava() { javaCheckAt[Process.getCurrentThreadId()] = Date.now(); }
  function argvText(v) {
    if (v == null) return "";
    if (typeof v === "string") return v;
    try { return Array.prototype.map.call(v, String).join(" "); } catch (e) { return xr.str(v); }
  }

  Java.perform(function () {
    const File = xr.javaUse("java.io.File");
    if (!File) { xr.progress("unsupported", { detail: "java.io.File 클래스 미발견" }); return; }
    javaHook(File, "$init", function (args) {
      let path = null;
      try {
        if (args.length === 1) path = String(args[0]);
        else if (typeof args[0] === "string") path = String(args[0]) + "/" + String(args[1]);
        else if (args[0] != null && args[0].getPath) path = String(args[0].getPath()) + "/" + String(args[1]);
      } catch (e) { path = null; }
      if (!isRootPath(path)) return;
      markJava();
      rootCheck("java.io.File.$init", [path], "root-check-file", "constructed");
    });
    ["exists", "canExecute", "isFile", "length", "canRead"].forEach(function (m) {
      javaHook(File, m, function (args, ret, self) {
        let path = null;
        try { path = String(self.getPath()); } catch (e) { return; }
        if (!isRootPath(path)) return;
        markJava();
        rootCheck("java.io.File." + m, [path], "root-check-file", String(ret));
      });
    });
    const FileOutputStream = xr.javaUse("java.io.FileOutputStream");
    wrapOverloads(FileOutputStream, "$init", function (args, ret, thrown) {
      let path = null;
      try { path = typeof args[0] === "string" ? String(args[0]) : (args[0] != null && args[0].getPath ? String(args[0].getPath()) : null); } catch (e) { path = null; }
      if (path == null || !(/^\/system\//.test(path) || /^\/data\/local\/tmp\/|^\/data\/local\//.test(path) || path === "/" || /^\/(sbin|vendor|product)\//.test(path))) return;
      rootCheck("java.io.FileOutputStream.$init", [path], "root-check-file", thrown === null ? "opened" : "threw " + xr.trunc(String(thrown), 60));
    });

    const Runtime = xr.javaUse("java.lang.Runtime");
    wrapOverloads(Runtime, "exec", function (args, ret, thrown) {
      const text = argvText(args[0]);
      if (!EXEC_RX.test(text)) return;
      rootCheck("java.lang.Runtime.exec", [xr.trunc(text, 120)], "root-check-exec", thrown === null ? "process" : "threw " + xr.trunc(String(thrown), 60), generalExec(text));
    });
    const ProcessBuilder = xr.javaUse("java.lang.ProcessBuilder");
    wrapOverloads(ProcessBuilder, "start", function (args, ret, thrown, self) {
      let text = "";
      try { text = argvText(self.command().toArray()); } catch (e) { text = ""; }
      if (!EXEC_RX.test(text)) return;
      rootCheck("java.lang.ProcessBuilder.start", [xr.trunc(text, 120)], "root-check-exec", thrown === null ? "process" : "threw " + xr.trunc(String(thrown), 60), generalExec(text));
    });

    const SystemProperties = xr.javaUse("android.os.SystemProperties");
    if (SystemProperties) {
      javaHook(SystemProperties, "get", function (args, ret) {
        const key = String(args[0]);
        if (!PROP_RX.test(key)) return;
        markJava();
        rootCheck("android.os.SystemProperties.get", [key], "root-check-prop", xr.str(ret), generalProp(key));
      });
    }
    const System = xr.javaUse("java.lang.System");
    javaHook(System, "getenv", function (args, ret) {
      if (args.length !== 1 || String(args[0]) !== "PATH") return;
      genericCheck("java.lang.System.getenv", ["PATH"], xr.trunc(xr.str(ret), 120));
    });

    const APM = xr.javaUse("android.app.ApplicationPackageManager");
    if (APM) {
      ["getPackageInfo", "getApplicationInfo"].forEach(function (m) {
        wrapOverloads(APM, m, function (args, ret, thrown) {
          const pkg = args.length ? String(args[0]) : "";
          if (!ROOT_PKG_RX.test(pkg)) return;
          rootCheck("android.app.ApplicationPackageManager." + m, [pkg], "root-check-package", thrown === null ? "found" : "threw " + xr.trunc(String(thrown), 60));
        });
      });
      ["getInstalledPackages", "getInstalledApplications"].forEach(function (m) {
        javaHook(APM, m, function (args, ret) {
          if (!xr.once("list:" + m)) return;
          let n = -1; try { n = Number(ret.size()); } catch (e) { /* ignore */ }
          rootCheck("android.app.ApplicationPackageManager." + m, ["flags=" + xr.str(args[0])], "root-check-package", "size=" + n, true);
        });
      });
    }
    const ActivityManager = xr.javaUse("android.app.ActivityManager");
    ["getRunningAppProcesses", "getRunningServices"].forEach(function (m) {
      javaHook(ActivityManager, m, function (args, ret) {
        let n = -1; try { n = Number(ret.size()); } catch (e) { /* ignore */ }
        genericCheck("android.app.ActivityManager." + m, [], "size=" + n);
      });
    });

    const RootBeer = xr.javaUse("com.scottyab.rootbeer.RootBeer");
    if (RootBeer) {
      xr.log("info", "탐지 라이브러리 식별: RootBeer");
      ["isRooted", "isRootedWithoutBusyBoxCheck", "isRootedWithBusyBoxCheck", "detectRootManagementApps", "detectPotentiallyDangerousApps",
       "detectRootCloakingApps", "checkForSuBinary", "checkForBusyBoxBinary", "checkForDangerousProps", "checkForRWPaths", "checkSuExists",
       "checkForRootNative", "detectTestKeys", "checkForMagiskBinary"].forEach(function (m) {
        if (typeof RootBeer[m] === "undefined") return;
        javaHook(RootBeer, m, function (args, ret) { rootCheck("com.scottyab.rootbeer.RootBeer." + m, [], m === "checkForRootNative" ? "root-check-native" : null, String(ret)); });
      });
    }

    // libc: stat/lstat/access/faccessat/open/openat/fopen on the root path list (native checks), __system_property_get on root properties
    const libc = Process.findModuleByName("libc.so");
    // fopen 은 포인터를 돌려준다: 정수로 줄이면 성공한 호출이 음수(실패)로 보인다
    function returned(name, retval) { return name === "fopen" ? (retval.isNull() ? "null" : "FILE") : "ret=" + retval.toInt32(); }
    function attachPath(name, pathIndex) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try {
        xr.attach(target, {
          onEnter: function (args) {
            this.path = null;
            const t = javaCheckAt[this.threadId];
            if (t !== undefined && Date.now() - t < 50) return;
            let path = null;
            try { path = args[pathIndex].readUtf8String(); } catch (e) { return; }
            if (isRootPath(path)) this.path = path;
          },
          onLeave: function (retval) {
            if (this.path == null) return;
            rootCheck("libc." + name, [this.path], "root-check-native", returned(name, retval), false, this.returnAddress);
          }
        });
        hooked++;
      } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attachPath("stat", 0); attachPath("lstat", 0); attachPath("access", 0); attachPath("faccessat", 1);
    attachPath("open", 0); attachPath("openat", 1); attachPath("fopen", 0);
    const propGet = libc ? libc.findExportByName("__system_property_get") : null;
    if (propGet) {
      try {
        xr.attach(propGet, {
          onEnter: function (args) {
            this.key = null;
            const t = javaCheckAt[this.threadId];
            if (t !== undefined && Date.now() - t < 50) return;
            let key = null;
            try { key = args[0].readUtf8String(); } catch (e) { return; }
            if (PROP_RX.test(key || "")) { this.key = key; this.value = args[1]; }
          },
          onLeave: function (retval) {
            if (this.key == null) return;
            let value = "";
            try { value = this.value.readUtf8String() || ""; } catch (e) { value = "?"; }
            rootCheck("libc.__system_property_get", [this.key], "root-check-native", xr.trunc(value, 60), generalProp(this.key) || !xr.fromApp(this.returnAddress), this.returnAddress);
          }
        });
        hooked++;
      } catch (e) { failed++; xr.log("warn", "__system_property_get 후킹 실패: " + e); }
    } else {
      failed++;
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
