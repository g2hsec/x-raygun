// @xraygun name: emulator_detection_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: RESILIENCE-04
// @xraygun tests: MASTG-TEST-0351
// @xraygun autorun: true
// @xraygun priority: 60
// @xraygun bridges: java
// @xraygun params: {"extra_paths": [], "rate": 20, "burst_window_ms": 2000, "backtrace_frames": 6}
// @xraygun description: 에뮬레이터 탐지 기법 호출 관측 (TelephonyManager 조회 묶음, Build 속성 SystemProperties/__system_property_get, QEMU·Genymotion·Nox 파일 검사, 에뮬레이터 패키지 조회, GL 렌더러·센서 목록), 존재 기반 증적
// @xraygun version: 1
//
// MASTG-TEST-0351 (runtime use of emulator detection techniques, MASTG-KNOW-0031 lists). Presence-based evidence only; to keep the
// signal honest, ambiguous APIs (telephony getters, generic Build properties, GL strings) count only when the app's own code is on the
// call stack and, for telephony, when several getters are read in a burst or the value matches an emulator signature. Sensor lists and
// network interfaces are generic (emu-check-generic) and count only within 2 s of a specific indicator (SEM-06). QEMU/Genymotion paths,
// emulator properties and emulator packages count regardless of the caller. Build.* static field reads are not hookable (expected false
// negative). Nothing is bypassed.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const BURST = Number(P.burst_window_ms || 2000);
  const BT = Number(P.backtrace_frames || 6);
  const PKG = String(xr.package || "");
  const EXTRA = Array.isArray(P.extra_paths) ? P.extra_paths.map(String) : [];
  const EMU_PATHS = ["/dev/socket/qemud", "/dev/qemu_pipe", "/dev/goldfish_pipe", "/sys/qemu_trace", "/dev/socket/genyd", "/dev/socket/baseband_genyd",
    "/system/lib/libc_malloc_debug_qemu.so", "/system/lib64/libc_malloc_debug_qemu.so", "/system/bin/qemu-props", "/system/lib/libdroid4x.so", "/system/bin/nox-prop",
    "/system/lib/libnoxspeedup.so", "/system/lib/libnoxd.so", "/data/.bluestacks.prop", "/system/bin/androVM-prop", "/system/bin/microvirt-prop", "/dev/vboxguest",
    "/dev/vboxuser", "/fstab.andy", "/ueventd.andy.rc", "/fstab.vbox86", "/init.vbox86.rc", "/ueventd.vbox86.rc", "/fstab.goldfish", "/init.goldfish.rc",
    "/fstab.ranchu", "/init.ranchu.rc", "/system/bin/ldinit", "/system/lib/libldutils.so", "/proc/cpuinfo", "/proc/tty/drivers", "/proc/ioports", "/sys/class/power_supply/ac"].concat(EXTRA);
  const EMU_PROP_RX = /^(ro\.kernel\.qemu|ro\.boot\.qemu|ro\.kernel\.qemu\.|ro\.kernel\.android\.qemud|qemu\.|init\.svc\.qemud|init\.svc\.qemu-props|ro\.boot\.hardware\.|ro\.hardware$|ro\.product\.(model|manufacturer|brand|device|name|board)|ro\.build\.(fingerprint|tags|user|host|product|type|characteristics|flavor)|ro\.bootimage\.build\.fingerprint|ro\.board\.platform|ro\.bootloader|ro\.serialno|ro\.boot\.serialno|ro\.boot\.hardware|ro\.product\.cpu\.abi)/;
  const QEMU_PROP_RX = /qemu|ro\.boot\.hardware|ro\.hardware$|ro\.product\.cpu\.abi/;
  const EMU_PKG_RX = /^(com\.bignox\.|com\.nox\.|com\.google\.android\.launcher\.layouts\.genymotion|com\.bluestacks|com\.vphone\.|com\.microvirt\.|me\.haima\.|com\.mumu\.|com\.netease\.nemu|com\.ldmnq\.|com\.tiantian\.|com\.kaopu001\.|com\.kop\.|com\.andy\.|com\.genymotion|com\.koplayer)/i;
  const TELEPHONY = ["getLine1Number", "getNetworkOperatorName", "getSimOperatorName", "getVoiceMailNumber", "getSubscriberId", "getDeviceId", "getNetworkType", "getPhoneType",
    "getSimCountryIso", "getNetworkCountryIso", "getSimOperator", "getNetworkOperator", "getImei", "getSimSerialNumber", "getSimState"];
  const EMU_VALUE_RX = /^(15555215554|1555521555\d|000000000000000|310260|89014103211118510720|android|unknown|generic|google_sdk|sdk_gphone|ranchu|goldfish|vbox86|nox|bluestacks|genymotion)$/i;
  const FRAMEWORK_RX = /^(android\.|androidx\.|com\.android\.|java\.|javax\.|kotlin|dalvik\.|libcore\.|sun\.|org\.chromium\.|com\.google\.android\.gms\.|com\.google\.android\.webview|org\.apache\.harmony)/;
  const javaCheckAt = {};        // tid → Date.now() of the last Java-level check (suppresses the duplicate libc event)
  const telephonyBurst = {};     // tid → { names: {}, t }
  let specificAt = 0;            // Date.now() of the last specific indicator (telephony, property, file, package, GL)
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
  function appFrames(frames) {
    // true when the app's own code (or any non-framework class when the package is unknown) appears on the Java stack
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^at\s+/, "");
      if (PKG && f.indexOf(PKG) === 0) return true;
      if (!PKG && !FRAMEWORK_RX.test(f)) return true;
    }
    return false;
  }
  function isEmuPath(path) {
    if (!path) return false;
    for (let i = 0; i < EMU_PATHS.length; i++) { if (path === EMU_PATHS[i] || path.indexOf(EMU_PATHS[i] + "/") === 0) return true; }
    return false;
  }
  function emuCheck(api, args, kind, ret, frames, general, addr) {
    // general: 에뮬레이터 탐지가 아닌 용도(기기 정보 수집·라이브러리 로드·그래픽)로도 쓰이는 호출, addr: libc 함수의 호출 지점. 앱의 로직이 불렀다고
    // 볼 수 없는 호출(xr.generalCaller)과 함께 증적은 남기되 탐지 로직 존재의 근거로는 세지 않는다 (undetermined)
    if (!xr.ratelimit(general ? "emuGeneral" : "emu-check", RATE)) return;
    const stack = frames || xr.bt(undefined, BT);
    const weak = general || xr.generalCaller(stack, addr);
    if (!weak && kind && kind !== "emu-check-generic") specificAt = Date.now();
    const tags = kind ? ["emu-check", kind] : ["emu-check"];
    if (weak) tags.push("undetermined");
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0351", items: ["RESILIENCE-04"], backtrace: stack });
  }
  function generalPath(path) { return /^[/](proc[/](cpuinfo|tty[/]drivers)|sys[/]class[/]power_supply[/]ac)/.test(path); }      // tty/drivers 는 직렬 포트 목록에도 쓰인다
  function generalProp(key) { return !/qemu/.test(key); }                  // ro.hardware 등은 칩셋 이름으로 코덱·기기 정보에도 쓰인다
  function genericCheck(api, args, ret, frames) {
    // 센서 목록·네트워크 인터페이스 열거는 SDK·일반 기능에서 흔하다: 특정 지표 뒤 2초 안에서만 증적(emu-check-generic), 아니면 로그 1줄 (SEM-06)
    if (!xr.ratelimit("generic:" + api, 1)) return;
    if (Date.now() - specificAt > BURST) { xr.log("debug", api + " 호출 (특정 에뮬레이터 지표 없음 → 미집계)"); return; }
    emuCheck(api, args, "emu-check-generic", ret, frames);
  }
  function markJava() { javaCheckAt[Process.getCurrentThreadId()] = Date.now(); }
  function maskedValue(ret, thrown) {
    if (thrown !== null) return "threw " + xr.trunc(String(thrown), 60);
    if (ret == null) return "null";
    const s = String(ret);
    if (xr.mask === "off") return xr.trunc(s, 60);
    return xr.maskLike(s.length > 4 ? s.substring(0, 2) + "…(" + s.length + ")" : s);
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
      if (!isEmuPath(path)) return;
      markJava();
      emuCheck("java.io.File.$init", [path], "emu-check-file", "constructed", undefined, generalPath(path));
    });
    ["exists", "canRead", "isFile", "length"].forEach(function (m) {
      javaHook(File, m, function (args, ret, self) {
        let path = null;
        try { path = String(self.getPath()); } catch (e) { return; }
        if (!isEmuPath(path)) return;
        markJava();
        emuCheck("java.io.File." + m, [path], "emu-check-file", String(ret), undefined, generalPath(path));
      });
    });

    const TelephonyManager = xr.javaUse("android.telephony.TelephonyManager");
    TELEPHONY.forEach(function (m) {
      if (!TelephonyManager || typeof TelephonyManager[m] === "undefined") return;
      wrapOverloads(TelephonyManager, m, function (args, ret, thrown) {
        const tid = Process.getCurrentThreadId(), now = Date.now();
        let b = telephonyBurst[tid];
        if (!b || now - b.t > BURST) b = telephonyBurst[tid] = { names: {}, t: now };
        b.names[m] = true;
        b.t = now;
        const signature = thrown === null && ret != null && EMU_VALUE_RX.test(String(ret));
        const burst = Object.keys(b.names).length >= 3;
        if (!signature && !burst) return;
        const frames = xr.bt(undefined, BT);
        if (!appFrames(frames)) return;
        emuCheck("android.telephony.TelephonyManager." + m, [burst ? "burst=" + Object.keys(b.names).join(",") : "single"], "emu-check-telephony",
          maskedValue(ret, thrown) + (signature ? " (emulator-signature)" : ""), frames, true);      // 값 비교 여부는 보이지 않는다 (분석 SDK 도 묶어 조회)
      });
    });

    const SystemProperties = xr.javaUse("android.os.SystemProperties");
    if (SystemProperties) {
      javaHook(SystemProperties, "get", function (args, ret) {
        const key = String(args[0]);
        if (!EMU_PROP_RX.test(key)) return;
        markJava();
        const frames = xr.bt(undefined, BT);
        if (!QEMU_PROP_RX.test(key) && !appFrames(frames)) return;
        emuCheck("android.os.SystemProperties.get", [key], "emu-check-prop", xr.maskLike(xr.trunc(xr.str(ret), 60)), frames, generalProp(key));
      });
    }
    const Build = xr.javaUse("android.os.Build");
    ["getRadioVersion", "getSerial"].forEach(function (m) {
      if (!Build || typeof Build[m] === "undefined") return;
      wrapOverloads(Build, m, function (args, ret, thrown) {
        const frames = xr.bt(undefined, BT);
        if (!appFrames(frames)) return;
        emuCheck("android.os.Build." + m, [], "emu-check-prop", maskedValue(ret, thrown), frames, true);      // 모뎀 버전·일련번호는 기기 정보로도 수집한다
      });
    });

    const APM = xr.javaUse("android.app.ApplicationPackageManager");
    if (APM) {
      ["getPackageInfo", "getApplicationInfo", "getLaunchIntentForPackage"].forEach(function (m) {
        wrapOverloads(APM, m, function (args, ret, thrown) {
          const pkg = args.length ? xr.str(args[0]) : "";
          if (!EMU_PKG_RX.test(pkg)) return;
          emuCheck("android.app.ApplicationPackageManager." + m, [pkg], "emu-check-package", thrown === null ? "found" : "threw " + xr.trunc(String(thrown), 60));
        });
      });
      ["getInstalledPackages", "getInstalledApplications", "queryIntentActivities"].forEach(function (m) {
        javaHook(APM, m, function (args, ret) {
          if (!xr.once("list:" + m)) return;
          const frames = xr.bt(undefined, BT);
          if (!appFrames(frames)) return;
          let n = -1;
          try { n = Number(ret.size()); } catch (e) { n = -1; }
          emuCheck("android.app.ApplicationPackageManager." + m, [xr.str(args[0])], "emu-check-package", "size=" + n, frames, true);
        });
      });
    }

    const GLES20 = xr.javaUse("android.opengl.GLES20");
    if (GLES20) {
      javaHook(GLES20, "glGetString", function (args, ret) {
        const name = Number(args[0]);
        const label = name === 0x1F01 ? "GL_RENDERER" : (name === 0x1F00 ? "GL_VENDOR" : (name === 0x1F02 ? "GL_VERSION" : "0x" + name.toString(16)));
        const frames = xr.bt(undefined, BT);
        if (!appFrames(frames)) return;
        emuCheck("android.opengl.GLES20.glGetString", [label], "emu-check-gl", xr.maskLike(xr.trunc(xr.str(ret), 80)), frames, true);
      });
    }
    const GLImpl = xr.javaUse("com.google.android.gles_jni.GLImpl");
    if (GLImpl) {
      javaHook(GLImpl, "glGetString", function (args, ret) {
        const frames = xr.bt(undefined, BT);
        if (!appFrames(frames)) return;
        emuCheck("javax.microedition.khronos.opengles.GL10.glGetString", ["0x" + Number(args[0]).toString(16)], "emu-check-gl", xr.maskLike(xr.trunc(xr.str(ret), 80)), frames, true);
      });
    }
    const SensorManager = xr.javaUse("android.hardware.SensorManager");
    javaHook(SensorManager, "getSensorList", function (args, ret) {
      const frames = xr.bt(undefined, BT);
      if (!appFrames(frames)) return;
      let n = -1;
      try { n = Number(ret.size()); } catch (e) { n = -1; }
      genericCheck("android.hardware.SensorManager.getSensorList", ["type=" + xr.str(args[0])], "size=" + n, frames);
    });
    const NetworkInterface = xr.javaUse("java.net.NetworkInterface");
    javaHook(NetworkInterface, "getNetworkInterfaces", function () {
      const frames = xr.bt(undefined, BT);
      if (!appFrames(frames)) return;
      genericCheck("java.net.NetworkInterface.getNetworkInterfaces", [], "enumerated", frames);
    });

    // libc: access/stat/open/openat/fopen on the emulator path list and __system_property_get on emulator properties (native checks)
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
            if (isEmuPath(path)) this.path = path;
          },
          onLeave: function (retval) {
            if (this.path == null) return;
            // 에뮬레이터의 시스템 그래픽 라이브러리도 qemu_pipe 를 연다: 앱 모듈이 직접 불렀거나 앱이 Java 파일 API 로 부른 것만 앱의 검사
            const stack = xr.fromApp(this.returnAddress) ? [] : xr.bt(undefined, BT);
            emuCheck("libc." + name, [this.path], "emu-check-file", returned(name, retval), stack, generalPath(this.path), this.returnAddress);
          }
        });
        hooked++;
      } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attachPath("access", 0); attachPath("stat", 0); attachPath("lstat", 0); attachPath("open", 0); attachPath("openat", 1); attachPath("fopen", 0);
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
            if (key && QEMU_PROP_RX.test(key)) { this.key = key; this.value = args[1]; }
          },
          onLeave: function () {
            if (this.key == null) return;
            let value = "";
            try { value = this.value.readUtf8String() || ""; } catch (e) { value = "?"; }
            emuCheck("libc.__system_property_get", [this.key], "emu-check-prop", xr.maskLike(xr.trunc(value, 60)), [], generalProp(this.key), this.returnAddress);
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
