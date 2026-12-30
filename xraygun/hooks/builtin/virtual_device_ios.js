// @xraygun name: virtual_device_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: RESILIENCE-04
// @xraygun tests: MASTG-TEST-0367
// @xraygun autorun: true
// @xraygun priority: 72
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "burst_window_ms": 2000, "burst_min": 3, "backtrace_frames": 6}
// @xraygun description: 가상 기기 탐지 호출 관측: Corellium·시뮬레이터 경로 검사, SIMULATOR_* 환경 변수, App Attest 지원 여부, NFC 가용성, Mac 실행 확인, 기기 모델 sysctl·uname 값 서명, Metal·Bluetooth·카메라 가용성 조회(앱 코드 묶음 호출)
// @xraygun version: 1
//
// MASTG-TEST-0367 (runtime use of virtual device detection techniques, MASTG-DEMO-0131). Unambiguous probes (Corellium or simulator
// paths, SIMULATOR_* variables, App Attest isSupported, NFC readingAvailable, isiOSAppOnMac, a model value with a virtual signature) are
// reported when made by the app's own modules; only a path probe of a named app function counts as detection logic, every other event
// carries the undetermined tag. Ordinary device queries that analytics SDKs also make (hw.machine and friends, uname,
// Metal device, Bluetooth manager, default camera, UIDevice model, process environment) count only as a burst: burst_min distinct ones
// within burst_window_ms from app code, or next to an unambiguous probe. App Attest results are verified server-side and stay
// unobservable. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const WINDOW = Number(P.burst_window_ms || 2000);
  const BURST = Number(P.burst_min || 3);
  const BT = Number(P.backtrace_frames || 6);
  const VD_PATHS = ["/usr/libexec/corelliumd", "/usr/bin/corellium", "/usr/lib/libcorellium.dylib", "/Library/Developer/CoreSimulator", "/Applications/Xcode.app"];
  const SYSCTL_NAMES = { "hw.machine": true, "hw.model": true, "kern.osversion": true, "hw.ncpu": true, "kern.hostname": true, "hw.targettype": true, "hw.product": true };
  const STRING_NAMES = { "hw.machine": true, "hw.model": true, "kern.osversion": true, "kern.hostname": true, "hw.targettype": true, "hw.product": true };
  const VIRTUAL_RX = /^(x86_64|i386|arm64)$|VirtualMac|corellium|simulator|vmware|qemu/i;
  const JS_TID = Process.getCurrentThreadId();
  const moduleCache = {};
  const pending = [];        // 묶음 판정 대기 중인 모호한 조회
  const reported = {};
  let lastStrong = 0;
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
  function readStr(p, n) {
    // NUL 종료 문자열로 읽은 뒤 자른다 (크기 지정 읽기는 버퍼 밖을 읽을 수 있다)
    try { if (p.isNull()) return null; const s = p.readCString(); return s === null ? null : s.slice(0, n || 256); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- 보고 (명확한 검사 즉시, 모호한 조회는 묶음)
  function deliver(e) {
    const key = e.api + "|" + e.target;
    if (reported[key] || !xr.ratelimit("vd", RATE)) return;
    reported[key] = true;
    const tags = ["vd-check"];
    if (e.tag !== "vd-check") tags.push(e.tag);
    const shown = ["target=" + xr.maskLike(xr.trunc(e.target, 120))];
    if (e.ret !== null && e.ret !== undefined) shown.push("ret=" + xr.maskLike(xr.trunc(String(e.ret), 80)));
    if (e.burst) shown.push("burst=" + e.burst);
    if (e.general) tags.push("undetermined");
    xr.evidence(e.api, shown, { tags: tags, test: "MASTG-TEST-0367", items: ["RESILIENCE-04"], backtrace: e.bt });
  }
  function flush(reason) {
    const now = Date.now();
    pending.splice(0, pending.length).forEach(function (e) { if (now - e.t <= WINDOW) { e.burst = reason; deliver(e); } });
  }
  function strong(api, tag, target, ret, ctx, retAddr) {
    if (!fromApp(retAddr)) return;
    // 이름 있는 앱 함수의 가상 기기 경로 검사만 그 자체로 탐지 로직의 근거다. SIMULATOR_* 환경 변수(기기 모델 이름을 구하는 도우미가 읽는다),
    // NFC·App Attest 지원 여부, 모델 값(가상 기기에서는 분석 SDK 의 조회도 가상 서명을 돌려받는다), 묶음 조회는 다른 기능에서도 쓰이고, 심볼이
    // 지워진 호출은 정적으로 링크된 SDK 와 구분되지 않으므로 증적만 남기고 존재의 근거로는 세지 않는다 (undetermined)
    const general = tag !== "vd-check-file" || !xr.namedCaller(retAddr);
    lastStrong = Date.now();
    flush("unambiguous");
    deliver({ api: api, tag: tag, target: target, ret: ret, bt: xr.bt(ctx, BT), general: general });
  }
  function weak(api, tag, target, ret, ctx, retAddr) {
    if (!fromApp(retAddr)) return;
    const now = Date.now();
    while (pending.length > 0 && now - pending[0].t > WINDOW) pending.shift();
    const e = { api: api, tag: tag, target: target, ret: ret, bt: xr.bt(ctx, BT), t: now, general: true };
    if (now - lastStrong <= WINDOW) { e.burst = "unambiguous"; deliver(e); return; }
    pending.push(e);
    const distinct = {};
    pending.forEach(function (x) { distinct[x.api + "|" + x.target] = true; });
    if (Object.keys(distinct).length >= BURST) flush(Object.keys(distinct).length + "_queries");
    if (pending.length > 64) pending.shift();
  }

  // ---------------------------------------------------------------- 경로·환경 변수 (명확)
  ["stat", "lstat", "access", "open"].forEach(function (name) {
    cAttach("libsystem_kernel.dylib", name, {
      onEnter: function (args) {
        const p = readStr(args[0], 512);
        this.hit = p !== null && VD_PATHS.some(function (v) { return p === v || p.indexOf(v + "/") === 0; }) ? p : null;
      },
      onLeave: function (retval) { if (this.hit !== null) strong(name, "vd-check-file", this.hit, retval.toInt32(), this.context, this.returnAddress); }
    });
  });
  cAttach("libsystem_c.dylib", "getenv", {
    onEnter: function (args) { const n = readStr(args[0], 64); this.name = n !== null && n.indexOf("SIMULATOR_") === 0 ? n : null; },
    onLeave: function (retval) { if (this.name !== null) strong("getenv", "vd-check-env", this.name, retval.isNull() ? "NULL" : "set", this.context, this.returnAddress); }
  });
  objcAttach("NSProcessInfo", "- environment", { onLeave: function () { weak("-[NSProcessInfo environment]", "vd-check-env", "environment", null, this.context, this.returnAddress); } });
  ["- isiOSAppOnMac", "- isMacCatalystApp"].forEach(function (sel) {
    objcAttach("NSProcessInfo", sel, {
      onLeave: function (retval) { strong("-[NSProcessInfo " + sel.slice(2) + "]", "vd-check", sel.slice(2), String((retval.toInt32() & 0xff) !== 0), this.context, this.returnAddress); }
    });
  });

  // ---------------------------------------------------------------- 기기 모델 sysctl·uname (값 서명이면 명확, 아니면 묶음)
  cAttach("libsystem_c.dylib", "sysctlbyname", {
    onEnter: function (args) { const n = readStr(args[0], 64); this.name = n !== null && SYSCTL_NAMES[n] ? n : null; this.old = args[1]; this.len = args[2]; },
    onLeave: function (retval) {
      if (this.name === null) return;
      let value = null;
      if (STRING_NAMES[this.name] && retval.toInt32() === 0 && !this.old.isNull()) value = readStr(this.old, 128);
      if (value !== null && VIRTUAL_RX.test(value)) strong("sysctlbyname", "vd-check-sysctl", this.name, value, this.context, this.returnAddress);
      else weak("sysctlbyname", "vd-check-sysctl", this.name, value, this.context, this.returnAddress);
    }
  });
  cAttach("libsystem_c.dylib", "sysctl", {
    onEnter: function (args) {
      this.mib = null;
      if (args[0].isNull() || args[1].toInt32() < 2) return;
      const m0 = args[0].readS32(), m1 = args[0].add(4).readS32();
      // CTL_HW(6): HW_MACHINE(1)·HW_MODEL(2)·HW_NCPU(3)
      if (m0 === 6 && (m1 === 1 || m1 === 2 || m1 === 3)) { this.mib = "hw." + m1; this.old = args[2]; }
    },
    onLeave: function (retval) {
      if (this.mib === null) return;
      const value = this.mib !== "hw.3" && retval.toInt32() === 0 && !this.old.isNull() ? readStr(this.old, 128) : null;
      if (value !== null && VIRTUAL_RX.test(value)) strong("sysctl", "vd-check-sysctl", "CTL_HW." + this.mib, value, this.context, this.returnAddress);
      else weak("sysctl", "vd-check-sysctl", "CTL_HW." + this.mib, value, this.context, this.returnAddress);
    }
  });
  cAttach("libsystem_c.dylib", "uname", {
    onEnter: function (args) { this.buf = args[0]; },
    onLeave: function (retval) {
      // struct utsname: sysname·nodename·release·version·machine 각 256바이트 → machine 오프셋 1024
      const machine = retval.toInt32() === 0 && !this.buf.isNull() ? readStr(this.buf.add(1024), 256) : null;
      if (machine !== null && VIRTUAL_RX.test(machine)) strong("uname", "vd-check-sysctl", "utsname.machine", machine, this.context, this.returnAddress);
      else weak("uname", "vd-check-sysctl", "utsname.machine", machine, this.context, this.returnAddress);
    }
  });

  // ---------------------------------------------------------------- 하드웨어 기능 가용성 (NFC·App Attest 명확, GPU·Bluetooth·카메라는 묶음)
  ["NFCReaderSession", "NFCNDEFReaderSession", "NFCTagReaderSession"].forEach(function (cls) {
    objcAttach(cls, "+ readingAvailable", {
      onLeave: function (retval) { strong("+[" + cls + " readingAvailable]", "vd-check-nfc", cls, String((retval.toInt32() & 0xff) !== 0), this.context, this.returnAddress); }
    });
  });
  objcAttach("DCAppAttestService", "- isSupported", {
    onLeave: function (retval) { strong("-[DCAppAttestService isSupported]", "vd-check-attest", "AppAttest", String((retval.toInt32() & 0xff) !== 0), this.context, this.returnAddress); }
  });
  cAttach("Metal", "MTLCreateSystemDefaultDevice", {
    onLeave: function (retval) { weak("MTLCreateSystemDefaultDevice", "vd-check-gpu", "Metal device", retval.isNull() ? "nil" : "device", this.context, this.returnAddress); }
  });
  ["- initWithDelegate:queue:", "- initWithDelegate:queue:options:"].forEach(function (sel) {
    objcAttach("CBCentralManager", sel, { onLeave: function () { weak("-[CBCentralManager " + sel.slice(2) + "]", "vd-check-bt", "CBCentralManager", null, this.context, this.returnAddress); } });
  });
  objcAttach("CBCentralManager", "- state", {
    onLeave: function (retval) { weak("-[CBCentralManager state]", "vd-check-bt", "state", retval.toInt32(), this.context, this.returnAddress); }
  });
  objcAttach("AVCaptureDevice", "+ defaultDeviceWithMediaType:", {
    onLeave: function (retval) { weak("+[AVCaptureDevice defaultDeviceWithMediaType:]", "vd-check-camera", "default device", retval.isNull() ? "nil" : "device", this.context, this.returnAddress); }
  });
  ["- model", "- systemVersion"].forEach(function (sel) {
    objcAttach("UIDevice", sel, {
      onLeave: function (retval) {
        let v = null;
        try { v = retval.isNull() ? null : new ObjC.Object(retval).toString(); } catch (e) { v = null; }
        if (v !== null && VIRTUAL_RX.test(v)) strong("-[UIDevice " + sel.slice(2) + "]", "vd-check", sel.slice(2), v, this.context, this.returnAddress);
        else weak("-[UIDevice " + sel.slice(2) + "]", "vd-check", sel.slice(2), v, this.context, this.returnAddress);
      }
    });
  });

  if (hooked === 0) xr.progress("unsupported", { detail: "가상 기기 탐지 관측 대상 API 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
