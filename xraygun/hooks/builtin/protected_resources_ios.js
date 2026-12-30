// @xraygun name: protected_resources_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PRIVACY-02
// @xraygun tests: MASTG-TEST-0361, MASTG-TEST-0360
// @xraygun autorun: true
// @xraygun priority: 76
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "purpose_head": 80, "backtrace_frames": 6}
// @xraygun description: 보호 리소스 API(위치·카메라·마이크·사진·연락처·캘린더·건강·Bluetooth·모션·음성 인식·Siri·추적·로컬 네트워크·Face ID·HomeKit·NFC·미디어) 호출과 Info.plist 목적 문자열 유무·호출 모듈(앱·SDK) 관측
// @xraygun version: 1
//
// MASTG-TEST-0361 (runtime use of protected resource APIs without accurate purpose strings, MASTG-DEMO-0126 table). Each permission
// request or resource access is joined with the *UsageDescription key the API needs, read once from NSBundle.mainBundle.infoDictionary;
// a missing key is purpose-key-missing (iOS terminates or silently denies such access), otherwise purpose-key-present with the head
// of the purpose text for the wording review (MASTG rule: the accuracy of the wording is a manual judgement). Calls made from an embedded
// framework are tagged sdk-caller. Notifications need no purpose string and are recorded as protected-resource only. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const HEAD = Number(P.purpose_head || 80);
  const BT = Number(P.backtrace_frames || 6);
  const JS_TID = Process.getCurrentThreadId();
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  // ---------------------------------------------------------------- Info.plist 목적 문자열 (로드 시 1회, 스크립트 스레드)
  const purposes = {};
  let plistRead = false;
  try {
    const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
    try {
      const info = ObjC.classes.NSBundle.mainBundle().infoDictionary();
      if (info !== null) {
        const keys = info.allKeys();
        const n = Number(keys.count());
        for (let i = 0; i < n; i++) {
          const k = keys.objectAtIndex_(i).toString();
          if (/UsageDescription|UsageDescriptionDictionary$|^NSBonjourServices$/.test(k)) purposes[k] = info.objectForKey_(k).toString();
        }
        plistRead = true;
      }
    } finally { pool.release(); }
  } catch (e) { xr.log("warn", "Info.plist 목적 문자열 읽기 실패: " + e); }

  let appDir = "", mainPath = "";
  try { const main = Process.mainModule; mainPath = main.path; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function callerOf(addr) {
    // 앱 실행 파일 = app, 앱 번들의 내장 프레임워크 = sdk, 그 외 = system
    try {
      const m = addr ? Process.findModuleByAddress(addr) : null;
      if (m === null) return { kind: "unknown", name: "?" };
      if (m.path === mainPath) return { kind: "app", name: m.name };
      if (appDir && m.path.indexOf(appDir) === 0) return { kind: "sdk", name: m.name };
      return { kind: "system", name: m.name };
    } catch (e) { return { kind: "unknown", name: "?" }; }
  }
  function access(api, resource, keys, ctx, retAddr) {
    const caller = callerOf(retAddr);
    if (caller.kind === "system") return;     // 시스템 프레임워크 내부 호출 제외
    if (!xr.once("access:" + api + ":" + caller.name) || !xr.ratelimit("resource", RATE)) return;
    const tags = ["protected-resource"];
    const missing = keys.filter(function (k) { return purposes[k] === undefined || String(purposes[k]).trim().length === 0; });
    if (keys.length > 0 && plistRead) tags.push(missing.length > 0 ? "purpose-key-missing" : "purpose-key-present");
    if (caller.kind === "sdk") tags.push("sdk-caller");
    const head = keys.length > 0 && missing.length === 0 ? xr.maskLike(xr.trunc(String(purposes[keys[0]]).replace(/\s+/g, " "), HEAD)) : "-";
    const shown = ["resource=" + resource, "keys=" + (keys.join(",") || "none"), "missing=" + (missing.join(",") || "none"), "purpose=" + head, "caller=" + caller.kind + ":" + caller.name];
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0361", items: ["PRIVACY-02"], backtrace: xr.bt(ctx, BT) });
  }
  function inheritedFromNSObject(cls, sel) {
    // NSObject 의 공통 구현(-init 등)을 물려받은 경우 앱 전체 호출이 걸리므로 후킹하지 않는다
    try {
      const k = ObjC.classes[cls];
      const base = ObjC.classes.NSObject[sel];
      return !!(k && k[sel] && base && k[sel].implementation.equals(base.implementation));
    } catch (e) { return false; }
  }
  const watched = [];
  function watch(cls, sel, resource, keysOf) {
    watched.push(cls);
    if (inheritedFromNSObject(cls, sel)) { xr.log("debug", cls + " " + sel + " 는 NSObject 구현 → 후킹 생략"); return; }
    // 프리루드 xr.objcHook: 호출 뒤 관측 (a[2]·a[3] 인자로 세부 자원 구분)
    const l = xr.objcHook(cls, sel, function (a, ret, ctx) {
      if (ctx.threadId === JS_TID) return;
      const r = typeof resource === "function" ? resource(a) : resource;
      access((sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]", r, keysOf(a), ctx.context, ctx.returnAddress);
    });
    if (l) hooked++;
  }
  function fixed(keys) { return function () { return keys; }; }
  function mediaType(a) { try { return new ObjC.Object(a[2]).toString(); } catch (e) { return "?"; } }

  // ---------------------------------------------------------------- 위치
  const WHEN_IN_USE = ["NSLocationWhenInUseUsageDescription"];
  watch("CLLocationManager", "- requestWhenInUseAuthorization", "location", fixed(WHEN_IN_USE));
  watch("CLLocationManager", "- requestAlwaysAuthorization", "location_always", fixed(["NSLocationAlwaysAndWhenInUseUsageDescription", "NSLocationWhenInUseUsageDescription"]));
  watch("CLLocationManager", "- requestTemporaryFullAccuracyAuthorizationWithPurposeKey:", "location_precise", fixed(["NSLocationTemporaryUsageDescriptionDictionary"]));
  ["- startUpdatingLocation", "- requestLocation", "- startMonitoringSignificantLocationChanges", "- startMonitoringVisits"].forEach(function (sel) {
    watch("CLLocationManager", sel, "location", fixed(WHEN_IN_USE));
  });
  // ---------------------------------------------------------------- 카메라·마이크·사진·미디어
  watch("AVCaptureDevice", "+ requestAccessForMediaType:completionHandler:", function (a) { return mediaType(a) === "soun" ? "microphone" : "camera"; },
    function (a) { return mediaType(a) === "soun" ? ["NSMicrophoneUsageDescription"] : ["NSCameraUsageDescription"]; });
  watch("AVAudioSession", "- requestRecordPermission:", "microphone", fixed(["NSMicrophoneUsageDescription"]));
  watch("AVAudioApplication", "+ requestRecordPermissionWithCompletionHandler:", "microphone", fixed(["NSMicrophoneUsageDescription"]));
  watch("PHPhotoLibrary", "+ requestAuthorization:", "photos", fixed(["NSPhotoLibraryUsageDescription"]));
  watch("PHPhotoLibrary", "+ requestAuthorizationForAccessLevel:handler:", function (a) { return a[2].toInt32() === 1 ? "photos_add" : "photos"; },
    function (a) { return a[2].toInt32() === 1 ? ["NSPhotoLibraryAddUsageDescription"] : ["NSPhotoLibraryUsageDescription"]; });
  watch("MPMediaLibrary", "+ requestAuthorization:", "media_library", fixed(["NSAppleMusicUsageDescription"]));
  // ---------------------------------------------------------------- 연락처·캘린더·미리 알림·건강
  watch("CNContactStore", "- requestAccessForEntityType:completionHandler:", "contacts", fixed(["NSContactsUsageDescription"]));
  watch("EKEventStore", "- requestAccessToEntityType:completion:", function (a) { return a[2].toInt32() === 1 ? "reminders" : "calendars"; },
    function (a) { return a[2].toInt32() === 1 ? ["NSRemindersUsageDescription"] : ["NSCalendarsUsageDescription"]; });
  watch("EKEventStore", "- requestFullAccessToEventsWithCompletion:", "calendars", fixed(["NSCalendarsFullAccessUsageDescription"]));
  watch("EKEventStore", "- requestWriteOnlyAccessToEventsWithCompletion:", "calendars_write", fixed(["NSCalendarsWriteOnlyAccessUsageDescription"]));
  watch("EKEventStore", "- requestFullAccessToRemindersWithCompletion:", "reminders", fixed(["NSRemindersFullAccessUsageDescription"]));
  watch("HKHealthStore", "- requestAuthorizationToShareTypes:readTypes:completion:", "health", function (a) {
    const keys = [];
    try { if (!a[2].isNull() && Number(new ObjC.Object(a[2]).count()) > 0) keys.push("NSHealthUpdateUsageDescription"); } catch (e) { /* 공유 유형 없음 */ }
    try { if (!a[3].isNull() && Number(new ObjC.Object(a[3]).count()) > 0) keys.push("NSHealthShareUsageDescription"); } catch (e) { /* 읽기 유형 없음 */ }
    return keys;
  });
  // ---------------------------------------------------------------- Bluetooth·모션·음성·Siri·추적·로컬 네트워크·HomeKit·NFC
  ["- initWithDelegate:queue:", "- initWithDelegate:queue:options:"].forEach(function (sel) { watch("CBCentralManager", sel, "bluetooth", fixed(["NSBluetoothAlwaysUsageDescription"])); });
  watch("CBPeripheralManager", "- initWithDelegate:queue:options:", "bluetooth", fixed(["NSBluetoothAlwaysUsageDescription"]));
  watch("CMMotionActivityManager", "- startActivityUpdatesToQueue:withHandler:", "motion", fixed(["NSMotionUsageDescription"]));
  watch("CMMotionActivityManager", "- queryActivityStartingFromDate:toDate:toQueue:withHandler:", "motion", fixed(["NSMotionUsageDescription"]));
  watch("CMPedometer", "- startPedometerUpdatesFromDate:withHandler:", "motion", fixed(["NSMotionUsageDescription"]));
  watch("CMPedometer", "- queryPedometerDataFromDate:toDate:withHandler:", "motion", fixed(["NSMotionUsageDescription"]));
  watch("SFSpeechRecognizer", "+ requestAuthorization:", "speech", fixed(["NSSpeechRecognitionUsageDescription"]));
  watch("INPreferences", "+ requestSiriAuthorization:", "siri", fixed(["NSSiriUsageDescription"]));
  watch("ATTrackingManager", "+ requestTrackingAuthorizationWithCompletionHandler:", "tracking", fixed(["NSUserTrackingUsageDescription"]));
  watch("NSNetServiceBrowser", "- searchForServicesOfType:inDomain:", "local_network", fixed(["NSLocalNetworkUsageDescription", "NSBonjourServices"]));
  watch("HMHomeManager", "- init", "homekit", fixed(["NSHomeKitUsageDescription"]));
  watch("NFCNDEFReaderSession", "- initWithDelegate:queue:invalidateAfterFirstRead:", "nfc", fixed(["NFCReaderUsageDescription"]));
  watch("NFCTagReaderSession", "- initWithPollingOption:delegate:queue:", "nfc", fixed(["NFCReaderUsageDescription"]));
  watch("UNUserNotificationCenter", "- requestAuthorizationWithOptions:completionHandler:", "notifications", fixed([]));
  // Face ID: 생체 인증 유형이 Face ID(2) 인 기기에서만 목적 문자열 필요
  watch("LAContext", "- evaluatePolicy:localizedReason:reply:", "biometrics", function (a) {
    let type = 0;
    try { type = Number(new ObjC.Object(a[0]).biometryType()); } catch (e) { type = 0; }
    return type === 2 ? ["NSFaceIDUsageDescription"] : [];
  });
  // Network.framework 로컬 네트워크 탐색
  const browse = xr.cHook(null, "nw_browser_start", function (a, ret, ctx) {
    if (ctx.threadId !== JS_TID) access("nw_browser_start", "local_network", ["NSLocalNetworkUsageDescription"], ctx.context, ctx.returnAddress);
  });
  if (browse) hooked++;

  if (!plistRead) xr.log("warn", "Info.plist 읽기 실패 → 목적 문자열 유무 태그 생략 (보호 리소스 호출만 기록)");
  xr.watchClasses(watched);                                                 // 늦게 올라온 프레임워크의 호출은 보지 못했다
  if (hooked === 0) xr.progress("unsupported", { detail: "보호 리소스 프레임워크 미로드 (사용 API 없음)" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
