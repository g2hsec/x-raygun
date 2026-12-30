// @xraygun name: screen_lock_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: CRYPTO-13
// @xraygun tests: MASTG-TEST-0246, MASTG-TEST-0248
// @xraygun autorun: true
// @xraygun priority: 24
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "backtrace_frames": 6}
// @xraygun description: LAContext canEvaluatePolicy:error: 호출(정책·반환값·LAError 코드)과 kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly 지정 Keychain 기록 관측 (기기 잠금 설정 검사 구현 확인)
// @xraygun version: 1
//
// MASTG-TEST-0246 (runtime use of secure screen lock detection APIs, MASTG-DEMO-0026): the policy constant, the BOOL result and the
// LAError code (-5 passcodeNotSet, -7 biometryNotEnrolled) are recorded; a keychain write with the accessibility class
// WhenPasscodeSetThisDeviceOnly (akpu) is the second recognised form of the check. Calls that do not come from the app executable are
// recorded with the undetermined tag. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 6);
  const POLICY = { 1: "deviceOwnerAuthenticationWithBiometrics", 2: "deviceOwnerAuthentication", 3: "deviceOwnerAuthenticationWithWatch",
    4: "deviceOwnerAuthenticationWithBiometricsOrWatch", 5: "deviceOwnerAuthenticationWithWristDetection", 7: "deviceOwnerAuthenticationWithCompanion" };
  const LAERROR = { "-1": "authenticationFailed", "-2": "userCancel", "-3": "userFallback", "-4": "systemCancel", "-5": "passcodeNotSet",
    "-6": "biometryNotAvailable", "-7": "biometryNotEnrolled", "-8": "biometryLockout", "-9": "appCancel", "-10": "invalidContext",
    "-11": "watchNotAvailable", "-12": "biometryNotPaired", "-13": "biometryDisconnected", "-14": "invalidDimensions", "-1004": "notInteractive" };
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function errorCode(errorOut) {
    try {
      if (errorOut.isNull()) return null;
      const err = errorOut.readPointer();
      if (err.isNull()) return null;
      return Number(new ObjC.Object(err).code());
    } catch (e) { return null; }
  }
  function accessibility(dictPtr) {
    try {
      if (dictPtr.isNull()) return null;
      const v = new ObjC.Object(dictPtr).objectForKey_("pdmn");
      return v === null ? null : v.toString();
    } catch (e) { return null; }
  }
  function appCaller(addr) {
    // 앱 자신의 검사로 세는 호출은 앱 실행 파일에서 온 것뿐이다. 시스템 프레임워크와 이름이 알려진 SDK 는 물론이고, 앱에 포함된 프레임워크도 제3자 SDK 와
    // 구분되지 않는다 (기기 정보 수집 SDK 도 패스코드 설정 여부를 조회한다). 복귀 주소의 모듈을 알 수 없으면 근거가 없다
    try { return String(Process.findModuleByAddress(addr).path) === String(Process.mainModule.path) && !xr.sdkCaller(addr); } catch (e) { return false; }
  }
  function lockEvent(api, args, ret, ctx, general) {
    if (!xr.ratelimit("lock", RATE)) return;
    const tags = ["screen-lock-check"];
    if (general || !appCaller(ctx.returnAddress)) tags.push("undetermined");
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0246", items: ["CRYPTO-13"], backtrace: xr.bt(ctx.context, BT) });
  }

  if (ObjC.classes.LAContext) {
    // 프리루드 xr.objcHook: 호출 뒤 관측 (a[2]=policy, a[3]=NSError**)
    const l = xr.objcHook("LAContext", "- canEvaluatePolicy:error:", function (a, ret, ctx) {
      const policy = a[2].toInt32();
      const ok = (ret.toInt32() & 0xff) !== 0;
      const code = ok ? null : errorCode(a[3]);
      const codeText = code === null ? "none" : (LAERROR[String(code)] || String(code)) + "(" + code + ")";
      lockEvent("-[LAContext canEvaluatePolicy:error:]", [POLICY[policy] || ("policy" + policy), "error=" + codeText], String(ok), ctx,
        policy === 1 || policy === 3 || policy === 4);      // 생체·워치 전용 정책은 로그인 버튼 표시에도 쓰인다: 패스코드 설정 확인의 근거가 아니다
    });
    if (l) hooked++; else failed++;
  } else {
    xr.log("info", "LocalAuthentication 미로드 → canEvaluatePolicy 미후킹 (Keychain 접근성 클래스만 관측)");
  }

  // kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly (pdmn = akpu) 는 패스코드 설정을 전제로 하는 저장 → 잠금 검사의 두 번째 형태
  [["SecItemAdd", 0], ["SecItemUpdate", 1]].forEach(function (pair) {
    const l = xr.cHook(null, pair[0], function (a, ret, ctx) {
      if (accessibility(a[pair[1]]) !== "akpu") return;
      lockEvent(pair[0], ["kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly"], "status=" + ret.toInt32(), ctx);
    });
    if (l) hooked++; else failed++;
  });

  if (hooked === 0) xr.progress("unsupported", { detail: "LAContext·Security 내보내기 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
