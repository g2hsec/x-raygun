// @xraygun name: biometric_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: AUTH-04, AUTH-05, AUTH-06, CRYPTO-12
// @xraygun tests: MASTG-TEST-0267, MASTG-TEST-0269, MASTG-TEST-0271
// @xraygun autorun: true
// @xraygun priority: 26
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "domain_state_window_ms": 3000, "summary_seconds": 60, "backtrace_frames": 6}
// @xraygun description: LAContext evaluatePolicy·evaluateAccessControl·localizedFallbackTitle·evaluatedPolicyDomainState 비교, SecAccessControlCreateWithFlags 플래그, 인증 컨텍스트 Keychain 조회 관측 (reply 블록은 교체하지 않음)
// @xraygun version: 1
//
// MASTG-TEST-0267/0269/0271 (MASTG-DEMO-0042/0044/0045). Routing follows the AUTH rows: evaluatePolicy is event-bound (AUTH-04; with
// deviceOwnerAuthentication also an AUTH-05 review case); keychain-bound evidence (SecAccessControlCreateWithFlags with a user-presence
// class flag, evaluateAccessControl, kSecUseAuthenticationContext/OperationPrompt/AccessControl item queries) never lands on the AUTH-04
// row but downgrades it through fail_tags_unless. Flags: UserPresence or a DevicePasscode that is not AND-combined allows a passcode
// fallback; UserPresence and BiometryAny survive new enrolments (biometry-any), BiometryCurrentSet does not. An evaluatedPolicyDomainState
// read followed by an NSData comparison involving that object on the same thread is domain-state-compared; a read without such a
// comparison within domain_state_window_ms is reported as a plain read (Swift Data comparisons are not visible). Reasons are
// truncated (and masked unless mask_mode is off); reply blocks are never replaced, so authentication outcomes stay untouched.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const WINDOW = Number(P.domain_state_window_ms || 3000);
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const POLICY = { 1: "deviceOwnerAuthenticationWithBiometrics", 2: "deviceOwnerAuthentication", 3: "deviceOwnerAuthenticationWithWatch",
    4: "deviceOwnerAuthenticationWithBiometricsOrWatch", 5: "deviceOwnerAuthenticationWithWristDetection", 7: "deviceOwnerAuthenticationWithCompanion" };
  const OPERATION = { 0: "createItem", 1: "useItem", 2: "createKey", 3: "useKeySign", 4: "useKeyDecrypt", 5: "useKeyKeyExchange" };
  const FLAG_NAMES = [[1, "UserPresence"], [2, "BiometryAny"], [8, "BiometryCurrentSet"], [16, "DevicePasscode"], [32, "Watch"],
    [0x4000, "Or"], [0x8000, "And"], [0x40000000, "PrivateKeyUsage"], [0x80000000, "ApplicationPassword"]];
  const PRESENCE = 1 | 2 | 8 | 16 | 32;
  const ACCESSIBLE = { ak: "WhenUnlocked", ck: "AfterFirstUnlock", dk: "Always", aku: "WhenUnlockedThisDeviceOnly",
    cku: "AfterFirstUnlockThisDeviceOnly", dku: "AlwaysThisDeviceOnly", akpu: "WhenPasscodeSetThisDeviceOnly" };
  const AUTH_KEYS = [["u_AuthCtx", "kSecUseAuthenticationContext"], ["u_OpPrompt", "kSecUseOperationPrompt"], ["u_AuthUI", "kSecUseAuthenticationUI"],
    ["accc", "kSecAttrAccessControl"]];
  const JS_TID = Process.getCurrentThreadId();
  const domainReads = {};   // tid → { handle, t, bt, compared }
  const stats = {};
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
  const attachedImps = {};
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) return false;
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) { xr.log("debug", "셀렉터 미발견: " + cls + " " + sel); return false; }
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) { xr.applied(cls, sel); return true; }
      const out = {};
      if (callbacks.onEnter) out.onEnter = guard(cls + " " + sel, callbacks.onEnter);
      if (callbacks.onLeave) out.onLeave = guard(cls + " " + sel, callbacks.onLeave);
      xr.attach(imp, out);
      attachedImps[key] = true;
      hooked++;
      xr.applied(cls, sel);
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function count(line) { stats[line] = (stats[line] || 0) + 1; dirty = true; }
  function objText(p) {
    // 객체 인자 → 문자열 (xr.str 로 절단, 마스킹 사용 시 치환)
    if (!p || p.isNull()) return "null";
    try { return xr.str(new ObjC.Object(p).toString()); } catch (e) { return xr.str(p); }
  }
  function reason(ptr) { return xr.maskLike(xr.trunc(objText(ptr), 40)); }
  function emit(api, args, tags, items, test, bt) {
    if (!xr.ratelimit("biometric", RATE)) return;
    xr.evidence(api, args, { tags: tags, items: items, test: test, backtrace: bt || [] });
  }

  // ---------------------------------------------------------------- LAContext (이벤트 기반 인증)
  const hasLA = !!ObjC.classes.LAContext;
  if (!hasLA) xr.log("info", "LocalAuthentication 미로드 → LAContext 미후킹 (SecAccessControl·Keychain 경로만 관측)");
  objcAttach("LAContext", "- evaluatePolicy:localizedReason:reply:", {
    onEnter: function (args) {
      // reply 블록은 그대로 둔다 (관측 전용)
      const policy = args[2].toInt32();
      const items = policy === 2 ? ["AUTH-04", "AUTH-05"] : ["AUTH-04"];
      count("evaluatePolicy " + (POLICY[policy] || policy));
      emit("-[LAContext evaluatePolicy:localizedReason:reply:]", [POLICY[policy] || ("policy" + policy), "reason=" + reason(args[3])], ["event-bound"], items,
        "MASTG-TEST-0267", xr.bt(this.context, BT));
    }
  });
  objcAttach("LAContext", "- evaluateAccessControl:operation:localizedReason:reply:", {
    onEnter: function (args) {
      const op = args[3].toInt32();
      count("evaluateAccessControl " + (OPERATION[op] || op));
      emit("-[LAContext evaluateAccessControl:operation:localizedReason:reply:]", [OPERATION[op] || ("operation" + op), "reason=" + reason(args[4])], ["keychain-bound"],
        ["CRYPTO-12"], "MASTG-TEST-0267", xr.bt(this.context, BT));
    }
  });
  objcAttach("LAContext", "- setLocalizedFallbackTitle:", {
    onEnter: function (args) {
      const title = args[2].isNull() ? null : objText(args[2]);
      count("setLocalizedFallbackTitle " + (title === "" ? "empty" : "set"));
      if (title === "") {
        emit("-[LAContext setLocalizedFallbackTitle:]", ["title=(empty)"], ["fallback-title-empty"], ["AUTH-05"], "MASTG-TEST-0269", xr.bt(this.context, BT));
      } else {
        xr.log("info", "LAContext localizedFallbackTitle 설정: " + (title === null ? "nil (기본 암호 입력 버튼)" : xr.trunc(title, 40)));
      }
    }
  });
  objcAttach("LAContext", "- setInteractionNotAllowed:", {
    onEnter: function (args) { xr.log("info", "LAContext interactionNotAllowed=" + ((args[2].toInt32() & 0xff) !== 0)); }
  });
  objcAttach("LAContext", "- setTouchIDAuthenticationAllowableReuseDuration:", {
    onEnter: function () { xr.log("info", "LAContext 생체 인증 재사용 허용 구간 설정 호출 → 허용 시간 수동 확인"); }
  });

  // ---------------------------------------------------------------- 생체 등록 변경 검사 (evaluatedPolicyDomainState 비교)
  function domainRead(api, retval, ctx, tid) {
    if (retval.isNull()) return;
    const entry = { handle: retval.toString(), t: Date.now(), bt: xr.bt(ctx, BT), compared: false, api: api };
    domainReads[tid] = entry;
    count(api);
    setTimeout(guard("domain_state", function () {
      if (entry.compared) return;
      emit(api, ["state=data", "compare=not_observed"], [], ["AUTH-06"], "MASTG-TEST-0271", entry.bt);
    }), WINDOW);
  }
  objcAttach("LAContext", "- evaluatedPolicyDomainState", { onLeave: function (retval) { domainRead("-[LAContext evaluatedPolicyDomainState]", retval, this.context, this.threadId); } });
  objcAttach("LADomainStateBiometry", "- stateHash", { onLeave: function (retval) { domainRead("-[LADomainStateBiometry stateHash]", retval, this.context, this.threadId); } });
  let objectIsEqual = null;
  try { objectIsEqual = ObjC.classes.NSObject["- isEqual:"].implementation.toString(); } catch (e) { objectIsEqual = null; }
  function compareHook(cls, sel) {
    // NSObject 기본 isEqual: 구현은 앱 전체에서 호출되므로 후킹하지 않는다
    try {
      const k = ObjC.classes[cls];
      if (!k || !k[sel] || k[sel].implementation.toString() === objectIsEqual) return;
    } catch (e) { return; }
    objcAttach(cls, sel, {
      onEnter: function (args) {
        const entry = domainReads[this.threadId];
        if (entry === undefined || entry.compared || Date.now() - entry.t > WINDOW) return;
        if (args[0].toString() !== entry.handle && args[2].toString() !== entry.handle) return;
        entry.compared = true;
        count("domainState compared");
        emit("-[NSData " + sel.slice(2) + "] (" + entry.api + ")", ["window_ms=" + (Date.now() - entry.t)], ["domain-state-compared"], ["AUTH-06"], "MASTG-TEST-0271",
          xr.bt(this.context, BT));
      }
    });
  }
  // NSData 클래스 클러스터: 구현이 다른 하위 클래스도 함께 후킹 (같은 구현은 한 번만)
  ["NSData", "NSConcreteData", "_NSInlineData", "__NSCFData", "NSConcreteMutableData"].forEach(function (cls) {
    compareHook(cls, "- isEqualToData:");
    compareHook(cls, "- isEqual:");
  });

  // ---------------------------------------------------------------- SecAccessControl / Keychain 인증 컨텍스트
  const acl = xr.cHook(null, "SecAccessControlCreateWithFlags", function (a, ret, ctx) {
    // SecAccessControlCreateWithFlags(allocator, protection, flags, error)
    const protection = objText(a[1]);
    const flags = a[2].toUInt32();
    const names = [];
    FLAG_NAMES.forEach(function (f) { if ((flags & f[0]) !== 0) names.push(f[1]); });
    const tags = [];
    const items = ["CRYPTO-12"];
    if ((flags & PRESENCE) !== 0) {
      tags.push("keychain-bound");
      items.push("AUTH-05");
      if ((flags & 8) !== 0) tags.push("biometry-current-set");
      if ((flags & 2) !== 0 || (flags & 1) !== 0) tags.push("biometry-any");
      if ((flags & 1) !== 0 || ((flags & 16) !== 0 && (flags & 0x8000) === 0)) tags.push("fallback-passcode");
      if ((flags & (1 | 2 | 8)) !== 0) items.push("AUTH-06");
    }
    count("SecAccessControlCreateWithFlags " + (names.join("|") || "none"));
    emit("SecAccessControlCreateWithFlags", ["protection=" + (ACCESSIBLE[protection] || protection), "flags=" + (names.join("|") || "none")], tags, items, "MASTG-TEST-0269",
      xr.bt(ctx.context, BT));
  });
  if (acl) hooked++; else failed++;
  function authKeys(dictPtr) {
    try {
      if (dictPtr.isNull()) return null;
      const d = new ObjC.Object(dictPtr);
      const hits = [];
      AUTH_KEYS.forEach(function (pair) { if (d.objectForKey_(pair[0]) !== null) hits.push(pair[1]); });
      if (hits.length === 0) return null;
      const svc = d.objectForKey_("svce");
      return { keys: hits, service: svc === null ? "-" : xr.maskLike(xr.trunc(svc.toString(), 40)) };
    } catch (e) { return null; }
  }
  [["SecItemCopyMatching", 0], ["SecItemAdd", 0], ["SecItemUpdate", 0], ["SecItemDelete", 0]].forEach(function (pair) {
    const l = xr.cHook(null, pair[0], function (a, ret, ctx) {
      const info = authKeys(a[pair[1]]);
      if (info === null || !xr.ratelimit("authctx:" + pair[0] + ":" + info.service, 1)) return;
      count(pair[0] + " " + info.keys.join("|"));
      xr.evidence(pair[0], ["service=" + info.service, info.keys.join("|")], { ret: "status=" + ret.toInt32(), tags: ["keychain-bound"], items: ["CRYPTO-12"],
        test: "MASTG-TEST-0267" });
    });
    if (l) hooked++; else failed++;
  });

  // ---------------------------------------------------------------- 인증 API 관측 요약 (주기 파일 증적)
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
    const lines = Object.keys(stats).sort().map(function (k) { return k + "\tcount=" + stats[k]; });
    xr.file("biometric_summary.txt", "text/plain", utf8("# 로컬 인증 API 관측 요약\n" + lines.join("\n") + "\n"),
      { note: "정책·접근 제어 플래그·도메인 상태 비교 관측 횟수", items: ["AUTH-04"], test: "MASTG-TEST-0267" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["SecAccessControlCreateWithFlags", "SecItemAdd", "SecItemCopyMatching"]);
  if (hasLA) xr.require(["LAContext - evaluatePolicy:localizedReason:reply:"]);
  xr.watchClasses(["LAContext"]);
  if (hooked === 0) xr.progress("unsupported", { detail: "LocalAuthentication·Security API 미발견" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
