// @xraygun name: identifiers_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PRIVACY-04
// @xraygun autorun: true
// @xraygun priority: 80
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "install_id_window_ms": 1000, "backtrace_frames": 6}
// @xraygun description: 식별자 수집 API 관측: IDFA·광고 추적 허용 여부·ATT 상태, IDFV, DeviceCheck 토큰, UUID 생성 직후 저장(설치 식별자), 통신사 정보, 기기 이름, 공유 Keychain 접근 그룹 식별자 (마스킹 사용 시 값은 해시 접두만)
// @xraygun version: 1
//
// Evidence for PRIVACY-04 on iOS (MASWE-0068; no MASTG dynamic test). An all-zero IDFA (ATT denied) is reported as zero, any other
// identifier as its value, reduced to a sha256 prefix unless mask_mode is off; the ATT status read or requested next to an IDFA read is
// recorded. A UUID generated (NSUUID, Swift UUID via uuid_generate_random, CFUUIDCreate) and written to NSUserDefaults or the Keychain on
// the same thread within install_id_window_ms is an install identifier. Keychain items with an explicit shared access group whose name or
// value looks like an identifier are shared identifiers (cross-app tracking). Calls made inside system frameworks are not counted; embedded
// SDK callers are named. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const WINDOW = Number(P.install_id_window_ms || 1000);
  const BT = Number(P.backtrace_frames || 6);
  const ATT_STATUS = { 0: "notDetermined", 1: "restricted", 2: "denied", 3: "authorized" };
  const UUID_RX = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
  const ID_NAME_RX = /device|install|uuid|udid|vendor|identifier|tracking|advert|fingerprint|uniq/i;
  // §5.6 태그 어휘
  const TAG = { idfa: "idfa", att: "att-status", idfv: "idfv", devicecheck: "devicecheck", installId: "install-id", carrier: "carrier", deviceName: "device-name",
    sharedId: "shared-id" };
  const JS_TID = Process.getCurrentThreadId();
  const uuidAt = {};      // tid → Date.now() of the last UUID generation
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  let appDir = "", mainPath = "";
  try { const main = Process.mainModule; mainPath = main.path; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function callerOf(addr) {
    try {
      const m = addr ? Process.findModuleByAddress(addr) : null;
      if (m === null) return null;
      if (m.path === mainPath) return "app:" + m.name;
      if (appDir && m.path.indexOf(appDir) === 0) return "sdk:" + m.name;
      return null;
    } catch (e) { return null; }
  }
  function shapeOf(text) {
    if (text === null || text === undefined) return "nil";
    const s = String(text);
    if (/^[0-]+$/.test(s)) return "zero";
    const h = xr.hash(s);
    return "sha256:" + (h ? h.slice(0, 12) : "?") + " len=" + s.length;
  }
  function shown(text) {
    const shape = shapeOf(text);
    return xr.mask === "off" && shape.indexOf("sha256:") === 0 ? xr.trunc(String(text), 80) : shape;
  }
  function uuidText(p) {
    try { if (p.isNull()) return null; const o = new ObjC.Object(p); return o.respondsToSelector_(ObjC.selector("UUIDString")) ? o.UUIDString().toString() : o.toString(); } catch (e) { return null; }
  }
  function report(api, tag, args, ret, ctx, retAddr, onceKey) {
    const caller = callerOf(retAddr);
    if (caller === null) return;      // 시스템 프레임워크 내부 호출 제외
    if (!xr.once("id:" + api + ":" + caller + ":" + (onceKey || "")) || !xr.ratelimit("identifier", RATE)) return;
    const tags = [tag];
    xr.evidence(api, args.concat(["caller=" + caller]), { tags: tags, ret: ret, items: ["PRIVACY-04"], backtrace: xr.bt(ctx, BT) });
  }
  function post(cls, sel, fn) {
    // 프리루드 xr.objcHook: 호출 뒤 관측
    const l = xr.objcHook(cls, sel, function (a, ret, ctx) { if (ctx.threadId !== JS_TID) fn(a, ret, ctx); });
    if (l) hooked++;
  }

  // ---------------------------------------------------------------- 광고 식별자·추적 허용
  post("ASIdentifierManager", "- advertisingIdentifier", function (a, ret, ctx) {
    const v = uuidText(ret);
    report("-[ASIdentifierManager advertisingIdentifier]", TAG.idfa, [], shown(v), ctx.context, ctx.returnAddress, shapeOf(v).slice(0, 4));
  });
  post("ASIdentifierManager", "- isAdvertisingTrackingEnabled", function (a, ret, ctx) {
    report("-[ASIdentifierManager isAdvertisingTrackingEnabled]", TAG.att, [], String((ret.toInt32() & 0xff) !== 0), ctx.context, ctx.returnAddress, null);
  });
  post("ATTrackingManager", "+ trackingAuthorizationStatus", function (a, ret, ctx) {
    const st = ret.toInt32();
    report("+[ATTrackingManager trackingAuthorizationStatus]", TAG.att, [], ATT_STATUS[st] || String(st), ctx.context, ctx.returnAddress, String(st));
  });
  post("ATTrackingManager", "+ requestTrackingAuthorizationWithCompletionHandler:", function (a, ret, ctx) {
    report("+[ATTrackingManager requestTrackingAuthorizationWithCompletionHandler:]", TAG.att, ["request"], null, ctx.context, ctx.returnAddress, null);
  });
  // ---------------------------------------------------------------- IDFV·DeviceCheck·기기 이름·통신사
  post("UIDevice", "- identifierForVendor", function (a, ret, ctx) {
    report("-[UIDevice identifierForVendor]", TAG.idfv, [], shown(uuidText(ret)), ctx.context, ctx.returnAddress, null);
  });
  post("DCDevice", "- generateTokenWithCompletionHandler:", function (a, ret, ctx) {
    report("-[DCDevice generateTokenWithCompletionHandler:]", TAG.devicecheck, ["token requested"], null, ctx.context, ctx.returnAddress, null);
  });
  post("DCDevice", "- isSupported", function (a, ret, ctx) {
    report("-[DCDevice isSupported]", TAG.devicecheck, [], String((ret.toInt32() & 0xff) !== 0), ctx.context, ctx.returnAddress, null);
  });
  post("UIDevice", "- name", function (a, ret, ctx) {
    let n = "";
    try { n = ret.isNull() ? "" : new ObjC.Object(ret).toString(); } catch (e) { n = ""; }
    // iOS 16 이상은 권한 없이 일반 이름(iPhone 등)만 반환한다: 사용자 지정 이름이면 이름(마스킹 사용 시 길이만) 기록
    const generic = /^(iPhone|iPad|iPod touch)$/.test(n);
    report("-[UIDevice name]", TAG.deviceName, [], generic ? "generic:" + n : (xr.mask === "off" ? "custom:" + xr.trunc(n, 60) : "custom len=" + n.length), ctx.context, ctx.returnAddress, null);
  });
  ["- carrierName", "- mobileCountryCode", "- mobileNetworkCode", "- isoCountryCode"].forEach(function (sel) {
    post("CTCarrier", sel, function (a, ret, ctx) {
      const value = ret.isNull() ? "nil" : (xr.mask === "off" ? xr.trunc(new ObjC.Object(ret).toString(), 60) : "value");
      report("-[CTCarrier " + sel.slice(2) + "]", TAG.carrier, [], value, ctx.context, ctx.returnAddress, null);
    });
  });
  ["- serviceSubscriberCellularProviders", "- subscriberCellularProvider"].forEach(function (sel) {
    post("CTTelephonyNetworkInfo", sel, function (a, ret, ctx) {
      report("-[CTTelephonyNetworkInfo " + sel.slice(2) + "]", TAG.carrier, [], ret.isNull() ? "nil" : "providers", ctx.context, ctx.returnAddress, null);
    });
  });

  // ---------------------------------------------------------------- 설치 식별자 (UUID 생성 직후 영구 저장)
  post("NSUUID", "+ UUID", function (a, ret, ctx) { uuidAt[ctx.threadId] = Date.now(); });
  ["uuid_generate_random", "uuid_generate"].forEach(function (name) {
    const l = xr.cHook(null, name, function (a, ret, ctx) { uuidAt[ctx.threadId] = Date.now(); });
    if (l) hooked++;
  });
  const cf = xr.cHook(null, "CFUUIDCreate", function (a, ret, ctx) { uuidAt[ctx.threadId] = Date.now(); });
  if (cf) hooked++;
  function freshUuid(tid) { const t = uuidAt[tid]; return t !== undefined && Date.now() - t <= WINDOW; }
  post("NSUserDefaults", "- setObject:forKey:", function (a, ret, ctx) {
    if (!freshUuid(ctx.threadId)) return;
    const value = uuidText(a[2]);
    if (value === null || !UUID_RX.test(value)) return;
    let key = "?";
    try { key = new ObjC.Object(a[3]).toString(); } catch (e) { key = "?"; }
    report("-[NSUserDefaults setObject:forKey:]", TAG.installId, ["key=" + xr.maskLike(xr.trunc(key, 60)), "store=NSUserDefaults"], shown(value), ctx.context, ctx.returnAddress, key);
  });
  function keychainInfo(dictPtr) {
    const info = { group: null, account: "", service: "", uuidValue: false, raw: [] };
    if (dictPtr.isNull()) return info;
    try {
      const d = new ObjC.Object(dictPtr);
      const g = d.objectForKey_("agrp"); if (g !== null) info.group = g.toString();
      const acct = d.objectForKey_("acct"); if (acct !== null) info.account = acct.toString();
      const svce = d.objectForKey_("svce"); if (svce !== null) info.service = svce.toString();
      const data = d.objectForKey_("v_Data");
      if (data !== null && Number(data.length()) === 36) {
        const value = data.bytes().readUtf8String(36) || "";
        info.uuidValue = UUID_RX.test(value);
        if (xr.mask === "off" && info.uuidValue) info.raw.push("value=" + value);
      }
    } catch (e) { /* 속성 해석 불가 */ }
    return info;
  }
  const add = xr.cHook(null, "SecItemAdd", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID) return;
    const info = keychainInfo(a[0]);
    const named = ID_NAME_RX.test(info.account + " " + info.service);
    if (info.group !== null && (named || info.uuidValue)) {
      report("SecItemAdd", TAG.sharedId, ["accessGroup=" + xr.maskLike(xr.trunc(info.group, 60)), "account=" + xr.maskLike(xr.trunc(info.account, 40))].concat(info.raw), "status=" + ret.toInt32(),
        ctx.context, ctx.returnAddress, info.group + info.account);
    } else if (freshUuid(ctx.threadId) && (named || info.uuidValue)) {
      report("SecItemAdd", TAG.installId, ["service=" + xr.maskLike(xr.trunc(info.service, 40)), "store=Keychain"].concat(info.raw), "status=" + ret.toInt32(), ctx.context, ctx.returnAddress,
        info.service + info.account);
    }
  });
  if (add) hooked++; else failed++;

  if (hooked === 0) xr.progress("unsupported", { detail: "식별자 관련 프레임워크 미로드" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
