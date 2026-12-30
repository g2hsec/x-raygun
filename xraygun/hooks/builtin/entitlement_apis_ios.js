// @xraygun name: entitlement_apis_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PRIVACY-02
// @xraygun tests: MASTG-TEST-0363, MASTG-TEST-0362
// @xraygun autorun: true
// @xraygun priority: 78
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "backtrace_frames": 6}
// @xraygun description: entitlement 기반 API 실제 사용 관측: App Group 컨테이너·공유 UserDefaults, iCloud 컨테이너·KVS·CloudKit, Keychain 접근 그룹, HealthKit, HomeKit, NFC, Network Extension·Wi-Fi 정보, 푸시 등록, Siri, Sign in with Apple
// @xraygun version: 1
//
// MASTG-TEST-0363 (runtime use of entitlement-backed APIs for unjustified capability exposure, MASTG-DEMO-0127 table). Each API is
// mapped to the entitlement that enables it (shown as an argument for the join with the signed entitlements of the static check,
// MASTG-TEST-0362): a declared entitlement whose API never appears is a candidate for removal, an observed one needs a matching user
// feature. Calls made inside system frameworks are not counted; identifiers (group, container, access group) are masked unless mask_mode
// is off. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const BT = Number(P.backtrace_frames || 6);
  const JS_TID = Process.getCurrentThreadId();
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  let appDir = "";
  try { const main = Process.mainModule; appDir = main.path.slice(0, main.path.lastIndexOf("/") + 1); } catch (e) { appDir = ""; }
  function fromApp(addr) {
    try { const m = addr ? Process.findModuleByAddress(addr) : null; return m !== null && appDir.length > 0 && m.path.indexOf(appDir) === 0; } catch (e) { return false; }
  }
  function str(p) { try { return !p || p.isNull() ? "nil" : new ObjC.Object(p).toString(); } catch (e) { return "?"; } }
  function used(api, tag, entitlement, detail, ctx, retAddr) {
    if (!fromApp(retAddr)) return;      // 시스템 프레임워크 내부 사용 제외
    if (!xr.once("ent:" + api + ":" + detail) || !xr.ratelimit("entitlement", RATE)) return;
    const tags = ["entitlement-api", tag];
    const shown = ["entitlement=" + entitlement, "detail=" + xr.maskLike(xr.trunc(detail, 100))];
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0363", items: ["PRIVACY-02"], backtrace: xr.bt(ctx, BT) });
  }
  function inheritedFromNSObject(cls, sel) {
    // NSObject 공통 구현(-init 등)을 물려받은 경우 앱 전체 호출이 걸리므로 후킹하지 않는다
    try {
      const k = ObjC.classes[cls];
      const base = ObjC.classes.NSObject[sel];
      return !!(k && k[sel] && base && k[sel].implementation.equals(base.implementation));
    } catch (e) { return false; }
  }
  const watched = [];
  function watch(cls, sel, tag, entitlement, detailOf) {
    watched.push(cls);
    if (inheritedFromNSObject(cls, sel)) { xr.log("debug", cls + " " + sel + " 는 NSObject 구현 → 후킹 생략"); return; }
    // 프리루드 xr.objcHook: 호출 뒤 관측
    const l = xr.objcHook(cls, sel, function (a, ret, ctx) {
      if (ctx.threadId === JS_TID) return;
      const detail = detailOf ? detailOf(a, ret) : cls;
      if (detail === null) return;
      used((sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]", tag, entitlement, detail, ctx.context, ctx.returnAddress);
    });
    if (l) hooked++;
  }

  // ---------------------------------------------------------------- App Group
  const GROUPS = "com.apple.security.application-groups";
  watch("NSFileManager", "- containerURLForSecurityApplicationGroupIdentifier:", "entitlement-app-groups", GROUPS, function (a) { return str(a[2]); });
  watch("NSUserDefaults", "- initWithSuiteName:", "entitlement-app-groups", GROUPS, function (a) { const s = str(a[2]); return s.indexOf("group.") === 0 ? s : null; });
  // ---------------------------------------------------------------- iCloud
  const ICLOUD = "com.apple.developer.icloud-container-identifiers";
  watch("NSFileManager", "- URLForUbiquityContainerIdentifier:", "entitlement-icloud", ICLOUD, function (a) { return str(a[2]); });
  watch("NSFileManager", "- ubiquityIdentityToken", "entitlement-icloud", ICLOUD, function () { return "ubiquityIdentityToken"; });
  watch("CKContainer", "+ defaultContainer", "entitlement-icloud", ICLOUD, function () { return "CloudKit default"; });
  watch("CKContainer", "+ containerWithIdentifier:", "entitlement-icloud", ICLOUD, function (a) { return "CloudKit " + str(a[2]); });
  watch("NSUbiquitousKeyValueStore", "+ defaultStore", "entitlement-icloud", "com.apple.developer.ubiquity-kvstore-identifier", function () { return "key-value store"; });
  // ---------------------------------------------------------------- HealthKit·HomeKit·NFC
  const HEALTH = "com.apple.developer.healthkit";
  watch("HKHealthStore", "+ isHealthDataAvailable", "entitlement-healthkit", HEALTH, function () { return "isHealthDataAvailable"; });
  watch("HKHealthStore", "- requestAuthorizationToShareTypes:readTypes:completion:", "entitlement-healthkit", HEALTH, function () { return "requestAuthorization"; });
  watch("HKHealthStore", "- executeQuery:", "entitlement-healthkit", HEALTH, function (a) { return "query " + (a[2].isNull() ? "nil" : new ObjC.Object(a[2]).$className); });
  watch("HKHealthStore", "- saveObject:withCompletion:", "entitlement-healthkit", HEALTH, function (a) { return "save " + (a[2].isNull() ? "nil" : new ObjC.Object(a[2]).$className); });
  watch("HMHomeManager", "- init", "entitlement-homekit", "com.apple.developer.homekit", function () { return "HMHomeManager"; });
  const NFC = "com.apple.developer.nfc.readersession.formats";
  watch("NFCNDEFReaderSession", "- initWithDelegate:queue:invalidateAfterFirstRead:", "entitlement-nfc", NFC, function () { return "NDEF"; });
  watch("NFCTagReaderSession", "- initWithPollingOption:delegate:queue:", "entitlement-nfc", NFC, function (a) { return "TAG polling=" + a[2].toInt32(); });
  // ---------------------------------------------------------------- Network Extension·Wi-Fi 정보
  const NETEXT = "com.apple.developer.networking.networkextension";
  watch("NEVPNManager", "+ sharedManager", "entitlement-network-ext", NETEXT, function () { return "VPN"; });
  watch("NEVPNManager", "- loadFromPreferencesWithCompletionHandler:", "entitlement-network-ext", NETEXT, function () { return "VPN preferences"; });
  watch("NETunnelProviderManager", "+ loadAllFromPreferencesWithCompletionHandler:", "entitlement-network-ext", NETEXT, function () { return "packet tunnel"; });
  watch("NEHotspotConfigurationManager", "- applyConfiguration:completionHandler:", "entitlement-network-ext", "com.apple.developer.networking.HotspotConfiguration", function () { return "hotspot configuration"; });
  watch("NEHotspotNetwork", "+ fetchCurrentWithCompletionHandler:", "entitlement-network-ext", "com.apple.developer.networking.wifi-info", function () { return "current Wi-Fi"; });
  const wifi = xr.cHook(null, "CNCopyCurrentNetworkInfo", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID) return;
    used("CNCopyCurrentNetworkInfo", "entitlement-network-ext", "com.apple.developer.networking.wifi-info", "SSID/BSSID " + (ret.isNull() ? "NULL" : "dict"), ctx.context, ctx.returnAddress);
  });
  if (wifi) hooked++;
  // ---------------------------------------------------------------- 푸시·Siri·Sign in with Apple
  const APS = "aps" + "-environment";
  watch("UIApplication", "- registerForRemoteNotifications", "entitlement-push", APS, function () { return "registerForRemoteNotifications"; });
  watch("INInteraction", "- donateInteractionWithCompletion:", "entitlement-siri", "com.apple.developer.siri", function () { return "donateInteraction"; });
  watch("INPreferences", "+ requestSiriAuthorization:", "entitlement-siri", "com.apple.developer.siri", function () { return "requestSiriAuthorization"; });
  watch("ASAuthorizationAppleIDProvider", "- createRequest", "entitlement-signin", "com.apple.developer.applesignin", function () { return "createRequest"; });
  watch("ASAuthorizationController", "- performRequests", "entitlement-signin", "com.apple.developer.applesignin", function () { return "performRequests"; });
  // ---------------------------------------------------------------- Keychain 접근 그룹 (keychain-access-groups)
  const KEYCHAIN_GROUPS = "keychain" + "-access-groups";
  function accessGroup(dictPtr) {
    if (dictPtr.isNull()) return null;
    try {
      const v = new ObjC.Object(dictPtr).objectForKey_("agrp");
      return v === null ? null : v.toString();
    } catch (e) { return null; }
  }
  [["SecItemAdd", 0], ["SecItemCopyMatching", 0], ["SecItemUpdate", 0]].forEach(function (pair) {
    const l = xr.cHook(null, pair[0], function (a, ret, ctx) {
      if (ctx.threadId === JS_TID) return;
      const group = accessGroup(a[pair[1]]);
      if (group !== null) used(pair[0], "entitlement-keychain-sharing", KEYCHAIN_GROUPS, "kSecAttrAccessGroup=" + group, ctx.context, ctx.returnAddress);
    });
    if (l) hooked++; else failed++;
  });

  xr.watchClasses(watched);                                                 // 늦게 올라온 프레임워크의 호출은 보지 못했다
  xr.require(["SecItemAdd", "SecItemCopyMatching", "NSFileManager - containerURLForSecurityApplicationGroupIdentifier:"]);
  if (hooked === 0) xr.progress("unsupported", { detail: "entitlement 기반 프레임워크 미로드" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
