// @xraygun name: identifiers_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PRIVACY-04
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"install_id_window_ms": 1000, "rate": 20, "backtrace_frames": 6}
// @xraygun description: ANDROID_ID·IMEI/MEID/IMSI·시리얼·MAC·블루투스 주소·Widevine ID(hardware-id), 광고 ID·App Set ID(advertising-id, LAT 무시), randomUUID 후 저장(install-id), AccountManager 계정 조회(account) 호출 관측 (마스킹 사용 시 반환값 해시 축약)
// @xraygun version: 1
//
// Evidence for PRIVACY-04 (MASWE-0068; the network side is flow.sensitive). The event carries the identifier value; unless
// mask_mode is off it is reduced to a sha256 prefix and the length. lat-ignored is set when getId() runs on an AdvertisingIdClient.Info whose
// isLimitAdTrackingEnabled() returned true; install-id when a UUID.randomUUID() value is written to SharedPreferences or a file within
// install_id_window_ms on the same thread. The first non-framework frame names the caller (app or SDK). Nothing is altered.
(function () {
  const P = xr.params || {};
  const WINDOW = Number(P.install_id_window_ms || 1000);
  const RATE = Number(P.rate || 20);
  const BT = Number(P.backtrace_frames || 6);
  const PKG = String(xr.package || "");
  const FRAMEWORK_RX = /^(android\.|androidx\.|com\.android\.|java\.|javax\.|kotlin|dalvik\.|libcore\.|sun\.)/;
  const TELEPHONY = ["getImei", "getMeid", "getDeviceId", "getSubscriberId", "getSimSerialNumber", "getLine1Number"];
  const recentUuid = {};     // tid → { value, t }
  const latInfo = {};        // identityHashCode(Info) → isLimitAdTrackingEnabled result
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
  function identity(obj) {
    try { return String(obj.hashCode()); } catch (e) { return "0"; }
  }
  function digest(v) {
    if (v == null) return "null";
    const s = String(v);
    if (!s.length) return "empty";
    if (xr.mask === "off") return xr.trunc(s, 80);
    const h = xr.hash(s);
    return "sha256:" + (h ? String(h).substring(0, 12) : "?") + " len=" + s.length;
  }
  function hexOf(bytes, sep) {
    const out = [];
    for (let i = 0; i < Math.min(bytes.length, 64); i++) out.push(("0" + (bytes[i] & 0xff).toString(16)).slice(-2));
    return out.join(sep);
  }
  function caller(frames) {
    for (let i = 0; i < frames.length; i++) {
      const f = String(frames[i]).replace(/^at\s+/, "");
      if (!f || FRAMEWORK_RX.test(f)) continue;
      const cls = f.replace(/\(.*$/, "").replace(/\.[^.]*$/, "");
      return cls + (PKG !== "" && cls.indexOf(PKG) !== 0 ? " (sdk)" : "");
    }
    return "?";
  }
  function idEvent(api, args, tags, ret) {
    if (!xr.ratelimit("identifier", RATE)) return;
    const frames = xr.bt(undefined, BT);
    xr.evidence(api, args.concat(["caller=" + caller(frames)]), { ret: ret, tags: tags, items: ["PRIVACY-04"], backtrace: frames });
  }
  function recentUuidIn(text) {
    const r = recentUuid[Process.getCurrentThreadId()];
    if (!r || Date.now() - r.t > WINDOW) return null;
    return text != null && String(text).indexOf(r.value) >= 0 ? r.value : null;
  }

  Java.perform(function () {
    const Secure = xr.javaUse("android.provider.Settings$Secure");
    if (!Secure) { xr.progress("unsupported", { detail: "android.provider.Settings$Secure 클래스 미발견" }); return; }
    javaHook(Secure, "getString", function (args, ret) {
      const name = String(args[1]);
      if (name !== "android_id") return;
      idEvent("android.provider.Settings$Secure.getString", ["android_id"], ["hardware-id"], digest(ret));
    });
    const TelephonyManager = xr.javaUse("android.telephony.TelephonyManager");
    TELEPHONY.forEach(function (m) {
      if (!TelephonyManager || typeof TelephonyManager[m] === "undefined") return;
      wrapOverloads(TelephonyManager, m, function (args, ret, thrown) {
        idEvent("android.telephony.TelephonyManager." + m, [], ["hardware-id"], thrown === null ? digest(ret) : "threw " + xr.trunc(String(thrown), 60));
      });
    });
    const Build = xr.javaUse("android.os.Build");
    if (Build && typeof Build.getSerial !== "undefined") {
      wrapOverloads(Build, "getSerial", function (args, ret, thrown) {
        idEvent("android.os.Build.getSerial", [], ["hardware-id"], thrown === null ? digest(ret) : "threw " + xr.trunc(String(thrown), 60));
      });
    }
    const WifiInfo = xr.javaUse("android.net.wifi.WifiInfo");
    javaHook(WifiInfo, "getMacAddress", function (args, ret) { idEvent("android.net.wifi.WifiInfo.getMacAddress", [], ["hardware-id"], digest(ret)); });
    const BluetoothAdapter = xr.javaUse("android.bluetooth.BluetoothAdapter");
    javaHook(BluetoothAdapter, "getAddress", function (args, ret) { idEvent("android.bluetooth.BluetoothAdapter.getAddress", [], ["hardware-id"], digest(ret)); });
    const NetworkInterface = xr.javaUse("java.net.NetworkInterface");
    javaHook(NetworkInterface, "getHardwareAddress", function (args, ret, self) {
      let name = "?";
      try { name = String(self.getName()); } catch (e) { name = "?"; }
      let len = 0;
      try { len = ret == null ? 0 : ret.length; } catch (e) { len = 0; }
      idEvent("java.net.NetworkInterface.getHardwareAddress", ["interface=" + name], ["hardware-id"], len ? (xr.mask === "off" ? "mac " + hexOf(ret, ":") : "mac len=" + len) : "null");
    });
    const MediaDrm = xr.javaUse("android.media.MediaDrm");
    javaHook(MediaDrm, "getPropertyByteArray", function (args, ret) {
      const prop = String(args[0]);
      if (prop !== "deviceUniqueId") return;
      let len = 0;
      try { len = ret == null ? 0 : ret.length; } catch (e) { len = 0; }
      idEvent("android.media.MediaDrm.getPropertyByteArray", ["deviceUniqueId"], ["hardware-id"], len && xr.mask === "off" ? "bytes " + hexOf(ret, "") : "bytes len=" + len);
    });

    ["com.google.android.gms.ads.identifier.AdvertisingIdClient", "androidx.ads.identifier.AdvertisingIdClient"].forEach(function (name) {
      const Client = xr.javaUse(name);
      if (!Client) return;
      ["getAdvertisingIdInfo", "getAdvertisingIdInfoAsync", "isAdvertisingIdProviderAvailable"].forEach(function (m) {
        if (typeof Client[m] === "undefined") return;
        javaHook(Client, m, function () { idEvent(name + "." + m, [], ["advertising-id"], "info"); });
      });
    });
    const Info = xr.javaUse("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info");
    if (Info) {
      javaHook(Info, "isLimitAdTrackingEnabled", function (args, ret, self) {
        latInfo[identity(self)] = ret === true;
        idEvent("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info.isLimitAdTrackingEnabled", [], ["advertising-id"], String(ret));
      });
      javaHook(Info, "getId", function (args, ret, self) {
        const lat = latInfo[identity(self)];
        const tags = lat === true ? ["advertising-id", "lat-ignored"] : ["advertising-id"];
        const latText = "limitAdTracking=" + (lat === undefined ? "unknown" : lat);
        idEvent("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info.getId", [latText], tags, digest(ret));
      });
    }
    const AppSet = xr.javaUse("com.google.android.gms.appset.AppSet");
    if (AppSet) javaHook(AppSet, "getClient", function () { idEvent("com.google.android.gms.appset.AppSet.getClient", [], ["advertising-id"], "client"); });
    try {
      Java.enumerateMethods("com.google.android.gms.appset.*!getAppSetIdInfo/u").forEach(function (group) {
        group.classes.forEach(function (c) {
          let cls = null;
          try { cls = Java.ClassFactory.get(group.loader).use(c.name); } catch (e) { cls = null; }
          if (cls === null) return;
          try { if (cls.class.isInterface()) return; } catch (e) { return; }
          javaHook(cls, "getAppSetIdInfo", function () { idEvent("com.google.android.gms.appset.AppSetIdClient.getAppSetIdInfo", [], ["advertising-id"], "task"); });
        });
      });
    } catch (e) { /* no App Set SDK */ }
    const AppSetIdInfo = xr.javaUse("com.google.android.gms.appset.AppSetIdInfo");
    if (AppSetIdInfo) javaHook(AppSetIdInfo, "getId", function (args, ret) { idEvent("com.google.android.gms.appset.AppSetIdInfo.getId", [], ["advertising-id"], digest(ret)); });
    const Installations = xr.javaUse("com.google.firebase.installations.FirebaseInstallations");
    if (Installations) javaHook(Installations, "getId", function () { idEvent("com.google.firebase.installations.FirebaseInstallations.getId", [], ["install-id"], "task"); });

    const UUID = xr.javaUse("java.util.UUID");
    javaHook(UUID, "randomUUID", function (args, ret) {
      let value = null;
      try { value = String(ret.toString()); } catch (e) { value = null; }
      if (value) recentUuid[Process.getCurrentThreadId()] = { value: value, t: Date.now() };
    });
    const Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
    javaHook(Editor, "putString", function (args) {
      const uuid = recentUuidIn(args[1]);
      if (!uuid) return;
      idEvent("android.content.SharedPreferences$Editor.putString", ["key=" + xr.str(args[0]), "value=uuid"], ["install-id"], digest(uuid));
    });
    const FileOutputStream = xr.javaUse("java.io.FileOutputStream");
    javaHook(FileOutputStream, "write", function (args) {
      if (args.length === 0 || typeof args[0] === "number") return;
      const r = recentUuid[Process.getCurrentThreadId()];
      if (!r || Date.now() - r.t > WINDOW) return;
      let text = "";
      try {
        const bytes = args[0], n = Math.min(bytes.length, 512);
        for (let i = 0; i < n; i++) text += String.fromCharCode(bytes[i] & 0xff);
      } catch (e) { return; }
      if (text.indexOf(r.value) < 0) return;
      idEvent("java.io.FileOutputStream.write", ["value=uuid", "len=" + args[0].length], ["install-id"], digest(r.value));
    });

    const AccountManager = xr.javaUse("android.accounts.AccountManager");
    ["getAccounts", "getAccountsByType", "getAccountsByTypeAndFeatures", "getAccountsByTypeForPackage"].forEach(function (m) {
      if (!AccountManager || typeof AccountManager[m] === "undefined") return;
      wrapOverloads(AccountManager, m, function (args, ret, thrown) {
        let n = -1;
        try { n = ret == null ? 0 : (typeof ret.length === "number" ? ret.length : -1); } catch (e) { n = -1; }
        const type = args.length && typeof args[0] === "string" ? String(args[0]) : "all";
        idEvent("android.accounts.AccountManager." + m, ["type=" + type], ["account"], thrown === null ? "accounts=" + n : "threw " + xr.trunc(String(thrown), 60));
      });
    });
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
