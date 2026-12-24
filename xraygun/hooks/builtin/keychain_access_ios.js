// @xraygun name: keychain_access_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: STORAGE-05, STORAGE-01, CRYPTO-12
// @xraygun tests: MASTG-TEST-0301, MASTG-TEST-0213, MASTG-TEST-0214
// @xraygun autorun: true
// @xraygun priority: 10
// @xraygun bridges: objc
// @xraygun params: {"rate": 20, "acl_window_ms": 5000, "backtrace_frames": 6}
// @xraygun description: SecItemAdd/Update/CopyMatching/Delete·SecAccessControlCreateWithFlags 관측, 접근성 클래스·동기화·Secure Enclave·사용자 존재 플래그·인증 컨텍스트 태그 (값은 읽지 않음)
// @xraygun version: 1
//
// Keychain part of MASTG-TEST-0301 (STORAGE-05 verdict, STORAGE-01/CRYPTO-12 evidence). Attribute dictionaries are read through the
// CFDictionary toll-free bridge; kSecValueData / kSecAttrGeneric payloads are never read (only their presence is noted) and service and
// account strings are masked in-script. Access-control flags are correlated with SecAccessControlCreateWithFlags on the same thread.
// Key usage conditions are tagged where they are visible: the access-control object (keychain-bound, plus user-presence for a
// user-presence class flag), items written with an access control (keychain-bound) or a Secure Enclave token (secure-enclave), and
// reads or writes that carry an authentication context, an operation prompt or an authentication UI policy (user-presence; the key
// names are listed in authContext=). Only events with such a condition tag are hinted to CRYPTO-12; plain reads, deletes and writes
// stay STORAGE-05/STORAGE-01 evidence (biometric_ios sees the same calls as keychain-bound for the AUTH rows).
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const ACL_WINDOW = Number(P.acl_window_ms || 5000);
  const BT = Number(P.backtrace_frames || 6);
  const ACCESSIBLE = { ak: "WhenUnlocked", ck: "AfterFirstUnlock", dk: "Always", aku: "WhenUnlockedThisDeviceOnly",
    cku: "AfterFirstUnlockThisDeviceOnly", dku: "AlwaysThisDeviceOnly", akpu: "WhenPasscodeSetThisDeviceOnly" };
  const FLAG_NAMES = [[1, "UserPresence"], [2, "BiometryAny"], [8, "BiometryCurrentSet"], [16, "DevicePasscode"], [32, "Watch"],
    [0x4000, "Or"], [0x8000, "And"], [0x40000000, "PrivateKeyUsage"], [0x80000000, "ApplicationPassword"]];
  const PRESENCE_MASK = 1 | 2 | 8 | 16 | 32;
  const SKIP_KEYS = { v_Data: true, v_Ref: true, v_PersistentRef: true, gena: true };
  const AUTH_CONTEXT_KEYS = [["u_AuthCtx", "kSecUseAuthenticationContext"], ["u_OpPrompt", "kSecUseOperationPrompt"], ["u_AuthUI", "kSecUseAuthenticationUI"]];
  const CONDITION_TAGS = { "keychain-bound": true, "user-presence": true, "secure-enclave": true };
  const STORAGE_ITEMS = ["STORAGE-05", "STORAGE-01"];
  const CONDITION_ITEMS = ["STORAGE-05", "STORAGE-01", "CRYPTO-12"];   // 키 사용 조건 태그가 있는 이벤트만 CRYPTO-12 증적 행에 전달
  const lastAcl = {};   // tid -> { flags, t }
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }
  const Security = Process.findModuleByName("Security");

  function exportOf(name) {
    let p = Security ? Security.findExportByName(name) : null;
    if (!p) { try { p = Module.findGlobalExportByName(name); } catch (e) { p = null; } }
    return p;
  }
  function attach(name, callbacks) {
    const target = exportOf(name);
    if (!target) { failed++; xr.log("debug", "내보내기 미발견: " + name); return; }
    try { Interceptor.attach(target, callbacks); hooked++; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); }
  }
  function readDict(ptr, into) {
    // Copies attribute metadata only (never secret payloads) from a CFDictionary/NSDictionary.
    try {
      if (ptr.isNull()) return into;
      const d = new ObjC.Object(ptr);
      const keys = d.allKeys();
      const n = keys.count();
      for (let i = 0; i < n; i++) {
        const keyObj = keys.objectAtIndex_(i);
        const k = keyObj.toString();
        if (SKIP_KEYS[k]) { into.hasValue = true; continue; }
        let text = "?";
        try { text = d.objectForKey_(keyObj).toString(); } catch (e) { /* unprintable */ }
        into[k] = xr.trunc(text, 80);
      }
    } catch (e) { into.error = xr.trunc(String(e), 60); }
    return into;
  }
  function masked(text) { return text === undefined ? "-" : xr.maskLike(xr.trunc(text, 48)); }
  function authContextNames(a) {
    // 인증 컨텍스트·조작 프롬프트·인증 UI 정책 키 (값은 기록하지 않음)
    return AUTH_CONTEXT_KEYS.filter(function (k) { return a[k[0]] !== undefined; }).map(function (k) { return k[1]; });
  }
  function itemsFor(tags) { return tags.some(function (t) { return CONDITION_TAGS[t] === true; }) ? CONDITION_ITEMS : STORAGE_ITEMS; }
  function attributeTags(a) {
    const tags = ["keychain"];
    const pdmn = a.pdmn;
    if (pdmn) {
      if (pdmn === "dk" || pdmn === "dku") tags.push("always");
      if (/u$/.test(pdmn)) tags.push("this-device-only"); else tags.push("not-this-device-only");
    }
    if (a.sync === "1" || a.sync === "true" || a.sync === "YES") tags.push("synchronizable");
    if (a.tkid === "com.apple.setoken") tags.push("secure-enclave");
    if (a.accc !== undefined) {
      tags.push("keychain-bound");
      const acl = lastAcl[Process.getCurrentThreadId()];
      if (acl && Date.now() - acl.t <= ACL_WINDOW && (acl.flags & PRESENCE_MASK) !== 0) tags.push("user-presence");
    }
    if (authContextNames(a).length > 0 && tags.indexOf("user-presence") < 0) tags.push("user-presence");
    return tags;
  }
  function attributeArgs(a) {
    const out = [a.class || "-", "service=" + masked(a.svce), "account=" + masked(a.acct), "accessible=" + (ACCESSIBLE[a.pdmn] || a.pdmn || "default"),
      "synchronizable=" + (a.sync || "0"), "accessControl=" + (a.accc !== undefined), "tokenID=" + (a.tkid || "-"), "accessGroup=" + (a.agrp || "-")];
    const auth = authContextNames(a);
    if (auth.length > 0) out.push("authContext=" + auth.join("|"));
    return out;
  }
  function itemEvent(api, attrs, status, bt) {
    const tags = attributeTags(attrs);
    xr.evidence(api, attributeArgs(attrs), { ret: "status=" + status, tags: tags, items: itemsFor(tags), test: "MASTG-TEST-0301", backtrace: bt || [], module: "Security" });
  }

  attach("SecItemAdd", {
    onEnter: function (args) { this.attrs = readDict(args[0], {}); this.bt = xr.bt(this.context, BT); },
    onLeave: function (retval) { itemEvent("SecItemAdd", this.attrs, retval.toInt32(), this.bt); }
  });
  attach("SecItemUpdate", {
    onEnter: function (args) { this.attrs = readDict(args[1], readDict(args[0], {})); this.bt = xr.bt(this.context, BT); },
    onLeave: function (retval) { itemEvent("SecItemUpdate", this.attrs, retval.toInt32(), this.bt); }
  });
  attach("SecItemCopyMatching", {
    onEnter: function (args) {
      const q = readDict(args[0], {});
      this.q = null;
      if (!xr.ratelimit("copy:" + (q.svce || "") + ":" + (q.acct || ""), 1)) return;
      this.q = q;
    },
    onLeave: function (retval) {
      if (this.q === null) return;
      const q = this.q;
      const auth = authContextNames(q);
      const args = [q.class || "-", "service=" + masked(q.svce), "account=" + masked(q.acct), "returnData=" + (q.r_Data !== undefined)];
      const tags = ["keychain"];
      if (auth.length > 0) { args.push("authContext=" + auth.join("|")); tags.push("user-presence"); }
      xr.evidence("SecItemCopyMatching", args, { ret: "status=" + retval.toInt32(), tags: tags, items: itemsFor(tags), test: "MASTG-TEST-0301", module: "Security" });
    }
  });
  attach("SecItemDelete", {
    onEnter: function (args) { this.q = readDict(args[0], {}); },
    onLeave: function (retval) {
      if (!xr.ratelimit("delete", RATE)) return;
      xr.evidence("SecItemDelete", [this.q.class || "-", "service=" + masked(this.q.svce)], { ret: "status=" + retval.toInt32(), tags: ["keychain"], items: STORAGE_ITEMS,
        test: "MASTG-TEST-0301", module: "Security" });
    }
  });
  attach("SecAccessControlCreateWithFlags", {
    onEnter: function (args) {
      // SecAccessControlCreateWithFlags(allocator, protection, flags, error)
      this.protection = xr.objcStr(args[1]);
      this.flags = args[2].toUInt32();
      this.bt = xr.bt(this.context, BT);
      lastAcl[this.threadId] = { flags: this.flags, t: Date.now() };
    },
    onLeave: function (retval) {
      const names = [];
      FLAG_NAMES.forEach(function (f) { if ((this.flags & f[0]) !== 0) names.push(f[1]); }, this);
      const tags = ["keychain-bound"];
      if ((this.flags & PRESENCE_MASK) !== 0) tags.push("user-presence");
      xr.evidence("SecAccessControlCreateWithFlags", ["protection=" + (ACCESSIBLE[this.protection] || this.protection), "flags=" + (names.join("|") || "none")],
        { ret: retval.isNull() ? "null" : "SecAccessControlRef", tags: tags, items: CONDITION_ITEMS, test: "MASTG-TEST-0301", backtrace: this.bt, module: "Security" });
    }
  });

  xr.progress("hooked", { hooked: hooked, failed: failed });
})();
