// @xraygun name: hook_detection_probe_ios
// @xraygun platforms: ios
// @xraygun mode: probe
// @xraygun items: RESILIENCE-10, RESILIENCE-19
// @xraygun tests: MASTG-TEST-0354
// @xraygun autorun: false
// @xraygun run_last: true
// @xraygun priority: 90
// @xraygun bridges: objc
// @xraygun timeout: 120
// @xraygun params: {"targets": ["SecItemCopyMatching", "SecItemAdd", "SecItemUpdate", "SecKeyCreateSignature", "SecKeyCreateDecryptedData", "CCCrypt", "-[LAContext evaluatePolicy:localizedReason:reply:]", "-[LAContext evaluateAccessControl:operation:localizedReason:reply:]", "-[NSURLSession dataTaskWithRequest:completionHandler:]", "-[NSURLSession uploadTaskWithRequest:fromData:completionHandler:]", "-[NSURLSession downloadTaskWithRequest:completionHandler:]", "-[NSURLSessionTask resume]"], "rate": 20}
// @xraygun description: 후킹 탐지 프로브: MASTG 민감 API 목록(Keychain·SecKey·CCCrypt·LAContext·NSURLSession)을 후킹해 길이·해시 기록 (마스킹 미사용 시 원문 포함), API 별 1회 finding(fail) 송신
// @xraygun version: 1
//
// MASTG-TEST-0354 (runtime use of hook detection techniques, MASTG-DEMO-0117). Loaded last and only on operator action or hook.probe
// auto_load. Argument data is reduced to lengths (dictionary entry counts, data lengths, policy numbers, request host) and a sha256
// prefix of CCCrypt output; with mask_mode off the argument and result values are added as text. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const DEFAULT_TARGETS = ["SecItemCopyMatching", "CCCrypt", "-[LAContext evaluatePolicy:localizedReason:reply:]"];
  const targets = Array.isArray(P.targets) && P.targets.length > 0 ? P.targets.map(String) : DEFAULT_TARGETS;
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }

  function dictCount(p) { try { return p.isNull() ? 0 : Number(new ObjC.Object(p).count()); } catch (e) { return -1; } }
  function dataLen(p) { try { return p.isNull() ? 0 : Number(new ObjC.Object(p).length()); } catch (e) { return -1; } }
  function withText(info, read) {
    // mask off 에서만: 길이 정보에 인자·결과 원문을 더한다 (read 는 { arg_text: [...] } 또는 { ret_text: ... })
    if (xr.mask !== "off") return info;
    try { return Object.assign(info, read()); } catch (e) { return info; }
  }
  function text(p) { return p.isNull() ? "null" : xr.trunc(xr.objcStr(p), 200); }
  function hex(p, len) {
    const out = [];
    if (!p.isNull() && len > 0) new Uint8Array(p.readByteArray(Math.min(len, 48))).forEach(function (b) { out.push(("0" + b.toString(16)).slice(-2)); });
    return out.join("") + (len > 48 ? "…" : "");
  }
  function urlOf(requestPtr) { return xr.trunc(new ObjC.Object(requestPtr).URL().absoluteString().toString(), 200); }
  function hostOf(requestPtr) {
    try { return xr.trunc(new ObjC.Object(requestPtr).URL().host().toString(), 80); } catch (e) { return "?"; }
  }
  function callback(api, info) {
    if (!xr.ratelimit("probe", RATE)) return;
    xr.evidence(api, [], { tags: ["probe-callback"], test: "MASTG-TEST-0354", items: ["RESILIENCE-10"], extra: info });
    if (xr.once("finding:" + api)) {
      xr.finding("fail", "민감 API " + api + " 후킹 성공, 콜백 데이터 수신 → 런타임 무결성 검증 부재",
        { test: "MASTG-TEST-0354", api: api, items: ["RESILIENCE-10"] });
    }
  }
  function signEnter(a) { return withText({ arg_lens: [dataLen(a[2])] }, function () { return { arg_text: [text(a[2])] }; }); }
  function dataLeave(r) { return withText({ ret_len: dataLen(r) }, function () { return { ret_text: text(r) }; }); }
  // C functions: how to reduce arguments to lengths
  const C_SHAPES = {
    SecItemCopyMatching: { enter: function (a) { return withText({ arg_lens: [dictCount(a[0])] }, function () { return { arg_text: [text(a[0])] }; }); } },
    SecItemAdd: { enter: function (a) { return withText({ arg_lens: [dictCount(a[0])] }, function () { return { arg_text: [text(a[0])] }; }); } },
    SecItemUpdate: { enter: function (a) { return withText({ arg_lens: [dictCount(a[0]), dictCount(a[1])] }, function () { return { arg_text: [text(a[0]), text(a[1])] }; }); } },
    SecKeyCreateSignature: { enter: signEnter, leave: dataLeave },
    SecKeyCreateDecryptedData: { enter: signEnter, leave: dataLeave },
    CCCrypt: {
      enter: function (a, self) {
        // CCCrypt(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved)
        self.outPtr = a[8]; self.movedPtr = a[10];
        const keyLen = a[4].toInt32(), inLen = a[7].toInt32();
        return withText({ alg: a[1].toInt32(), key_len: keyLen, in_len: inLen }, function () { return { arg_text: ["key=" + hex(a[3], keyLen), "in=" + hex(a[6], inLen)] }; });
      },
      leave: function (r, self) {
        let moved = 0, hash = null;
        try { moved = Number(self.movedPtr.readU64()); } catch (e) { moved = 0; }
        try {
          if (moved > 0 && !self.outPtr.isNull()) hash = String(xr.hash(self.outPtr.readByteArray(Math.min(moved, 4096))) || "").slice(0, 12);
        } catch (e) { hash = null; }
        return withText({ ret_len: moved, ret_sha256: hash, status: r.toInt32() }, function () { return { ret_text: hex(self.outPtr, moved) }; });
      }
    }
  };
  const OBJC_SHAPES = {
    "- evaluatePolicy:localizedReason:reply:": function (a) { return withText({ policy: a[2].toInt32(), reason_len: xr.redact(xr.objcStr(a[3])).length }, function () { return { arg_text: [text(a[3])] }; }); },
    "- evaluateAccessControl:operation:localizedReason:reply:": function (a) { return withText({ operation: a[3].toInt32(), reason_len: xr.redact(xr.objcStr(a[4])).length }, function () { return { arg_text: [text(a[4])] }; }); },
    "- dataTaskWithRequest:completionHandler:": function (a) { return withText({ host: hostOf(a[2]) }, function () { return { arg_text: [urlOf(a[2])] }; }); },
    "- uploadTaskWithRequest:fromData:completionHandler:": function (a) { return withText({ host: hostOf(a[2]), body_len: dataLen(a[3]) }, function () { return { arg_text: [urlOf(a[2]), text(a[3])] }; }); },
    "- downloadTaskWithRequest:completionHandler:": function (a) { return withText({ host: hostOf(a[2]) }, function () { return { arg_text: [urlOf(a[2])] }; }); },
    "- resume": function () { return {}; }
  };

  function hookC(name) {
    let target = null;
    try { target = Module.findGlobalExportByName(name); } catch (e) { target = null; }
    if (!target) { failed++; xr.log("debug", "프로브 대상 미발견: " + name); return; }
    const shape = C_SHAPES[name] || {};
    try {
      xr.attach(target, {
        onEnter: function (args) { this.info = shape.enter ? shape.enter(args, this) : { arg_lens: [] }; },
        onLeave: function (retval) {
          const extra = Object.assign({}, this.info, shape.leave ? shape.leave(retval, this) : { ret_len: retval.isNull() ? 0 : 1 });
          callback(name, extra);
        }
      });
      hooked++;
    } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); }
  }
  function hookObjC(spec) {
    const m = /^([-+])\[(\S+)\s+([^\]]+)\]$/.exec(spec);
    if (!m) { failed++; xr.log("warn", "대상 형식 오류: " + spec); return; }
    const sel = m[1] + " " + m[3];
    try {
      const klass = ObjC.classes[m[2]];
      if (!klass || !klass[sel]) { failed++; xr.log("debug", "프로브 대상 미발견: " + spec); return; }
      const shape = OBJC_SHAPES[sel];
      xr.attach(klass[sel].implementation, {
        onEnter: function (args) { this.info = shape ? shape(args) : {}; },
        onLeave: function (retval) { callback(spec, Object.assign({}, this.info, { ret_len: retval.isNull() ? 0 : 1 })); }
      });
      hooked++;
    } catch (e) { failed++; xr.log("warn", spec + " 후킹 실패: " + e); }
  }

  targets.forEach(function (t) {
    if (t.charAt(0) === "-" || t.charAt(0) === "+") hookObjC(t); else hookC(t);
  });
  if (hooked === 0) xr.progress("unsupported", { detail: "프로브 대상 API 미발견 (" + failed + "종)" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
