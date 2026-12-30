// @xraygun name: crypto_params_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04
// @xraygun tests: MASTG-TEST-0210, MASTG-TEST-0317, MASTG-TEST-0211, MASTG-TEST-0209
// @xraygun autorun: true
// @xraygun priority: 20
// @xraygun bridges: objc
// @xraygun params: {"rate": 20, "track_iv_reuse": true, "min_pbkdf_rounds": 10000, "scan_symbols": true, "summary_seconds": 60, "backtrace_frames": 6}
// @xraygun description: CCCrypt·CCCryptorCreate(WithMode)·GCM·CC_MD5/SHA1·CCHmac·CCKeyDerivationPBKDF·SecKey 연산 관측, 알고리즘·모드·키 길이·IV 상태·반복 횟수·키 용도 태그 (마스킹 사용 시 키·IV 는 해시 접두만)
// @xraygun version: 1
//
// Runtime evidence for CRYPTO-01/02/04 on iOS (MASTG-DEMO-0117 hooks CCCrypt; static counterparts MASTG-TEST-0209/0210/0211/0317).
// Keys and IVs are correlated (IV reuse, key purpose) by a sha256 prefix; with mask_mode off the raw bytes (hex) are shown as well,
// otherwise the prefix is all that is sent. Plaintext and ciphertext are never read. CCCrypt is implemented on top of CCCryptor*, so nested
// CommonCrypto calls are reported once at the outermost API. GCM IVs set later through CCCryptorGCMAddIV/SetIV are joined to their key
// through the cryptor reference. SecKey signature/encryption calls feed the key-purpose (CRYPTO-03) evidence only. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const TRACK_IV = P.track_iv_reuse !== false;
  const MIN_ROUNDS = Number(P.min_pbkdf_rounds || 10000);
  const SCAN = P.scan_symbols !== false;
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const ALG = { 0: "AES", 1: "DES", 2: "3DES", 3: "CAST", 4: "RC4", 5: "RC2", 6: "Blowfish" };
  const BROKEN = { 1: true, 2: true, 4: true, 5: true, 6: true };
  const BLOCK = { 0: 16, 1: 8, 2: 8, 3: 8, 4: 0, 5: 8, 6: 8 };
  const MODE = { 1: "ECB", 2: "CBC", 3: "CFB", 4: "CTR", 5: "F8", 6: "LRW", 7: "OFB", 8: "XTS", 9: "RC4", 10: "CFB8", 11: "GCM", 12: "CCM" };
  const HMAC_ALG = { 0: "SHA1", 1: "MD5", 2: "SHA256", 3: "SHA384", 4: "SHA512", 5: "SHA224" };
  const PRF = { 1: "HmacSHA1", 2: "HmacSHA224", 3: "HmacSHA256", 4: "HmacSHA384", 5: "HmacSHA512" };
  const JS_TID = Process.getCurrentThreadId();
  const depth = {};       // tid → CommonCrypto 진입 깊이 (CCCrypt → CCCryptorCreate 중복 제거)
  const cryptors = {};    // CCCryptorRef → { keyId, alg, mode, op }
  const ivSeen = {};      // keyId → { ivHash: true }
  const keyUse = {};      // keyId → { cipher, sign }
  const keyIds = {};      // SecKeyRef → identity
  const keyRaw = {};      // keyId → 키 원문 16진 (mask off 표시용)
  const stats = {};       // summary line → count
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
    try { xr.attach(target, listener(name, callbacks)); hooked++; xr.applied(name); return true; } catch (e) { failed++; xr.log("warn", name + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "CommonCrypto·Security 내보내기 미발견 (" + failed + "종 실패)" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  function enter(tid) { depth[tid] = (depth[tid] || 0) + 1; return depth[tid] === 1; }
  function leave(tid) { const d = (depth[tid] || 1) - 1; if (d <= 0) delete depth[tid]; else depth[tid] = d; }
  function count(line) { stats[line] = (stats[line] || 0) + 1; dirty = true; }

  // ---------------------------------------------------------------- 식별자·IV 상태 (마스킹 사용 시 바이트 원문은 전송하지 않음)
  function hashPrefix(ptr, len) {
    try {
      if (ptr.isNull() || len <= 0 || len > 4096) return "-";
      const h = xr.hash(ptr.readByteArray(len));
      return h ? h.slice(0, 12) : "-";
    } catch (e) { return "-"; }
  }
  function hexOf(ptr, len) {
    const out = [];
    try { new Uint8Array(ptr.readByteArray(Math.min(len, 64))).forEach(function (b) { out.push(("0" + b.toString(16)).slice(-2)); }); } catch (e) { return "?"; }
    return out.join("") + (len > 64 ? "…" : "");
  }
  function keyIdentity(ptr, len) {
    const id = hashPrefix(ptr, len);
    if (xr.mask === "off" && id !== "-" && keyRaw[id] === undefined) {
      const known = Object.keys(keyRaw);
      if (known.length >= 256) delete keyRaw[known[0]];      // 오래된 키부터 비워 현재 키의 원문은 항상 표시
      keyRaw[id] = hexOf(ptr, len);
    }
    return id;
  }
  function keyShown(id) { return keyRaw[id] === undefined ? id : id + " raw=" + keyRaw[id]; }
  function isZero(ptr, len) {
    try {
      const b = new Uint8Array(ptr.readByteArray(len));
      for (let i = 0; i < b.length; i++) { if (b[i] !== 0) return false; }
      return b.length > 0;
    } catch (e) { return false; }
  }
  function emit(api, args, tags, items, ctx, test) {
    if (!xr.ratelimit("crypto", RATE)) return;
    const body = { tags: tags, items: items, backtrace: xr.bt(ctx, BT) };
    if (test) body.test = test;
    xr.evidence(api, args, body);
  }
  function ivEvent(api, algName, modeName, keyId, ivPtr, ivLen, encrypt, ctx) {
    // CRYPTO-02: NULL·0 배열 IV 와 같은 키의 IV 반복 (반복 추적은 암호화 연산만)
    if (modeName === "ECB" || modeName === "RC4" || ivLen <= 0) return;
    const tags = [];
    let state;
    if (ivPtr.isNull()) { tags.push("iv-null"); state = "null"; }
    else if (isZero(ivPtr, ivLen)) { tags.push("iv-null"); state = "zero"; }
    else {
      const h = hashPrefix(ivPtr, ivLen);
      state = xr.mask === "off" ? hexOf(ivPtr, ivLen) : "sha256:" + h.slice(0, 8);
      if (!encrypt) return;
      const seen = ivSeen[keyId] || (ivSeen[keyId] = {});
      if (TRACK_IV && seen[h]) tags.push("iv-reuse");
      else {
        tags.push("iv-seen");
        if (Object.keys(seen).length < 256) seen[h] = true;
      }
    }
    count(api + " iv " + (tags[0] || "-"));
    const direction = encrypt ? "encrypt" : "decrypt";
    const shown = [algName, modeName, "iv=" + state, "ivLen=" + ivLen, "key=" + keyShown(keyId), direction];
    emit(api, shown, tags, ["CRYPTO-02"], ctx, null);
  }
  function cipherEvent(api, op, alg, modeName, keyLen, keyId, ctx, extraArgs) {
    const algName = ALG[alg] || ("alg" + alg);
    const tags = ["cipher"];
    let test = null;
    if (modeName === "ECB") { tags.push("ecb"); test = "MASTG-TEST-0317"; }
    if (BROKEN[alg]) { tags.push("broken-alg"); test = "MASTG-TEST-0210"; }
    count(api + " " + algName + "/" + modeName + " keyLen=" + keyLen);
    const uses = keyUse[keyId] || (keyUse[keyId] = {});
    uses.cipher = true;
    const direction = op === 0 ? "encrypt" : "decrypt";
    const shown = [direction, algName, modeName, "keyLen=" + keyLen, "key=" + keyShown(keyId)].concat(extraArgs || []);
    emit(api, shown, tags, ["CRYPTO-01"], ctx, test);
  }
  function modeOfOptions(alg, options) { return alg === 4 ? "RC4" : ((options & 2) !== 0 ? "ECB" : "CBC"); }

  // ---------------------------------------------------------------- CommonCrypto 대칭 암호
  cAttach("libcommonCrypto.dylib", "CCCrypt", {
    onEnter: function (args) {
      // CCCrypt(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved)
      this.top = enter(this.threadId);
      if (!this.top) return;
      const op = args[0].toInt32(), alg = args[1].toInt32(), options = args[2].toInt32(), keyLen = args[4].toInt32();
      const keyId = keyIdentity(args[3], keyLen);
      const modeName = modeOfOptions(alg, options);
      cipherEvent("CCCrypt", op, alg, modeName, keyLen, keyId, this.context, ["pkcs7=" + ((options & 1) !== 0), "dataLen=" + args[7].toInt32()]);
      ivEvent("CCCrypt", ALG[alg] || ("alg" + alg), modeName, keyId, args[5], BLOCK[alg] || 16, op === 0, this.context);
    },
    onLeave: function () { leave(this.threadId); }
  });
  cAttach("libcommonCrypto.dylib", "CCCryptorCreate", {
    onEnter: function (args) {
      // CCCryptorCreate(op, alg, options, key, keyLength, iv, cryptorRef)
      this.top = enter(this.threadId);
      this.ref = args[6];
      if (!this.top) return;
      const op = args[0].toInt32(), alg = args[1].toInt32(), options = args[2].toInt32(), keyLen = args[4].toInt32();
      this.info = { keyId: keyIdentity(args[3], keyLen), alg: alg, mode: modeOfOptions(alg, options), op: op };
      cipherEvent("CCCryptorCreate", op, alg, this.info.mode, keyLen, this.info.keyId, this.context, ["pkcs7=" + ((options & 1) !== 0)]);
      ivEvent("CCCryptorCreate", ALG[alg] || ("alg" + alg), this.info.mode, this.info.keyId, args[5], BLOCK[alg] || 16, op === 0, this.context);
    },
    onLeave: function (retval) {
      leave(this.threadId);
      if (this.top && retval.toInt32() === 0) { try { const ref = this.ref.readPointer(); if (!ref.isNull()) cryptors[ref.toString()] = this.info; } catch (e) { /* 출력 포인터 없음 */ } }
    }
  });
  cAttach("libcommonCrypto.dylib", "CCCryptorCreateWithMode", {
    onEnter: function (args) {
      // CCCryptorCreateWithMode(op, mode, alg, padding, iv, key, keyLength, tweak, tweakLength, numRounds, options, cryptorRef)
      this.top = enter(this.threadId);
      this.ref = args[11];
      if (!this.top) return;
      const op = args[0].toInt32(), mode = args[1].toInt32(), alg = args[2].toInt32(), keyLen = args[6].toInt32();
      const modeName = MODE[mode] || ("mode" + mode);
      this.info = { keyId: keyIdentity(args[5], keyLen), alg: alg, mode: modeName, op: op };
      cipherEvent("CCCryptorCreateWithMode", op, alg, modeName, keyLen, this.info.keyId, this.context, ["padding=" + args[3].toInt32()]);
      // GCM·CCM 의 nonce 는 이후 CCCryptorGCMAddIV/SetIV 로 설정된다
      if (modeName !== "GCM" && modeName !== "CCM") ivEvent("CCCryptorCreateWithMode", ALG[alg] || ("alg" + alg), modeName, this.info.keyId, args[4], BLOCK[alg] || 16, op === 0, this.context);
    },
    onLeave: function (retval) {
      leave(this.threadId);
      if (this.top && retval.toInt32() === 0) { try { const ref = this.ref.readPointer(); if (!ref.isNull()) cryptors[ref.toString()] = this.info; } catch (e) { /* 출력 포인터 없음 */ } }
    }
  });
  ["CCCryptorGCMAddIV", "CCCryptorGCMSetIV"].forEach(function (name) {
    cAttach("libcommonCrypto.dylib", name, {
      onEnter: function (args) {
        // (cryptorRef, iv, ivLen): 키 식별은 생성 시 기록한 cryptor 정보로 잇는다
        const info = cryptors[args[0].toString()] || { keyId: "cryptor:" + args[0].toString(), alg: 0, op: 0 };
        ivEvent(name, ALG[info.alg] || "AES", "GCM", info.keyId, args[1], Math.min(Math.max(args[2].toInt32(), 0), 64), info.op === 0, this.context);
      }
    });
  });
  cAttach("libcommonCrypto.dylib", "CCCryptorRelease", { onEnter: function (args) { delete cryptors[args[0].toString()]; } });
  [["CCCryptorGCMOneshotEncrypt", 0], ["CCCryptorGCMOneshotDecrypt", 1]].forEach(function (pair) {
    cAttach("libcommonCrypto.dylib", pair[0], {
      onEnter: function (args) {
        // (alg, key, keyLength, iv, ivLength, aData, aDataLength, dataIn, dataInLength, dataOut, tag, tagLength)
        this.top = enter(this.threadId);
        if (!this.top) return;
        const alg = args[0].toInt32(), keyLen = args[2].toInt32();
        const keyId = keyIdentity(args[1], keyLen);
        cipherEvent(pair[0], pair[1], alg, "GCM", keyLen, keyId, this.context, ["ivLen=" + args[4].toInt32(), "tagLen=" + args[11].toInt32()]);
        ivEvent(pair[0], ALG[alg] || ("alg" + alg), "GCM", keyId, args[3], Math.min(Math.max(args[4].toInt32(), 0), 64), pair[1] === 0, this.context);
      },
      onLeave: function () { leave(this.threadId); }
    });
  });

  // ---------------------------------------------------------------- 해시·HMAC·KDF (CRYPTO-04 증적)
  ["CC_MD2", "CC_MD4", "CC_MD5", "CC_SHA1"].forEach(function (name) {
    cAttach("libcommonCrypto.dylib", name, {
      onEnter: function (args) {
        if (!xr.ratelimit("hash:" + name, 5)) return;
        count(name);
        xr.evidence(name, ["dataLen=" + args[1].toInt32()], { tags: ["weak-hash"], test: "MASTG-TEST-0211", items: ["CRYPTO-04"], backtrace: xr.bt(this.context, BT) });
      }
    });
  });
  ["CC_MD5_Init", "CC_SHA1_Init"].forEach(function (name) {
    cAttach("libcommonCrypto.dylib", name, {
      onEnter: function () {
        if (!xr.ratelimit("hash:" + name, 5)) return;
        count(name);
        const shown = ["streaming"];
        xr.evidence(name, shown, { tags: ["weak-hash"], test: "MASTG-TEST-0211", items: ["CRYPTO-04"], backtrace: xr.bt(this.context, BT) });
      }
    });
  });
  function hmacEvent(api, alg, keyLen, ctx) {
    if (!xr.ratelimit("hmac", 5)) return;
    const name = HMAC_ALG[alg] || ("alg" + alg);
    count(api + " Hmac" + name);
    const tags = alg === 1 ? ["weak-hash"] : [];
    xr.evidence(api, ["Hmac" + name, "keyLen=" + keyLen], { tags: tags, test: "MASTG-TEST-0211", items: ["CRYPTO-04"], backtrace: xr.bt(ctx, BT) });
  }
  cAttach("libcommonCrypto.dylib", "CCHmacInit", { onEnter: function (args) { hmacEvent("CCHmacInit", args[1].toInt32(), args[3].toInt32(), this.context); } });
  cAttach("libcommonCrypto.dylib", "CCHmac", { onEnter: function (args) { hmacEvent("CCHmac", args[0].toInt32(), args[2].toInt32(), this.context); } });
  cAttach("libcommonCrypto.dylib", "CCKeyDerivationPBKDF", {
    onEnter: function (args) {
      // CCKeyDerivationPBKDF(alg, password, passwordLen, salt, saltLen, prf, rounds, derivedKey, derivedKeyLen)
      const rounds = args[6].toUInt32();
      const tags = rounds < MIN_ROUNDS ? ["low-rounds"] : [];
      count("CCKeyDerivationPBKDF rounds=" + rounds);
      xr.evidence("CCKeyDerivationPBKDF", ["PBKDF2", PRF[args[5].toInt32()] || ("prf" + args[5].toInt32()), "rounds=" + rounds, "saltLen=" + args[4].toInt32(),
        "keyLen=" + args[8].toInt32()], { tags: tags, items: ["CRYPTO-04"], backtrace: xr.bt(this.context, BT) });
    }
  });

  // ---------------------------------------------------------------- SecKey 연산 (키 용도 혼용 상관, CRYPTO-03 참고 증적)
  const copyAttributesPtr = exportOf("Security", "SecKeyCopyAttributes");
  const cfReleasePtr = exportOf("CoreFoundation", "CFRelease");
  const copyAttributes = copyAttributesPtr ? new NativeFunction(copyAttributesPtr, "pointer", ["pointer"]) : null;
  const cfRelease = cfReleasePtr ? new NativeFunction(cfReleasePtr, "void", ["pointer"]) : null;
  function keyIdOf(keyPtr) {
    const k = keyPtr.toString();
    if (keyIds[k]) return keyIds[k];
    let id = "ref:" + k;
    if (copyAttributes !== null) {
      try {
        const attrs = copyAttributes(keyPtr);
        if (!attrs.isNull()) {
          try {
            const label = new ObjC.Object(attrs).objectForKey_("klbl");
            if (label !== null) { const h = xr.hash(label.toString()); if (h) id = "label:" + h.slice(0, 12); }
          } finally { if (cfRelease !== null) cfRelease(attrs); }
        }
      } catch (e) { /* 참조 주소로 대체 */ }
    }
    if (Object.keys(keyIds).length < 256) keyIds[k] = id;
    return id;
  }
  function objText(p) {
    // 객체 인자 → 문자열 (xr.str 로 절단, 마스킹 사용 시 치환)
    if (!p || p.isNull()) return "null";
    try { return xr.str(new ObjC.Object(p).toString()); } catch (e) { return xr.str(p); }
  }
  function secKeyEvent(api, purpose, keyPtr, algPtr, ctx) {
    if (keyPtr.isNull()) return;
    const kid = keyIdOf(keyPtr);
    const alg = xr.trunc(objText(algPtr), 80);
    const uses = keyUse[kid] || (keyUse[kid] = {});
    uses[purpose] = true;
    count("Security." + api + " " + alg);
    emit("Security." + api, [alg, "key=" + kid], [], ["CRYPTO-03"], ctx, null);
    if (uses.cipher && uses.sign && xr.once("multiuse:" + kid)) {
      const tags = ["key-multiuse"];
      xr.evidence("Security.SecKey.multiuse", ["key=" + kid, "purposes=encrypt+sign"], { tags: tags, items: ["CRYPTO-03"], backtrace: xr.bt(ctx, BT) });
    }
  }
  cAttach("Security", "SecKeyCreateEncryptedData", { onEnter: function (args) { secKeyEvent("SecKeyCreateEncryptedData", "cipher", args[0], args[1], this.context); } });
  cAttach("Security", "SecKeyCreateDecryptedData", { onEnter: function (args) { secKeyEvent("SecKeyCreateDecryptedData", "cipher", args[0], args[1], this.context); } });
  cAttach("Security", "SecKeyCreateSignature", { onEnter: function (args) { secKeyEvent("SecKeyCreateSignature", "sign", args[0], args[1], this.context); } });
  cAttach("Security", "SecKeyVerifySignature", { onEnter: function (args) { secKeyEvent("SecKeyVerifySignature", "sign", args[0], args[1], this.context); } });
  cAttach("Security", "SecKeyCreateRandomKey", {
    onEnter: function (args) {
      // 키 생성 파라미터: 유형·크기·토큰 (MASTG-TEST-0209 참고, RSA 2048 미만·EC 256 미만 표시)
      let type = "?", bits = 0, token = "-";
      try {
        const d = new ObjC.Object(args[0]);
        const t = d.objectForKey_("type"); if (t !== null) type = t.toString();
        const b = d.objectForKey_("bsiz"); if (b !== null) bits = Number(b.intValue());
        const k = d.objectForKey_("tkid"); if (k !== null) token = k.toString();
      } catch (e) { /* 파라미터 해석 불가 */ }
      const rsa = type === "42", ec = type === "73";
      const weak = (rsa && bits > 0 && bits < 2048) || (ec && bits > 0 && bits < 256);
      count("SecKeyCreateRandomKey type=" + type + " bits=" + bits);
      emit("Security.SecKeyCreateRandomKey", ["type=" + (rsa ? "RSA" : (ec ? "EC" : type)), "bits=" + bits, "tokenID=" + token, "weakSize=" + weak], [], ["CRYPTO-03"], this.context,
        weak ? "MASTG-TEST-0209" : null);
    }
  });

  // ---------------------------------------------------------------- 후킹 불가 구현의 존재 확인 (CryptoKit·서드파티)
  if (SCAN) {
    setTimeout(guard("scan", function () {
      try {
        const main = Process.mainModule;
        const n = main.enumerateImports().filter(function (i) { return i.module && i.module.indexOf("CryptoKit") >= 0; }).length;
        if (n > 0) xr.log("info", "CryptoKit 임포트 " + n + "건 → Swift 제네릭 API 는 후킹 범위 밖, 정적 결과 참조");
      } catch (e) { xr.log("debug", "임포트 열람 불가: " + e); }
      ["EVP_EncryptInit_ex", "crypto_secretbox_easy", "mbedtls_cipher_setup"].forEach(function (sym) {
        let p = null;
        try { p = Module.findGlobalExportByName(sym); } catch (e) { p = null; }
        if (p) xr.log("info", "서드파티 암호 라이브러리 심볼 존재: " + sym + " → CommonCrypto 외 경로, 수동 확인");
      });
      // 앱이 실제로 쓰거나 함께 배포한 구현만 부분 관측으로 알린다 (시스템 프레임워크 자신의 사용은 해당 없음)
      xr.watchLibs(/openssl|boringssl|libcrypto|libssl|sodium|mbedtls|mbedcrypto|cryptoswift|wolfssl|cryptopp|flutter|hermes/i, function (m) {
        const own = xr.ownExport(m, ["EVP_EncryptInit_ex", "crypto_secretbox_easy", "mbedtls_cipher_setup"]);
        if (own !== null) return own;
        return m.enumerateImports().some(function (i) { return i.module && i.module.indexOf("CryptoKit") >= 0; }) ? "CryptoKit" : null;
      });
    }), 1500);
  }

  // ---------------------------------------------------------------- 알고리즘·모드 요약 (주기 파일 증적)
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
    const reuse = Object.keys(ivSeen).map(function (k) { return "key=" + k + "\tdistinct_iv=" + Object.keys(ivSeen[k]).length; });
    const text = "# 암호 API 호출 요약 (키·IV 원문 없음)\n" + lines.join("\n") + "\n# 키별 IV 관측\n" + reuse.join("\n") + "\n";
    xr.file("crypto_summary.txt", "text/plain", utf8(text), { note: "알고리즘·모드·키 길이별 호출 수와 키별 IV 다양성", items: ["CRYPTO-01"], test: "MASTG-TEST-0210" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["CCCrypt", "CCCryptorCreate", "CCCryptorCreateWithMode", "CC_MD5", "CC_SHA1", "CCHmac", "CCKeyDerivationPBKDF", "SecKeyCreateEncryptedData",
    "SecKeyCreateDecryptedData", "SecKeyCreateSignature", "SecKeyCreateRandomKey"]);
  report();
})();
