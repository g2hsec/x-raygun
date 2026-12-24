// @xraygun name: crypto_params_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: CRYPTO-01, CRYPTO-02, CRYPTO-03, CRYPTO-04, CRYPTO-08, STORAGE-04, CRYPTO-12
// @xraygun tests: MASTG-TEST-0350, MASTG-TEST-0308, MASTG-TEST-0310, MASTG-TEST-0232, MASTG-TEST-0204, MASTG-TEST-0205
// @xraygun autorun: true
// @xraygun priority: 20
// @xraygun bridges: java
// @xraygun params: {"track_iv_reuse": true, "backtrace_frames": 6, "random_rate": 2}
// @xraygun description: JCA 대칭 암호·해시·서명·키 파라미터 관측 (ECB·모드 미지정·취약 알고리즘·IV 반복·키 용도 혼용·Keystore 조건·난수 API)
// @xraygun version: 1
//
// Observes javax.crypto / java.security parameter usage and tags each call (MASTG-TEST-0350/0308/0310, evidence for 0204/0205/0211/0212).
// Key material is never sent: keys are identified by a sha256 prefix of their encoding (or the AndroidKeyStore alias), IVs by hash.
(function () {
  const P = xr.params || {};
  const TRACK_IV = P.track_iv_reuse !== false;
  const BT = Number(P.backtrace_frames || 6);
  const RANDOM_RATE = Number(P.random_rate || 2);
  const OPMODE = { 1: "ENCRYPT_MODE", 2: "DECRYPT_MODE", 3: "WRAP_MODE", 4: "UNWRAP_MODE" };
  const BROKEN_ALG_RX = /^(DES|DESEDE|TRIPLEDES|3DES|RC2|RC4|ARCFOUR|BLOWFISH|IDEA)$/;
  const WEAK_HASH_RX = /^(MD2|MD4|MD5|SHA-?1)$/i;
  const WEAK_SIG_RX = /^(MD2|MD4|MD5|SHA1|SHA-1)WITH/i;
  // 비대칭 알고리즘의 "RSA/ECB/…" 는 JCA 표기 관례일 뿐 블록 모드가 아니다 (Android Keystore RSA 변환 문자열의 표준 형태): ECB 태그 제외 (SEM-04)
  const ASYMMETRIC_RX = /^(RSA|RSA-OAEP|RSAES|EC|ECIES|ECDH|ECDSA|DH|DSA|ELGAMAL|X25519|X448|ED25519|ED448|SM2)$/;
  const ivSeen = {};      // keyId -> { ivHash: true }
  const keyUse = {};      // keyId -> { cipher: true, sign: true, ... }
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }

  function bytesToHash(bytes) {
    if (bytes == null) return null;
    const n = bytes.length;
    const u = new Uint8Array(n);
    for (let i = 0; i < n; i++) u[i] = bytes[i] & 0xff;
    return xr.hash(u.buffer);
  }

  function isAllZero(bytes) {
    for (let i = 0; i < bytes.length; i++) { if ((bytes[i] & 0xff) !== 0) return false; }
    return bytes.length > 0;
  }

  function keyId(key) {
    if (key == null) return "null";
    try {
      const enc = key.getEncoded();
      // 키 식별자: sha256 앞 12자 (호스트 마스킹의 16진 16자 식별자 규칙과 겹치지 않는 형식, identifiers_* 와 같은 표기)
      if (enc != null && enc.length > 0) return "k:sha256:" + bytesToHash(enc).slice(0, 12);
    } catch (e) { /* AndroidKeyStore keys refuse getEncoded */ }
    try {
      const ks = xr.javaUse("android.security.keystore.AndroidKeyStoreKey");
      if (ks) return "alias:" + Java.cast(key, ks).getAlias();
    } catch (e) { /* not a keystore key */ }
    try { return "obj:" + xr.trunc(String(key.toString()), 40); } catch (e) { return "obj:unknown"; }
  }

  function keyAlg(key) {
    try { return key == null ? "null" : String(key.getAlgorithm()); } catch (e) { return "?"; }
  }

  function notePurpose(kid, purpose) {
    const uses = keyUse[kid] || (keyUse[kid] = {});
    const before = Object.keys(uses);
    uses[purpose] = true;
    const sealing = uses.cipher || uses.wrap;
    const signing = uses.sign || uses.verify;
    if (sealing && signing && before.indexOf(purpose) < 0) {
      xr.evidence("key-usage", [kid, Object.keys(uses).join("+")],
        { tags: ["key-multiuse"], test: "MASTG-TEST-0308", items: ["CRYPTO-03"], backtrace: xr.bt(undefined, BT) });
    }
  }

  function cipherTags(transformation) {
    const parts = String(transformation).split("/");
    const alg = (parts[0] || "").trim().toUpperCase();
    const mode = (parts[1] || "").trim().toUpperCase();
    const tags = ["cipher"];
    const asymmetric = ASYMMETRIC_RX.test(alg);
    if (mode === "ECB" && !asymmetric) tags.push("ecb");
    else if (parts.length === 1 && /^(AES|DES|DESEDE|BLOWFISH|RC2|IDEA)/.test(alg)) tags.push("ecb-default");
    if (BROKEN_ALG_RX.test(alg)) tags.push("broken-alg");
    if (asymmetric) tags.push("asymmetric");
    return tags;
  }

  function ivTags(kid, opmode, iv) {
    if (iv == null) return [];
    const tags = [];
    if (isAllZero(iv)) tags.push("iv-fixed");
    const h = bytesToHash(iv);
    const seen = ivSeen[kid] || (ivSeen[kid] = {});
    if (opmode === 1 || opmode === 3) {
      if (seen[h]) tags.push("iv-reuse");
      seen[h] = true;
    }
    if (tags.length === 0) tags.push("iv-seen");
    return tags;
  }

  Java.perform(function () {
    const Cipher = xr.javaUse("javax.crypto.Cipher");
    const MessageDigest = xr.javaUse("java.security.MessageDigest");
    const Signature = xr.javaUse("java.security.Signature");
    const Mac = xr.javaUse("javax.crypto.Mac");
    const SecretKeySpec = xr.javaUse("javax.crypto.spec.SecretKeySpec");
    const PBEKeySpec = xr.javaUse("javax.crypto.spec.PBEKeySpec");
    const KeyPairGenerator = xr.javaUse("java.security.KeyPairGenerator");
    const IvParameterSpec = xr.javaUse("javax.crypto.spec.IvParameterSpec");
    const GCMParameterSpec = xr.javaUse("javax.crypto.spec.GCMParameterSpec");
    const KeyGenBuilder = xr.javaUse("android.security.keystore.KeyGenParameterSpec$Builder");
    const KeyProtectionBuilder = xr.javaUse("android.security.keystore.KeyProtection$Builder");
    const KeyGenSpec = xr.javaUse("android.security.keystore.KeyGenParameterSpec");
    const KeyProtection = xr.javaUse("android.security.keystore.KeyProtection");
    const KeyGenerator = xr.javaUse("javax.crypto.KeyGenerator");
    const KeyStoreCls = xr.javaUse("java.security.KeyStore");
    const SecretKeyEntry = xr.javaUse("java.security.KeyStore$SecretKeyEntry");
    const Random = xr.javaUse("java.util.Random");
    const MathCls = xr.javaUse("java.lang.Math");
    const SecureRandom = xr.javaUse("java.security.SecureRandom");

    if (!Cipher) {
      xr.progress("unsupported", { detail: "javax.crypto.Cipher 클래스 미발견" });
      return;
    }

    javaHook(Cipher, "getInstance", function (args, ret) {
      const transformation = String(args[0]);
      const tags = cipherTags(transformation);
      const evArgs = [transformation];
      if (args.length > 1 && args[1] != null) { evArgs.push("provider=" + xr.str(args[1])); tags.push("provider-explicit"); }
      const items = tags.indexOf("provider-explicit") >= 0 ? ["CRYPTO-01", "CRYPTO-03"] : ["CRYPTO-01"];
      xr.evidence("javax.crypto.Cipher.getInstance", evArgs, {
        ret: "Cipher(" + transformation + ")", tags: tags, test: "MASTG-TEST-0350", items: items,
        backtrace: tags.length > 1 ? xr.bt(undefined, BT) : [] });
    });

    javaHook(Cipher, "init", function (args, ret, self) {
      const opmode = Number(args[0]);
      const key = args[1];
      const kid = keyId(key);
      const evArgs = [OPMODE[opmode] || String(opmode), keyAlg(key), kid];
      let tags = [];
      let spec = args.length > 2 ? args[2] : null;
      let iv = null, tlen = null;
      if (spec != null) {
        try { iv = Java.cast(spec, IvParameterSpec).getIV(); } catch (e) { /* not an IV spec */ }
        if (iv == null && GCMParameterSpec) {
          try { const g = Java.cast(spec, GCMParameterSpec); iv = g.getIV(); tlen = g.getTLen(); } catch (e) { /* not GCM */ }
        }
      }
      if (iv != null) {
        evArgs.push("iv=sha256:" + bytesToHash(iv).slice(0, 12) + " len=" + iv.length);
        if (tlen != null) evArgs.push("tLen=" + tlen);
        if (TRACK_IV) tags = ivTags(kid, opmode, iv);
      }
      notePurpose(kid, opmode === 3 || opmode === 4 ? "wrap" : "cipher");
      let transformation = "";
      try { transformation = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
      if (tags.length > 0) {
        xr.evidence("javax.crypto.Cipher.init", evArgs, { ret: transformation, tags: tags, test: "MASTG-TEST-0310", items: ["CRYPTO-02"],
          backtrace: tags.indexOf("iv-seen") < 0 ? xr.bt(undefined, BT) : [] });
      } else if (xr.ratelimit("cipher-init", 5)) {
        xr.evidence("javax.crypto.Cipher.init", evArgs, { ret: transformation, tags: [], items: ["CRYPTO-02"] });
      }
    });

    javaHook(MessageDigest, "getInstance", function (args) {
      const alg = String(args[0]);
      const weak = WEAK_HASH_RX.test(alg);
      if (!weak && !xr.ratelimit("digest", 2)) return;
      xr.evidence("java.security.MessageDigest.getInstance", [alg], { tags: weak ? ["weak-hash"] : [], test: "MASTG-TEST-0204",
        items: ["CRYPTO-04"], backtrace: weak ? xr.bt(undefined, BT) : [] });
    });

    javaHook(Signature, "getInstance", function (args) {
      const alg = String(args[0]);
      const weak = WEAK_SIG_RX.test(alg);
      if (!weak && !xr.ratelimit("signature", 2)) return;
      xr.evidence("java.security.Signature.getInstance", [alg], { tags: weak ? ["weak-hash"] : [], test: "MASTG-TEST-0204",
        items: ["CRYPTO-04"], backtrace: weak ? xr.bt(undefined, BT) : [] });
    });
    javaHook(Signature, "initSign", function (args) { notePurpose(keyId(args[0]), "sign"); });
    javaHook(Signature, "initVerify", function (args) {
      try { notePurpose(keyId(args[0]), "verify"); } catch (e) { /* certificates have no key encoding */ }
    });

    javaHook(Mac, "getInstance", function (args) {
      const alg = String(args[0]);
      const weak = /MD5/i.test(alg);
      if (!weak && !xr.ratelimit("mac", 2)) return;
      xr.evidence("javax.crypto.Mac.getInstance", [alg], { tags: weak ? ["weak-hash"] : [], test: "MASTG-TEST-0204", items: ["CRYPTO-04"] });
    });
    javaHook(Mac, "init", function (args) { notePurpose(keyId(args[0]), "mac"); });

    javaHook(SecretKeySpec, "$init", function (args) {
      const bytes = args[0];
      const alg = args.length === 2 ? String(args[1]) : String(args[3]);
      const len = bytes == null ? 0 : (args.length === 2 ? bytes.length : Number(args[2]));
      xr.evidence("javax.crypto.spec.SecretKeySpec.$init", [alg, "keyLen=" + len,
        "sha256:" + (bytes == null ? "null" : bytesToHash(bytes).slice(0, 12))],
        { tags: ["raw-key"], test: "MASTG-TEST-0205", items: ["STORAGE-04"], backtrace: xr.bt(undefined, BT) });
    });

    javaHook(PBEKeySpec, "$init", function (args) {
      const salt = args.length > 1 ? args[1] : null;
      const iterations = args.length > 2 ? Number(args[2]) : 0;
      const keyLen = args.length > 3 ? Number(args[3]) : 0;
      xr.evidence("javax.crypto.spec.PBEKeySpec.$init", ["iterations=" + iterations, "saltLen=" + (salt == null ? 0 : salt.length),
        "keyLen=" + keyLen], { tags: [], items: ["CRYPTO-04"], backtrace: iterations > 0 && iterations < 10000 ? xr.bt(undefined, BT) : [] });
    });

    javaHook(KeyPairGenerator, "initialize", function (args, ret, self) {
      let size = "spec";
      if (typeof args[0] === "number") size = String(args[0]);
      else { try { size = xr.trunc(String(args[0].toString()), 80); } catch (e) { /* ignore */ } }
      let alg = "?";
      try { alg = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
      xr.evidence("java.security.KeyPairGenerator.initialize", [alg, size], { tags: [], items: ["CRYPTO-03"] });
    });

    const KEYSTORE_PARAMS = ["setBlockModes", "setEncryptionPaddings", "setRandomizedEncryptionRequired", "setUserAuthenticationRequired",
      "setUserAuthenticationParameters", "setUnlockedDeviceRequired", "setIsStrongBoxBacked", "setInvalidatedByBiometricEnrollment",
      "setUserAuthenticationValidityDurationSeconds"];
    function keystoreHook(cls, clsName) {
      if (!cls) return;
      KEYSTORE_PARAMS.forEach(function (m) {
        if (typeof cls[m] === "undefined") return;
        javaHook(cls, m, function (args) {
          const rendered = Array.prototype.map.call(args, function (a) { return xr.str(a); });
          // setBlockModes(ECB) 는 빌더 단계에서는 대칭·비대칭을 모를 수 있다 (RSA 키는 ECB 지정이 필수): ECB 판정은 대칭 키 생성·저장 시점
          // (KeyGenerator.init / KeyStore.setEntry(SecretKeyEntry)) 에서 한다 (SEM-04)
          xr.evidence(clsName + "." + m, rendered, { tags: ["keystore-param"], items: ["STORAGE-04", "CRYPTO-12"] });
        });
      });
    }
    keystoreHook(KeyGenBuilder, "android.security.keystore.KeyGenParameterSpec$Builder");
    keystoreHook(KeyProtectionBuilder, "android.security.keystore.KeyProtection$Builder");

    function blockModesOf(spec, cls) {
      if (spec == null || typeof spec !== "object" || !cls) return null;
      try { return Array.prototype.map.call(Java.cast(spec, cls).getBlockModes(), String); } catch (e) { return null; }
    }
    function symmetricKeyModes(api, label, modes) {
      const ecb = modes.some(function (m) { return /^ECB$/i.test(m); });
      xr.evidence(api, [label, "blockModes=" + modes.join(",")], { tags: ecb ? ["keystore-param", "ecb"] : ["keystore-param"], test: "MASTG-TEST-0232",
        items: ecb ? ["CRYPTO-01", "STORAGE-04"] : ["STORAGE-04"], backtrace: ecb ? xr.bt(undefined, BT) : [] });
    }
    if (KeyGenerator && KeyGenSpec) {
      javaHook(KeyGenerator, "init", function (args, ret, self) {
        // 대칭 키(KeyGenerator)의 Keystore 스펙에 ECB 가 있으면 CRYPTO-01 (비대칭 KeyPairGenerator.initialize 의 ECB 는 해당 없음)
        const modes = args.length > 0 ? blockModesOf(args[0], KeyGenSpec) : null;
        if (modes === null) return;
        let alg = "?"; try { alg = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
        symmetricKeyModes("javax.crypto.KeyGenerator.init", alg, modes);
      });
    }
    if (KeyStoreCls && KeyProtection && SecretKeyEntry) {
      javaHook(KeyStoreCls, "setEntry", function (args) {
        if (args.length < 3 || args[1] == null || args[2] == null) return;
        let symmetric = false;
        try { symmetric = SecretKeyEntry.class.isInstance(args[1]); } catch (e) { symmetric = false; }
        if (!symmetric) return;
        const modes = blockModesOf(args[2], KeyProtection);
        if (modes === null) return;
        symmetricKeyModes("java.security.KeyStore.setEntry", xr.str(args[0]), modes);
      });
    }

    function insecureRandom(api, args) {
      if (!xr.ratelimit("random", RANDOM_RATE)) return;
      xr.evidence(api, Array.prototype.map.call(args, function (a) { return xr.str(a); }).slice(0, 2),
        { tags: ["insecure-random"], items: ["CRYPTO-08"], backtrace: xr.bt(undefined, BT) });
    }
    if (Random) {
      javaHook(Random, "$init", function (args, ret, self) {
        // java.security.SecureRandom extends java.util.Random: skip the secure subclass here
        try { if (self && /SecureRandom/.test(String(self.$className))) return; } catch (e) { /* ignore */ }
        insecureRandom("java.util.Random.$init", args);
      });
      ["nextInt", "nextBytes", "nextLong"].forEach(function (m) {
        javaHook(Random, m, function (args, ret, self) {
          try { if (self && /SecureRandom/.test(String(self.$className))) return; } catch (e) { /* ignore */ }
          insecureRandom("java.util.Random." + m, args);
        });
      });
    }
    javaHook(MathCls, "random", function (args) { insecureRandom("java.lang.Math.random", args); });
    if (SecureRandom) {
      javaHook(SecureRandom, "setSeed", function (args) {
        xr.evidence("java.security.SecureRandom.setSeed", [typeof args[0] === "number" ? "long" : "byte[" + (args[0] == null ? 0 : args[0].length) + "]"],
          { tags: ["insecure-random"], items: ["CRYPTO-08"], backtrace: xr.bt(undefined, BT) });
      });
      javaHook(SecureRandom, "nextBytes", function (args) {
        if (!xr.ratelimit("secure-random", RANDOM_RATE)) return;
        xr.evidence("java.security.SecureRandom.nextBytes", ["len=" + (args[0] == null ? 0 : args[0].length)],
          { tags: ["secure-random"], items: ["CRYPTO-08"] });
      });
    }

    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
