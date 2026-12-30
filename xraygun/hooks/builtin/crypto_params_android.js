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
// Keys are identified by a sha256 prefix of their encoding (or the AndroidKeyStore alias) and IVs by hash. With mask_mode off the raw
// key and IV bytes (hex) are shown next to that identity; otherwise key material is never sent. java.util.Random calls are not limited
// to app code (the backtrace shows the caller): calls whose whole stack is platform code only use a rate limit of their own.
// The weak cipher tags (ecb, ecb-default, broken-alg) are dropped, leaving a note and the backtrace, only when the call comes from platform
// code or a library in LIBRARIES. Obfuscated and unknown names keep them. AES/ECB/NoPadding never keeps them: it is also the
// building block of AES-CMAC and CTR, and the number of blocks is not visible at getInstance.
(function () {
  const P = xr.params || {};
  const TRACK_IV = P.track_iv_reuse !== false;
  const BT = Number(P.backtrace_frames || 6);
  const RANDOM_RATE = Number(P.random_rate || 2);
  const RANDOM_STACK_RATE = 10;      // 호출자 확인용 스택 수집의 API 별 초당 상한 (Random 을 반복 호출하는 앱의 부하 제한)
  const OPMODE = { 1: "ENCRYPT_MODE", 2: "DECRYPT_MODE", 3: "WRAP_MODE", 4: "UNWRAP_MODE" };
  const BROKEN_ALG_RX = /^(DES|DESEDE|TRIPLEDES|3DES|RC2|RC4|ARCFOUR|BLOWFISH|IDEA)$/;
  const WEAK_HASH_RX = /^(MD2|MD4|MD5|SHA-?1)$/i;
  const WEAK_SIG_RX = /^(MD2|MD4|MD5|SHA1|SHA-1)WITH/i;
  // 비대칭 알고리즘의 "RSA/ECB/…" 는 JCA 표기 관례일 뿐 블록 모드가 아니다 (Android Keystore RSA 변환 문자열의 표준 형태): ECB 태그 제외 (SEM-04)
  const ASYMMETRIC_RX = /^(RSA|RSA-OAEP|RSAES|EC|ECIES|ECDH|ECDSA|DH|DSA|ELGAMAL|X25519|X448|ED25519|ED448|SM2)$/;
  const WEAK_TAGS = ["ecb", "ecb-default", "broken-alg"];
  // 알려진 라이브러리의 패키지. xraygun/checks/code_scope.py 의 목록에서 xr.platformFrame 이 가리는 플랫폼 패키지를 뺀 것
  const LIBRARIES = ["bolts", "coil", "coil3", "dagger", "okhttp3", "okio", "retrofit2", "rx", "timber", "com.adjust", "com.airbnb", "com.amazonaws", "com.amplitude",
    "com.applovin", "com.appsflyer", "com.braze", "com.bugsnag", "com.bumptech", "com.chartboost", "com.crashlytics", "com.datadog", "com.facebook", "com.fasterxml",
    "com.flurry", "com.github", "com.google", "com.inmobi", "com.ironsource", "com.kakao", "com.microsoft", "com.mixpanel", "com.mopub", "com.naver", "com.navercorp",
    "com.newrelic", "com.nhn", "com.nhncorp", "com.nimbusds", "com.onesignal", "com.scottyab", "com.squareup", "com.tapjoy", "com.tencent", "com.unity3d", "com.vungle",
    "io.branch", "io.flutter", "io.grpc", "io.ktor", "io.netty", "io.reactivex", "io.realm", "io.sentry", "net.sqlcipher", "net.zetetic", "org.apache",
    "org.bouncycastle", "org.conscrypt", "org.greenrobot", "org.intellij", "org.jetbrains", "org.joda", "org.json", "org.jsoup", "org.junit", "org.koin",
    "org.objectweb", "org.osmdroid", "org.reactivestreams", "org.slf4j", "org.spongycastle", "org.tensorflow", "org.threeten", "org.w3c", "org.webrtc", "org.xml",
    "org.xmlpull"];
  const LIBRARY_RX = new RegExp("^(" + LIBRARIES.join("|").replace(/\./g, "\\.") + ")\\.[\\w$]+\\.");      // 패키지.클래스.메서드 (난독화한 클래스 rx 의 rx.a( 는 아니다)
  const CALLER_NOTE = "라이브러리나 플랫폼 코드의 호출: 앱 데이터의 암호화에 쓰이는지 호출 스택 확인";
  const BLOCK_NOTE = "패딩 없는 ECB: 한 블록만 처리하는 용도(AES-CMAC 등)인지 확인";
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

  function hexOf(bytes, n) {
    const out = [];
    for (let i = 0; i < Math.min(bytes.length, n); i++) out.push(("0" + (bytes[i] & 0xff).toString(16)).slice(-2));
    return out.join("") + (bytes.length > n ? "…" : "");
  }

  function keyShown(key, kid) {
    // mask off: 식별자 뒤에 키 원문 (16진). AndroidKeyStore 키는 원문을 내주지 않아 별칭만 남는다
    if (xr.mask !== "off" || kid.indexOf("k:sha256:") !== 0) return kid;
    try { return kid + " raw=" + hexOf(key.getEncoded(), 64); } catch (e) { return kid; }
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

  function callerOf(stack) {
    // 플랫폼이 아닌 첫 호출자: app(앱 패키지나 같은 조직의 이름), library(LIBRARIES, 또는 플랫폼 코드만 있는 스택), unknown(난독화한 이름, 모르는 회사, 빈 스택)
    const frames = stack.map(function (f) { return String(f).trim().replace(/^at\s+/, ""); }), org = xr._orgPrefix();
    const first = frames.filter(function (f) { return !xr.platformFrame(f); })[0];
    if (first === undefined) return frames.some(function (f) { return !/^(javax\.crypto|java\.security)\./.test(f); }) ? "library" : "unknown";
    if (first.indexOf(xr.package + ".") === 0 || (org.length > 0 && first.indexOf(org) === 0)) return "app";
    return LIBRARY_RX.test(first) ? "library" : "unknown";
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
      let tags = cipherTags(transformation);
      const evArgs = [transformation];
      const stack = tags.length > 1 || args.length > 1 ? xr.bt(undefined, BT) : [];
      if (tags.some(function (t) { return WEAK_TAGS.indexOf(t) >= 0; })) {
        const caller = callerOf(stack);
        const note = caller === "library" ? CALLER_NOTE : /^\s*AES\s*\/\s*ECB\s*\/\s*NoPadding\s*$/i.test(transformation) ? BLOCK_NOTE : "";
        if (note) { tags = tags.filter(function (t) { return WEAK_TAGS.indexOf(t) < 0; }); evArgs.push(note); }
      }
      if (args.length > 1 && args[1] != null) { evArgs.push("provider=" + xr.str(args[1])); tags.push("provider-explicit"); }
      const items = tags.indexOf("provider-explicit") >= 0 ? ["CRYPTO-01", "CRYPTO-03"] : ["CRYPTO-01"];
      xr.evidence("javax.crypto.Cipher.getInstance", evArgs, {
        ret: "Cipher(" + transformation + ")", tags: tags, test: "MASTG-TEST-0350", items: items, backtrace: stack });
    });

    javaHook(Cipher, "init", function (args, ret, self) {
      const opmode = Number(args[0]);
      const key = args[1];
      const kid = keyId(key);
      const evArgs = [OPMODE[opmode] || String(opmode), keyAlg(key), keyShown(key, kid)];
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
        evArgs.push("iv=" + (xr.mask === "off" ? hexOf(iv, 32) : "sha256:" + bytesToHash(iv).slice(0, 12)) + " len=" + iv.length);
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
        xr.mask === "off" && bytes != null ? "raw=" + hexOf(bytes, 64) : "sha256:" + (bytes == null ? "null" : bytesToHash(bytes).slice(0, 12))],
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
      const ecb = modes.some(function (m) { return /^ECB$/i.test(m); }), stack = ecb ? xr.bt(undefined, BT) : [], library = ecb && callerOf(stack) === "library";
      xr.evidence(api, [label, "blockModes=" + modes.join(",")].concat(library ? [CALLER_NOTE] : []), { tags: ["keystore-param"].concat(library ? ["cipher"] : ecb ? ["ecb"] : []),
        test: "MASTG-TEST-0232", items: ecb ? ["CRYPTO-01", "STORAGE-04"] : ["STORAGE-04"], backtrace: stack });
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

    function toolTempFile(stack) {
      // Java.registerClass 는 임시 dex 이름을 File.createTempFile 로 만든다: 호출자 없이 거기서 끝나는 짧은 스택은 이 도구의 호출이다
      return stack.length > 0 && stack.length < BT && /^at\s+java\.io\.File\.createTempFile\(/.test(stack[stack.length - 1]);
    }
    function insecureRandom(api, args) {
      if (!xr.ratelimit("randomStack:" + api, RANDOM_STACK_RATE)) return;      // 나눠 쓰면 화면 전환 때의 프레임워크 new Random() 이 앱의 nextInt 를 밀어낸다
      const stack = xr.bt(undefined, BT);
      if (toolTempFile(stack)) return;
      // 화면 생성마다 프레임워크가 여러 번 부르므로 상한을 따로 쓴다. 잘린 스택 아래에 앱이 있을 수 있어 버리지는 않는다
      const platform = stack.length > 0 && stack.every(function (f) { return xr.platformFrame(f); });
      if (!xr.ratelimit(platform ? "randomPlatform" : "random", RANDOM_RATE)) return;
      xr.evidence(api, Array.prototype.map.call(args, function (a) { return xr.str(a); }).slice(0, 2),
        { tags: ["insecure-random"], items: ["CRYPTO-08"], backtrace: stack });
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
        // new SecureRandom() 마다 상위 클래스(Random)의 생성자가 setSeed(0) 을 부른다. 플랫폼은 long 0 을 무시하므로 시드 지정이 아니다. long 은 Int64 객체로 온다
        const bytes = args[0] != null && args[0].length !== undefined;
        if (!bytes && String(args[0]) === "0") return;
        if (!xr.ratelimit("setSeed", RANDOM_STACK_RATE)) return;
        xr.evidence("java.security.SecureRandom.setSeed", [bytes ? "byte[" + args[0].length + "]" : args[0] == null ? "null" : "long"],
          { tags: ["insecure-random"], items: ["CRYPTO-08"], backtrace: xr.bt(undefined, BT) });
      });
      javaHook(SecureRandom, "nextBytes", function (args) {
        if (!xr.ratelimit("secure-random", RANDOM_RATE)) return;
        xr.evidence("java.security.SecureRandom.nextBytes", ["len=" + (args[0] == null ? 0 : args[0].length)],
          { tags: ["secure-random"], items: ["CRYPTO-08"] });
      });
    }

    // 앱이 함께 배포한 네이티브 암호 라이브러리와 비JVM 런타임(Flutter·React Native·Unity·Mono)의 암호 연산은 java.security 훅에 나타나지 않는다
    xr.require(["javax.crypto.Cipher.getInstance", "javax.crypto.Cipher.init", "java.security.MessageDigest.getInstance", "java.security.Signature.getInstance",
      "javax.crypto.Mac.getInstance", "javax.crypto.spec.SecretKeySpec.$init", "java.security.KeyPairGenerator.initialize", "java.util.Random.$init",
      "java.util.Random.nextInt", "java.util.Random.nextBytes", "java.lang.Math.random"]);
    xr.watchLibs(/^lib(crypto|ssl|boringssl|openssl|sodium|mbed|wolfssl|gcrypt|tomcrypt|cryptopp|flutter|reactnative|hermes|jsc|il2cpp|monosgen|coreclr)[.\w-]*\.so$/i);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
