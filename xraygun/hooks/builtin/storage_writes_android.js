// @xraygun name: storage_writes_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287, MASTG-TEST-0207
// @xraygun autorun: true
// @xraygun priority: 10
// @xraygun bridges: java
// @xraygun params: {"crypto_window_ms": 2000, "file_rate": 20, "prefs_rate": 50, "backtrace_frames": 6}
// @xraygun description: SharedPreferences·EncryptedSharedPreferences·SQLite·앱 데이터 파일 기록 관측, 선행 암호화 연산 상관으로 민감 평문 저장 식별
// @xraygun version: 1
//
// MASTG-TEST-0287 (runtime storage of unencrypted data): every SharedPreferences write is recorded with a masked value; a write whose
// key names a secret (token-boundary match: auth_token, userPin, refreshToken; not session_active, auth_failures, card_type) and whose
// value has a secret shape (4+ chars that are not a state word, numbers of 4+ digits), or whose value matches a secret pattern, and that
// is not preceded by an encryption operation on the same thread (Cipher.init ENCRYPT/WRAP_MODE, doFinal of such a cipher,
// EncryptedSharedPreferences; Base64 and DECRYPT_MODE do not count) is tagged plaintext-sensitive. A value judged sensitive is never
// sent: only <masked:N>. prefs writes are rate limited per second (prefs_rate; separate buckets for sensitive and other writes).
// libc openat/open creations under the app data directory list the files touched (MASTG-TEST-0207 input).
(function () {
  const P = xr.params || {};
  const WINDOW = Number(P.crypto_window_ms || 2000);
  const FILE_RATE = Number(P.file_rate || 20);
  const PREFS_RATE = Number(P.prefs_rate || 50);
  const BT = Number(P.backtrace_frames || 6);
  // 키 이름은 토큰(밑줄·camelCase 경계)으로 본다: 비밀 토큰이 있어도 마지막 토큰이 상태·카운터·시각·유형이면(session_active, auth_failures,
  // last_token_refresh, card_type, pin_enabled) 값은 비밀이 아니다 (SEM-03)
  const SECRET_TOKEN_RX = /^(pass(word|wd|phrase|code)?|pwd|pw|secret|token|auth|session|sessionid|sid|cred|credential|credentials|card|cardno|cardnum|cardnumber|cvv|cvc|ssn|otp|otpcode|pin|pincode|apikey|privatekey|refreshtoken|accesstoken|idtoken|jwt|bearer|cookie|비밀번호|주민|계좌|카드)$/;
  const SECRET_TAIL_RX = /(password|passwd|passphrase|secret|token|cookie|apikey|privatekey|비밀번호|주민|계좌)$/;
  // 마지막 토큰이 시각·기간·주소·카드 메타데이터(expires_in, token_ttl, token_endpoint, card_last4, card_brand)면 값은 비밀이 아니다 (RT-08)
  const NON_SECRET_LAST_RX = /^(active|enabled|disabled|count|failures|failed|attempts|type|kind|mode|last|time|ts|timestamp|at|expires|expiry|expired|in|ttl|seconds|secs|sec|ms|millis|minutes|hours|days|iat|exp|nbf|refresh|refreshed|length|len|max|min|required|flag|state|status|version|ok|valid|verified|visible|shown|hidden|tries|retries|locked|timeout|interval|size|index|method|provider|scheme|format|hint|label|name|title|last4|lastfour|first6|bin|brand|network|issuer|holder|endpoint|url|uri|host|path|digits|masked|prefix|suffix|alias|scope|audience)$/;
  const TRIVIAL_VALUE_RX = /^(true|false|yes|no|null|none|undefined|ok|success|failed|failure|error|expired|refreshed|pending|valid|invalid|enabled|disabled|on|off|default|empty|\d{1,3})$/i;
  const SENSITIVE_VALUE_RX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b01[016789]-?\d{3,4}-?\d{4}\b/;
  const DATA_PREFIXES = ["/data/user/", "/data/data/", "/data/user_de/", "/storage/emulated/0/Android/data/", "/sdcard/Android/data/"];
  const O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0x40;
  const lastCrypto = {};   // tid -> Date.now() of the last encryption operation
  const cipherMode = {};   // Cipher identity -> last init opmode (1 ENCRYPT, 2 DECRYPT, 3 WRAP, 4 UNWRAP)
  let hooked = 0, failed = 0;

  function tid() { return Process.getCurrentThreadId(); }
  function markCrypto() { lastCrypto[tid()] = Date.now(); }
  function cryptoRecently() { const t = lastCrypto[tid()]; return t !== undefined && (Date.now() - t) <= WINDOW; }
  function keyTokens(key) {
    return String(key == null ? "" : key).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9가-힣]+/)
      .filter(function (t) { return t.length > 0; });
  }
  function secretKey(key) {
    const tokens = keyTokens(key);
    if (tokens.length === 0) return false;
    if (tokens.length > 1 && NON_SECRET_LAST_RX.test(tokens[tokens.length - 1])) return false;
    if (tokens.length === 1 && tokens[0] === "auth") return false;   // auth 단독 키는 공급자·방식 값이 흔하다; 값 자체의 비밀 패턴은 looksSensitive 가 본다 (RT-08)
    return tokens.some(function (t) { return SECRET_TOKEN_RX.test(t) || SECRET_TAIL_RX.test(t); });
  }
  function secretishText(v) { const t = String(v == null ? "" : v).trim(); return t.length >= 4 && !TRIVIAL_VALUE_RX.test(t); }
  function secretishNumber(v) { return typeof v === "number" && isFinite(v) && Math.abs(v) >= 1000; }
  function looksSensitive(key, value, withValue) {
    // 비밀 키 이름 + 비밀다운 값(4자 이상·상태어 아님, 숫자는 4자리 이상) 또는 값 자체의 비밀 패턴(JWT·Bearer·주민번호·카드·전화)
    if (withValue) {
      const v = value == null ? "" : String(value);
      if (SENSITIVE_VALUE_RX.test(v) || (v.length > 0 && xr.maskLike(v) !== v)) return true;
      return secretKey(key) && secretishText(v);
    }
    return secretKey(key) && secretishNumber(value);
  }
  function identity(obj) { try { return String(obj.hashCode()); } catch (e) { return "?"; } }
  function masked(v, n) { return xr.maskLike(xr.trunc(v == null ? "null" : String(v), n || 120)); }
  function hidden(v) { return "<masked:" + String(v == null ? "" : v).length + ">"; }
  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function prefsWrite(api, key, value, withValue) {
    const sensitive = looksSensitive(key, value, withValue);
    if (!xr.ratelimit(sensitive ? "prefs-sensitive" : "prefs-write", PREFS_RATE)) return;
    const tags = ["prefs-write"];
    if (withValue) tags.push("plaintext");
    if (sensitive && !cryptoRecently()) tags.push("plaintext-sensitive");
    // 민감으로 판단한 값은 형태와 무관하게 전체를 가린다 (키 이름만으로 판단한 경우·숫자 값 포함, 길이만 남김)
    const shown = sensitive ? hidden(value) : (withValue ? masked(value) : xr.str(value));
    const args = [String(key), shown];
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0287", items: ["STORAGE-01"],
      backtrace: tags.indexOf("plaintext-sensitive") >= 0 ? xr.bt(undefined, BT) : [] });
  }
  function cryptoOp(api, args, marks) {
    // marks: 이 호출을 '선행 암호화' 로 센다 (암호화·래핑 init 과 그 Cipher 의 doFinal, EncryptedSharedPreferences). 복호화·키 조회·Base64 는 관측만
    if (marks) markCrypto();
    if (!xr.ratelimit("crypto-op", 10)) return;
    xr.evidence(api, args, { tags: ["crypto-op"], items: ["STORAGE-01"] });
  }
  function encodingOp(api, args) {
    if (!xr.ratelimit("encoding-op", 10)) return;
    xr.evidence(api, args, { tags: ["encoding-op"], items: ["STORAGE-01"] });
  }
  function sqlShape(sql) {
    const text = String(sql).replace(/\x27[^\x27]*\x27/g, "'?'").replace(/\b\d{3,}\b/g, "?");
    return xr.trunc(text, 160);
  }

  Java.perform(function () {
    let Editor = xr.javaUse("android.app.SharedPreferencesImpl$EditorImpl");
    if (!Editor) {
      // OEM builds: find the concrete editor among loaded classes implementing SharedPreferences$Editor
      const iface = xr.javaUse("android.content.SharedPreferences$Editor");
      if (iface) {
        Java.enumerateLoadedClasses({
          onMatch: function (name) {
            if (Editor || !/Editor/.test(name) || /androidx\.security/.test(name)) return;
            try {
              const k = Java.use(name);
              if (!k.class.isInterface() && iface.class.isAssignableFrom(k.class)) Editor = k;
            } catch (e) { /* inaccessible class */ }
          },
          onComplete: function () { }
        });
      }
    }
    if (Editor) {
      const cls = "android.app.SharedPreferencesImpl$EditorImpl";
      ["putString", "putStringSet"].forEach(function (m) {
        javaHook(Editor, m, function (args) { prefsWrite(cls + "." + m, args[0], args[1], true); });
      });
      ["putInt", "putLong", "putFloat", "putBoolean"].forEach(function (m) {
        javaHook(Editor, m, function (args) { prefsWrite(cls + "." + m, args[0], args[1], false); });
      });
    } else {
      xr.log("warn", "SharedPreferences Editor 구현 클래스 미발견 → prefs 기록 관측 불가");
    }

    const EncEditor = xr.javaUse("androidx.security.crypto.EncryptedSharedPreferences$Editor");
    if (EncEditor) {
      ["putString", "putStringSet", "putInt", "putLong", "putFloat", "putBoolean"].forEach(function (m) {
        javaHook(EncEditor, m, function (args) {
          markCrypto();
          const value = args[1];
          xr.evidence("androidx.security.crypto.EncryptedSharedPreferences$Editor." + m,
            [masked(args[0], 60), "len=" + (value == null ? 0 : String(value).length)],
            { tags: ["encrypted-prefs"], test: "MASTG-TEST-0287", items: ["STORAGE-01"] });
        });
      });
    }

    const Cipher = xr.javaUse("javax.crypto.Cipher");
    javaHook(Cipher, "init", function (args, ret, self) {
      let alg = "?"; try { alg = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
      const opmode = Number(args[0]);
      cipherMode[identity(self)] = opmode;
      cryptoOp("javax.crypto.Cipher.init", [alg, "opmode=" + xr.str(args[0])], opmode === 1 || opmode === 3);   // 암호화·래핑만 선행 암호화
    });
    javaHook(Cipher, "doFinal", function (args, ret, self) {
      let alg = "?"; try { alg = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
      const input = args.length > 0 && args[0] != null && typeof args[0].length === "number" ? args[0].length : 0;
      const mode = cipherMode[identity(self)] || 0;
      cryptoOp("javax.crypto.Cipher.doFinal", [alg, "inLen=" + input, "outLen=" + (ret == null ? 0 : (typeof ret === "number" ? ret : (ret.length || 0)))],
        mode === 1 || mode === 3);
    });
    const KeyStore = xr.javaUse("java.security.KeyStore");
    ["getEntry", "getKey", "setEntry"].forEach(function (m) {
      javaHook(KeyStore, m, function (args) { cryptoOp("java.security.KeyStore." + m, [xr.str(args[0])], false); });
    });
    const KeyGenerator = xr.javaUse("javax.crypto.KeyGenerator");
    javaHook(KeyGenerator, "generateKey", function (args, ret, self) {
      let alg = "?"; try { alg = String(self.getAlgorithm()); } catch (e) { /* ignore */ }
      cryptoOp("javax.crypto.KeyGenerator.generateKey", [alg], false);
    });
    const Base64 = xr.javaUse("android.util.Base64");
    javaHook(Base64, "encodeToString", function (args) { encodingOp("android.util.Base64.encodeToString", ["len=" + (args[0] == null ? 0 : args[0].length)]); });
    javaHook(Base64, "decode", function (args) { encodingOp("android.util.Base64.decode", ["len=" + (args[0] == null ? 0 : (args[0].length || 0))]); });

    const SQLiteDatabase = xr.javaUse("android.database.sqlite.SQLiteDatabase");
    function sqliteInsert(m) {
      javaHook(SQLiteDatabase, m, function (args) {
        if (!xr.ratelimit("sqlite", 20)) return;
        let columns = "";
        const values = args[args.length - 1];
        try { if (values != null && values.keySet) columns = String(values.keySet().toString()); } catch (e) { /* not ContentValues */ }
        const hasSensitive = columns.split(/[\s,\[\]]+/).some(secretKey);
        xr.evidence("android.database.sqlite.SQLiteDatabase." + m, [String(args[0]), xr.trunc(columns, 120)],
          { tags: hasSensitive ? ["sqlite-write", "plaintext"] : ["sqlite-write"], test: "MASTG-TEST-0287", items: ["STORAGE-01"],
            backtrace: hasSensitive ? xr.bt(undefined, BT) : [] });
      });
    }
    ["insert", "insertOrThrow", "replace", "insertWithOnConflict", "update"].forEach(sqliteInsert);
    ["execSQL", "compileStatement"].forEach(function (m) {
      javaHook(SQLiteDatabase, m, function (args) {
        const sql = sqlShape(args[0]);
        if (!/^\s*(INSERT|REPLACE|UPDATE|CREATE|DELETE|ALTER|DROP)/i.test(sql)) return;
        if (!xr.ratelimit("sqlite", 20)) return;
        xr.evidence("android.database.sqlite.SQLiteDatabase." + m, [sql], { tags: ["sqlite-write"], test: "MASTG-TEST-0287", items: ["STORAGE-01"] });
      });
    });

    // libc openat/open: file creations under the app data directories (MASTG-TEST-0207 file list)
    const libc = Process.findModuleByName("libc.so");
    function attachOpen(name, pathIndex) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try {
        Interceptor.attach(target, {
          onEnter: function (args) {
            this.path = null;
            const flags = args[pathIndex + 1].toInt32();
            if ((flags & O_CREAT) === 0 || (flags & (O_WRONLY | O_RDWR)) === 0) return;
            let path = null;
            try { path = args[pathIndex].readUtf8String(); } catch (e) { return; }
            if (path == null) return;
            for (let i = 0; i < DATA_PREFIXES.length; i++) {
              if (path.indexOf(DATA_PREFIXES[i]) === 0) { this.path = path; this.flags = flags; break; }
            }
          },
          onLeave: function (retval) {
            if (this.path == null || retval.toInt32() < 0) return;
            if (!xr.ratelimit("file-create", FILE_RATE)) return;
            const base = this.path.substring(this.path.lastIndexOf("/") + 1);
            const tags = ["file-create"];
            if (secretKey(base.replace(/\.[A-Za-z0-9]+$/, ""))) tags.push("plaintext");
            xr.evidence("libc." + name, [this.path, "flags=0x" + this.flags.toString(16)],
              { ret: "fd=" + retval.toInt32(), tags: tags, test: "MASTG-TEST-0207", items: ["STORAGE-01"], module: "libc.so" });
          }
        });
        hooked++;
      } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attachOpen("openat", 1);
    attachOpen("open", 0);

    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
