// @xraygun name: storage_writes_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0301, MASTG-TEST-0302, MASTG-TEST-0388
// @xraygun autorun: true
// @xraygun priority: 10
// @xraygun bridges: objc
// @xraygun params: {"rate": 20, "crypto_window_ms": 2000, "posix": true, "summary_seconds": 60, "backtrace_frames": 6, "pii_markers": [], "sensitive_hints": ["password", "passwd", "secret", "token", "session", "cookie", "credential", "apikey", "api_key", "private_key", "otp", "pin", "cvv", "card", "비밀번호", "주민", "계좌", "카드"]}
// @xraygun description: NSUserDefaults·NSData/NSString/plist 파일 기록·NSFileManager·NSFileHandle·NSKeyedArchiver·Core Data·sqlite3·Realm·POSIX 쓰기 관측, 선행 암호화 연산 상관으로 민감 평문 저장 식별
// @xraygun version: 1
//
// MASTG-TEST-0301 (runtime use of APIs storing unencrypted data in private storage) plus the written-path list for MASTG-TEST-0302 and
// App Group container writes (MASTG-TEST-0388). Unless mask_mode is off, keys, values and paths are masked in-script and file contents are
// only sniffed (first 512 bytes, never sent; with mask_mode off the head of a sensitive content is added as head=) to tell text, binary
// plist and SQLite apart from opaque data. A write whose key, path or content looks sensitive and that is not preceded by a
// CommonCrypto/SecKey operation on the same thread (crypto_window_ms) is tagged plaintext-sensitive; push, cursor and CSRF tokens, ciphertext,
// hashes, states and dates, a session id nothing ties to a login, resident- or card-shaped numbers no name confirms, and a mobile number that
// neither its name nor pii_markers assigns to the user are not (xr.value; the reason is added). Nested writes (NSString → NSData →
// open) are reported once at the outermost API. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const CRYPTO_WINDOW = Number(P.crypto_window_ms || 2000);
  const POSIX = P.posix !== false;
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const HINTS = (Array.isArray(P.sensitive_hints) ? P.sensitive_hints : []).map(function (h) { return String(h).toLowerCase(); }).filter(function (h) { return h.length > 0; });
  // 키 이름은 토큰(밑줄·camelCase 경계)으로 본다: 비밀 토큰이 있어도 마지막 토큰이 상태·카운터·시각·유형이면(session_active, auth_failures,
  // last_token_refresh, card_type, pin_enabled) 값은 비밀이 아니다 (SEM-03/RT-09; storage_writes_android 와 같은 규칙)
  const SECRET_TOKEN_RX = /^(pass(word|wd|phrase|code)?|pwd|pw|secret|token|auth|session|sessionid|sid|cred|credential|credentials|card|cardno|cardnum|cardnumber|cvv|cvc|ssn|otp|otpcode|pin|pincode|apikey|privatekey|refreshtoken|accesstoken|idtoken|jwt|bearer|cookie|jsessionid|phpsessid|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?|카드)$/;
  const SECRET_TAIL_RX = /(password|passwd|passphrase|secret|token|cookie|apikey|privatekey|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?)$/;
  // 마지막 토큰이 시각·기간·주소·카드 메타데이터(expires_in, token_ttl, token_endpoint, card_last4, card_brand)면 값은 비밀이 아니다 (RT-08)
  const NON_SECRET_LAST_RX = /^(active|enabled|disabled|count|failures|failed|attempts|type|kind|mode|last|time|ts|timestamp|at|expires|expiry|expired|in|ttl|seconds|secs|sec|ms|millis|minutes|hours|days|iat|exp|nbf|refresh|refreshed|length|len|max|min|required|flag|state|status|version|ok|valid|verified|visible|shown|hidden|tries|retries|locked|timeout|interval|size|index|method|provider|scheme|format|hint|label|name|title|last4|lastfour|first6|bin|brand|network|issuer|holder|endpoint|url|uri|host|path|digits|masked|prefix|suffix|alias|scope|audience)$/;
  const NUMERIC_SECRET_TOKEN_RX = /^(pin|pincode|otp|otpcode|cvv|cvc|passcode|password|passwd|pwd)$/;
  const SECRET_PLURAL_RX = /(password|passwd|passphrase|passcode|pwd|secret|token|cookie|jwt|apikey|privatekey)s$/, PUSH_NAME_RX = /^(push|fcm|gcm|apns|device|registration|notification|messaging)$/;
  const TRIVIAL_RX = /^(true|false|yes|no|null|\d{1,3})$/i;
  const VALUE_RX = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|(pass(word)?|secret|token|session)[\x22\x27]?\s*[:=]\s*[\x22\x27]?[^\s\x22\x27,;]{4,}/i;
  const PAIR_NAME_RX = /(?:pass(?:word)?|secret|token|session)$/i;
  const SQL_WRITE_RX = /^\s*(insert|update|replace)\b/i;
  const O_WRONLY = 0x1, O_RDWR = 0x2, O_APPEND = 0x8, O_CREAT = 0x200, O_TRUNC = 0x400;
  const WRITE_FLAGS = O_WRONLY | O_RDWR | O_APPEND | O_CREAT | O_TRUNC;
  const depth = {};        // tid → { n, t } ObjC 수준 기록 API 중첩 깊이 (내부 open/rename 중복 제거)
  const cryptoAt = {};     // tid → Date.now() of the last encryption/hash/KDF call
  const suites = {};       // NSUserDefaults handle → suite name
  const handles = {};      // NSFileHandle handle → path
  const archived = {};     // NSData handle → archived root class (NSKeyedArchiver)
  const archivedOrder = [];
  const dbs = {};          // sqlite3* handle → { path, keyed }
  const posixRecent = {};  // path → Date.now() (rename 상관용)
  const registry = {};     // rel path → { n, apis, tags }
  const missing = [];
  const attachedImps = {};
  let dirty = false;
  let hooked = 0, failed = 0;

  if (!ObjC.available) { xr.progress("unsupported", { detail: "ObjC 런타임 없음" }); return; }
  const JS_TID = Process.getCurrentThreadId();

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
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) { missing.push([cls, sel, callbacks]); return false; }
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) { xr.log("debug", "셀렉터 미발견: " + cls + " " + sel); return false; }
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) { xr.applied(cls, sel); return true; }
      xr.attach(imp, listener(cls + " " + sel, callbacks));
      attachedImps[key] = true;
      hooked++;
      xr.applied(cls, sel);
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function report() {
    if (hooked === 0) xr.progress("unsupported", { detail: "저장 API 후킹 대상 미발견 (" + failed + "종 실패)" });
    else xr.progress("hooked", { hooked: hooked, failed: failed });
  }
  const lateSqlite = [];                                                   // sqlite3 가 아직 없을 때 미뤄 둔 훅 [이름, 콜백]
  const sqliteReady = exportOf("libsqlite3.dylib", "sqlite3_open_v2") !== null;
  function sqliteAttach(name, callbacks) {
    if (sqliteReady) cAttach("libsqlite3.dylib", name, callbacks); else lateSqlite.push([name, callbacks]);
  }
  function retryMissing() {
    const again = missing.splice(0, missing.length);
    const before = hooked;
    again.forEach(function (m) { objcAttach(m[0], m[1], m[2]); });
    if (lateSqlite.length > 0 && exportOf("libsqlite3.dylib", "sqlite3_open_v2") !== null) {
      lateSqlite.splice(0, lateSqlite.length).forEach(function (m) { cAttach("libsqlite3.dylib", m[0], m[1]); });
      xr.gap("sqlite3(늦은 로드)");                                            // 훅을 걸기 전의 기록은 보지 못했다
    }
    return hooked - before;
  }
  function raw(p, n) {
    // 원문은 탐지 전용 (마스킹 사용 시 전송하지 않음): 객체 포인터 인자에만 사용한다
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 512) ? s.slice(0, n || 512) : s; } catch (e) { return null; }
  }
  function urlPath(p) {
    if (!p || p.isNull()) return null;
    try {
      const u = new ObjC.Object(p);
      if (u.isFileURL()) return u.path().toString();
      return u.absoluteString().toString();
    } catch (e) { return raw(p, 1024); }
  }
  function className(p) {
    if (!p || p.isNull()) return "nil";
    try { return new ObjC.Object(p).$className; } catch (e) { return "?"; }
  }
  function hexOf(ptr, len) {
    const out = [];
    try { new Uint8Array(ptr.readByteArray(Math.min(Math.max(len, 0), 64))).forEach(function (b) { out.push(("0" + b.toString(16)).slice(-2)); }); } catch (e) { return "?"; }
    return out.join("") + (len > 64 ? "…" : "");
  }
  function masked(s, n) { return xr.maskLike(xr.trunc(s === null || s === undefined ? "null" : String(s), n || 80)); }

  // ---------------------------------------------------------------- 경로·민감도·내용 판별
  function homeDir() {
    try {
      const f = exportOf("Foundation", "NSHomeDirectory");
      if (f) { const h = new NativeFunction(f, "pointer", [])(); if (!h.isNull()) return new ObjC.Object(h).toString(); }
    } catch (e) { /* 아래 대체 경로 */ }
    try { return Process.getHomeDir(); } catch (e) { return ""; }
  }
  function norm(path) { return String(path || "").replace(/^[/]private(?=[/]var[/])/, ""); }
  const HOME = norm(homeDir());
  const GROUP_ROOT = "/var/mobile/Containers/Shared/AppGroup/";
  function inContainer(p) { return (HOME.length > 1 && p.indexOf(HOME) === 0) || p.indexOf(GROUP_ROOT) === 0; }
  function rel(path) {
    const p = norm(path);
    if (HOME.length > 1 && p.indexOf(HOME) === 0) return "~" + p.slice(HOME.length);
    if (p.indexOf(GROUP_ROOT) === 0) return "[AppGroup]/" + p.slice(GROUP_ROOT.length).replace(/^[^/]*[/]?/, "");
    return p;
  }
  function keyTokens(key) {
    return String(key == null ? "" : key).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9가-힣]+/)
      .filter(function (t) { return t.length > 0; });
  }
  const HINT_TOKENS = HINTS.map(function (h) { return { raw: h, tokens: keyTokens(h), hangul: /[가-힣]/.test(h) }; })
    .filter(function (h) { return h.tokens.length > 0; });
  function hintMatches(tokens, lower) {
    // sensitive_hints 는 토큰 열(api_key → api, key)이 연속으로 나타날 때만 일치한다; 한글 힌트는 띄어쓰기 경계가 없어 부분 문자열로 본다
    return HINT_TOKENS.some(function (h) {
      if (h.hangul) return lower.indexOf(h.raw) >= 0;
      const n = h.tokens.length;
      for (let i = 0; i + n <= tokens.length; i++) {
        let ok = true;
        for (let j = 0; j < n; j++) { if (tokens[i + j] !== h.tokens[j]) { ok = false; break; } }
        if (ok) return true;
      }
      return false;
    });
  }
  function secretTokens(tokens, lower) {
    return tokens.some(function (t) { return SECRET_TOKEN_RX.test(t) || SECRET_TAIL_RX.test(t); }) || hintMatches(tokens, lower);
  }
  function stateKey(tokens) {
    // 마지막 토큰이 상태·카운터·시각·유형·주소 종류 (sessionCount, tokenEndpoint, cardBrand; 복수형 포함: cardTypes, authMethods)
    const last = tokens[tokens.length - 1];
    return tokens.length > 1 && (NON_SECRET_LAST_RX.test(last) || NON_SECRET_LAST_RX.test(last.replace(/s$/, "")));
  }
  function secretKey(key) {
    // 키·파일 이름: 상태·유형 종류의 이름은 비밀이 아니다; auth 단독 키는 공급자 값이 흔하다
    const tokens = keyTokens(key);
    if (tokens.length === 0 || stateKey(tokens)) return false;
    if (tokens.length === 1 && tokens[0] === "auth") return false;
    return secretTokens(tokens, String(key).toLowerCase());
  }
  function numericSecretKey(key) {
    const tokens = keyTokens(key);
    if (stateKey(tokens)) return false;
    return tokens.some(function (t) { return NUMERIC_SECRET_TOKEN_RX.test(t); });
  }
  function pathSensitive(p) {
    // 경로: 파일 이름(확장자 제외)은 키 규칙, 디렉터리 이름은 자유 텍스트 규칙
    const s = String(p || "");
    const cut = s.lastIndexOf("/");
    const base = (cut >= 0 ? s.slice(cut + 1) : s).replace(/\.[A-Za-z0-9]+$/, "");
    return secretKey(xr.value.withoutOtherTokens(base)) || (cut > 0 && sensitiveName(s.slice(0, cut)));
  }
  function sensitiveName(s) {
    // 자유 텍스트(파일 내용 스니프·사전 설명·SQL 열 목록): 토큰 어디든 비밀 토큰이 있으면 민감 (마지막 토큰 규칙 없음). 푸시·커서·위조 방지 토큰의 이름은 뺀다
    if (!s) return false;
    s = xr.value.withoutOtherTokens(s);
    return secretTokens(keyTokens(s), String(s).toLowerCase());
  }
  function sensitiveValue(s, name) {
    // 모양만으로 아는 값이거나 글에 이름과 함께 적은 평문. name 은 값의 이름 (키, 파일, 열)
    return !!s && (xr.value.evident(s, name) || xr.value.paired(s, PAIR_NAME_RX, 4));
  }
  function guarded(key, text) {
    // 마스킹 사용 시 가릴 값: 태그의 근거(sensitiveEntry)보다 넓다
    const v = String(text || "");
    return VALUE_RX.test(v) || xr.looksSensitive(v) || secretText(key, v) || secretTokens(keyTokens(v), v.toLowerCase());
  }
  function secretish(text) { const t = String(text || "").trim(); return t.length >= 4 && !TRIVIAL_RX.test(t); }
  function secretText(key, text) {
    // 비밀 이름의 키에 담긴 비밀다운 글. 카드라는 낱말뿐인 이름(cardBenefits)은 카드사·혜택 이름도 담으므로 숫자가 4개 이상일 때만 본다
    if (!secretKey(key) || !secretish(text)) return false;
    const rest = keyTokens(key).filter(function (t) { return !/^(card|카드)$/.test(t); });
    return secretTokens(rest, String(key).toLowerCase().replace(/카드/g, "")) || String(text).replace(/\\U[0-9a-f]{4}|\D/gi, "").length >= 4;      // 배열의 설명문은 한글을 \\Uc774 로 적는다
  }
  function secretList(key, text) {
    // 배열의 이름은 복수형이 흔하다 (cookies, accessTokens). 토큰·쿠키는 가상자산·동의 목록도 같은 이름을 쓰므로 토큰 모양(문자와 숫자가 섞인 16자 이상)의 값만,
    // 푸시 토큰과 방문 통계 쿠키는 빼고 본다. text 는 배열의 설명문: 원소마다 한 줄, 기호가 든 원소는 큰따옴표로 묶인다
    const tokens = keyTokens(key), plural = tokens.filter(function (t) { return SECRET_PLURAL_RX.test(t); });
    if (plural.length === 0 || stateKey(tokens)) return false;
    const items = String(text).split(/[;\n]|, /).map(function (t) { return t.replace(/^[\s(\x22]+|[\s),\x22]+$/g, ""); });
    if (plural.some(function (t) { return /^\w*(pass|pwd)/.test(t); })) return items.some(function (t) { return secretish(t) && !/([*#Xx\u2022\u25cf])\1{2}/.test(t); });
    return !tokens.some(function (t) { return PUSH_NAME_RX.test(t); }) && items.some(function (t) {
      const run = xr.value.credential(key, t) ? (/[\w.+\/~%=\-]{16,}/.exec(t) || [""])[0] : "";
      return /\d/.test(run) && /[A-Za-z]/.test(run) && !/:APA91b/.test(t) && !/^(?:domain|path|expires|max-age|samesite|_g(?:a|id|at|cl)\w*|_fb[pc]|__utm\w*)=/i.test(t);
    });
  }
  function cryptoRecently(tid) { const t = cryptoAt[tid]; return t !== undefined && Date.now() - t <= CRYPTO_WINDOW; }
  function printableRuns(u8) {
    // 4자 이상 ASCII 출력 가능 구간: 바이너리 plist·JSON 의 키 이름 판단용
    const out = [];
    let cur = "";
    for (let i = 0; i < u8.length; i++) {
      const c = u8[i];
      if (c >= 0x20 && c < 0x7f) cur += String.fromCharCode(c);
      else { if (cur.length >= 4) out.push(cur); cur = ""; }
    }
    if (cur.length >= 4) out.push(cur);
    return out.join(" ").slice(0, 600);
  }
  function sniffBytes(ptr, len) {
    const info = { len: len, kind: "binary", text: "" };
    if (!ptr || ptr.isNull() || len <= 0) { info.kind = "empty"; return info; }
    let u8;
    try { u8 = new Uint8Array(ptr.readByteArray(Math.min(len, 512))); } catch (e) { info.kind = "unknown"; return info; }
    let ctrl = 0;
    for (let i = 0; i < u8.length; i++) { const c = u8[i]; if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) ctrl++; }
    const head = printableRuns(u8.slice(0, 16));
    if (head.indexOf("bplist") === 0) info.kind = "bplist";
    else if (head.indexOf("SQLite format 3") === 0) info.kind = "sqlite";
    else if (ctrl === 0) info.kind = "text";
    if (info.kind === "text") {
      // 앞부분의 끝에서 잘린 한글은 뺀다: 번호 앞에 적은 이름(주민등록번호)이 판단의 근거이다
      let text = null;
      for (let cut = 0; cut < 4 && text === null; cut++) { try { text = ptr.readUtf8String(Math.min(len, 512 - cut)) || ""; } catch (e) { /* 끝 글자가 잘렸거나 UTF-8 이 아니다 */ } }
      info.text = text === null ? printableRuns(u8) : text;
    } else info.text = printableRuns(u8);
    return info;
  }
  function sniffData(p) {
    if (!p || p.isNull()) return { len: 0, kind: "empty", text: "" };
    try {
      const d = new ObjC.Object(p);
      const info = sniffBytes(d.bytes(), Number(d.length()));
      const a = archived[p.toString()];
      if (a) { info.kind = "bplist"; info.archived = a; }
      return info;
    } catch (e) { return { len: -1, kind: "unknown", text: "" }; }
  }
  let dataClass = null;
  function isData(p) {
    try {
      if (dataClass === null) dataClass = ObjC.classes.NSData;
      return !!new ObjC.Object(p).isKindOfClass_(dataClass);
    } catch (e) { return false; }
  }
  function sniffObject(p) {
    // NSString·NSNumber·컬렉션은 평문 직렬화(XML plist·문자열)로 기록된다
    const cls = className(p);
    if (isData(p)) return sniffData(p);
    const text = raw(p, 1024) || "";
    return { len: text.length, kind: "text", text: text, cls: cls };
  }

  // ---------------------------------------------------------------- 기록 보고
  function enterWrite(tid) {
    const d = depth[tid];
    if (d && Date.now() - d.t > 5000) delete depth[tid];
    const cur = depth[tid] || (depth[tid] = { n: 0, t: Date.now() });
    cur.n++;
    return cur.n === 1;
  }
  function leaveWrite(tid) {
    const d = depth[tid];
    if (!d) return;
    d.n--;
    if (d.n <= 0) delete depth[tid];
  }
  function nested(tid) { const d = depth[tid]; return d !== undefined && d.n > 0 && Date.now() - d.t <= 5000; }
  function remember(r, api, tags) {
    const e = registry[r] || (registry[r] = { n: 0, apis: {}, tags: {} });
    e.n++;
    e.apis[api] = true;
    tags.forEach(function (t) { e.tags[t] = true; });
    dirty = true;
  }
  function emit(api, args, tags, ctx, extra) {
    if (!xr.ratelimit("storage", RATE)) return;
    const body = Object.assign({ tags: tags, test: "MASTG-TEST-0301", items: ["STORAGE-01"], backtrace: xr.bt(ctx, BT) }, extra || {});
    xr.evidence(api, args, body);
  }
  function fileWrite(api, path, content, tid, ctx, moreArgs) {
    if (!path) return;
    const p = norm(path);
    const r = rel(p);
    const tags = ["file-write"];
    if (p.indexOf(GROUP_ROOT) === 0) tags.push("appgroup");
    const plain = content && (content.kind === "text" || content.kind === "bplist");
    if (plain) tags.push("plaintext");
    const text = content && content.text || "", base = r.slice(r.lastIndexOf("/") + 1).replace(/\.[A-Za-z0-9]+$/, "");
    const named = pathSensitive(r), sensitive = (named && (text === "" || xr.value.credential(base, text))) ||
      (content && (sensitiveName(text) || sensitiveValue(text, base) || (content.from && pathSensitive(content.from))));
    const note = plain && !sensitive ? xr.value.doubt(text, base, named) : "";
    if (plain && sensitive && !cryptoRecently(tid)) tags.push("plaintext-sensitive");
    remember(r, api, tags);
    const args = [masked(r, 160), "len=" + (content && content.len !== undefined ? content.len : "?"), "kind=" + (content ? content.kind : "?")];
    if (content && content.archived) args.push("archived=" + content.archived);
    if (content && content.from) args.push("from=" + masked(rel(content.from), 120));
    if (xr.mask === "off" && sensitive && content && content.text) args.push("head=" + xr.trunc(content.text.replace(/\s+/g, " "), 120));
    emit(api, args.concat(moreArgs || [], note ? [note] : []), tags, ctx, p.indexOf(GROUP_ROOT) === 0 ? { test: "MASTG-TEST-0388" } : null);
  }
  function objcWrite(cls, sel, pathOf, contentOf) {
    objcAttach(cls, sel, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        fileWrite((sel.charAt(0) === "+" ? "+[" : "-[") + cls + " " + sel.slice(2) + "]", pathOf(args), contentOf ? contentOf(args) : null, this.threadId, this.context);
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  }

  // ---------------------------------------------------------------- 선행 암호화 연산 표시 (증적은 보내지 않음)
  [["libcommonCrypto.dylib", "CCCrypt"], ["libcommonCrypto.dylib", "CCCryptorCreate"], ["libcommonCrypto.dylib", "CCCryptorCreateWithMode"],
   ["libcommonCrypto.dylib", "CCCryptorGCMOneshotEncrypt"], ["libcommonCrypto.dylib", "CCKeyDerivationPBKDF"], ["libcommonCrypto.dylib", "CCHmac"],
   ["libcommonCrypto.dylib", "CC_SHA256"], ["libcommonCrypto.dylib", "CC_SHA512"], ["Security", "SecKeyCreateEncryptedData"]].forEach(function (pair) {
    cAttach(pair[0], pair[1], { onEnter: function () { cryptoAt[this.threadId] = Date.now(); } });
  });

  // ---------------------------------------------------------------- NSUserDefaults
  function suiteOf(selfPtr) { return suites[selfPtr.toString()] || "standard"; }
  function sensitiveEntry(key, valueInfo) {
    if (valueInfo.kind === "number") return valueInfo.secretNumber === true;
    // 배열은 사전을 담았을 때만(설명문에 "이름 = 값") 안의 이름을 본다: ["PASSWORD", "FINGER"] 는 방식의 이름이다
    const cls = valueInfo.cls || "", listed = /Array/.test(cls);
    return sensitiveValue(valueInfo.text, key) || (secretText(key, valueInfo.text) && xr.value.credential(key, valueInfo.text)) || (listed && secretList(key, valueInfo.text)) ||
      ((/Dictionary/.test(cls) || (listed && / = /.test(valueInfo.text))) && sensitiveName(valueInfo.text));
  }
  function defaultsWrite(api, selfPtr, key, valueInfo, tid, ctx, domain) {
    const tags = ["userdefaults"];
    const suite = domain || suiteOf(selfPtr);
    if (suite.indexOf("group.") === 0) tags.push("appgroup");
    const plain = valueInfo.kind === "text" || valueInfo.kind === "bplist" || valueInfo.kind === "number";
    if (plain) tags.push("plaintext");
    const sensitive = sensitiveEntry(key, valueInfo), note = plain && !sensitive ? xr.value.doubt(valueInfo.text, key, secretKey(key)) : "";
    if (plain && sensitive && !cryptoRecently(tid)) tags.push("plaintext-sensitive");
    remember("NSUserDefaults(" + suite + ")", api, tags);
    // 마스킹 사용 시 민감할 수 있는 값은 형태와 무관하게 전체를 가린다 (키 이름만으로 판단한 경우 포함)
    const shownValue = valueInfo.shown || (xr.mask !== "off" && (sensitive || guarded(key, valueInfo.text)) ? "<masked:" + String(valueInfo.text || "").length + ">" : masked(valueInfo.text, 48));
    emit(api, ["key=" + masked(key, 60), "value=" + shownValue, "suite=" + masked(suite, 60), "type=" + (valueInfo.cls || valueInfo.kind)].concat(note ? [note] : []), tags, ctx,
      tags.indexOf("appgroup") >= 0 ? { test: "MASTG-TEST-0388" } : null);
  }
  objcAttach("NSUserDefaults", "- initWithSuiteName:", {
    onEnter: function (args) { this.suite = raw(args[2], 120); },
    onLeave: function (retval) { if (!retval.isNull() && this.suite) suites[retval.toString()] = this.suite; }
  });
  objcAttach("NSUserDefaults", "- setObject:forKey:", {
    onEnter: function (args) {
      this.top = enterWrite(this.threadId);
      if (!this.top) return;
      const key = raw(args[3], 120);
      const info = args[2].isNull() ? { kind: "empty", text: "", len: 0, cls: "nil" } : sniffObject(args[2]);
      if (info.kind === "empty") return;
      defaultsWrite("-[NSUserDefaults setObject:forKey:]", args[0], key, info, this.threadId, this.context);
    },
    onLeave: function () { leaveWrite(this.threadId); }
  });
  objcAttach("NSUserDefaults", "- setURL:forKey:", {
    onEnter: function (args) {
      this.top = enterWrite(this.threadId);
      if (!this.top) return;
      const text = urlPath(args[2]) || "";
      defaultsWrite("-[NSUserDefaults setURL:forKey:]", args[0], raw(args[3], 120), { kind: "text", text: text, len: text.length, cls: "NSURL" }, this.threadId, this.context);
    },
    onLeave: function () { leaveWrite(this.threadId); }
  });
  [["- setBool:forKey:", "BOOL"], ["- setInteger:forKey:", "NSInteger"]].forEach(function (pair) {
    objcAttach("NSUserDefaults", pair[0], {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        const key = raw(args[3], 120);
        let shown = "?";
        let secret = false;
        if (pair[1] === "BOOL") shown = String((args[2].toInt32() & 0xff) !== 0);
        else {
          const digits = String(args[2].toInt32()).replace("-", "").length;
          secret = numericSecretKey(key) && digits >= 4;
          shown = secret && xr.mask !== "off" ? "<number:" + digits + "자리>" : String(args[2].toInt32());
        }
        defaultsWrite("-[NSUserDefaults " + pair[0].slice(2) + "]", args[0], key, { kind: "number", text: "", len: 0, cls: pair[1], shown: shown, secretNumber: secret && xr.value.credential(key, String(args[2].toInt32())) },
          this.threadId, this.context);
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  });
  ["- setFloat:forKey:", "- setDouble:forKey:"].forEach(function (sel) {
    // 실수 인자는 부동소수점 레지스터로 전달되므로 키는 args[2]
    objcAttach("NSUserDefaults", sel, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        defaultsWrite("-[NSUserDefaults " + sel.slice(2) + "]", args[0], raw(args[2], 120), { kind: "number", text: "", len: 0, cls: "double", shown: "<real>" }, this.threadId, this.context);
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  });

  // CFPreferences 와 도메인 단위 기록: NSUserDefaults 의 키별 기록 메서드를 거치지 않는다
  const DOMAIN_KEYS = 64;
  function prefsValue(p) { return !p || p.isNull() ? { kind: "empty", text: "", len: 0, cls: "nil" } : sniffObject(p); }
  function domainWrite(api, selfPtr, dictPtr, tid, ctx, domain) {
    // 사전 전체를 한 번에 기록: 키마다 setObject:forKey: 와 같은 규칙으로 판정한다 (사전 설명 문자열에서는 sessionCount·tokenEndpoint 도 비밀 토큰으로 보인다)
    if (!dictPtr || dictPtr.isNull()) return;
    const entries = [];
    let total = 0;
    try {
      const dict = new ObjC.Object(dictPtr), keys = dict.allKeys();
      total = Number(keys.count());
      for (let i = 0; i < Math.min(total, DOMAIN_KEYS); i++) {
        const k = keys.objectAtIndex_(i);
        entries.push({ key: xr.trunc(k.toString(), 120), info: prefsValue(dict.objectForKey_(k).handle) });
      }
    } catch (e) { xr.log("debug", api + " 사전 해석 실패: " + e); }
    if (total > DOMAIN_KEYS) xr.log("info", api + " 키 " + total + "개 중 " + DOMAIN_KEYS + "개만 판정");
    // 빈도 제한에 걸려도 민감 항목이 먼저 남도록 앞에 둔다
    entries.sort(function (a, b) { return Number(sensitiveEntry(b.key, b.info)) - Number(sensitiveEntry(a.key, a.info)); });
    if (entries.length === 0) entries.push({ key: "*", info: { kind: "text", text: "", len: 0, cls: "NSDictionary" } });       // 내용을 읽지 못한 기록도 증적으로 남긴다
    entries.forEach(function (e) { if (e.info.kind !== "empty") defaultsWrite(api, selfPtr, e.key, e.info, tid, ctx, domain); });
  }
  function preferencesWrite(name, keyIdx, valueIdx, appIdx) {
    cAttach("CoreFoundation", name, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        const app = raw(args[appIdx], 120) || "?";
        if (/^(com\.apple\.|kCFPreferencesAnyApplication$)/.test(app)) return;       // 시스템 프레임워크가 쓰는 시스템 도메인
        const domain = app === "kCFPreferencesCurrentApplication" ? "standard" : app;
        if (keyIdx < 0) { domainWrite(name, args[appIdx], args[valueIdx], this.threadId, this.context, domain); return; }
        const info = prefsValue(args[valueIdx]);
        if (info.kind !== "empty") defaultsWrite(name, args[appIdx], raw(args[keyIdx], 120), info, this.threadId, this.context, domain);
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  }
  preferencesWrite("CFPreferencesSetAppValue", 0, 1, 2);
  preferencesWrite("CFPreferencesSetValue", 0, 1, 2);
  preferencesWrite("CFPreferencesSetMultiple", -1, 0, 2);
  objcAttach("NSUserDefaults", "- setPersistentDomain:forName:", {
    onEnter: function (args) {
      this.top = enterWrite(this.threadId);
      if (this.top) domainWrite("-[NSUserDefaults setPersistentDomain:forName:]", args[0], args[2], this.threadId, this.context, raw(args[3], 120) || "?");
    },
    onLeave: function () { leaveWrite(this.threadId); }
  });

  // ---------------------------------------------------------------- 파일 기록 API
  function pathArg(i) { return function (args) { return raw(args[i], 2048); }; }
  function urlArg(i) { return function (args) { return urlPath(args[i]); }; }
  function selfData(args) { return sniffData(args[0]); }
  function selfObject(args) { return sniffObject(args[0]); }
  objcWrite("NSData", "- writeToFile:atomically:", pathArg(2), selfData);
  objcWrite("NSData", "- writeToFile:options:error:", pathArg(2), selfData);
  objcWrite("NSData", "- writeToURL:atomically:", urlArg(2), selfData);
  objcWrite("NSData", "- writeToURL:options:error:", urlArg(2), selfData);
  objcWrite("NSString", "- writeToFile:atomically:encoding:error:", pathArg(2), selfObject);
  objcWrite("NSString", "- writeToURL:atomically:encoding:error:", urlArg(2), selfObject);
  ["NSDictionary", "NSArray"].forEach(function (cls) {
    objcWrite(cls, "- writeToFile:atomically:", pathArg(2), selfObject);
    objcWrite(cls, "- writeToURL:atomically:", urlArg(2), selfObject);
    objcWrite(cls, "- writeToURL:error:", urlArg(2), selfObject);
  });
  objcWrite("NSKeyedArchiver", "+ archiveRootObject:toFile:", pathArg(3), function (args) { return { len: -1, kind: "bplist", text: "", archived: className(args[2]) }; });
  ["+ archivedDataWithRootObject:requiringSecureCoding:error:", "+ archivedDataWithRootObject:"].forEach(function (sel) {
    objcAttach("NSKeyedArchiver", sel, {
      onEnter: function (args) { this.cls = className(args[2]); },
      onLeave: function (retval) {
        if (retval.isNull()) return;
        archived[retval.toString()] = this.cls;
        archivedOrder.push(retval.toString());
        if (archivedOrder.length > 32) delete archived[archivedOrder.shift()];
      }
    });
  });
  objcWrite("NSFileManager", "- createFileAtPath:contents:attributes:", pathArg(2), function (args) { return sniffData(args[3]); });
  [["- copyItemAtPath:toPath:error:", false], ["- moveItemAtPath:toPath:error:", false], ["- copyItemAtURL:toURL:error:", true], ["- moveItemAtURL:toURL:error:", true]].forEach(function (pair) {
    objcWrite("NSFileManager", pair[0], function (args) { return pair[1] ? urlPath(args[3]) : raw(args[3], 2048); }, function (args) {
      const from = pair[1] ? urlPath(args[2]) : raw(args[2], 2048);
      return { len: -1, kind: "copy", text: "", from: from };
    });
  });
  objcWrite("NSFileManager", "- replaceItemAtURL:withItemAtURL:backupItemName:options:resultingItemURL:error:", urlArg(2), function (args) {
    return { len: -1, kind: "copy", text: "", from: urlPath(args[3]) };
  });
  function rememberHandle(api, pathOf) {
    return {
      onEnter: function (args) { this.top = enterWrite(this.threadId); this.path = pathOf(args); },
      onLeave: function (retval) {
        leaveWrite(this.threadId);
        if (!this.top || retval.isNull() || !this.path) return;
        handles[retval.toString()] = this.path;
        fileWrite(api, this.path, { len: 0, kind: "open", text: "" }, this.threadId, this.context);
      }
    };
  }
  objcAttach("NSFileHandle", "+ fileHandleForWritingAtPath:", rememberHandle("+[NSFileHandle fileHandleForWritingAtPath:]", pathArg(2)));
  objcAttach("NSFileHandle", "+ fileHandleForUpdatingAtPath:", rememberHandle("+[NSFileHandle fileHandleForUpdatingAtPath:]", pathArg(2)));
  objcAttach("NSFileHandle", "+ fileHandleForWritingToURL:error:", rememberHandle("+[NSFileHandle fileHandleForWritingToURL:error:]", urlArg(2)));
  ["- writeData:", "- writeData:error:"].forEach(function (sel) {
    objcAttach("NSFileHandle", sel, {
      onEnter: function (args) {
        this.top = enterWrite(this.threadId);
        if (!this.top) return;
        const path = handles[args[0].toString()];
        if (!path || !xr.ratelimit("handle:" + path, 1)) return;
        fileWrite("-[NSFileHandle " + sel.slice(2) + "]", path, sniffData(args[2]), this.threadId, this.context);
      },
      onLeave: function () { leaveWrite(this.threadId); }
    });
  });
  objcWrite("NSOutputStream", "- initToFileAtPath:append:", pathArg(2), function () { return { len: 0, kind: "stream", text: "" }; });
  objcWrite("NSOutputStream", "+ outputStreamToFileAtPath:append:", pathArg(2), function () { return { len: 0, kind: "stream", text: "" }; });
  objcWrite("NSOutputStream", "- initWithURL:append:", urlArg(2), function () { return { len: 0, kind: "stream", text: "" }; });

  // ---------------------------------------------------------------- Core Data / sqlite3 / Realm
  objcAttach("NSPersistentStoreCoordinator", "- addPersistentStoreWithType:configuration:URL:options:error:", {
    onEnter: function (args) {
      const path = urlPath(args[4]);
      if (!path || !xr.once("coredata:" + path)) return;
      let protection = "default";
      try {
        if (!args[5].isNull()) {
          const v = new ObjC.Object(args[5]).objectForKey_("NSPersistentStoreFileProtectionKey");
          if (v !== null) protection = v.toString();
        }
      } catch (e) { protection = "?"; }
      const r = rel(path);
      const tags = ["coredata"];
      remember(r, "coredata", tags);
      emit("-[NSPersistentStoreCoordinator addPersistentStoreWithType:configuration:URL:options:error:]", ["type=" + masked(raw(args[2], 40), 40), masked(r, 160), "protection=" + protection],
        tags, this.context);
    }
  });
  objcAttach("NSPersistentContainer", "- loadPersistentStoresWithCompletionHandler:", {
    onEnter: function (args) {
      let name = "?", urls = [];
      try {
        const c = new ObjC.Object(args[0]);
        name = c.name().toString();
        const descs = c.persistentStoreDescriptions();
        const n = Math.min(Number(descs.count()), 4);
        for (let i = 0; i < n; i++) { const u = descs.objectAtIndex_(i).URL(); if (u !== null) urls.push(rel(urlPath(u.handle))); }
      } catch (e) { /* 설명 없음 */ }
      if (!xr.once("container:" + name)) return;
      const tags = ["coredata"];
      urls.forEach(function (u) { remember(u, "coredata", tags); });
      emit("-[NSPersistentContainer loadPersistentStoresWithCompletionHandler:]", ["container=" + masked(name, 60)].concat(urls.map(function (u) { return masked(u, 160); })), tags, this.context);
    }
  });
  function sqliteOpen(api, pathIdx, dbIdx) {
    return {
      onEnter: function (args) {
        this.path = null;
        try { this.path = args[pathIdx].isNull() ? null : args[pathIdx].readUtf8String(); } catch (e) { this.path = null; }
        this.out = args[dbIdx];
      },
      onLeave: function (retval) {
        if (!this.path || this.path === ":memory:") return;
        let db = NULL;
        try { db = this.out.readPointer(); } catch (e) { db = NULL; }
        if (!db.isNull()) dbs[db.toString()] = { path: norm(this.path), keyed: false };
        const r = rel(this.path);
        if (!xr.once("sqlite:" + r)) return;
        remember(r, api, ["sqlite"]);
        emit(api, [masked(r, 160)], ["sqlite"], this.context, { ret: "rc=" + retval.toInt32() });
      }
    };
  }
  sqliteAttach("sqlite3_open", sqliteOpen("sqlite3_open", 0, 1));
  sqliteAttach("sqlite3_open_v2", sqliteOpen("sqlite3_open_v2", 0, 1));
  [["sqlite3_key", 2], ["sqlite3_key_v2", 3], ["sqlite3_rekey", 2]].forEach(function (pair) {
    sqliteAttach(pair[0], {
      onEnter: function (args) {
        const db = dbs[args[0].toString()];
        if (db) db.keyed = true;
        const r = db ? rel(db.path) : "?";
        if (!xr.once("key:" + r + ":" + pair[0])) return;
        const keyLen = args[pair[1]].toInt32();
        const keyRaw = xr.mask === "off" ? ["key=" + hexOf(args[pair[1] - 1], keyLen)] : [];
        emit(pair[0], [masked(r, 160), "keyLen=" + keyLen].concat(keyRaw), ["sqlite", "encrypted-store"], this.context);
      }
    });
  });
  function sqlPrepare(api) {
    return {
      onEnter: function (args) {
        let sql = "";
        try { const n = args[2].toInt32(); sql = (n > 0 ? args[1].readCString(Math.min(n, 400)) : (args[1].readCString() || "").slice(0, 400)) || ""; } catch (e) { return; }
        if (!SQL_WRITE_RX.test(sql)) return;
        const head = sql.replace(/\s+/g, " ").trim().slice(0, 200);
        if (!xr.ratelimit("sql:" + head.slice(0, 40), 1)) return;
        const db = dbs[args[0].toString()];
        const tags = ["sqlite"];
        let note = "";
        if (db && db.keyed) tags.push("encrypted-store");
        else {
          tags.push("plaintext");
          const columns = head.replace(/\x27[^\x27]*\x27/g, "?");
          const sensitive = sensitiveName(columns) || sensitiveValue(sql, columns);
          if (sensitive && !cryptoRecently(this.threadId)) tags.push("plaintext-sensitive");
          note = sensitive ? "" : xr.value.doubt(sql, columns);
        }
        // 마스킹 사용 시 리터럴 치환: 작은따옴표 문자열과 3자리 이상 숫자 (정규식에는 따옴표 문자를 직접 쓰지 않는다)
        const shown = xr.mask === "off" ? head : head.replace(/\x27[^\x27]*\x27/g, "?").replace(/\b\d{3,}\b/g, "?");
        emit(api, [db ? masked(rel(db.path), 120) : "db=?", masked(shown, 120)].concat(note ? [note] : []), tags, this.context);
      }
    };
  }
  sqliteAttach("sqlite3_prepare_v2", sqlPrepare("sqlite3_prepare_v2"));
  sqliteAttach("sqlite3_prepare_v3", sqlPrepare("sqlite3_prepare_v3"));
  ["+ realmWithConfiguration:error:", "+ realmWithConfiguration:queue:error:"].forEach(function (sel) {
    objcAttach("RLMRealm", sel, {
      onEnter: function (args) {
        let path = "?", keyed = false;
        try {
          const cfg = new ObjC.Object(args[2]);
          const u = cfg.fileURL();
          if (u !== null) path = urlPath(u.handle);
          keyed = cfg.encryptionKey() !== null;
        } catch (e) { /* 기본 구성 */ }
        const r = rel(path);
        if (!xr.once("realm:" + r + ":" + keyed)) return;
        const tags = keyed ? ["realm", "encrypted-store"] : ["realm", "plaintext"];
        remember(r, "realm", tags);
        const keyState = keyed ? "set" : "none";
        emit("+[RLMRealm " + sel.slice(2) + "]", [masked(r, 160), "encryptionKey=" + keyState], tags, this.context);
      }
    });
  });
  objcAttach("RLMRealmConfiguration", "- setEncryptionKey:", {
    onEnter: function (args) {
      let len = 0;
      try { len = args[2].isNull() ? 0 : Number(new ObjC.Object(args[2]).length()); } catch (e) { len = -1; }
      if (!xr.once("realmkey:" + len)) return;
      const keyRaw = xr.mask === "off" && len > 0 ? ["key=" + hexOf(new ObjC.Object(args[2]).bytes(), len)] : [];
      emit("-[RLMRealmConfiguration setEncryptionKey:]", ["keyLen=" + len].concat(keyRaw), len > 0 ? ["realm", "encrypted-store"] : ["realm"], this.context);
    }
  });

  // ---------------------------------------------------------------- POSIX (ObjC 기록 내부 호출은 중복이므로 제외)
  function posixWrite(api, pathPtr, flags, tid, ctx) {
    if ((flags & WRITE_FLAGS) === 0 || nested(tid)) return;
    let path;
    try { path = pathPtr.readUtf8String(); } catch (e) { return; }
    if (!path) return;
    const p = norm(path);
    if (!inContainer(p) || /-(wal|shm|journal)$/.test(p)) return;
    const r = rel(p);
    if (registry[r] && (registry[r].apis.sqlite3_open_v2 || registry[r].apis.sqlite3_open)) return;
    if (Object.keys(posixRecent).length > 500) Object.keys(posixRecent).forEach(function (k) { delete posixRecent[k]; });
    posixRecent[p] = Date.now();
    if (!xr.ratelimit("posix:" + r, 1)) return;
    fileWrite(api, p, { len: -1, kind: "posix", text: "" }, tid, ctx, ["flags=0x" + (flags >>> 0).toString(16)]);
  }
  function posixRename(api, fromPtr, toPtr, tid, ctx) {
    if (nested(tid)) return;
    let from, to;
    try { from = norm(fromPtr.readUtf8String()); to = norm(toPtr.readUtf8String()); } catch (e) { return; }
    const t = posixRecent[from];
    if (t === undefined || Date.now() - t > 5000) return;
    delete posixRecent[from];
    fileWrite(api, to, { len: -1, kind: "posix", text: "" }, tid, ctx, ["from=" + masked(rel(from), 120)]);
  }
  if (POSIX) {
    cAttach("libsystem_kernel.dylib", "open", { onEnter: function (args) { posixWrite("open", args[0], args[1].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "openat", { onEnter: function (args) { posixWrite("openat", args[1], args[2].toInt32(), this.threadId, this.context); } });
    cAttach("libsystem_c.dylib", "fopen", {
      onEnter: function (args) {
        let mode = "";
        try { mode = args[1].readUtf8String() || ""; } catch (e) { mode = ""; }
        if (!/[wa+]/.test(mode)) return;
        posixWrite("fopen(" + mode + ")", args[0], O_WRONLY, this.threadId, this.context);
      }
    });
    cAttach("libsystem_kernel.dylib", "rename", { onEnter: function (args) { posixRename("rename", args[0], args[1], this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "renamex_np", { onEnter: function (args) { posixRename("renamex_np", args[0], args[1], this.threadId, this.context); } });
    cAttach("libsystem_kernel.dylib", "renameat", { onEnter: function (args) { posixRename("renameat", args[1], args[3], this.threadId, this.context); } });
  }

  // ---------------------------------------------------------------- 기록 경로 목록 (주기 파일 증적, MASTG-TEST-0302 대조용)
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
    const lines = Object.keys(registry).sort().map(function (r) {
      const e = registry[r];
      return xr.maskLike(r) + "\twrites=" + e.n + "\tapis=" + Object.keys(e.apis).join(",") + "\ttags=" + Object.keys(e.tags).join(",");
    });
    xr.file("storage_paths.txt", "text/plain", utf8("# 세션 중 기록된 앱 컨테이너 경로" + (xr.mask === "off" ? "" : " (마스킹)") + "\n" + lines.join("\n") + "\n"),
      { note: "세션 중 기록된 앱 컨테이너·App Group 경로와 태그 목록 (MASTG-TEST-0302 스냅샷 대조용)", items: ["STORAGE-01"], test: "MASTG-TEST-0302" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["NSUserDefaults - setObject:forKey:", "NSData - writeToFile:options:error:", "NSData - writeToURL:options:error:",
    "NSString - writeToFile:atomically:encoding:error:", "NSFileManager - createFileAtPath:contents:attributes:", "CFPreferencesSetAppValue"]);
  if (POSIX) xr.require(["open", "openat", "fopen"]);
  // 앱에 포함된 SQLite·SQLCipher·MMKV·WCDB 는 시스템 sqlite3 훅에 나타나지 않는다 (정적 링크는 내보낸 심볼·클래스로 확인)
  xr.watchLibs(/sqlcipher|sqlite|mmkv|wcdb|leveldb|rocksdb|objectbox|litecore/i, function (m) { return xr.ownExport(m, ["sqlite3_open_v2", "sqlite3_key"]); });
  ["MMKV", "WCTDatabase"].forEach(function (cls) { if (ObjC.classes[cls]) xr.gap(cls); });
  xr.watchClasses(["MMKV", "WCTDatabase"]);
  report();
  function retry() { if (retryMissing() > 0) report(); }
  setTimeout(guard("retry", retry), 3000);
  setInterval(guard("retry", function () { if (missing.length > 0 || lateSqlite.length > 0) retry(); }), 15000);      // 늦게 올라오는 프레임워크의 클래스
})();
