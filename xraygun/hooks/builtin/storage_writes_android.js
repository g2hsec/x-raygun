// @xraygun name: storage_writes_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-01
// @xraygun tests: MASTG-TEST-0287, MASTG-TEST-0207
// @xraygun autorun: true
// @xraygun priority: 10
// @xraygun bridges: java
// @xraygun params: {"crypto_window_ms": 2000, "file_rate": 20, "prefs_rate": 50, "backtrace_frames": 6, "pii_markers": []}
// @xraygun description: SharedPreferences·EncryptedSharedPreferences·SQLite·앱 데이터 파일 기록 관측, 선행 암호화 연산 상관으로 민감 평문 저장 식별
// @xraygun version: 1
//
// MASTG-TEST-0287 (runtime storage of unencrypted data): every SharedPreferences write is recorded with its value; a write whose
// key names a secret (token-boundary match: auth_token, userPin, refreshToken; not session_active, auth_failures, card_type) and whose
// value has a secret shape (4+ chars that are not a state word, numbers of 4+ digits), or whose value matches a secret pattern, and that
// is not preceded by an encryption operation on the same thread (Cipher.init ENCRYPT/WRAP_MODE, doFinal of such a cipher,
// EncryptedSharedPreferences; Base64 and DECRYPT_MODE do not count) is tagged plaintext-sensitive. Push, cursor and CSRF tokens, ciphertext,
// hashes, states and dates under such a name, a session id nothing ties to a login, resident- or card-shaped numbers no name confirms, and
// a mobile number that neither its name nor pii_markers assigns to the user are not (xr.value; the reason is added to the arguments).
// Unless mask_mode is off a value judged sensitive is never sent: only <masked:N>, and every literal of an SQL statement is replaced by ?. prefs writes are rate limited per
// second (prefs_rate; separate buckets for sensitive and other writes). String sets are judged element by element, up to SET_READ elements
// or SET_CHARS characters; the rest is counted. Their keys may be plural (cookies, access_tokens). A literal written to a secret column by
// INSERT/REPLACE or by the SET part of UPDATE is tagged plaintext, like a ContentValues write (review; the WHERE part stores nothing and is
// not read); only the first SQL_MAX characters are paired and the length of the rest is noted. libc openat/open creations under the app data
// directory list the files touched (MASTG-TEST-0207 input).
(function () {
  const P = xr.params || {};
  const WINDOW = Number(P.crypto_window_ms || 2000);
  const FILE_RATE = Number(P.file_rate || 20);
  const PREFS_RATE = Number(P.prefs_rate || 50);
  const BT = Number(P.backtrace_frames || 6);
  // 키 이름은 토큰(밑줄·camelCase 경계)으로 본다: 비밀 토큰이 있어도 마지막 토큰이 상태·카운터·시각·유형이면(session_active, auth_failures,
  // last_token_refresh, card_type, pin_enabled) 값은 비밀이 아니다 (SEM-03)
  const SECRET_TOKEN_RX = /^(pass(word|wd|phrase|code)?|pwd|pw|secret|token|auth|session|sessionid|sid|cred|credential|credentials|card|cardno|cardnum|cardnumber|cvv|cvc|ssn|otp|otpcode|pin|pincode|apikey|privatekey|refreshtoken|accesstoken|idtoken|jwt|bearer|cookie|jsessionid|phpsessid|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?|카드)$/;
  const SECRET_TAIL_RX = /(password|passwd|passphrase|secret|token|cookie|apikey|privatekey|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?)$/;
  // 마지막 토큰이 시각·기간·주소·카드 메타데이터(expires_in, token_ttl, token_endpoint, card_last4, card_brand)면 값은 비밀이 아니다 (RT-08)
  const NON_SECRET_LAST_RX = /^(active|enabled|disabled|count|failures|failed|attempts|type|kind|mode|last|time|ts|timestamp|at|expires|expiry|expired|in|ttl|seconds|secs|sec|ms|millis|minutes|hours|days|iat|exp|nbf|refresh|refreshed|length|len|max|min|required|flag|state|status|version|ok|valid|verified|visible|shown|hidden|tries|retries|locked|timeout|interval|size|index|method|provider|scheme|format|hint|label|name|title|last4|lastfour|first6|bin|brand|network|issuer|holder|endpoint|url|uri|host|path|digits|masked|prefix|suffix|alias|scope|audience)$/;
  const SECRET_PLURAL_RX = /(password|passwd|passphrase|passcode|pwd|secret|token|cookie|jwt|apikey|privatekey)s$/, PUSH_NAME_RX = /^(push|fcm|gcm|apns|device|registration|notification|messaging)$/;
  const TRIVIAL_VALUE_RX = /^(true|false|yes|no|null|none|undefined|ok|success|failed|failure|error|expired|refreshed|pending|valid|invalid|enabled|disabled|on|off|default|empty|\d{1,3})$/i;
  const SENSITIVE_VALUE_RX = /Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b01[016789]-?\d{3,4}-?\d{4}\b/;
  const DATA_PREFIXES = ["/data/user/", "/data/data/", "/data/user_de/", "/storage/emulated/0/Android/data/", "/sdcard/Android/data/"];
  const O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0x40;
  const OWN_DEX = /\/frida-?\d+\.dex$/;   // Frida 의 Java 브리지가 앱 캐시 폴더에 만들고 바로 지우는 임시 파일: 앱의 기록이 아니다
  // 집합(putStringSet 의 값, ContentValues 의 열)에서 읽고 판단하는 원소 수와 글자 수, 그중 보여 주는 원소 수
  const SET_READ = 256, SET_CHARS = 65536, SET_MAX = 64;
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
  function stateKey(tokens) {
    // 마지막 토큰이 상태·유형 종류 (복수형 포함: card_types, auth_methods)
    const last = tokens[tokens.length - 1];
    return tokens.length > 1 && (NON_SECRET_LAST_RX.test(last) || NON_SECRET_LAST_RX.test(last.replace(/s$/, "")));
  }
  function secretNames(key) {
    // 키 이름의 비밀 토큰. auth 단독 키는 공급자·방식 값이 흔하다; 값 자체의 비밀 패턴은 looksSensitive 가 본다 (RT-08)
    const tokens = keyTokens(key);
    if (stateKey(tokens) || (tokens.length === 1 && tokens[0] === "auth")) return [];
    const names = tokens.filter(function (t) { return SECRET_TOKEN_RX.test(t) || SECRET_TAIL_RX.test(t); });
    return / (?:api|private) key /.test(" " + tokens.join(" ") + " ") ? names.concat("key") : names;      // api_key 는 apikey 와 같은 이름이다
  }
  function secretKey(key) { return secretNames(key).length > 0; }
  function secretishText(v) { const t = String(v == null ? "" : v).trim(); return t.length >= 4 && !TRIVIAL_VALUE_RX.test(t); }
  function secretText(key, v) {
    // 비밀 이름의 키에 담긴 비밀다운 글. 카드라는 낱말뿐인 이름(card_benefits)은 카드사·혜택 이름도 담으므로 숫자가 4개 이상일 때만 본다
    const names = secretNames(key);
    if (names.length === 0 || !secretishText(v)) return false;
    return !names.every(function (t) { return /^(card|카드)$/.test(t); }) || String(v).replace(/\D/g, "").length >= 4;
  }
  function secretElement(key, v) {
    // 집합의 이름은 복수형이 흔하다 (cookies, access_tokens). 토큰·쿠키는 가상자산·동의 목록도 같은 이름을 쓰므로 토큰 모양의 값만, 푸시 토큰은 빼고 본다
    const tokens = keyTokens(key), plural = tokens.filter(function (t) { return SECRET_PLURAL_RX.test(t); });
    if (plural.length === 0 || stateKey(tokens) || !secretishText(v) || sqlDerived(key, v)) return false;
    if (plural.some(function (t) { return /^\w*(pass|pwd)/.test(t); })) return true;
    return !tokens.some(function (t) { return PUSH_NAME_RX.test(t); }) && v.split(/;\s*/).some(tokenLike);
  }
  function secretishNumber(v) { return typeof v === "number" && isFinite(v) && Math.abs(v) >= 1000; }
  function looksSensitive(key, value, withValue) {
    // 마스킹 사용 시 가릴 값: 비밀 키 이름 + 비밀다운 값(4자 이상·상태어 아님, 숫자는 4자리 이상) 또는 값 자체의 비밀 패턴(JWT·Bearer·주민번호·카드·전화)
    if (withValue) {
      const v = value == null ? "" : String(value);
      // 표시 마스킹 규칙(xr.looksSensitive) 중 위 정규식에 없는 것은 이메일뿐이다. 구분자 없는 긴 값에서는 느리므로 @ 가 있을 때만 부른다
      if (SENSITIVE_VALUE_RX.test(v) || v.search(xr.value.JWT_RX) >= 0 || (v.indexOf("@") >= 0 && xr.looksSensitive(v))) return true;
      return secretText(key, v);
    }
    return secretKey(key) && secretishNumber(value);
  }
  function plainSecret(key, value, withValue) {
    // 태그의 근거: 모양만으로 아는 값이거나 비밀 이름 아래의 평문. 가릴 값보다 좁다: 푸시·커서·위조 방지 토큰, 암호문·해시, 상태와 날짜, 이름 없이 적은 번호는 아니다
    const v = value == null ? "" : String(value);
    return (withValue && xr.value.evident(v, key)) || ((withValue ? secretText(key, v) : secretKey(key) && secretishNumber(value)) && xr.value.credential(key, v));
  }
  function plainElement(key, v) { return plainSecret(key, v, true) || (secretElement(key, v) && xr.value.credential(key, v)); }
  function identity(obj) { try { return String(obj.hashCode()); } catch (e) { return "?"; } }
  function masked(v, n) { return xr.maskLike(xr.trunc(v == null ? "null" : String(v), n || 120)); }
  function setItems(v) {
    // 자바 Set 의 원소를 정렬한 목록 (순서가 달라도 같은 이벤트로 합쳐진다). 인터페이스 래퍼는 toString 이 없어 String(v) 가 내용을 주지 않으므로
    // 원소를 직접 읽고, 읽지 못하면 "[a, b]" 형태의 글을 나눈다. 내용을 알 수 없으면 null
    const out = [];
    let chars = 0;
    try {
      const it = v.iterator();
      while (out.length < SET_READ && chars < SET_CHARS && it.hasNext()) { out.push(String(it.next())); chars += out[out.length - 1].length; }
    } catch (e) {
      const text = xr.javaText(v) || String(v);
      if (text === "[object Object]") return null;
      return text.replace(/^\[|\]$/g, "").split(", ").filter(function (t) { return t.length > 0; }).slice(0, SET_READ).sort();
    }
    return out.sort();
  }
  function setText(items) { return items === null ? "<원소 확인 불가>" : "[" + items.join(", ") + "]"; }
  function unread(items, value) {
    // 상한 때문에 읽지 않은 원소 수
    if (items === null || (items.length < SET_READ && items.join("").length < SET_CHARS)) return 0;
    try { return Math.max(0, Number(value.size()) - items.length); } catch (e) { return 0; }
  }
  function shownSet(items, value) {
    // off 는 원소 경계에서 여러 인자로 나눠 긴 집합도 원문을 남긴다. 보여 주지 않은 원소가 있으면 그 수를 적는다
    if (items === null || items.length === 0 || xr.mask !== "off") return [masked(setText(items))];
    const more = items.length + unread(items, value) - SET_MAX;
    const parts = xr.argList("", items.slice(0, SET_MAX).map(function (t) { return xr.trunc(t, 200); }).concat(more > 0 ? ["외 " + more + "개"] : []), ", ");
    return parts.length === 1 && parts[0].length < 250 ? ["[" + parts[0] + "]"] : parts;
  }
  function hidden(v) { return xr.mask === "off" ? masked(v) : "<masked:" + String(v == null ? "" : v).length + ">"; }
  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function prefsWrite(api, key, value, withValue, isSet) {
    // 집합은 원소마다 판단한다: 이어 붙인 글은 상태어(true, false)뿐이어도 비밀다운 값으로 보인다
    const listed = isSet && value != null, hits = [], rest = [];
    let items = listed ? setItems(value) : null;
    (items || []).forEach(function (t) { (plainElement(key, t) ? hits : rest).push(t); });
    if (items !== null) items = hits.concat(rest);      // 근거가 된 원소를 앞에 둔다 (긴 집합은 뒤가 잘린다)
    const sensitive = listed ? hits.length > 0 : plainSecret(key, value, withValue);
    const guarded = sensitive || (listed ? rest.some(function (t) { return looksSensitive(key, t, true) || secretElement(key, t); }) : looksSensitive(key, value, withValue));
    const note = !sensitive && withValue ? (listed ? rest : [String(value)]).slice(0, SET_MAX).map(function (t) { return xr.value.doubt(t, key, secretKey(key) || (listed && secretElement(key, t))); }).find(Boolean) : undefined;
    if (!xr.ratelimit(sensitive ? "prefs-sensitive" : "prefs-write", PREFS_RATE)) return;
    const tags = ["prefs-write"];
    if (withValue) tags.push("plaintext");
    if (sensitive && !cryptoRecently()) tags.push("plaintext-sensitive");
    // 마스킹 사용 시 민감할 수 있는 값은 형태와 무관하게 전체를 가린다 (키 이름만으로 판단한 경우·숫자 값 포함, 길이만 남김)
    const shown = listed ? (guarded && xr.mask !== "off" ? [hidden(setText(items))] : shownSet(items, value))
      : [guarded ? hidden(value) : (withValue ? masked(value) : xr.str(value))];
    const skipped = listed ? unread(items, value) : 0;
    const args = [String(key)].concat(shown, skipped > 0 ? ["판단하지 않은 원소 " + skipped + "개"] : [], note ? [note] : []);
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
  // SQL 문의 열 이름과 리터럴 짝짓기. 열 목록과 값의 수가 같은 행만 쓰고 바인드 값(?, :name)·NULL·식은 값으로 보지 않는다. INSERT … SELECT 는 짝지을 값이
  // 없어 읽지 않는다. 앱 스레드에서 돌므로 앞부분만 토큰 단위로 한 번 훑고, 닫히지 않은 행을 만나면 그 앞의 값까지만 쓴다
  const SQL_MAX = 8192, SQL_TOTAL = 65536;      // 문장 하나와 글 하나에서 읽는 글자 수
  const SQL_GAP = "(?:\\s|/\\*(?:[^*]|\\*(?!/)){0,200}\\*/|--[^\\n]{0,200}\\n)+";      // 낱말 사이의 공백과 주석
  const SQL_NAME = "(?:\\x22[^\\x22]{1,80}\\x22|\\x27[^\\x27]{1,80}\\x27|\\x60[^\\x60]{1,80}\\x60|\\[[^\\]]{1,80}\\]|[^\\s\\x22\\x27\\x60\\[\\](),;/]){1,160}";      // 표 이름·별칭 (따옴표로 묶은 것 포함)
  const SQL_INTO = "(?:insert(?:" + SQL_GAP + "or" + SQL_GAP + "\\w{1,10})?|replace)" + SQL_GAP + "into\\b";
  const SQL_UPDATE = "update" + SQL_GAP + "(?:or" + SQL_GAP + "\\w{1,10}" + SQL_GAP + ")?" + SQL_NAME + "(?:" + SQL_GAP + "(?:as" + SQL_GAP + ")?" + SQL_NAME + ")?" + SQL_GAP + "set\\b";
  const SQL_INTO_RX = new RegExp("\\b" + SQL_INTO, "gi");
  const SQL_TOKEN_RX = /\s+|--[^\n]*|\/\*[^*]*(?:\*(?!\/)[^*]*)*(?:\*\/)?|\x27[^\x27]*(?:\x27\x27[^\x27]*)*\x27|\x22[^\x22]*(?:\x22\x22[^\x22]*)*\x22|(?:[^\s\x27\x22(),;\-\/]|-(?!-)|\/(?!\*))+|[^]/y;
  const SQL_BLANK_RX = /^(?:\s|--|\/\*)/;      // 공백과 주석
  const SQL_END_RX = /^(?:where|from|returning|order|limit)$/i;
  let sqlRead = { text: "", rest: 0 };      // 마지막으로 읽은 글과, 읽지 않은 뒷부분의 길이
  function sqlName(name) { return name.replace(/[\s\x22\x27\x60\[\]]/g, ""); }
  function sqlNext(s, at) {
    // at 부터 공백과 주석을 건너뛴 토큰 {t, at, end}. 없으면 t 는 빈 문자열
    for (let i = at; i < s.length; i = SQL_TOKEN_RX.lastIndex) {
      SQL_TOKEN_RX.lastIndex = i;
      const t = SQL_TOKEN_RX.exec(s)[0];
      if (!SQL_BLANK_RX.test(t)) return { t: t, at: i, end: i + t.length };
    }
    return { t: "", at: s.length, end: s.length };
  }
  function sqlValue(s, at) {
    // at 에서 시작하는 값 1개: 리터럴 하나뿐이면 text(raw 는 따옴표 안의 원문), 아니면 text 는 null. next 는 값을 끝낸 문자의 위치 (따옴표가 닫히지 않으면 -1)
    let depth = 0, parts = 0, text = null, raw = "", quoted = false, from = at;
    for (let k = sqlNext(s, at); k.t !== ""; k = sqlNext(s, k.end)) {
      const t = k.t, c = t[0], quote = c === "\x27" || c === "\x22";
      if (quote && t.length === 1) return { text: null, raw: t, quoted: true, at: parts === 0 ? k.at : from, next: -1 };
      if (depth === 0 && (c === "," || c === ")" || c === ";" || SQL_END_RX.test(t))) return { text: parts === 1 ? text : null, raw: raw, quoted: quoted, at: from, next: k.at };
      if (c === "(") depth++; else if (c === ")") depth--;
      if (parts++ === 0) from = k.at;
      quoted = quote;
      raw = quote ? t.slice(1, -1) : t;
      text = quote ? raw.split(c + c).join(c) : (/^[+\-]?\d+(?:\.\d+)?$/.test(t) ? t : null);
    }
    return { text: parts === 1 && depth === 0 ? text : null, raw: raw, quoted: quoted, at: from, next: s.length };
  }
  function sqlColumns(s, at) {
    // INTO 뒤의 표 이름(따옴표·스키마·별칭 포함)과 열 목록 → {names, table, at: 첫 값 묶음의 괄호}. 열 목록이나 VALUES 가 없으면 null
    let k = sqlNext(s, at), name = "";
    for (let n = 0; k.t !== "("; n++, k = sqlNext(s, k.end)) { if (n > 6 || /^(?:|[,;)]|values|select|default)$/i.test(k.t)) return null; }
    const names = [], table = s.slice(at, k.at);
    for (k = sqlNext(s, k.end); k.t !== ")"; k = sqlNext(s, k.end)) {
      if (k.t === "" || k.t === "(" || k.t === ";") return null;
      if (k.t === ",") { names.push(sqlName(name)); name = ""; } else name += k.t;
    }
    names.push(sqlName(name));
    k = sqlNext(s, k.end);
    if (!/^values$/i.test(k.t)) return null;
    k = sqlNext(s, k.end);
    return k.t === "(" ? { names: names, table: table, at: k.at } : null;
  }
  function sqlInserted(sql, wanted) {
    // INSERT·REPLACE 문의 값 [{name, kind, text, raw, quoted, at}] (여러 행 포함, 식이나 잘린 값의 text 는 null). wanted(열 이름들, 표)는 열마다 kind 를 정하고, kind 가 참인 열이 없는 문장은 값을
    // 읽지 않는다. 로그의 대부분은 SQL 이 아니므로 먼저 INTO 를 찾는다. 문장마다 그 시작부터 SQL_MAX 자를 읽는다
    const whole = String(sql), text = whole.slice(0, SQL_TOTAL), out = [];
    sqlRead = { text: whole, rest: whole.length - SQL_MAX };
    if (text.indexOf("into") < 0 && text.indexOf("INTO") < 0 && text.indexOf("Into") < 0) return out;
    let read = false;
    SQL_INTO_RX.lastIndex = 0;
    for (let m = SQL_INTO_RX.exec(text); m !== null; m = SQL_INTO_RX.exec(text)) {
      const base = m.index, s = text.slice(base, base + SQL_MAX), head = sqlColumns(s, SQL_INTO_RX.lastIndex - base), kinds = head === null ? [] : wanted(head.names, head.table);
      if (!kinds.some(Boolean)) continue;
      if (!read) sqlRead.rest = whole.length - text.length;
      read = true;
      for (let at = head.at; at >= 0;) {
        const row = [];
        do { row.push(sqlValue(s, at + 1)); at = row[row.length - 1].next; } while (s[at] === ",");
        const cut = s[at] === undefined;      // 행 중간에서 글이 끝나면 마지막 값은 잘렸을 수 있고, 쉼표로 끝난 앞의 값은 온전하다
        SQL_INTO_RX.lastIndex = base + (cut ? s.length : at);
        if (cut) { row[row.length - 1].text = null; sqlRead.rest = Math.max(sqlRead.rest, whole.length - base - s.length); }
        if (!cut && s[at] !== ")") break;
        if (cut ? row.length <= kinds.length : row.length === kinds.length) row.forEach(function (v, i) { if (kinds[i]) { v.name = head.names[i]; v.kind = kinds[i]; v.at += base; out.push(v); } });
        if (cut) break;
        const comma = sqlNext(s, at + 1), open = comma.t === "," ? sqlNext(s, comma.end) : comma;
        at = open.t === "(" ? open.at : -1;
      }
    }
    return out;
  }
  function sqlUnread(sql) {
    const whole = String(sql);
    if (sqlRead.text !== whole) sqlInserted(whole, function (names) { return names.map(function () { return true; }); });
    return sqlRead.rest > 0 ? ["SQL 리터럴을 확인하지 않은 뒷부분 " + sqlRead.rest + "자"] : [];
  }
  function sqlMasked(s, at, limit, hide) {
    // 마스킹 사용 시의 표시: at 부터 문자열·숫자 리터럴을 모두 hide(원문) 로 바꾸고 주석은 뺀다. 짝짓지 못한 값도 비밀일 수 있어 가려낼 수 없다. 큰따옴표는 값일
    // 수도 이름일 수도 있다: VALUES·SELECT 앞에서 비교·대입·|| 의 오른쪽이 아닌 것만 이름으로 두고, UPDATE·DELETE 에서는 표 자리나 비교·대입의 왼쪽이어야 한다.
    // 표시할 길이에 이르거나 닫히지 않은 따옴표를 만나면 멈춘다
    const strict = /^(?:update|delete)$/i.test(sqlNext(s, at).t);
    let out = s.slice(0, at), values = false, last = "";
    for (let i = at, end = at; i < s.length && out.length <= limit; i = end) {
      SQL_TOKEN_RX.lastIndex = i;
      const t = SQL_TOKEN_RX.exec(s)[0], c = t[0];
      end = i + t.length;
      if (SQL_BLANK_RX.test(t)) { out += /^\s/.test(t) ? t : " "; continue; }
      if (c === "\x27" || c === "\x22") {
        if (t.length === 1) return out + hide(s.slice(i + 1));
        const named = c === "\x22" && !values && !/(?:[=<>]|\|\|)$|^(?:like|glob|is|default)$/i.test(last) && (!strict ||
          /^(?:update|from|into|join|as|by|ignore|replace|abort|fail|rollback)$|\.$/i.test(last) || /^(?:[=<>!.]|(?:is|in|like|glob|not|between)$)/i.test(sqlNext(s, end).t));
        out += named ? t : c + hide(t.slice(1, -1)) + c;
      } else out += t.replace(/\b\d{3,}\b/g, hide);
      if (/^(?:values|select)$/i.test(t)) values = true;
      last = t;
    }
    return out;
  }
  // 비밀번호·PIN 열의 해시·암호문과 일부를 가린 값은 원문이 아니다. 알고리즘 이름은 뒤에 솔트·해시가 이어질 때만 본다 (Shadow$2026 은 비밀번호).
  // 토큰·키는 값 자체가 16진수·base64 이므로 자릿수만으로 해시로 보지 않는다
  const COVERED_RX = /([*#Xx\u2022\u25cf])\1{2}/;
  const CRYPT_RX = /^(?:\$(?:2[abxy]?|[156]|argon2\w*|pbkdf2[\w\-]*|scrypt|s0)\$|(?:(?:pbkdf2|scrypt|bcrypt|argon2)[\w\-]*|(?:hmac[\-_]?)?s?(?:sha[\-_]?(?:3[\-_])?(?:1|224|256|384|512)|md5))[:$].{16}|\{(?:s?sha|s?md5|pbkdf2|bcrypt)[\w\-]*\}|\d{1,8}([:$.])[\w+\/\-]{8,}={0,2}\1[\w+\/\-]{22,}={0,2}$)/i;
  const DIGEST_RX = /^(?:(?:[^\s:$]{1,64}[:$])?(?:[0-9a-f]{2}){16,}(?:[:$][^\s:$]{1,64})?|(?:[\w+\/\-]{4}){5,}(?:[\w+\/\-]{2}==|[\w+\/\-]{3}=))$/i;
  const SALTED_RX = /^(?:[\w+\/\-]{8,}={0,2}[:$.](?:[\w+\/\-]{27}=|[\w+\/\-]{43}=|[\w+\/\-]{86}==)|(?:[\w+\/\-]{27}=|[\w+\/\-]{43}=|[\w+\/\-]{86}==)[:$.][\w+\/\-]{8,}={0,2})$/;
  const BARE_DIGEST_RX = /^(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?:[\w+\/\-]{22}|[\w+\/\-]{27}|[\w+\/\-]{40,})$/, WORDS_RX = /[a-z]{3,}/g;      // 채움 문자가 없는 base64·base64url
  const KEY_NAME_RX = /token|secret|key|jwt|cookie|session|sid|auth|bearer|credential/i;
  // 암호화한 값이라고 적힌 열은 한 덩어리의 긴 값을 암호문으로 본다. 기호가 섞이거나 짧은 값은 이름과 달리 평문일 수 있어 그대로 판단하고, enc_key 처럼 암호화에
  // 쓰는 키의 이름은 넣지 않는다
  const ENCRYPTED_NAME_RX = /(?:^|[^a-z])(?:(?:encrypted|hashed|ciphertext)(?=[^a-z]|$|pass|pw|pin)|(?:enc|cipher|hash)(?=[^a-z]|$|pass|pw|pin)(?!.*(?:key|secret)))|암호화/i;
  const OPAQUE_RX = /^[\w+\/\-:.$=]{16,}$/;
  const TOKEN_RX = /[\w.+\/~%=\-]{16,}/;
  const PLAIN_COOKIE_RX = /^(?:domain|path|expires|max-age|samesite|_g(?:a|id|at|cl)\w*|_fb[pc]|__utm\w*)=/i;
  function tokenLike(text) {
    // 문자와 숫자가 섞인 16자 이상의 덩어리. 쿠키의 속성·방문 통계 쿠키와 FCM 등록 토큰은 자격증명이 아니다
    const run = (TOKEN_RX.exec(text) || [""])[0];
    return /\d/.test(run) && /[A-Za-z]/.test(run) && !PLAIN_COOKIE_RX.test(text) && !/:APA91b/.test(text);
  }
  function bareDigest(text) {
    // 40자가 넘는 값은 암호문일 수 있어 길이를 정해 두지 않되, 소문자 낱말이 절반을 넘으면 사람이 정한 긴 비밀번호로 본다
    return BARE_DIGEST_RX.test(text) && (text.length < 40 || text.replace(WORDS_RX, "").length * 2 >= text.length);
  }
  function sqlDerived(name, text) {
    return COVERED_RX.test(text) || CRYPT_RX.test(text) || (OPAQUE_RX.test(text) && ENCRYPTED_NAME_RX.test(name.replace(/([a-z0-9])([A-Z])/g, "$1_$2"))) ||
      (!KEY_NAME_RX.test(name) && (DIGEST_RX.test(text) || SALTED_RX.test(text) || bareDigest(text)));
  }
  function sqlUpdated(sql, wanted) {
    // UPDATE 문에서 저장하는 SET 부분만 (WHERE 의 값은 조회 조건일 뿐 저장하지 않는다)
    const s = String(sql).slice(0, SQL_MAX), out = [], head = SQL_UPDATE_RX.exec(s);
    let at = head ? head[0].length : -1;
    while (at >= 0) {
      let name = "", k = sqlNext(s, at), equal = -1;
      for (; k.t !== "" && !/^[(),;]$/.test(k.t); k = sqlNext(s, k.end)) {
        equal = /^[\x22\x27]/.test(k.t) ? -1 : k.t.indexOf("=");      // "password='…'" 의 앞부분은 "password=" 한 토큰이다
        name += equal < 0 ? k.t : k.t.slice(0, equal);
        if (equal >= 0) break;
      }
      if (equal < 0) break;
      const v = sqlValue(s, k.at + equal + 1);
      v.name = sqlName(name);
      if (v.text !== null && wanted(v.name)) out.push(v);
      at = s[v.next] === "," ? v.next + 1 : -1;
    }
    return out;
  }
  const SQL_UPDATE_RX = new RegExp("^\\s*" + SQL_UPDATE, "i");
  function sqlSecrets(sql) {
    // 비밀 이름의 열에 넣는 비밀다운 리터럴 (판단은 표시 방식과 무관하게 원문으로 한다)
    return sqlInserted(sql, function (names) { return names.map(secretKey); }).concat(sqlUpdated(sql, secretKey)).filter(function (v) {
      return v.text !== null && (v.quoted ? secretishText(v.text) : secretishNumber(Number(v.text))) && !sqlDerived(v.name, v.text);
    });
  }
  function sqlShape(sql) { return xr.trunc(xr.mask === "off" ? sql : sqlMasked(sql, 0, 160, function () { return "?"; }), 160); }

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
        javaHook(Editor, m, function (args) { prefsWrite(cls + "." + m, args[0], args[1], true, m === "putStringSet"); });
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
          const value = args[1], listed = m === "putStringSet" && value != null, items = listed ? setItems(value) : null;
          const text = listed ? setText(items) : value;
          const shown = listed ? shownSet(items, value) : [masked(value)];
          xr.evidence("androidx.security.crypto.EncryptedSharedPreferences$Editor." + m,
            [masked(args[0], 60)].concat(xr.mask === "off" ? ["value=" + shown[0]].concat(shown.slice(1)) : ["len=" + (text == null ? 0 : String(text).length)]),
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
    function columnValues(values, names) {
      const out = [];
      try {
        names.forEach(function (k) { out.push(k + "=" + xr.trunc(xr.str(values.get(k)), 120)); });
      } catch (e) { return [xr.trunc(String(values.toString()), 120)]; }
      return out;
    }
    function sqliteWrite(m, valuesAt) {   // ContentValues 의 인자 위치는 메서드마다 다름
      javaHook(SQLiteDatabase, m, function (args) {
        if (!xr.ratelimit("sqlite", 20)) return;
        let columns = "", names = null;
        const values = args[valuesAt];
        try { if (values != null && values.keySet) { names = setItems(values.keySet()); columns = setText(names); } } catch (e) { /* not ContentValues */ }
        const secretNames = (names || []).filter(secretKey), hasSensitive = secretNames.length > 0, more = (names || []).length - SET_MAX;
        // 보여 줄 수보다 많으면 비밀 열을 앞에 둔다
        if (more > 0) names = secretNames.concat(names.filter(function (n) { return secretNames.indexOf(n) < 0; })).slice(0, SET_MAX);
        const shown = xr.mask === "off" && columns ? xr.argList("", columnValues(values, names).concat(more > 0 ? ["외 " + more + "개"] : []), " ") : [xr.trunc(columns, 120)];
        xr.evidence("android.database.sqlite.SQLiteDatabase." + m, [String(args[0])].concat(shown),
          { tags: hasSensitive ? ["sqlite-write", "plaintext"] : ["sqlite-write"], test: "MASTG-TEST-0287", items: ["STORAGE-01"],
            backtrace: hasSensitive ? xr.bt(undefined, BT) : [] });
      });
    }
    ["insert", "insertOrThrow", "replace", "insertWithOnConflict"].forEach(function (m) { sqliteWrite(m, 2); });
    sqliteWrite("update", 1);
    ["execSQL", "compileStatement"].forEach(function (m) {
      javaHook(SQLiteDatabase, m, function (args) {
        const raw = String(args[0]);
        if (!/^\s*(INSERT|REPLACE|UPDATE|CREATE|DELETE|ALTER|DROP)/i.test(raw)) return;
        if (!xr.ratelimit("sqlite", 20)) return;
        const secrets = sqlSecrets(raw), sql = sqlShape(raw);
        // 긴 문장에서 표시 길이 밖에 있는 값은 열 이름과 함께 따로 적는다
        const cut = secrets.filter(function (v) { return v.at + v.raw.length > 160; }).map(function (v) { return v.name + "=" + (xr.mask === "off" ? xr.trunc(v.text, 120) : hidden(v.text)); });
        const notes = (cut.length > 8 ? ["외 " + (cut.length - 8) + "개"] : []).concat(/^\s*[IRU]/i.test(raw) ? sqlUnread(raw) : []);
        xr.evidence("android.database.sqlite.SQLiteDatabase." + m, [sql].concat(cut.slice(0, 8), notes),
          { tags: secrets.length > 0 ? ["sqlite-write", "plaintext"] : ["sqlite-write"], test: "MASTG-TEST-0287", items: ["STORAGE-01"],
            backtrace: secrets.length > 0 ? xr.bt(undefined, BT) : [] });
      });
    });

    // libc openat/open: file creations under the app data directories (MASTG-TEST-0207 file list)
    const libc = Process.findModuleByName("libc.so");
    function attachOpen(name, pathIndex) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try {
        xr.attach(target, {
          onEnter: function (args) {
            this.path = null;
            const flags = args[pathIndex + 1].toInt32();
            if ((flags & O_CREAT) === 0 || (flags & (O_WRONLY | O_RDWR)) === 0) return;
            let path = null;
            try { path = args[pathIndex].readUtf8String(); } catch (e) { return; }
            if (path == null) return;
            if (OWN_DEX.test(path)) return;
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
        xr.applied("libc " + name);
      } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attachOpen("openat", 1);
    attachOpen("open", 0);

    // 네이티브 저장 엔진과 비JVM 런타임의 기록은 위 훅이 내용을 보지 못한다 → 부분 관측
    const editorName = Editor ? Editor.$className : "android.app.SharedPreferencesImpl$EditorImpl";
    const db = "android.database.sqlite.SQLiteDatabase.";
    xr.require([editorName + ".putString", editorName + ".putStringSet", db + "insertWithOnConflict", db + "execSQL", db + "compileStatement", "libc openat", "libc open"]);
    xr.watchLibs(/sqlcipher|sqlite|mmkv|realm|wcdb|objectbox|leveldb|rocksdb|litecore|flutter|reactnative/i);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
