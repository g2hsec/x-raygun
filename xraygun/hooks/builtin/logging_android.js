// @xraygun name: logging_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-07, RESILIENCE-13
// @xraygun tests: MASTG-TEST-0203
// @xraygun autorun: true
// @xraygun priority: 30
// @xraygun bridges: java
// @xraygun params: {"rate": 50, "native_log": true, "backtrace_frames": 6, "pii_markers": []}
// @xraygun description: android.util.Log·java.util.logging·System.out/err·printStackTrace·Timber·__android_log_print 호출 관측, 민감 패턴·상세 로그 태그
// @xraygun version: 1
//
// MASTG-TEST-0203 (runtime use of logging APIs). Unless mask_mode is off, messages are masked in-script (xr.maskLike, then the value of
// every secret-like key=value pair is replaced by <masked:N>) and again by the collector. Either way a message is tagged sensitive
// (STORAGE-07) when it carries a JWT/Bearer/card/RRN, a mobile number whose name means the user, a key=value pair or an SQL INSERT/REPLACE
// literal whose name means a secret and whose value has the shape of that secret, or a pii_markers value; a plain e-mail address is
// pii-candidate (review), and a mobile number nothing assigns to the user only adds a note. Names and
// values are judged by the same rule as the logcat check (checks/adb.py): bind parameters, state words, hashes, push and CSRF tokens and
// analytics session IDs are not secrets. The masked modes hide every literal of a write statement, since one that cannot be paired may be
// a secret too. Internal paths, endpoints and version/build strings are tagged verbose
// (RESILIENCE-13), or verbose-platform when the platform or the system WebView wrote the line.
// rate limits the lines per second; a sensitive line found after that has a bucket of its own.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 50);
  const NATIVE = P.native_log !== false;
  const BT = Number(P.backtrace_frames || 6);
  const BEARER_RX = /Bearer[ \t]+(?=[A-Za-z0-9._\-=]{16,})(?:([A-Za-z_][\w.\-]{0,64})=(?=[\w.\-]))?/g;
  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}/;
  const VERBOSE_RX = /\/data\/(data|user)\/|\/storage\/|\/sdcard\/|https?:\/\/[^\s\x22\x27]+|\b(version|build|debug|sdk|endpoint|stacktrace|exception)\b|\bv?\d+\.\d+\.\d+\b/i;
  // 비밀 키=값의 값 부분 (session=…, otp=…, pin: …, cookie: …): 마스킹 사용 시 길이만 남긴다 (이미 가린 자리표시자는 그대로, mask off 는 원문)
  const SECRET_PAIR_RX = /(^|[^A-Za-z0-9])((?:pass(?:word|wd|phrase)?|pwd|pw|secret|token|auth(?:orization)?|session(?:[_-]?id)?|sid|cookie|otp|pin|api[_-]?key|private[_-]?key|cred(?:ential)?s?|비밀번호|주민|계좌)[\x22\x27]?\s*[:=]\s*[\x22\x27]?)([^\s\x22\x27,;&]+)/gi;
  const PLACEHOLDER_RX = /^<(?:masked|marker):\d+>$/;
  const HEAD = 1024;           // 보통 버킷이 비었을 때 검사하는 앞부분 길이
  const CALLER_FRAMES = 24;    // 로그 중계 프레임을 건너뛰고 호출자를 찾을 깊이
  // JDK 프레임은 앱을 대신해 로그를 부르기도 한다(리플렉션, Properties.list) → 다음 프레임으로 판단
  const JDK_RX = /^at (java|javax|jdk|sun|dalvik|libcore)\./;
  // 플랫폼과 같은 접두를 쓰지만 앱에 함께 배포되는 라이브러리(Cronet 등): 그 로그는 앱의 운영 빌드에서 나온다
  const APP_LIBRARY_RX = /^at (androidx|kotlinx?|android\.(support|arch|databinding)|com\.android\.(volley|billingclient|installreferrer|vending)|org\.chromium)\./;
  const javaLogAt = {};   // tid -> Date.now() of the last Java-level log (suppresses the duplicate native event)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function hideSecrets(s) {
    if (xr.mask === "off") return String(s);
    return String(s).replace(SECRET_PAIR_RX, function (m, lead, key, value) {
      return PLACEHOLDER_RX.test(value) ? m : lead + key + "<masked:" + value.length + ">";
    });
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
  // 열 이름과 값의 판단은 Python 의 checks/adb.py(_secret_noun, _secret_columns, _plain_secret, raw_pairs, pair_secret)와 같은 규칙이고 같은 순서로 적는다: 로그의 sensitive 태그는 취약 근거이고
  // logcat 점검도 같은 문장을 읽으므로 두 답이 달라지면 안 된다 (tests/test_sql_secret_parity.py 가 같은 자료로 비교). 이름이 비밀값의 이름으로 끝나는 열만 본다:
  // 앞에는 누구의 무엇인지(mbr_, sns_)가 자유롭게 붙고, 뒤에 붙은 낱말은 속성(pwd_chg_dt)·보호한 결과(password_hash)·식별자(token_id)이므로 SQL_AFTER 만 허용한다
  function wordSet(text, more) { return new Set(text.split(" ").concat(Array.from(more || []))); }
  function anyIn(words, set) { return words.some(function (w) { return set.has(w); }); }
  const SQL_PLAIN = wordSet("value val plain plaintext raw text str string original new old current cur prev previous saved last temp tmp confirm again repeat");
  const SQL_AFTER = wordSet("my main code key auth access refresh session api private master sign user usr member customer client admin account acct login signin app server web site service db " +
    "database wifi sms card bank pay payment jwt oauth kakao naver google facebook apple no num number", SQL_PLAIN);
  const SQL_SEALED = wordSet("hash hashed enc encrypt encrypted crypt cipher ciphertext masked mask digest md sha bcrypt salted sealed");
  const NAME_STRONG = wordSet("password passwd passphrase pwd pw pass passcode pincode otp secret credential credentials cvv cvc ssn rrn jumin iban apikey privatekey secretkey authtoken accesstoken " +
    "refreshtoken idtoken sessionid sessionkey sessiontoken cardno cardnumber accountno accountnumber userpw");
  const TOKEN_PAIRS = wordSet("auth access refresh session bearer jwt oauth id login api secret"), KEY_PAIRS = wordSet("api private secret aes enc encryption master hmac sign signing rsa session");
  const PIN_UI = wordSet("map marker location icon color tab tabs widget board note notes pinned");
  const PUSH_TOKENS = wordSet("fcm gcm push device firebase apns notification registration reg messaging hms");
  const PASS_OWNERS = wordSet("user usr member mbr mem login admin root account acct db database email mail wifi smtp ftp ssh vpn proxy server");
  const PASS_USERS = wordSet("user username userid login loginid email");      // pass 열 옆에 있으면 로그인 정보인 이름
  const PIN_OWNERS = wordSet("user usr member login admin db app lock door device wallet card security");
  const SQL_LOOSE = wordSet("token jwt bearer cookie cookies");
  const OTHER_TOKENS = wordSet("page next sync continuation cursor resume search csrf xsrf voip apn ad ads install installation instance tracking analytics idempotency consent request cancel " +
    "trace dedupe upload download card");
  // 번호를 매긴 키(주문, 좌석)에도 쓰는 말이므로 값이 임의로 만든 것일 때만 본다. app_key·user_key 는 공개 식별자로도 쓰여 넣지 않는다
  const LOOSE_KEYS = wordSet("auth login signin sess db database sqlcipher service server shared otp bill billing"), CODE_SENDERS = wordSet("sms verification verify");
  const BANK_WORDS = wordSet("bank virtual rcv wdrw withdraw deposit");
  const ASSETS = wordSet("symbol decimals chain contract coin mint balance erc nft");
  const SQL_MAP = wordSet("place places map maps marker markers location locations board boards gpio"), SQL_SPOT = wordSet("lat lng lon latitude longitude marker gpio");
  const SQL_POSTAL = wordSet("address addresses addr city street district location place postal delivery shipping"), SQL_ZIP = wordSet("zip zipcode postal postcode");
  const NOT_POSTAL = wordSet("email mail mac ip bt ble bluetooth wallet web server host");
  // 줄임말과 붙여 적은 이름 (공공·금융 앱의 USER_PSWD, ACNT_NO, ACCESS_TKN, 주민등록번호의 RRNO·IHIDNUM)
  const SPELLED = new Map(Object.entries({ "secretkey": "secret key", "privatekey": "private key", "apikey": "api key", "accesstoken": "access token", "refreshtoken": "refresh token", "authtoken": "auth token",
    "usertoken": "user token", "bearertoken": "bearer token", "secrettoken": "secret token", "consumersecret": "consumer secret",
    "tkn": "token", "atkn": "access token", "rtkn": "refresh token", "acs": "access", "rfsh": "refresh", "pswd": "password", "passwrd": "password", "acnt": "account",
    "acc": "account", "acno": "account no", "actno": "account no", "accno": "account no", "acntno": "account no", "crd": "card", "crdno": "card no", "creditcard": "credit card",
    "debitcard": "debit card", "ccno": "credit card no", "ccnum": "credit card no", "ccnumber": "credit card no", "panno": "card no", "rrno": "rrn", "juminno": "jumin", "rsdnt": "jumin",
    "ihidnum": "jumin", "enckey": "encryption key", "encryptkey": "encryption key", "authkey": "auth key", "jsessionid": "session cookie", "phpsessid": "session cookie", "sessid": "session id",
    "sessionid": "session id" }));
  const SQL_PHRASES = [[/\b(?:enc|encrypt|crypt|crypto|cipher) key\b/g, "encryption key"], [/\bcc (?=(?:no|num|number)\b)/g, "credit card "], [/\bpan (?=(?:no|num|number)\b)/g, "card "], [/\bap ns\b/g, "apns"]];
  const SQL_MERGED_RX = /\bpass (?=(?:word|wd|phrase|code)\b)|\bpin (?=code\b)/g;      // 대소문자로 나뉜 passWord 를 한 낱말로 본다
  // usertoken, appsecret, cardnum: 붙여 적은 낱말을 나눈다
  const SQL_JOINED_RX = new RegExp("\\b(?:(?:" + Array.from(SQL_AFTER).join("|") + ")(?=(?:token|secret|key|cookie|passcode|pincode|pass|pw|pin|num)\\b)|acct(?=(?:no|number)\\b)|pin(?=no\\b)|otp(?=(?:code|no|num|number)\\b))", "g");
  const SQL_GLUED_RX = /^(?!\w*(?:enc|hash|crypt|public\w*key))\w+(?:password|passwd|passphrase|pwd|pswd|(?:access|refresh|auth)token|(?:api|secret|private)key)$/;      // mbrpwd
  const SQL_KO_RX = /^(?![\w가-힣]*(?:암호화(?!폐)|해시|마스킹|[cx]srf))(?![\w가-힣]*(?:푸시|기기|페이지|fcm|push)[\w가-힣]*(?:토큰|인증키))[\w가-힣]*?(비밀번호|패스워드|비번|암호(?!화)|핀번호|주민(?:등록)?번호|계좌번호|계좌|카드번호|인증번호|인증토큰|토큰|인증키)\d*(?:값|원문|평문|원본|확인)?\d*$/;
  // session_id, auth_header: 임의의 값일 때만 본다. 분석 도구의 세션 번호(시각, UUID)와 구분한다
  const SQL_SESSION_RX = new RegExp("^(?:.* )?(?:sess(?:ion)?(?: id)?|auth(?:orization)?(?: header)?)(?: (?:" + Array.from(SQL_PLAIN).join("|") + "))*$");
  const SIX_DIGITS_RX = /^[1-9]\d{2}-?\d{3}$/;
  // 번호를 담는 열은 값도 그 번호의 모양이어야 한다: 핀의 이름, 결제의 rrn(거래 조회 번호), 카드번호 뒤 네 자리는 아니다
  const PIN_RX = /^[\d\-]{4,12}$/, RRN_RX = /^\d{6}-?[1-8]\d{6}$/, CARD_NO_RX = /^(?:\d-?){12,19}$/, ACCOUNT_NO_RX = /^(?:\d-?){8,20}$/, CVC_RX = /^\d{3,4}$/, CODE_RX = /^\d{6}$/;
  const ACCOUNT_RX = /^(?!20[0-4]\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d+$)(?:\d-?){10,16}$/;      // 날짜로 시작하면 접수 번호이다
  const SQL_NUMBERS = { "pin": PIN_RX, "pincode": PIN_RX, "핀번호": PIN_RX, "cvc": CVC_RX, "cvv": CVC_RX, "sms code": CODE_RX, "인증번호": CODE_RX, "rrn": RRN_RX, "jumin": RRN_RX, "주민번호": RRN_RX, "주민등록번호": RRN_RX, "ssn": /^(?:\d{3}-?\d{2}-?\d{4}|\d{6}-?[1-8]\d{6})$/,
    "cardno": CARD_NO_RX, "cardnumber": CARD_NO_RX, "카드번호": CARD_NO_RX, "card no": /^(?:2-?[2-7]|[3-69]-?\d)(?:-?\d){13,14}$/,
    "accountno": ACCOUNT_NO_RX, "accountnumber": ACCOUNT_NO_RX, "계좌번호": ACCOUNT_NO_RX, "account no": ACCOUNT_RX, "계좌": ACCOUNT_RX };
  const RANDOM_NAMES_RX = /authorization|token|key|secret|credential|jwt|bearer|session|토큰|인증키/;
  const OPAQUE_NAMES = wordSet("authorization token jwt bearer session key 토큰 인증키");      // 임의로 만든 값일 때만 비밀값으로 보는 이름
  const SQL_ID_RX = /^(?:[A-Za-z]*\d*[_\-.:\/#@|])*[A-Za-z]*\d*$/;      // room_10234, MK-000123, ORD20241228001: 다른 표의 식별자
  const PUBLIC_TOKEN_RX = /^(?:0x(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{1,16})|[\w\-]+:APA91[\w\-]+)$/;      // 계약 주소, 메모리 주소, 푸시 등록 토큰
  const ANY_UUID_RX = /^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$/;
  const RAW_UUID_RX = /^[0-9A-Fa-f]{12}4[0-9A-Fa-f]{3}[89ABab][0-9A-Fa-f]{15}$/;      // 붙임표를 뺀 UUID (Firebase 의 세션 번호)
  const AUTH_SCHEME_RX = /^(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+/i, PEM_KEY_RX = /^-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----/;
  // 쿠키의 속성, 방문 통계 쿠키, 요청 위조 방지 값, 부하 분산·봇 차단 서비스의 쿠키(AWS, Cloudflare, Akamai, Imperva, Azure, F5). cf_clearance 는 차단을 통과시키는 값이라 넣지 않는다
  const PLAIN_COOKIE_RX = /^(?:domain|path|expires|max-age|samesite|_g(?:a|id|at|cl)\w*|_fb[pc]|__utm\w*|[\w.\-]*[cx]srf[\w.\-]*|awsalb\w*|__cf\w*|_cfuvid|ak_bmsc|bm_\w+|_abck|incap_ses\w*|visid_incap\w*|nlbi_\w+|arraffinity\w*|ingresscookie|bigipserver[\w.~\-]*|pcid|wmonid|scouter|nnb|amp_\w+|mp_\w+|optanon\w*|ajs_\w+|_hj\w+|_cl(?:ck|sk)|device_?id)=/i;
  // 따옴표 안에 적은 바인딩 이름, <masked:12> 같은 자리표시. 숫자는 :p1, @password2 처럼 바인딩에 쓰는 이름에만 붙는다 (@dmin2026 은 사람이 정한 비밀번호)
  const SQL_HOLDER_RX = /^(?:[:@$](?:[A-Za-z_]+|(?:p|param|arg|val|value|(?:new|old|user)?_?(?:pw|pwd|pass|passwd|password|pin|token|key))_?[0-9]{1,3})|<[^<>]*>)$/i;
  const SQL_FORMAT_RX = /%(?:\d{1,2}\$)?[sdx@]|\{\w*\}/g;
  const SQL_MASKED_RX = /[*#\u2022\u25cf\u2219\u00b7\u25cb\u2588\u25a0\uff0a]{3}|[xX]{4}|[가-힣]/;      // 가린 값이나 한글 문구
  const SQL_ABOUT_RX = xr.value.ABOUT_RX;      // 값 대신 적은 길이와 자릿수, 상태, 오류 번호와 시간, 알고리즘의 이름
  const SQL_DATE_RX = /^\d{4}[\-\/.]\d{2}[\-\/.]\d{2}(?![\dA-SU-Za-z!@#$%^&*])/;      // 3333-01-1234567 은 계좌번호, 2024-12-25Love! 는 비밀번호이다
  const WORDS = new Map(), NOUNS = new Map(), NOTES = new Map();      // 이름의 낱말과 판단 결과 (같은 문장이 되풀이된다)
  function remembered(map, name, read) {
    let found = map.get(name);
    if (found === undefined) {
      if (map.size >= 512) map.clear();
      found = read(name);
      map.set(name, found);
    }
    return found;
  }
  // 표나 열 이름의 낱말. 100자를 넘는 것은 이름이 아니다 (긴 글에서 느려지지 않게 나누지 않는다)
  function sqlWords(name) { return name.length > 100 ? [] : remembered(WORDS, name, xr.value.nameWords); }
  function secretNoun(name) { return name.length > 100 ? "" : remembered(NOUNS, name, readNoun); }
  const SEALED_SAID = xr.value.SEALED_KO + "(?:된|한|값)?", SEALED_SAID_RX = new RegExp(SEALED_SAID), SEALED_END_RX = new RegExp(SEALED_SAID + "$");      // 이름에서 암호화나 해시를 뜻하는 우리말
  const SEALED_SIGN_RX = /[!@#%^&*?~]/;      // 상태나 알고리즘의 이름에는 쓰지 않는 기호
  const SEAL_SIZES = xr.value.SEAL_SIZES, SEAL_AMOUNT_RX = new RegExp("\\d{1,9}(?:[.,]\\d{1,6})?k? " + xr.value.SEAL_UNIT, "y");      // 알고리즘 뒤에 띄어 적은 반복 횟수
  // 결과를 이름표나 함수로 감싼 글(sha256=…, B64(…))과 설정(alias=login_key, varchar(255)). 안쪽의 값은 암호문이나 해시일 때만 보고, 비밀 이름이면 그 이름으로 따로 본다
  const SEAL_LABEL_RX = /^[A-Za-z_][\w.\-]{0,30}(?:=(?!=)([^]+)|\(([^]*?)\)?)$/, SEAL_NEXT_RX = /[ \t]*,?[ \t]*[A-Za-z_][\w.\-]{0,30}=(?!=)/y;
  // 바이트를 그대로 출력한 글과 뒤를 자른 글: D2:17:6C:…, <89b83ed2 9286c3e1 …>, 0x8d7c1c49 ... dd05a17b, c5212f47f1cb...
  const SEAL_DUMP = "(?=[<0-9x:\\- .]{0,40}[A-Fa-f])<?(?:(?:0x)?[0-9A-Fa-f]{2}(?:([:\\- ])[0-9A-Fa-f]{2})(?:\\1[0-9A-Fa-f]{2}){6,}|[0-9A-Fa-f]{8}(?: [0-9A-Fa-f]{8})+(?: [0-9A-Fa-f]{2,6})?|(?:0x)?[0-9A-Fa-f]{8,}(?: ?(?:\\.{3}|\u2026)(?: ?[0-9A-Fa-f]+)?)+ ?)>?(?![\\w=+/])" +
    "|(?=[A-Za-z+/]*\\d)[A-Za-z0-9+/]{6,}(?:\\.{3}|\u2026)(?![\\w=+/])";
  const SEAL_DUMP_RX = new RegExp(SEAL_DUMP, "y"), SEAL_DUMPED_RX = new RegExp("^(?:" + SEAL_DUMP + ")$");
  const PIN_LINE_RX = /certificate|trustkit|pinn(?:er|ing|ed)|spki|(?:backup|cert|server|leaf|expected|actual|x509)[ _\-]?pin|pin mismatch|(?<![a-z])(?:ssl|tls|cert|domain|host(?:name)?|pins)(?![a-z])/i;
  const PIN_TLS = wordSet("certificate certificates cert certs ssl tls spki pinning public"), HASH_SAID = wordSet("hash hashed digest md sha"), PIN_HOSTS = wordSet("pins host hostname domain server");      // 서버 인증서를 고정하는 표의 낱말: ssl_pins(host, pin)
  function sealedNamed(name) { return anyIn(sqlWords(name), SQL_SEALED) || SEALED_SAID_RX.test(name); }      // 이름이 암호화하거나 해시한 값이라고 말하는지 (enc_pin, 비밀번호 해시)
  function onlyCard(name) {
    // 번호라는 말 없이 card 라고만 적은 이름인지 (card, card_hash). 화면의 카드일 수도 있다
    return /^(?:card|crd)$/.test(sqlWords(name.split(SEALED_SAID_RX).join("")).filter(function (w) { return !SQL_SEALED.has(w) && !SQL_PLAIN.has(w) && !/^\d+$/.test(w); }).slice(-1)[0] || "");
  }
  function logNoun(name) {
    // 로그에 적은 이름이 뜻하는 비밀값. 암호화나 해시를 뜻하는 낱말은 빼고 읽고, 평문인지 암호문인지는 값으로 가른다: enc_pin 에도 원문을 적는다. 임의로 만든 값의
    // 이름(token_hash, session_hash, key_hash)은 자격증명의 해시인지 알 수 없어 보지 않는다
    const said = secretNoun(name);
    if (said !== "" || name.length > 100 || !sealedNamed(name) || sqlWords(name).indexOf("mask") >= 0 || /마스킹(?![된한값])/.test(name)) return said;      // account_no_mask: 화면에 가려 보이는 틀
    const noun = secretNoun(sqlWords(name.split(SEALED_SAID_RX).join("")).filter(function (w) { return !SQL_SEALED.has(w); }).join(" "));
    const file = /[A-Za-z0-9_]\.([a-z][a-z0-9]{0,7})[ _](?:md5|sha-?\d+|hash|checksum|digest)$/i.exec(name);      // 파일의 해시: password.db md5
    // 앱 서명 인증서의 지문은 공개된 값이다
    return OPAQUE_NAMES.has(noun) || noun === "cookie" || (/^sign(?:ing)? key$/.test(noun) && anyIn(sqlWords(name), HASH_SAID)) || (file !== null && secretNoun(file[1]) === "") || onlyCard(name) ? "" : noun;
  }
  function endsSealed(name) {
    // 이름이 암호화나 해시를 뜻하는 말로 끝나는지 (password hash, 비밀번호 암호화). 그 뒤에는 결과 대신 상태나 걸린 시간을 적기도 한다
    const last = sqlWords(name).slice(-1)[0] || "";
    return SQL_SEALED.has(last) || SEALED_END_RX.test(last);
  }
  const CODE_NOTE = "짧은 코드나 상태의 이름일 수 있는 값, 평문 여부 확인";
  function sealCode(noun, name, value) {
    // 암호화하거나 해시했다는 이름에 적은 읽을 수 있는 글이 비밀값인지 코드나 상태의 이름인지 가를 수 없는지. 기호가 가운데에 있거나(Dragon!fly1) 영문과 숫자를 길게 섞은 글(Summer2026),
    // PIN 의 자릿수를 채운 숫자(482913)는 비밀번호로 본다. step1, E1001, login_key_2048, 세 자리 이하와 끝이 00 인 숫자(120000)는 가를 수 없다
    let text = value.trim();
    if (!sealedNamed(name) || !(PASSWORD_NAMES_RX.test(noun) || /^(?:pin|pincode|cvc|cvv|secret)$/.test(noun)) || text.length > 40 || /[\s가-힣]/.test(text)) return false;
    if (/^\d+$/.test(text)) return text.endsWith("00") || SEAL_SIZES.has(text) || (text.length < 4 && noun !== "cvc" && noun !== "cvv") || /^(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:(?:[01]\d|2[0-3])[0-5]\d[0-5]\d)?$/.test(text);
    if (text.endsWith("=")) text = xr.value.plainOf(text) || text;      // 글을 base64 로만 적은 값
    const body = text.replace(/[!?.]+$/, ""), tail = /\d*$/.exec(body)[0];
    if (SEALED_SIGN_RX.test(body) || body.indexOf("$") >= 0) return /^[A-Za-z]+#\d{1,3}$/.test(body);
    if (text.endsWith("!") && /^[A-Za-z]{3,}\d{3,}$/.test(body)) return false;      // Des1024!: 코드의 이름에는 숫자 뒤에 ! 를 붙이지 않는다
    return !/^(?=(?:\d*[A-Za-z]){3})(?=(?:[A-Za-z]*\d){2})[A-Za-z\d]{8,}$/.test(body) || (tail.length > 2 && SEAL_SIZES.has(tail));
  }
  function sealedNote(noun, name, value) { return xr.value.unread(name, value) || (noun === "token" ? xr.value.unread(noun, value) : "") || (sealCode(noun, name, value) ? CODE_NOTE : ""); }      // 비밀값이 평문이라고 볼 수 없는 까닭. 평문이면 빈 문자열
  function barePin(name) { return !sqlWords(name).some(function (w) { return PIN_OWNERS.has(w) || (SQL_SEALED.has(w) && w !== "sha" && w !== "md"); }); }      // 서버 인증서의 핀일 수도 있는 이름인지. user pin, pin_hash 는 사용자의 PIN 이다
  function appPrint(noun, name, value) {
    // API 키의 해시라고 적은 앱 서명의 SHA-1 인지 (kakao api key hash: 2jmj7l5r…=). 키 해시는 콘솔에 등록하는 공개된 값이다
    return noun === "api key" && anyIn(sqlWords(name), HASH_SAID) && xr.value.binarySize(value.replace(/[:\s]/g, "")) === 20;
  }
  function besideSeal(noun, name, value) {
    // 암호화하거나 해시했다는 이름에 적은 글이 비밀값이 아닌지. 인증번호는 숫자이다: 문자 메시지를 자동으로 읽는 앱의 해시(OTP hash: FA+9qCX9VSu)는 공개된 값이다
    const text = value.trim();
    return sealedNamed(name) && (xr.value.aboutSeal(name, text) || SEAL_LABEL_RX.test(text) || (SEAL_DUMPED_RX.test(text) && xr.value.sealedKey(name)) || (noun === "otp" && !/^[\d\s\-]+$/.test(text)));
  }
  function typedSealed(name, text) {
    // 암호화하거나 해시했다는 이름에 적은 짧은 글을 사람이 정한 값으로 볼 수 있는지. 낱말은 대개 상태나 알고리즘의 이름이므로 기호가 있거나, 이름이 비밀값의 말로 끝나고(enc_password=482) 숫자가 섞였을 때만 그렇다
    const ends = endsSealed(name);
    return !sealedNamed(name) || SEALED_SIGN_RX.test(ends ? text.replace(/[!?]+$/, "") : text) || (!ends && (SEALED_SAID_RX.test(name) || TYPED_SHORT_RX.test(text) || /^(?=\d*[A-Za-z])(?=[A-Za-z]*\d)[A-Za-z\d]{8,}$/.test(text)));
  }
  function certificatePin(name, text) {
    // 서버 인증서를 고정하는 해시인지 (pin-sha256="…=", certificate pin, SSL pin). 사용자의 PIN 이 아니라 공개된 값이다
    const words = sqlWords(name), size = xr.value.binarySize(text);
    return text.startsWith("sha") || (words.indexOf("sha") >= 0 && text.endsWith("=")) || (anyIn(words, PIN_TLS) && (size === 20 || size === 32));
  }
  function readNoun(name) {
    // 열 이름이 뜻하는 비밀값(password, access token, pin, card no). 비밀값의 자리가 아니면 빈 문자열
    if (/[가-힣]/.test(name)) {
      const m = SQL_KO_RX.exec(sqlWords(name).join(""));
      return m ? m[1] : "";
    }
    const meant = sqlWords(/^Z[A-Z0-9_]{2,}$/.test(name) ? name.slice(1) : name);      // Core Data 의 ZPASSWORD, ZCARDNUMBER
    const joined = meant.filter(function (w) { return !/^\d+$/.test(w); }).map(function (w) { return SPELLED.get(w) || w; }).join(" ").replace(SQL_MERGED_RX, function (w) { return w.trim(); }).replace(SQL_JOINED_RX, "$& ");
    const words = SQL_PHRASES.reduce(function (text, phrase) { return text.replace(phrase[0], phrase[1]); }, joined).split(" ");
    if (anyIn(words, SQL_SEALED)) return "";
    for (let at = words.length - 1; at >= 0; at--) {
      const word = words[at], before = at > 0 ? words[at - 1] : "", after = words.slice(at + 1), plain = after.every(function (w) { return SQL_PLAIN.has(w); });
      for (const base of ["token", "key"]) {      // access_token, token_access. id_token 은 토큰이고 token_id 는 식별자이다
        const mate = [word, before].find(function (w) { return (base === "token" ? TOKEN_PAIRS : KEY_PAIRS).has(w); });
        if ((base === word || base === before) && word !== "id" && mate !== undefined) return words.indexOf("public") >= 0 ? "" : mate + " " + base;
      }
      if (word === "key" && before === "access" && words.indexOf("secret") >= 0) return "secret key";
      if (word === "key" && LOOSE_KEYS.has(before)) return words.indexOf("public") >= 0 ? "" : word;
      if (word === "code" && CODE_SENDERS.has(before)) return "sms code";
      const numbered = /^(?:no|num|number)$/.test(word);
      if ((numbered && (before === "account" || before === "acct")) || (word === "account" && BANK_WORDS.has(before))) return "account no";
      if (word === "card" && (before === "credit" || before === "debit")) return "cardnumber";      // 신용카드라고 적은 번호는 자릿수만 본다 (시험용 번호 1234567812345678)
      if (numbered && before === "card" && words[at - 2] !== "credit" && words[at - 2] !== "debit") return "card no";
      if ((word === "card" || word === "pan") && plain && (word === "pan" || before === "")) return "card no";
      if (SQL_LOOSE.has(word)) return !plain || anyIn(words, PUSH_TOKENS) || anyIn(words, OTHER_TOKENS) || anyIn(words, ASSETS) ? "" : word.replace(/s$/, "");
      if (plain && SQL_SESSION_RX.test(words.slice(0, at + 1).join(" ")) && !anyIn(words, PUSH_TOKENS) && !anyIn(words, OTHER_TOKENS)) return "session";
      if (word === "pass") return PASS_OWNERS.has(before) || (before === "" && anyIn(after, PASS_OWNERS)) ? word : "";
      if (word === "pin" && anyIn(words, PIN_UI)) return "";
      if (word === "pin" || word === "pincode" || NAME_STRONG.has(word) || SQL_GLUED_RX.test(word)) {
        return /passw|pw/.test(word) && after.some(function (w) { return /^(?:no|num|number)$/.test(w); }) ? "" : word;      // pwd_no 는 순번이다
      }
      if (!SQL_AFTER.has(word)) return "";
    }
    return "";
  }
  function secretColumns(names, table) {
    // 열마다 {noun: 비밀값의 이름, postal: 우편번호일 수 있는 행인지} 또는 null. 표의 이름과 옆의 열로 지도의 핀과 푸시·가상자산의 token 을 가려낸다.
    // 이름과 값을 행마다 적는 표(key, value)의 두 열은 {part: "key"}, {part: "value"} 이다
    const low = names.map(function (name) { return name.toLowerCase(); }), key = low.findIndex(function (n) { return /^(?:key|name|k)$/.test(n); }), value = low.findIndex(function (n) { return /^(?:value|val|v)$/.test(n); });
    const paired = key >= 0 && value > key, login = names.some(function (name) { return PASS_USERS.has(sqlWords(name).join("")); });
    const nouns = names.map(function (name) { return login && sqlWords(name).join(" ") === "pass" ? "pass" : logNoun(name); });
    if (!paired && nouns.every(function (noun) { return noun === ""; })) return [];
    const ofTable = sqlWords(table), named = names.map(sqlWords), said = ofTable.concat.apply(ofTable, named), pinned = said.indexOf("user") >= 0 ? "" : anyIn(said, PIN_TLS) || said.indexOf("pins") >= 0 ? "cert" : anyIn(said, PIN_HOSTS) ? "host" : "";
    const spot = anyIn(ofTable, SQL_MAP) || named.some(function (words) { return anyIn(words, SQL_SPOT); });
    const postal = [ofTable].concat(named).some(function (words) { return anyIn(words, SQL_POSTAL) && !anyIn(words, NOT_POSTAL); }) &&
      !named.some(function (words, i) { return anyIn(words, SQL_ZIP) && nouns[i] === ""; });
    const shared = ofTable.some(function (w) { const one = w.replace(/s$/, ""); return PUSH_TOKENS.has(w) || PUSH_TOKENS.has(one) || ASSETS.has(one); }) ||
      named.some(function (words) { return anyIn(words, ASSETS) || words.indexOf("platform") >= 0; });
    return nouns.map(function (noun, i) {
      if (paired && (i === key || i === value)) return { part: i === key ? "key" : "value" };
      return noun === "" || (spot && named[i].every(function (w) { return w === "pin"; })) || (shared && noun === "token") ? null : { noun: noun, postal: postal, pinned: pinned };
    });
  }
  function otherPin(name, kind, value) {
    // pin·pincode 열의 값이 비밀번호가 아니라 우편번호일 수 있는지. 주인이 붙은 pin(user_pin)은 우편번호로 쓰지 않는다
    if (kind.noun === "pin" && kind.pinned && (kind.pinned === "host" ? barePin(name) : !anyIn(sqlWords(name), PIN_OWNERS)) && certificatePin("pinning " + name, value.trim())) return true;
    if ((kind.noun !== "pin" && kind.noun !== "pincode") || !SIX_DIGITS_RX.test(value.trim()) || sealedNamed(name)) return false;      // 우편번호는 암호화하지 않는다
    const words = sqlWords(name);
    return (kind.postal && (kind.noun === "pincode" || words.join(" ") === "pin")) || (kind.noun === "pincode" && !anyIn(words, PIN_OWNERS));
  }
  // 값의 모양: checks/android_storage.py 의 meaningful, looks_secret, opaque, sealed_value, hashed_value
  const BLANKS = wordSet("true false null none nil undefined [] {} n/a unknown (null) <null> (nil) <nil> (none) <none>"), MASKED_RX = /^[*\u2022\u25cfxX\s\-]{3,}$/, NUMBER_RX = /^-?\d+(?:\.\d+)?$/;
  const EPOCH_RX = xr.value.EPOCH_RX, LINK_RX = xr.value.LINK_RX, CLASS_NAME_RX = xr.value.CLASS_NAME_RX, SEALED_RX = xr.value.SEALED_RX;
  const looksSecret = xr.value.looksSecret, opaque = xr.value.opaque, base64Text = xr.value.base64Text, hashedValue = xr.value.hashedValue;
  // 낱말·연도·날짜·판 번호를 구분 기호로 이은 식별자 (event_banner_2026_01, OAUTH2_PKCE_V2). 임의로 만든 값이 아니다
  const SLUG_PART = "(?:(?:[A-Z]{2,}|[A-Za-z][a-z]+(?:[A-Z][a-z]+)*|[가-힣]+)\\d{0,2}|(?:19|20)\\d{2}(?:[01]\\d[0-3]\\d)?|\\d{1,2}|0\\d{2,3}|[vV]\\d{1,3})";
  const SLUG_RX = new RegExp("^" + SLUG_PART + "(?:[_\\-.:/ ]" + SLUG_PART + ")+$");
  function stripped(text, chars) {
    let from = 0, to = text.length;
    while (from < to && chars.indexOf(text[from]) >= 0) from++;
    while (to > from && chars.indexOf(text[to - 1]) >= 0) to--;
    return text.slice(from, to);
  }
  function meaningful(value) {
    // 빈 값, 참·거짓, 두 자리 이하 숫자, 시각, 이미 가린 값은 아니다
    const text = stripped(value.trim(), "\x22\x27").trim();
    if (text === "" || BLANKS.has(text.toLowerCase()) || MASKED_RX.test(text)) return false;
    return !NUMBER_RX.test(text) || (text.replace(/\D/g, "").length >= 3 && !EPOCH_RX.test(text));
  }
  function cookieSecret(text) {
    // 쿠키 문자열(이름=값; Path=/)에 세션·인증에 쓰는 임의의 값이 있는지
    return text.split(/;\s*/).some(function (part) {
      const named = part.slice(part.indexOf("=") + 1), value = part.indexOf("=") < 0 || stripped(named, "=") === "" ? part : named;      // 이름 없이 값만 적은 쿠키. 끝의 = 는 base64 의 채움이다
      return opaque(value) && !PLAIN_COOKIE_RX.test(part) && !SQL_MASKED_RX.test(value) && !SEALED_RX.test(value) && !PUBLIC_TOKEN_RX.test(value);
    });
  }
  function secretLiteral(noun, value) {
    // 비밀 이름의 열에 넣은 값이 평문 비밀값의 모양인지. 자리표시자, 상태를 뜻하는 낱말, 가린 값, 날짜, 해시·암호문은 아니다
    let text = value.trim();
    if (noun === "cookie") return cookieSecret(text);
    if (noun === "cvc" || noun === "cvv") return SQL_NUMBERS[noun].test(text);      // 세 자리 숫자는 아래의 규칙에서 짧은 값으로 빠진다
    if (PEM_KEY_RX.test(text)) return true;
    const scheme = RANDOM_NAMES_RX.test(noun) && AUTH_SCHEME_RX.test(text);      // Authorization 머리글의 값: Basic aG9uZz…
    if (scheme) text = text.replace(AUTH_SCHEME_RX, "").trim();
    if (scheme && /^basic/i.test(value.trim()) && /^[\w+\/\-]{6,}={0,2}$/.test(text) && text.length >= 8 && text.replace(/=+$/, "").length % 4 !== 1 && base64Text(text)) return true;      // 풀면 아이디:비밀번호 가 나온다. 짧으면 글자만으로도 이루어진다
    if (!meaningful(text) || !looksSecret(text) || !looksSecret(stripped(text, "[](){}<>")) || !looksSecret(text.replace(SQL_FORMAT_RX, "")) || SQL_HOLDER_RX.test(text) ||
      SQL_MASKED_RX.test(text) || SQL_ABOUT_RX.test(text) || SQL_DATE_RX.test(text) || SEALED_RX.test(text)) return false;
    if (SQL_NUMBERS[noun] !== undefined) return SQL_NUMBERS[noun].test(text);
    if (!RANDOM_NAMES_RX.test(noun)) return noun.endsWith("passphrase") || !hashedValue(text);      // SQLCipher 의 passphrase 는 16진수여도 키이다
    // 토큰·키는 임의의 16진수나 base64 가 곧 비밀값이다. 번호와 낱말로 된 이름은 다른 표의 식별자이다 (정수 기본키는 19자리까지 쓴다)
    const chosen = noun === "secret" || noun.startsWith("credential");      // 사람이 정하기도 하는 값
    if ((/^\d+$/.test(text) && text.length < (chosen ? 16 : 20)) || SLUG_RX.test(text) || PUBLIC_TOKEN_RX.test(text)) return false;
    if (!scheme && noun === "key" && ANY_UUID_RX.test(text)) return false;
    return chosen || opaque(text) || (scheme && TYPED_TOKEN_RX.test(text)) || ((!OPAQUE_NAMES.has(noun) || (scheme && text.length >= 8)) && !SQL_ID_RX.test(text));
  }
  function sqlSecrets(raw) {
    // SQL 문이 비밀 이름의 열에 넣는 리터럴(따옴표로 묶은 글이나 정수)마다 평문이 아닌 까닭, 평문이면 빈 문자열. (key, value) 표에서는 key 에 적은 글이 열의 이름이다
    let key = "";
    return sqlInserted(raw, secretColumns).map(function (v) {
      if (v.kind.part === "key") { key = v.text || ""; return null; }
      const paired = v.kind.part === "value", column = paired ? key : v.name, kind = paired ? { noun: logNoun(key), postal: false } : v.kind;
      if (kind.noun === "" || v.text === null || !(v.quoted || /^\d+$/.test(v.text)) || otherPin(column, kind, v.text)) return null;
      // 암호화하거나 해시했다는 이름에 적은 낱말은 대개 상태나 알고리즘의 이름이므로 숫자나 기호가 있는 값만 본다
      const plain = !besideSeal(kind.noun, column, v.text) && (secretLiteral(kind.noun, v.text) || (typedSealed(column, v.text) && typedSecret(kind.noun, v.text)));
      return plain ? sealedNote(kind.noun, column, unescaped(v.text)) : protectedNote(kind.noun, column, v.text);
    }).filter(function (note) { return note !== null; });
  }
  // 로그에 이름=값, "이름": "값" 으로 적은 비밀값. 이름과 값은 위의 열과 같은 규칙으로 판단한다. 이름만 보면 password=?, 비밀번호: 8자 이상, "password":null 도 맞는다
  // 이름 뒤의 구분자: =, :, ==, :=, ::, =>, ->. React Native 는 이름과 값을 따로 따옴표로 묶어 적으므로(console.log) 이름을 닫는 따옴표와 쉼표까지 구분자이다
  const PAIR_AT = "(?::?={1,3}>?|::?)(?:[ \\t]{0,8}[=\\-]>|\\x27,(?=[ \\t])(?![ \\t]+[\\w$]{1,40}[\\x22\\x27]?[ \\t]?[:=]))?";
  // 값을 감싼 글: Optional("…"), {"value": "…"}, TextFieldValue(text='…'), {length = 16, bytes = 0x…}
  const PAIR_WRAP_RX = /(?:(?:Optional|Some|Just)[(\[]|\((?=[\x22\x27])|[@bu](?=[\x22\x27])|&quot;|\x7blength = \d{1,9}, bytes = (?=0x)|(?:[A-Za-z_$][\w.#$]{0,60}\(){0,2}(?:[A-Za-z_$][\w.#$]{0,60})?[(\x7b][ \t]*[\x22\x27]?(?:value|val|text|string|input|current|new|raw|plain)[\x22\x27]?[ \t]*[:=][ \t]*(?![)\x7d])\u2524?){0,3}/y;
  const PAIR_CALL_RX = /(?!(?:enc(?:rypted)?|cipher(?:text)?|(?:aes|rsa)[\w\-]{0,20}|vault|kms|keystore|keychain)\()[A-Za-z_$][\w.$]{0,60}\((?=[\x22\x27])/iy;      // 함수의 인자: Text("Password") 일 수도 있어 모양이 분명할 때만 본다
  const PAIR_FIELDS_RX = /[\w$.#]{0,64}[(\x7b][ \t]*\\{0,7}[\x22\x27]?[A-Za-z_$가-힣][\w$가-힣\-]{1,63}\\{0,7}[\x22\x27]?[ \t]*[:=]/y;      // 이름이 있는 객체: 안쪽의 이름으로 따로 본다
  const PAIR_CHARS_RX = /\[ ?(?:-?\d{1,3}|[!-~])(?:, ?(?:-?\d{1,3}|[!-~])){3,511} ?\]/y;      // 글자나 바이트의 배열을 그대로 출력한 글: [D, r, a], [48, 49, 50]
  // 따옴표 없는 값에 이어 적은 글: 이름과 값, 한글 조사(Dragon!fly1로)
  const PAIR_HEAD_RX = /^(?:(?=[!-~]*[A-Za-z])(?=[!-~]*[0-9!@#$%^&*])[!-~]{4,}|[0-9\-]{4,}(?![년월일자개회분초]))(?=[^ -~\u2026])/, PAIR_TAIL_RX = /[|\/>\])\x7d]+[\[(\x7b<]*(?=[\w가-힣.\-]{1,40}[:=][^=\s)\]\x7d>|])/;
  // 따옴표 없는 비밀번호의 첫 네 글자 안에 있는 & , ; ' 는 값의 끝이 아니다: K&9dragon!x. 뒤에 이름과 값이 이어지면(pw=a&id=kim) 아니다
  const PAIR_ODD_RX = /(?=[!-~]{0,50}[A-Za-z])(?=[!-~]{0,50}[0-9])(?:[^\s,;&\x22\x27=:]{1,3}[&\x27]|(?=[!-~]{0,50}[!#$%^*?~])[^\s,;&\x22\x27=:]{0,3}[,;])[^\s,;&\x22\x27=:)\]\x7d>|\/]{4,40}(?=[)\]\x7d>.]{0,3}(?:[\s,]|$))/y;
  const PAIR_VALUE_RX = /\x22([^\x22\\\n]*(?:\\.[^\x22\\\n]*)*)\x22?|\x27([^\x27\\\n]*(?:(?:\\.|\x27\x27)[^\x27\\\n]*)*)\x27?|\\{1,7}\x22([^\x22\\\n]*)(?:\\{1,7}\x22)?|((?:(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+)?[^\s\x22\x27,;&]{1,1024})/iy;
  const PAIR_COOKIE_RX = /([^\x22\x27\n]{1,4096})/y, PAIR_OPEN_RX = /[ \t,]*((?:\[(?![BC]@[0-9a-f]{1,8}(?![\w!@#$%^&*])))*)[ \t]*/y, PAIR_BLANK_RX = /[ \t]*/y, PAIR_CLOSE_RX = /[ \t]*(\]*)/y;      // Cookie 머리글은 줄 끝까지가 값이다
  // 뒤에 다른 이름과 값이 이어지거나(password: admin user: kim) 누구의 값인지 적었으면(password: admin for user kim) 문장이 아니다
  const PAIR_PROSE_RX = / (?=\w)(?!(?:for|from|with|and|of) (?:the )?(?:user(?:name|_?id)?|id|e?mail|account|device)\b)(?![\w.\-]{1,40}[\x22\x27]? ?[:=])/y;
  const TYPED_TOKEN_RX = /^(?:(?=.*[0-9])(?=.*[A-Za-z])[\w.+\/~=\-]{4,}|[0-9]{8,64})$/, ISSUED_NAMES_RX = /^(?:(?:access|refresh|auth|api|secret|private|client|login|session|oauth|id|bearer|jwt) (?:token|key|secret)|authorization)$/;
  const PAIR_USER_RX = /\b(?:user(?:name|_?id)?|login(?:_?id)?|email)[\x22\x27]?[ \t]*[:=]/i;      // 같은 줄에 있으면 pass 는 로그인 정보이다
  // 객체를 그대로 출력한 글과 형의 이름: AppCompatEditText{8f3a2b1, com.example.Token@1a2b3c, [C@1a2b3c, getToken(, BadPaddingException
  const PAIR_OBJECT_RX = /^(?:\x7b|[\w$.]+\x7b(?:[0-9a-f]{5,8}$|\w+=)|(?:[a-z_]\w*\.)+[A-Z][\w$]*@[0-9a-f]{1,8}(?!\w)|\[[BC]@[0-9a-f]{1,8}(?![\w!@#$%^&*])|[A-Za-z_][\w.]*\(\)$|[A-Z]\w*[a-z0-9](?:Exception|Error|Layout|EditText|TextView|Fragment|Activity|ViewModel|LiveData|Validator)$|(?:errSec|kSec|kLA)[A-Z]\w+$)/, PAIR_CODE_RX = /^[A-Za-z_$][\w$.]*(?:[\[(]|@[0-9a-f]{1,8}$)/;
  const TYPED_WORD_RX = /^(?!(?:et|tv|ic|iv|bt|ll|rl|cl|cb|rb|rv|sp|sw|fl|id|ed)_|E_[A-Z]|[a-z]{2}[\-_][A-Z]{2}$)(?=(?:[\-_.]?[A-Za-z]){3})[A-Za-z]+(?:[\-_.][A-Za-z]+)*[.!?]*$/, TYPED_SHORT_RX = /^(?=.*[0-9])[A-Za-z0-9!@#$%^&]{3}$/, PASSWORD_NAMES_RX = /pass|pw|비밀번호|패스워드|비번|암호/;
  // 띄어 쓴 비밀번호: 네 글자씩 나눈 앱 비밀번호, 지갑의 복구 문구, 숫자가 섞인 낱말이 있는 짧은 글(Dragon fly 2026!)
  const TYPED_PHRASE_RX = /^(?:[a-z]{4}(?: [a-z]{4}){3}|[a-z]{3,8}(?: [a-z]{3,8}){11,23}|(?=(?:[!-~]+ ){0,3}(?=[!-~]*[0-9])(?=[!-~]*[A-Za-z!@#$%^&*])[!-~]{4,}(?: |$))[!-~]+(?: [!-~]+){1,3})$/;
  const STATE_WORDS = wordSet("undefined empty blank missing invalid valid wrong correct incorrect required optional needed provided entered typed set unset reset resetting not no yes ok okay on off enabled disabled changed unchanged " +
    "change changing updated updating update saved saving save stored loaded loading cleared removed deleted created expired expiring refreshed refreshing accepted rejected denied granted allowed blocked locked " +
    "unlocked success successful succeeded fail failed failure error match matches matched matching mismatch mismatched verified verify verification validated validation confirmed confirm submitted submit " +
    "completed complete cancelled canceled pending started finished done visible hidden shown show hide masked redacted protected encrypted decrypted hashed plain plaintext weak medium strong short long length " +
    "same different new old current previous available unavailable generated requested received sent forgotten forgot biometric fingerprint pattern numeric complexity policy default auto manual field text " +
    "input label hint title view edit button form screen dialog type value string number integer boolean object array please enter your here insert example placeholder is was and or the for to aes rsa sha bcrypt active inactive dummy " +
    "in progress err exists exist present absent focused unfocused blurred checked checking filled autofilled supplied sending clearing added encrypting decrypting expires expire passed waiting skipped ignored mandatory " +
    "necessary exceeded supported unsupported disallowed forbidden initialized initializing modified touched untouched clicked tapped pressed editable readonly secured insecure compromised breached leaked registered " +
    "unregistered configured remembered retry attempt attempts reused duplicated duplicate unconfirmed requesting request response processing idle validating verifying opened closed unmatched used unused min max minimum " +
    "maximum uppercase lowercase digits digit letter letters symbol symbols alphanumeric character characters quality complex high low regex exception timeout prompt must be at least than more between should cannot contain contains include includes " +
    "use with only filtered censored sensitive omitted");
  function evenBlanks(text) {
    // 두 언어가 줄바꿈과 공백으로 보는 문자를 맞춘다 (checks/adb.py 의 even_blanks)
    if (!/[^\S \t\n]|[\x1c-\x1f\x85]/.test(text)) return text;
    return text.replace(/[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]/g, "\n").replace(/[^\S \t\n]|\x1f/g, " ");
  }
  function nameCode(c) { return (c > 96 && c < 123) || (c > 64 && c < 91) || (c > 47 && c < 58) || c === 95 || c === 45 || c === 46 || (c >= 0xac00 && c <= 0xd7a3); }
  function nameBefore(s, at) {
    // 구분자 앞의 이름과, 빈칸 하나로 이어진 앞의 낱말 2개까지(FCM token, api key). 뒤로 가는 정규식은 긴 줄에서 느려 글자로 읽는다
    let end = at;
    for (let n = 0; n < 40 && (s[end - 1] === " " || s[end - 1] === "\t"); n++) end--;
    if (s[end - 1] === "\x22" || s[end - 1] === "\x27") end--;
    for (let n = 0; n < 7 && s[end - 1] === "\\"; n++) end--;      // JSON 을 문자열로 담은 글
    let from = end;
    while (end - from < 64 && nameCode(s.charCodeAt(from - 1))) from--;
    let first = from;
    for (let n = 0; n < 2 && from < end && s[first - 1] === " "; n++) {
      const word = first - 1;
      let k = word;
      while (word - k < 30 && nameCode(s.charCodeAt(k - 1))) k--;
      if (k === word) break;
      first = k;
    }
    return { name: s.slice(from, end), before: s.slice(first, from).trim() };
  }
  function pairNoun(before, name) {
    // 글에 적은 이름이 뜻하는 비밀값. 띄어 쓴 앞의 낱말은 이름의 일부(api key)이거나 뜻을 바꾸거나(FCM token) 관계없는 말이다. Authorization 머리글의 값은 UUID 여도 자격증명이다
    if (sqlWords(name).slice(-1)[0] === "authorization") return "authorization";
    const near = before === "" ? "" : logNoun(before + " " + name), words = before === "" ? [] : sqlWords(before);
    if (near === "pin" && (anyIn(words, SQL_MAP) || anyIn(words, SQL_SPOT))) return "";
    const noun = near || logNoun(name);
    return near === "" && before !== "" && (SQL_LOOSE.has(noun) || noun === "session" || noun === "pin" || (anyIn(words, SQL_SEALED) && !PASSWORD_NAMES_RX.test(noun))) ? "" : noun;
  }
  function typedSecret(noun, value) {
    // 사람이 정하는 값은 한 낱말이나 세 글자여도 비밀값이다 (password=admin, pwd=123). 절반 이상이 상태나 자리를 뜻하는 낱말이면 아니다 (not_set, passwordRequired)
    const text = value.trim(), password = PASSWORD_NAMES_RX.test(noun);
    if ((!password && !/^(?:secret|secret key|api key)$/.test(noun)) || !meaningful(text) || hashedValue(text)) return false;
    const words = sqlWords(text);
    if (password && TYPED_PHRASE_RX.test(text)) return !anyIn(words, STATE_WORDS);
    if (!TYPED_WORD_RX.test(text)) return password && TYPED_SHORT_RX.test(text);
    // secret 은 비밀 대화·메뉴의 이름에도 쓰는 말이다. 점으로 이은 글은 필드(user.password)나 파일의 이름일 수 있다
    if ((noun === "secret" && text.length < 8) || (text.indexOf(".") >= 0 && (CLASS_NAME_RX.test(text) || LINK_RX.test(text) || secretNoun(text) !== "")) || !(password || /^[A-Za-z]{3}/.test(text))) return false;
    return words.filter(function (w) { return STATE_WORDS.has(w); }).length * 2 < words.length;
  }
  function issuedToken(noun, value) {
    // 이름 바로 뒤에 적은 토큰은 짧거나 식별자와 비슷해도 비밀값이다 (access_token=abc123)
    return ISSUED_NAMES_RX.test(noun) && TYPED_TOKEN_RX.test(value) && meaningful(value) && !PUBLIC_TOKEN_RX.test(value) && !SQL_DATE_RX.test(value) && !SQL_MASKED_RX.test(value) && !SQL_ABOUT_RX.test(value) && (noun !== "authorization" || value.length >= 8);
  }
  function pairValueSecret(noun, name, value, prose) {
    // 문장의 낱말일 수 있는 값은 모양이 분명할 때만 본다. 지운 배열([0, 0, 0, 0])과 기계 학습의 token 번호는 비밀값이 아니다
    const listed = matchAt(PAIR_CHARS_RX, value, 0);
    if (listed !== null && listed[0].length === value.length) {
      return SQL_NUMBERS[noun] === undefined && !/^(?:token|jwt|bearer|cookie|session|otp)$/.test(noun) && new Set(value.match(/[^\s,\[\]]+/g)).size >= 3;
    }
    if (PAIR_OBJECT_RX.test(value) || (RANDOM_NAMES_RX.test(noun) && PAIR_CODE_RX.test(value)) || otherPin(name, { noun: noun, postal: false }, value) || besideSeal(noun, name, value)) return false;
    return secretLiteral(noun, value) || (!prose && typedSealed(name, value) && (typedSecret(noun, value) || issuedToken(noun, value)));
  }
  function unescaped(value) {
    // JSON 의 글에 적은 이스케이프를 푼 값: base64 의 = 와 / 는 \u003d, \/ 로, 끝의 줄바꿈은 \n 으로 적힌다
    if (value.indexOf("\\") < 0) return value;
    let end = value.length;
    while (end > 1 && "nrt".indexOf(value[end - 1]) >= 0 && value[end - 2] === "\\") {      // 끝에서부터 지운다. 정규식으로 찾으면 \n 을 되풀이한 긴 글에서 느리다
      end -= 1;
      while (end > 0 && value[end - 1] === "\\") end -= 1;
    }
    return value.slice(0, end).replace(/\\{1,7}(?:u00([2-7][0-9A-Fa-f])|(\/))/g, function (all, code, slash) { return code ? String.fromCharCode(parseInt(code, 16)) : slash; });
  }
  function pairNote(noun, name, value, prose) {
    // 이름=값 의 답: 평문 비밀값이면 빈 문자열, 암호문이나 해시로 보이면 그 까닭, 비밀값이 아니면 null. 같은 글을 되풀이한 긴 줄은 한 번만 판단한다
    return value.length > 200 ? readNote(noun, name, value, prose) : remembered(NOTES, [noun, name, value, prose].join("\n"), function () { return readNote(noun, name, value, prose); });
  }
  function readNote(noun, name, raw, prose) {
    const value = unescaped(raw);
    if (appPrint(noun, name, raw)) return null;
    if (pairValueSecret(noun, name, value, prose)) return sealedNote(noun, name, value);
    return PAIR_OBJECT_RX.test(raw) || (RANDOM_NAMES_RX.test(noun) && xr.value.otherToken(name)) ? null : protectedNote(noun, name, value);
  }
  function protectedNote(noun, name, value) {
    // 비밀번호·번호의 이름으로 적었지만 해시나 암호문이라 평문 규칙(secretLiteral)이 버린 값의 까닭. 알고리즘의 이름과 가린 값, 인증서를 고정하는 해시(pin-sha256="…=", SSL pin), 번호 대신 쓰는 UUID 는 null
    const text = value.trim();
    if (text.length < 5 || noun === "" || noun === "cookie" || onlyCard(name)) return null;
    const wrapped = sealedNamed(name);
    if (wrapped && SEAL_DUMPED_RX.test(text)) return noun === "pin" && anyIn(sqlWords(name), PIN_TLS) ? null : xr.value.sealedAs(name);
    const inside = wrapped ? SEAL_LABEL_RX.exec(text) : null, inner = inside === null ? "" : (inside[1] || inside[2] || "").replace(/^[ \t\x22\x27]+|[ \t\x22\x27]+$/g, "");      // sha256=…, B64(…)
    if (OPAQUE_NAMES.has(noun)) return (inner !== "" && xr.value.closedNote(name, inner)) || null;      // 암호화된 토큰: iv=…, data=…
    if ((wrapped && xr.value.aboutSeal(name, text)) || (SQL_NUMBERS[noun] !== undefined && RAW_UUID_RX.test(text))) return null;
    if (!(SQL_ABOUT_RX.test(text) || SQL_MASKED_RX.test(text) || SQL_HOLDER_RX.test(text) || PUBLIC_TOKEN_RX.test(text) || ANY_UUID_RX.test(text) || (noun === "pin" && certificatePin(name, text)))) {
      const note = xr.value.closedNote(name, value);
      if (note !== "" && (note === xr.value.HASH_NOTE || meaningful(text))) return note;
    }
    return inside === null ? null : protectedNote(noun, name, inner);
  }
  function matchAt(rx, s, at) { rx.lastIndex = at; return rx.exec(s); }
  function count(s, c) { return s.split(c).length - 1; }
  function pairSecrets(s, all) {
    // 비밀 이름 뒤에 적힌 비밀값의 자리 [{at, end, note: 평문이 아닌 까닭, 평문이면 빈 문자열}]. all 이 거짓이면 평문 하나만 찾는다. 배열은 원소마다 본다. 이름마다 읽은 끝을 적어 두고, token=token=… 을 되풀이한 줄에서
    // 같은 글을 여러 번 읽지 않는다. 서로 다른 이름으로 되풀이한 줄은 읽은 글자 수(spent)로 막는다
    const sep = new RegExp(PAIR_AT, "g"), read = {}, out = [];
    let far = 0, spent = 0, tls = null;      // tls: 글이 서버 인증서를 고정하는 이야기인지. 핀의 이름이 나올 때 한 번만 본다
    for (let hit = sep.exec(s); hit !== null; hit = sep.exec(s)) {
      let at = sep.lastIndex, depth = 0;
      const found = nameBefore(s, hit.index);
      if (found.name === "") continue;
      const noun = pairNoun(found.before, found.name) || (found.name.toLowerCase() === "pass" && PAIR_USER_RX.test(s.slice(Math.max(0, hit.index - 200), hit.index).split("\n").pop()) ? "pass" : "");
      if (noun === "" || hit.index < (spent > 4 * s.length + SQL_TOTAL ? far : read[noun] || 0)) continue;
      const whose = found.before + " " + found.name;      // Encrypt password, password hash, card number, 비밀번호 확인 은 앞의 말까지가 이름이다. SQLCipher 는 DB 의 이름이다
      let name = found.before !== "" && ((sqlWords(found.before).indexOf("sql") < 0 && sealedNamed(whose)) || logNoun(found.name) !== noun || xr.value.KIND_KO_RX.test(whose)) ? whose : found.name;
      if (noun === "pin" && barePin(name)) {
        if (tls === null) tls = PIN_LINE_RX.test(s);
        if (tls) name = "pinning " + name;
      }
      const sealed = sealedNamed(name);
      let more = false;
      const start = at + matchAt(PAIR_BLANK_RX, s, at)[0].length, listed = matchAt(PAIR_CHARS_RX, s, start);
      if (listed !== null) {
        read[noun] = start + listed[0].length;
        const note = pairNote(noun, name, listed[0], false);
        if (note !== null) { out.push({ at: start, end: read[noun], note: note }); if (!all && note === "") return out; }
        continue;
      }
      for (let n = 0; n < 16; n++) {
        const opened = matchAt(PAIR_OPEN_RX, s, at);
        let from = at + opened[0].length;
        from += matchAt(PAIR_WRAP_RX, s, from)[0].length;
        const call = matchAt(PAIR_CALL_RX, s, from);
        if (call !== null) from += call[0].length;
        depth += opened[1].length;
        const whole = noun === "cookie" && s[from] !== "\x22" && s[from] !== "\x27";
        if (!whole && matchAt(PAIR_FIELDS_RX, s, from) !== null) break;
        const shown = sealed ? matchAt(SEAL_DUMP_RX, s, from) || matchAt(SEAL_AMOUNT_RX, s, from) : null;      // 띄어 적은 바이트와 단위까지가 값이다
        const odd = shown || (!whole && PASSWORD_NAMES_RX.test(noun) ? matchAt(PAIR_ODD_RX, s, from) : null);
        const m = odd || matchAt(whole ? PAIR_COOKIE_RX : PAIR_VALUE_RX, s, from);
        if (m === null || (depth === 0 && !more && opened[0].indexOf(",") >= 0)) break;
        const bare = odd !== null || m[4] !== undefined;
        let value = odd !== null ? m[0] : m[4] || m[3] || m[2] || m[1] || "", end = from + m[0].length;
        if (bare && odd === null) {
          const head = PAIR_HEAD_RX.exec(value), tail = value.slice(3).search(PAIR_TAIL_RX);
          if ((head !== null || tail >= 0) && !(value.indexOf(":") >= 0 && xr.value.cipherShape(value, false))) {      // IV:암호문 의 / 와 : 는 다음 이름이 아니다
            const kept = value.slice(0, Math.min(head === null ? value.length : head[0].length, tail < 0 ? value.length : tail + 3)).replace(/[(\[\x7b<|\/]+$/, "");
            end -= value.length - kept.length;
            value = kept;
          }
        }
        for (let k = 0; shown === null && (bare || whole) && k < 16; k++) {      // 따옴표 없는 값 뒤의 닫는 괄호와 마침표는 값이 아니다: Login(id=kim, pw=…)
          const c = value.slice(-1), pair = ")]}>".indexOf(c);
          if (c === "" || (c !== "." && (pair < 0 || count(value, c) <= count(value, "([{<"[pair])))) break;
          value = value.slice(0, -1);
          end--;
        }
        const prose = call !== null || (bare && hit[0][0] === ":" && matchAt(PAIR_PROSE_RX, s, end) !== null);
        const said = pairNote(noun, name, value.slice(0, SQL_MAX), prose);
        if (said !== null) {
          const first = bare || whole ? from : from + m[0].search(/[\x22\x27]/) + 1, note = RANDOM_NAMES_RX.test(noun) && xr.value.otherToken(name) ? null : said;
          out.push({ at: first, end: first + value.length, note: note });
          if (!all && note === "") return out;
        }
        spent += end - at;
        far = Math.max(far, end);
        more = sealed && SEAL_LABEL_RX.test(value);      // iv=…, data=…: 이어 적은 항목도 본다. 안쪽의 이름이 비밀값의 이름이면(password=…) 그 이름으로 다시 읽는다
        at = end;
        read[noun] = more ? from : end;
        if (depth > 0) { const closed = matchAt(PAIR_CLOSE_RX, s, at); depth -= closed[1].length; at += closed[0].length; }
        if (depth <= 0 && !(more && matchAt(SEAL_NEXT_RX, s, at) !== null)) break;
      }
    }
    return out;
  }
  function hidePairs(s) {
    // 쿠키 문자열처럼 바깥 값과 그 안의 값을 모두 찾으면 바깥 값만 바꾼다
    let out = "", from = 0;
    pairSecrets(evenBlanks(s), true).sort(function (a, b) { return a.at - b.at || b.end - a.end; }).forEach(function (v) {
      if (v.end <= from) return;
      out += s.slice(from, Math.max(from, v.at)) + "<masked:" + (v.end - v.at) + ">";
      from = v.end;
    });
    return out + s.slice(from);
  }
  const SQL_HEAD_RX = new RegExp("\\b(?:" + SQL_INTO + "|" + SQL_UPDATE + "|delete" + SQL_GAP + "from\\b)", "i");
  const SHOWN = 200, MASK_HEAD = 400, MASK_TAIL = 64;      // 표시 길이, 마스킹 사용 시 먼저 가리는 앞부분, 그 끝에서 버리는 길이
  function shownText(text) {
    // 표시는 앞 200자. 자른 뒤에 가리면 경계에 걸린 값의 앞부분이 어느 규칙에도 맞지 않아 남으므로, 조금 더 긴 앞부분을 먼저 가리고 자른다. 가린 뒤 짧아져
    // 그 끝이 보이게 되면 끝부분은 버린다. SQL 의 리터럴은 이름과 떨어져 있어 아래 규칙이 가리지 못한다 → 문장이 시작하는 곳부터 모두 가린다
    const full = text == null ? "null" : String(text);
    if (xr.mask === "off") return xr.trunc(full, SHOWN);
    let s = hidePairs(full.slice(0, MASK_HEAD));      // 문장의 따옴표를 먼저 바꾸면 뒤에 적힌 이름=값 을 찾지 못한다
    const at = s.search(SQL_HEAD_RX);
    if (at >= 0) s = sqlMasked(s, at, MASK_HEAD, function (t) { return "<masked:" + t.length + ">"; });
    s = hideSecrets(xr.maskLike(s));
    if (full.length > MASK_HEAD && s.length < SHOWN + MASK_TAIL) s = s.slice(0, Math.max(s.lastIndexOf(">") + 1, s.length - MASK_TAIL)) + "…";
    return xr.trunc(s, SHOWN);
  }
  function judge(raw) {
    const text = evenBlanks(raw), marker = xr.value.registered(raw);
    // 이메일은 입력 마커(pii_markers, 운영자의 시험 신원)와 일치할 때만 민감; 그 밖(고객 지원 주소 등)은 검토 후보 (pii-candidate)
    return { marker: marker, sensitive: marker || xr.value.jwt(text) || xr.value.bearer(text, BEARER_RX) ||
      xr.value.numbers(text).some(function (n) { return n.sure && n.formed; }) || xr.value.userPhone(text) || pairSecrets(text, false).some(function (v) { return v.note === ""; }) || sqlSecrets(text).indexOf("") >= 0 };
  }
  function tagsFor(text) {
    const raw = text == null ? "" : String(text);
    const tags = ["log"], found = judge(raw);
    if (found.sensitive) tags.push("sensitive");
    else if (raw.indexOf("@") >= 0 && EMAIL_RX.test(raw)) tags.push("pii-candidate");
    if (found.marker) tags.push("marker");
    if (VERBOSE_RX.test(raw)) tags.push("verbose");
    return tags;
  }
  function doubtNote(text, tags) {
    // 민감하다고 정하지 않은 줄에 주민등록번호·카드번호와 모양이 같은 번호, 누구의 것인지 알 수 없는 휴대폰번호, 비밀 이름의 암호문·해시가 있으면 그 까닭을 적는다
    const said = tags.indexOf("sensitive") >= 0 ? null : evenBlanks(String(text));
    const note = said === null ? "" : xr.value.doubt(said) || sqlSecrets(said).find(Boolean) || (pairSecrets(said, false).find(function (v) { return v.note; }) || {}).note;      // SQL 문이 먼저: base64 의 끝(…Pw==)은 이름이 아니다
    return note ? [note] : [];
  }
  function take(key, perSec) {
    // 버킷이 비어도 줄을 버리기로 정한 것은 아니므로 폐기 건수는 admit 가 센다
    const before = xr._dropped, ok = xr.ratelimit(key, perSec);
    xr._dropped = before;
    return ok;
  }
  function admit(text, named) {      // named: 태그가 비밀값의 이름이라 메시지만으로는 민감한지 알 수 없는 줄 (Android)
    // 로그 폭주 중에도 민감한 줄은 남긴다: 보통 버킷이 비었을 때만 앞부분을 검사하고 별도 버킷을 쓴다. 검사 횟수도 제한한다 (앱 스레드에서 실행)
    if (take("log", RATE)) return true;
    if (take("log-judge", RATE * 10) && (named || judge(String(text == null ? "" : text).slice(0, HEAD)).sensitive) && take("log-sensitive", RATE)) return true;
    xr._dropped += 1;
    return false;
  }
  function callerAt(frames) {
    // 로그를 남긴 코드의 프레임 번호 (중계 프레임과 JDK 는 건너뛴다). Java 스택이 없거나 찾지 못하면 -1
    return frames.findIndex(function (f) { return /^at\s/.test(f) && !xr.logPlumbing(f) && !JDK_RX.test(f); });
  }
  function sqlNote(text) {
    // 문장이 길어 뒷부분의 리터럴을 짝짓지 못했으면 그 길이를 적는다
    const s = String(text == null ? "" : text);
    return s.length > SQL_MAX && SQL_HEAD_RX.test(s.slice(0, MASK_HEAD)) ? sqlUnread(s) : [];
  }
  function platformLine(frame) {
    // WebView apk 는 androidx 사본도 담으므로 파일 자리의 "(chromium-" 를 먼저 본다
    return /\(chromium-/.test(frame) || (xr.platformFrame(frame) && !APP_LIBRARY_RX.test(frame));
  }
  const TAG_VALUE_RX = /^[ \t]*[\x22\x27]?((?:(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+)?(?![\w.$\-]{1,80}(?:\(|[:=](?!=|$)))[^\s\x22\x27]{3,1024})[\x22\x27]?[ \t]*$/i;
  function tagSecret(tag, text) {
    // Log.d("password", 값): 태그가 비밀값의 이름이고 메시지가 값 하나뿐인 줄의 답. 평문이면 빈 문자열, 암호문이나 해시로 보이면 그 까닭, 아니면 null.
    // Password 처럼 클래스 이름일 수 있는 태그의 비밀번호는 기호가 있거나 해시일 때만 본다
    const name = tag == null ? "" : String(tag).trim(), noun = pairNoun("", name);
    if (noun === "") return null;
    const notes = evenBlanks(text == null ? "" : String(text)).split("\n").map(function (line) {
      const said = TAG_VALUE_RX.exec(line);
      return said === null || (/^[A-Z]+[a-z]/.test(name) && PASSWORD_NAMES_RX.test(noun) && !/[!@#$%^&*]/.test(said[1]) && !hashedValue(said[1])) ? null : pairNote(noun, name, said[1], true);
    }).filter(function (note) { return note !== null; });
    return notes.length === 0 ? null : notes.indexOf("") >= 0 ? "" : notes[0];
  }
  function whyDoubted(text, tags, tagged) { return tagged && tags.indexOf("sensitive") < 0 ? [tagged] : doubtNote(text, tags); }      // tagged: 태그의 이름으로 본 까닭
  function logTags(text, named) {
    const tags = tagsFor(text);
    if (named && tags.indexOf("sensitive") < 0) tags.push("sensitive");
    return tags;
  }
  function report(api, tag, text, extraTags) {
    const tagged = tagSecret(tag, text), named = tagged === "";
    if (!admit(text, named)) return;
    javaLogAt[Process.getCurrentThreadId()] = Date.now();
    const tags = logTags(text, named), verbose = tags.indexOf("verbose");
    let frames = [];
    if (tags.indexOf("sensitive") >= 0) frames = xr.bt(undefined, BT);
    else if (verbose >= 0) {
      // 플랫폼·시스템 WebView 가 남긴 줄은 앱의 운영 빌드에서 없앨 수 없다. 호출자를 모르거나 printStackTrace 이면 앱의 로그로 둔다
      const stack = xr.bt(undefined, CALLER_FRAMES), at = callerAt(stack);
      if (at >= 0 && extraTags.length === 0 && platformLine(stack[at])) tags[verbose] = "verbose-platform";
      frames = stack.slice(Math.max(at, 0), Math.max(at, 0) + BT);
    }
    extraTags.forEach(function (t) { if (tags.indexOf(t) < 0) tags.push(t); });
    xr.evidence(api, [xr.str(tag), tagged !== null && xr.mask !== "off" ? "<masked:" + String(text).length + ">" : shownText(text)].concat(sqlNote(text), whyDoubted(text, tags, tagged)), {
      tags: tags, test: "MASTG-TEST-0203", items: tags.indexOf("verbose") >= 0 ? [] : ["STORAGE-07"], backtrace: frames });
  }

  Java.perform(function () {
    const Log = xr.javaUse("android.util.Log");
    if (!Log) { xr.progress("unsupported", { detail: "android.util.Log 클래스 미발견" }); return; }
    ["v", "d", "i", "w", "e", "wtf"].forEach(function (level) {
      javaHook(Log, level, function (args) {
        // overloads: (tag, msg), (tag, msg, Throwable), (tag, Throwable)
        const tag = args[0];
        let msg = args.length > 1 ? args[1] : null;
        if (msg != null && typeof msg !== "string") { try { msg = String(msg.toString()); } catch (e) { msg = xr.str(msg); } }
        report("android.util.Log." + level, tag, msg, []);
      });
    });
    javaHook(Log, "println", function (args) {
      // (int priority, String tag, String msg)
      report("android.util.Log.println", args[1], args[2], []);
    });

    const Logger = xr.javaUse("java.util.logging.Logger");
    if (Logger) {
      ["log", "info", "warning", "severe", "fine", "finer", "finest", "config"].forEach(function (m) {
        javaHook(Logger, m, function (args, ret, self) {
          let name = "logger";
          try { name = String(self.getName()); } catch (e) { /* anonymous logger */ }
          const text = args.length > 1 && typeof args[1] === "string" ? args[1] : args[0];
          report("java.util.logging.Logger." + m, name, text == null ? "null" : String(text), []);
        });
      });
    }

    const System = xr.javaUse("java.lang.System");
    const PrintStream = xr.javaUse("java.io.PrintStream");
    if (System && PrintStream) {
      function isStdStream(self) {
        try { return self.equals(System.out.value) || self.equals(System.err.value); } catch (e) { return false; }
      }
      ["println", "print"].forEach(function (m) {
        javaHook(PrintStream, m, function (args, ret, self) {
          if (args.length === 0 || !isStdStream(self)) return;
          let text = args[0];
          if (text != null && typeof text !== "string") { try { text = String(text.toString()); } catch (e) { text = xr.str(text); } }
          report("java.io.PrintStream." + m, "System.out/err", text, []);
        });
      });
    }

    const Throwable = xr.javaUse("java.lang.Throwable");
    javaHook(Throwable, "printStackTrace", function (args, ret, self) {
      if (args.length > 0) return;   // only the no-arg form writes to System.err
      let text = "Throwable";
      try { text = String(self.toString()); } catch (e) { /* ignore */ }
      report("java.lang.Throwable.printStackTrace", "System.err", text, ["verbose"]);
    });

    const Timber = xr.javaUse("timber.log.Timber$Tree");
    if (Timber) {
      javaHook(Timber, "log", function (args) {
        // log(int priority, String tag, String message, Throwable t)
        report("timber.log.Timber$Tree.log", args.length > 1 ? args[1] : "Timber", args.length > 2 ? args[2] : null, []);
      });
    }

    if (NATIVE) {
      const liblog = Process.findModuleByName("liblog.so");
      const target = liblog ? liblog.findExportByName("__android_log_print") : null;
      if (target) {
        try {
          xr.attach(target, {
            onEnter: function (args) {
              // int __android_log_print(int prio, const char* tag, const char* fmt, ...): the Java Log API arrives here too
              const t = javaLogAt[this.threadId];
              if (t !== undefined && Date.now() - t < 50) return;
              let tag = "", fmt = "";
              try { tag = args[1].readUtf8String() || ""; fmt = args[2].readUtf8String() || ""; } catch (e) { return; }
              const tagged = tagSecret(tag, fmt), named = tagged === "";
              if (!admit(fmt, named)) return;
              const tags = logTags(fmt, named);
              xr.evidence("liblog.__android_log_print", ["prio=" + args[0].toInt32(), xr.trunc(tag, 40), tagged !== null && xr.mask !== "off" ? "<masked:" + fmt.length + ">" : shownText(fmt)].concat(sqlNote(fmt), whyDoubted(fmt, tags, tagged)),
                { tags: tags, test: "MASTG-TEST-0203", items: tags.indexOf("verbose") >= 0 ? [] : ["STORAGE-07"], module: "liblog.so" });
            }
          });
          hooked++;
          xr.applied("liblog __android_log_print");
        } catch (e) { failed++; xr.log("warn", "__android_log_print 후킹 실패: " + e); }
      } else {
        failed++;
      }
    }
    xr.require(["v", "d", "i", "w", "e", "println"].map(function (m) { return "android.util.Log." + m; }).concat(["java.io.PrintStream.println", "java.io.PrintStream.print"]));
    if (NATIVE) xr.require(["liblog __android_log_print"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
