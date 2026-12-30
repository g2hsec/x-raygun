// xraygun 후킹 스크립트 프리루드 (xraygun.hook/1 메시지 규약, DESIGN §4.7). 호스트가 고전 스크립트 앞에 자동으로 붙인다.
// 전제: 바로 앞 줄에 `const __XRAYGUN__ = {...};` 상수가 있다 (params, script, session, stage, platform, package, apiLevel, osVersion,
// frida, maxEvents, mask). 이 파일은 Java/ObjC/Swift 전역을 읽지 않는다 (지연 브리지 접근자가 로드를 유발하므로 상태 확인은
// Object.getOwnPropertyDescriptor 로만 한다). 스크립트는 send() 만 쓰고 recv().wait() 는 브리지 로더 전용이다.
const xr = {
  params: (__XRAYGUN__ && __XRAYGUN__.params) || {},
  script: __XRAYGUN__.script,
  session: __XRAYGUN__.session,
  stage: __XRAYGUN__.stage || "late",
  platform: __XRAYGUN__.platform,
  package: __XRAYGUN__.package,
  apiLevel: __XRAYGUN__.apiLevel,
  osVersion: __XRAYGUN__.osVersion,
  maxEvents: __XRAYGUN__.maxEvents || 5000,
  mask: __XRAYGUN__.mask || "off",      // traffic.mask_mode: "off" = 원문 유지, "full" = <masked:N> 치환
  seq: 0,
  _dropped: 0,
  _flushing: false,   // 폐기 건수 전송 예약 여부
  _buckets: {},
  _once: {},
  _release: [],
  _applied: {},       // 걸린 훅 대상 이름
  _broken: {},        // 일부 오버로드를 걸지 못한 대상 이름
  _required: [],      // 없으면 '미관측' 을 근거로 쓸 수 없는 대상 이름
  _blind: [],         // 이 스크립트의 훅이 볼 수 없는 구현 (앱 포함 라이브러리 등)
  _hooked: null,      // 마지막 progress hooked 본문 (범위가 줄면 다시 보낸다)
  _interceptor: globalThis.Interceptor,       // Frida 의 것 (전역은 아래에서 attach 가 xr.attach 인 것으로 바꾼다)
  _callProto: ["returnAddress", "context", "errno", "lastError", "threadId", "depth"].reduce(function (proto, name) {
    return Object.defineProperty(proto, name, { get() { return this._ic[name]; }, set(v) { this._ic[name] = v; } });
  }, {}),
  _maskRules: [
    { rx: /(Bearer\s+)([A-Za-z0-9\-_.=]{16,})/g, keep: 1 },
    { rx: /eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}(?:\.[A-Za-z0-9\-_]*)?/g, keep: 0 },
    { rx: /\b(?:\d{4}[- ]?){3}\d{4}\b/g, keep: 0 },
    { rx: /\b\d{6}-[1-4]\d{6}\b/g, keep: 0 },
    { rx: /(?<!\w)(?<!\d\.)(?:(?:\+|00)?82[-. ]?(?:\(0\)|0)?[-. ]?|0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}(?!\w|\.\d)/g, keep: 0 },
    { rx: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, keep: 0 }
  ],

  // ---------------------------------------------------------------- 송신
  send(kind, body, data) {
    body = body || {};
    body.schema = "xraygun.hook/1";
    body.kind = kind;
    body.script = xr.script;
    body.seq = ++xr.seq;
    body.ts = Date.now();
    try { body.tid = Process.getCurrentThreadId(); } catch (e) { body.tid = 0; }
    if (xr._dropped > 0) { body.dropped = xr._dropped; xr._dropped = 0; }
    if (body.backtrace && body.backtrace.appFrame !== undefined) { body.app_frame = body.backtrace.appFrame; }
    if (kind === "file" && !data && body.extra && typeof body.extra.text === "string" && JSON.stringify(body.extra).length > 4000) {
      // 호스트는 extra 를 4 KiB 까지만 받는다 → 더 긴 텍스트 파일은 바이너리 데이터로 보낸다
      data = xr._utf8(body.extra.text);
      delete body.extra.text;
    }
    if (data !== undefined && data !== null) { send(body, data); } else { send(body); }
  },
  evidence(api, args, extra) {
    xr.send("evidence", Object.assign({ api: xr.trunc(String(api), 160), args: (args || []).map(xr.str) }, extra || {}));
  },
  finding(status, summary, extra) {
    xr.send("finding", Object.assign({ status: status, summary: xr.trunc(String(summary), 300) }, extra || {}));
  },
  verdict(item, status, summary, extra) {
    xr.send("verdict", Object.assign({ item: item, status: status, summary: xr.trunc(String(summary), 300) }, extra || {}));
  },
  log(level, msg) {
    xr.send("log", { level: level, msg: xr.str(msg) });
  },
  file(name, mime, buf, extra) {
    const size = buf && buf.byteLength !== undefined ? buf.byteLength : (buf ? buf.length : 0);
    xr.send("file", Object.assign({ name: name, mime: mime, size: size }, extra || {}), buf);
  },
  progress(phase, extra) {
    const body = Object.assign({ phase: phase }, extra || {});
    if (phase === "hooked") {
      xr._hooked = extra || {};
      const note = xr._coverageNote();
      if (note) { body.partial = true; body.detail = body.detail ? note + "; " + body.detail : note; }
    }
    xr.send("progress", body);
  },

  // ---------------------------------------------------------------- 관측 범위 (progress hooked 에 partial·detail 로 함께 보낸다)
  applied(owner, method) {
    // 훅 1개 적용 완료: owner 는 Java 클래스 래퍼·이름, ObjC 클래스 이름, 내보내기 이름
    xr._applied[xr._target(owner, method)] = true;
  },
  require(targets) {
    // 지원 OS 전 버전에 있는 대상만 적는다. 하나라도 걸리지 않으면 부분 관측이다. "A|B" 는 둘 중 하나면 충분하다는 뜻
    targets.forEach(function (t) { if (xr._required.indexOf(t) < 0) { xr._required.push(t); } });
  },
  gap(name) {
    // 훅이 볼 수 없는 구현 발견. 이미 적용 결과를 보냈으면 부분 관측으로 고쳐 다시 보낸다
    if (xr._blind.indexOf(name) >= 0) { return; }
    xr._blind.push(name);
    if (xr._hooked !== null) { xr.progress("hooked", xr._hooked); }
  },
  watchLibs(rx, probe) {
    // 앱에 포함된 라이브러리 중 이 스크립트가 볼 수 없는 구현을 찾는다: rx 는 파일 이름, probe(module) 는 그 밖의 판별(표시할 이름 또는 null).
    // 늦게 올라오는 것은 주기 확인으로 찾는다
    const seen = {};
    function scan() {
      try {
        Process.enumerateModules().forEach(function (m) {
          const path = String(m.path || ""), name = String(m.name || "");
          if (seen[path + name]) { return; }
          seen[path + name] = true;
          if (!xr.isAppModule(path)) { return; }
          let found = rx && rx.test(name) ? name : null;
          if (found === null && probe) { try { found = probe(m) || null; } catch (e) { found = null; } }
          if (found !== null) { xr.gap(found); }
        });
      } catch (e) { xr.log("debug", "모듈 목록 확인 실패: " + e); }
    }
    scan();
    setTimeout(scan, 3000);
    setInterval(scan, 15000);
  },
  ownExport(m, names) {
    // 모듈 자신이 내보내는 첫 심볼을 "모듈(심볼)" 로. 의존 라이브러리의 심볼이 함께 찾아지는 플랫폼이 있어 주소 범위로 확인한다
    for (const n of names) {
      let p = null;
      try { p = m.findExportByName(n); } catch (e) { p = null; }
      if (p && p.compare(m.base) >= 0 && p.compare(m.base.add(m.size)) < 0) { return m.name + "(" + n + ")"; }
    }
    return null;
  },
  watchClasses(names) {
    // 적용할 때 없던 ObjC 클래스(프레임워크 미로드)가 나중에 생기면 그 API 는 관측하지 못했다
    let waiting = names.filter(function (n, i) { return !ObjC.classes[n] && names.indexOf(n) === i; });
    if (waiting.length === 0) { return; }
    setInterval(function () {
      waiting = waiting.filter(function (n) { if (!ObjC.classes[n]) { return true; } xr.gap(n + "(늦은 로드)"); return false; });
    }, 15000);
  },
  fromApp(addr) {
    // 네이티브 호출 지점이 앱 모듈 안인지. 모듈을 알 수 없는 주소는 앱이라는 근거가 없으므로 false
    try { const m = Process.findModuleByAddress(addr); return m !== null && xr.isAppModule(m.path); } catch (e) { return false; }
  },
  sdkCaller(addr) {
    // 네이티브 호출 지점이 이름이 알려진 크래시 수집·분석·엔진 라이브러리인지 (모듈 파일 이름, 정적으로 링크된 사본은 심볼 이름)
    const rx = /crashlytics|firebase|googleutilities|googleappmeasurement|plcrash|kscrash|sentry|bugsnag|breakpad|crashpad|bugly|xcrash|instabug|appcenter|datadog|newrelic|raygun|flurry|appboy|brazekit|onesignal|appsflyer|adjustsdk|amplitude|mixpanel|airbridge|fbsdk|hermes|flutter|reactnative/i;
    let module = "", symbol = "";
    try { module = xr._moduleName(addr); } catch (e) { module = ""; }
    try { symbol = String(DebugSymbol.fromAddress(addr).name || ""); } catch (e) { symbol = ""; }
    return rx.test(module) || rx.test(symbol) || /(^|[^A-Za-z])(FIR|GUL|NRMA|MSAC|RCT|ADJ|BNC)[A-Z]/.test(symbol);
  },
  namedCaller(addr) {
    // 호출 지점이 앱 실행 파일의 이름 있는 함수인지. 배포 빌드는 심볼을 지우므로 앱 코드와 정적으로 링크된 SDK 를 구분할 수 없다
    try {
      const name = String(DebugSymbol.fromAddress(addr).name || "");
      return name.length > 0 && !/^(0x|sub_|_*mh_execute_header|<redacted>|___lldb_unnamed)/.test(name) &&
        String(Process.findModuleByAddress(addr).path) === String(Process.mainModule.path) && !xr.sdkCaller(addr);
    } catch (e) { return false; }
  },
  generalCaller(frames, addr) {
    // 앱 자신의 탐지·검사 로직이 불렀다고 볼 근거가 없으면 true. 크래시·분석 SDK 도 같은 API 를 부르고 난독화된 이름은 앱 코드와 구분되지 않으므로,
    // Java 스택에서 프레임워크가 아닌 첫 호출자가 앱 패키지(같은 조직 접두 포함)나 알려진 탐지 라이브러리일 때만 근거로 본다.
    // Java 프레임이 없으면(빈 스택, VM 에 부착되지 않은 스레드의 네이티브 프레임) 근거가 없다. addr: libc 훅의 복귀 주소
    if (addr !== undefined) {
      if (xr.fromApp(addr)) { return xr.sdkCaller(addr); }
      // 시스템 라이브러리 중 Java 파일 API 의 네이티브 구현만 Java 스택으로 호출자를 찾는다: 그래픽 라이브러리 등은 앱 스레드에서도 스스로 부른다
      let name = "";
      try { name = xr._moduleName(addr); } catch (e) { name = ""; }
      if (!/^lib(javacore|openjdkd?)\.so$/.test(name)) { return true; }
    }
    const first = frames.map(String).filter(function (f) { return /^at\s/.test(f); }).map(function (f) { return f.replace(/^at\s+/, ""); }).filter(function (f) {
      return !/^(android|androidx|com\.android|java|javax|jdk|kotlin|kotlinx|dalvik|libcore|sun|org\.chromium|org\.apache\.harmony)\./.test(f);
    })[0];
    if (first === undefined) { return true; }
    if (xr.package && first.indexOf(xr.package + ".") === 0) { return false; }
    if (/^(com\.scottyab\.rootbeer|com\.kimchangyoun\.rootbeerfresh|com\.framgia\.android\.emulator|com\.gantix\.jailmonkey|com\.aheaditec|com\.lahm\.library|com\.github\.javiersantos\.piracychecker)\./i.test(first)) { return false; }
    if (/^(com\.google\.(android\.(gms|play|datatransport|webview)|firebase|ads)|com\.(crashlytics|bugsnag|facebook|unity3d|appsflyer|adjust|newrelic|datadog|instabug|amplitude|mixpanel|squareup|microsoft\.appcenter|tencent\.bugly)|io\.(sentry|airbridge|flutter)|co\.ab180)\./.test(first)) { return true; }
    const org = xr._orgPrefix();
    return org.length === 0 || first.indexOf(org) !== 0;
  },
  platformFrame(line) {
    // Java 스택 줄("at 패키지.클래스.메서드(파일:줄)")이 플랫폼·런타임·WebView 의 것인지. WebView apk 는 이름이 난독화되어 파일 자리의
    // "(chromium-" 로만 구분된다. 앱 자신의 패키지로 시작하면 com.android. 아래여도 앱이고, 네이티브 프레임은 항상 false
    const frame = String(line || "").trim().replace(/^at\s+/, "");
    if (xr.package && frame.indexOf(xr.package + ".") === 0) { return false; }
    return /^((android|androidx|com\.android|java|javax|jdk|kotlin|kotlinx|dalvik|libcore|sun|org\.chromium)\.|[^(]*\(chromium-)/.test(frame);
  },
  logPlumbing(line) {
    // 로그를 중계만 하는 Java 프레임인지 (println·printStackTrace·java.util.logging·Timber 의 내부, LogPrinter 와 DatabaseUtils.dumpCursor 처럼 부른 쪽이
    // 시킨 출력만 하는 android 클래스): 로그를 남긴 코드는 그다음 프레임이다
    return /^\s*(at\s+)?(android\.util\.(Log(Printer|Writer)?|PrintWriterPrinter)[.$]|android\.[\w.$]+\.dump\w*\(|com\.android\.internal\.os\.[\w$]*PrintStream[\w$]*\.|com\.android\.internal\.logging\.|java\.io\.PrintStream[.$]|java\.lang\.Throwable[.$]|java\.util\.logging\.|kotlin\.io\.|timber\.log\.)/.test(String(line || ""));
  },
  _moduleName(addr) { return String(Process.findModuleByAddress(addr).path || "").split("/").pop(); },
  _orgPrefix() {
    // 앱 패키지의 조직 접두 (com.example.app.dev → com.example.). 국가 도메인·코드 호스팅처럼 여럿이 쓰는 접두는 한 단계 더 요구한다
    const parts = String(xr.package || "").split(".");
    const shared = /^([a-z]{2}\.(co|com|or|go|ne|pe|re|ac|net|org|gov|edu)|(co|or)\.[a-z]{2}|(com|io)\.(github|gitlab))$/.test(parts.slice(0, 2).join("."));
    const n = shared ? 3 : 2;
    return parts.length > n ? parts.slice(0, n).join(".") + "." : "";
  },
  isAppModule(path) {
    // 앱이 함께 배포했거나 내려받은 모듈인지: 시스템·다른 앱(WebView, GMS)의 라이브러리는 아니다
    path = String(path || "").replace(/^\/private(?=\/var\/)/, "");
    if (xr.platform === "ios") {
      let dir = "";
      try { const main = String(Process.mainModule.path).replace(/^\/private(?=\/var\/)/, ""); dir = main.slice(0, main.lastIndexOf("/") + 1); } catch (e) { dir = ""; }
      return dir.length > 0 && path.indexOf(dir) === 0;
    }
    if (!/^\/(data|mnt)\//.test(path)) { return false; }
    return !xr.package || path.split("/").some(function (part) { return part === xr.package || part.indexOf(xr.package + "-") === 0; });
  },
  _target(owner, method) {
    const name = typeof owner === "string" ? owner : String((owner && owner.$className) || "?");
    if (method === undefined) { return name; }
    return typeof owner === "string" ? name + " " + method : name + "." + method;
  },
  _coverageNote() {
    const missing = xr._required.filter(function (t) {
      return !t.split("|").some(function (n) { return xr._applied[n] && !xr._broken[n]; });
    });
    function shown(names) {
      const head = names.slice(0, 3).map(function (n) {
        const first = n.split("|")[0];
        return xr.trunc(/ [-+] /.test(first) ? first : first.split(".").slice(first.indexOf(".so") >= 0 ? 0 : -2).join("."), 48);
      });
      return head.join(", ") + (names.length > 3 ? " 외 " + (names.length - 3) + "건" : "");
    }
    const parts = [];
    if (xr._blind.length) { parts.push("관측 불가 구현: " + shown(xr._blind)); }
    if (missing.length) { parts.push("훅 미적용: " + shown(missing)); }
    return parts.join("; ");
  },
  argList(prefix, items, sep) {
    // 이름=값 목록 → 인자 배열. off 는 뒤 항목이 256자 절단에 잘리지 않도록 항목 경계에서 여러 인자로 나누고, 그 외는 한 인자. 24개를 넘으면
    // 마지막 인자에 빠진 항목 수를 적는다 (부른 쪽이 목록 끝에 적은 "외 N개" 도 더한다): 적지 않으면 증적이 전부인 것으로 읽힌다
    sep = sep || ",";
    if (xr.mask !== "off") { return [prefix + items.join(sep)]; }
    const out = [prefix + (items.length ? items[0] : "")], held = [1];
    items.slice(1).forEach(function (item) {
      const last = out.length - 1;
      if (out[last].length + sep.length + item.length <= 256) { out[last] += sep + item; held[last] += 1; } else { out.push(prefix + item); held.push(1); }
    });
    if (out.length <= 24) { return out; }
    const unread = /^외 (\d+)개$/.exec(items[items.length - 1]);
    const omitted = held.slice(23).reduce(function (a, b) { return a + b; }, unread ? Number(unread[1]) - 1 : 0);
    return out.slice(0, 23).concat("외 " + omitted + "개");
  },
  _utf8(text) {
    const out = [];
    for (const ch of text) {
      const c = ch.codePointAt(0);
      if (c < 0x80) { out.push(c); }
      else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
      else if (c < 0x10000) { out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
      else { out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f)); }
    }
    return new Uint8Array(out).buffer;
  },

  // ---------------------------------------------------------------- 문자열·마스킹
  javaText(v) {
    // 인터페이스 타입(java.util.Set·Map·List)으로 받은 Java 객체의 내용. 브리지는 인터페이스 래퍼에 toString 을 만들지 않아 String(v) 가
    // "[object Object]" 이므로 java.lang.Object 로 바꿔 부른다. 그런 객체가 아니거나 읽지 못하면 null
    if (v === null || typeof v !== "object" || v.toString !== Object.prototype.toString || !("$className" in v || "$h" in v)) { return null; }
    if (xr.bridgeState("Java") !== "loaded") { return null; }
    try { return String(Java.cast(v, Java.use("java.lang.Object")).toString()); } catch (e) { return null; }
  },
  str(v) {
    let s;
    if (v === null || v === undefined) { return "null"; }
    if (typeof v === "string") { s = v; }
    else if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") { s = String(v); }
    else if (v instanceof ArrayBuffer) { s = "<bytes:" + v.byteLength + ">"; }
    else {
      s = xr.javaText(v);
      if (s === null) {
        try {
          s = (typeof v.toString === "function" && v.toString !== Object.prototype.toString) ? v.toString() : JSON.stringify(v);
        } catch (e) {
          try { s = JSON.stringify(v); } catch (e2) { s = "<unprintable>"; }
        }
      }
      if (s === undefined || s === null) { s = "null"; }
    }
    s = xr.trunc(String(s), 256);
    return xr.maskLike(s);
  },
  maskLike(s) {
    // 표시용: mask 가 off 이면 원문 그대로
    return xr.mask === "off" ? s : xr.redact(s);
  },
  looksSensitive(s) {
    // 민감 값 형태 판별 (표시 방식과 무관하게 같은 결과)
    return typeof s === "string" && xr.redact(s) !== s;
  },
  redact(s) {
    // 항상 치환: 판별·중복 키처럼 표시 방식에 따라 달라지면 안 되는 곳에 쓴다
    if (typeof s !== "string" || s.length === 0) { return s; }
    let out = s;
    for (const rule of xr._maskRules) {
      out = out.replace(rule.rx, function () {
        const m = arguments;
        if (rule.keep === 1) { return m[1] + "<masked:" + m[2].length + ">"; }
        return "<masked:" + m[0].length + ">";
      });
    }
    return out;
  },
  trunc(s, n) {
    s = (s === null || s === undefined) ? "null" : String(s);
    n = n || 256;
    return s.length > n ? s.slice(0, n) + "…" : s;
  },
  hash(bytesOrString) {
    try { return Checksum.compute("sha256", bytesOrString); } catch (e) { return null; }
  },
  objcStr(p) {
    // 객체 포인터로 확실한 인자만 전달한다 (원시값 포인터를 객체로 읽으면 대상 프로세스가 비정상 종료할 수 있다)
    if (p === null || p === undefined) { return "null"; }
    if (xr.bridgeState("ObjC") !== "loaded") { return xr.str(p); }
    try {
      if (!ObjC.available || p.isNull()) { return xr.str(p); }
      return xr.str(new ObjC.Object(p).toString());
    } catch (e) { return xr.str(p); }
  },

  // ---------------------------------------------------------------- 브리지 상태·백트레이스
  bridgeState(name) {
    const d = Object.getOwnPropertyDescriptor(globalThis, name);
    return !d ? "absent" : (d.get ? "served" : "loaded");
  },
  bt(ctx, n) {
    n = n || 12;
    try {
      if (xr.bridgeState("Java") === "loaded" && Java.available) {
        const Log = Java.use("android.util.Log");
        const Exception = Java.use("java.lang.Exception");
        const lines = Log.getStackTraceString(Exception.$new()).split("\n").map(function (l) { return l.trim(); })
          .filter(function (l) { return l.length > 0 && l.indexOf("java.lang.Exception") !== 0; });
        return lines.slice(0, n).map(function (l) { return xr.trunc(l, 200); });
      }
    } catch (e) { /* 네이티브 경로로 대체 */ }
    try {
      const addrs = Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, n);
      const frames = addrs.map(function (a) { return xr.trunc(DebugSymbol.fromAddress(a).toString(), 200); });
      const own = addrs.findIndex(xr.fromApp);
      if (own >= 0) { frames.appFrame = own; }     // 호스트는 모듈 경로를 모르므로 앱 모듈의 첫 프레임 번호를 함께 보낸다 (send)
      return frames;
    } catch (e) { return []; }
  },

  // ---------------------------------------------------------------- 빈도 제한·1회 실행
  ratelimit(key, perSec) {
    perSec = perSec || 20;
    const now = Date.now();
    let b = xr._buckets[key];
    if (!b) { b = xr._buckets[key] = { tokens: perSec, last: now }; }
    const refill = ((now - b.last) / 1000) * perSec;
    if (refill > 0) { b.tokens = Math.min(perSec, b.tokens + refill); b.last = now; }
    if (b.tokens < 1) { xr._dropped += 1; xr._flushDropped(); return false; }
    b.tokens -= 1;
    return true;
  },
  _flushDropped() {
    // 폐기 건수는 다음 메시지에 실려 가므로 뒤이은 메시지가 없으면 호스트가 모른다 → 잠시 뒤에도 남아 있으면 건수만 보낸다. 호스트는 이것을
    // 이벤트로 저장하지 않고 수집 상한도 적용하지 않는다. 예약 표시는 타이머 id 가 아니라 콜백이 지운다 (예약하는 자리에서 바로 실행돼도 남지 않는다)
    if (xr._flushing) { return; }
    xr._flushing = true;
    try {
      setTimeout(function () {
        const n = xr._dropped;
        xr._flushing = false;
        if (n > 0) { xr._dropped = 0; send({ type: "xraygun:dropped", dropped: n }); }
      }, 1500);
    } catch (e) { xr._flushing = false; }
  },
  once(key) {
    if (xr._once[key]) { return false; }
    xr._once[key] = true;
    return true;
  },

  // ---------------------------------------------------------------- 해제 준비
  onRelease(fn) {
    // Android 에서 스크립트를 내리기 직전에 부를 정리 함수 (Java 사용 가능). 그 뒤의 Java.perform 은 아무것도 실행하지 않는다
    xr._release.push(fn);
  },

  // ---------------------------------------------------------------- 훅 헬퍼 (Frida 17 API)
  javaUse(name) {
    try { return Java.use(name); } catch (e) { return null; }
  },
  attach(target, callbacks) {
    // 한 함수에 셋째로 걸린 훅이 호출마다 상태를 남기면(onEnter 와 onLeave 를 함께 갖거나 onEnter 에서 this 에 값을 적으면) Frida 는 그 함수의 어느 훅의
    // onLeave 도 부르지 않는다 (17.32.3 의 Android arm64·Windows x64 에서 확인). 스크립트마다 런타임이 따로라 몇 번째인지 알 수 없으므로 어느 훅도 상태를
    // 남기지 않게 한다: 시작용과 종료용을 나눠 걸어 스레드와 호출 깊이로 짝짓고, 콜백의 this 로는 따로 만든 객체를 넘긴다 (_call)
    const native = xr._interceptor;
    if (!callbacks || typeof callbacks.onEnter !== "function" || (callbacks.onLeave && typeof callbacks.onLeave !== "function")) { return native.attach.apply(native, arguments); }
    if (!callbacks.onLeave) { return native.attach(target, { onEnter(args) { callbacks.onEnter.call(xr._call(this), args); } }); }
    const calls = {};
    const leave = native.attach(target, {
      onLeave(retval) {
        const key = this.threadId + ":" + this.depth, call = calls[key];
        if (call === undefined) { return; }      // 시작을 보지 못한 호출 (훅을 거는 사이에 진행 중이던 호출)
        delete calls[key];
        call._ic = this;
        callbacks.onLeave.call(call, retval);
      }
    });
    let enter;
    try {
      enter = native.attach(target, {
        onEnter(args) { callbacks.onEnter.call(calls[this.threadId + ":" + this.depth] = xr._call(this), args); }
      });
    } catch (e) { leave.detach(); throw e; }
    return { detach() { enter.detach(); leave.detach(); } };
  },
  _call(ic) {
    // 훅 콜백의 this: 스크립트가 적는 값은 이 객체에 남고 호출 정보(_callProto)는 지금의 Frida 호출 객체에서 읽고 쓴다. Frida 의 객체로 값을 옮겨 적으면
    // v8 에서 시작 시점의 errno·lastError 까지 되돌려 써서 앱이 함수의 오류 코드를 받지 못한다
    return Object.defineProperty(Object.create(xr._callProto), "_ic", { value: ic, writable: true });
  },
  hookAll(cls, method, fn) {
    // 모든 오버로드에 대해 원본 호출 뒤 fn(args, retval, this) 를 부른다. 반환값은 바꾸지 않는다 (관측 전용).
    let hooked = 0;
    if (!cls || !cls[method]) { return 0; }
    const overloads = cls[method].overloads || [];
    for (const ov of overloads) {
      try {
        ov.implementation = function () {
          const args = Array.prototype.slice.call(arguments);
          const ret = ov.apply(this, arguments);
          try { fn(args, ret, this); } catch (e) { xr.log("warn", "hook callback error: " + e); }
          return ret;
        };
        hooked += 1;
      } catch (e) { xr._broken[xr._target(cls, method)] = true; xr.log("warn", method + " overload hook failed: " + e); }
    }
    if (hooked > 0) { xr.applied(cls, method); }
    return hooked;
  },
  objcHook(cls, sel, fn) {
    // ObjC.available && 클래스·셀렉터 존재 시에만 Interceptor 로 구현을 관측한다 (args 는 네이티브 포인터, args[0]=self, args[1]=_cmd)
    try {
      if (!ObjC.available) { return null; }
      const klass = ObjC.classes[cls];
      if (!klass || !klass[sel]) { return null; }
      const impl = klass[sel].implementation;
      const listener = xr.attach(impl, {
        onEnter(a) { this._xrArgs = [a[0], a[1], a[2], a[3], a[4], a[5]]; },
        onLeave(ret) { try { fn(this._xrArgs, ret, this); } catch (e) { xr.log("warn", sel + " callback error: " + e); } }
      });
      xr.applied(cls, sel);
      return listener;
    } catch (e) { xr.log("warn", cls + " " + sel + " hook failed: " + e); return null; }
  },
  cHook(mod, sym, fn) {
    let target = null;
    try {
      if (mod) {
        const m = Process.findModuleByName(mod);
        target = m ? m.findExportByName(sym) : null;
      }
      if (!target) {
        // 모듈 이름이 다르거나 심볼이 다른 이미지에 있을 때(예: CommonCrypto 심볼은 libcommonCrypto.dylib) 전역 탐색으로 대체
        target = Module.findGlobalExportByName(sym);
      }
    } catch (e) { target = null; }
    if (!target) { xr.log("debug", "export not found: " + (mod || "*") + "!" + sym); return null; }
    const listener = xr.attach(target, {
      onEnter(a) { this._xrArgs = [a[0], a[1], a[2], a[3], a[4], a[5]]; },
      onLeave(ret) { try { fn(this._xrArgs, ret, this); } catch (e) { xr.log("warn", sym + " callback error: " + e); } }
    });
    xr.applied(sym);
    return listener;
  },

  // ---------------------------------------------------------------- 시작 인사
  hello() {
    xr.send("hello", {
      fridaVersion: Frida.version, runtime: Script.runtime, pid: Process.id, arch: Process.arch, platform: Process.platform,
      deviceNow: Date.now(),
      bridges: { Java: xr.bridgeState("Java"), ObjC: xr.bridgeState("ObjC"), Swift: xr.bridgeState("Swift") }
    });
  }
};
globalThis.xr = xr;
// 값 판단: 민감 태그를 붙이는 스크립트가 함께 쓴다. 낱말과 규칙은 checks/adb.py(name_tokens, other_token, number_kind)와 checks/android_storage.py(unread,
// state_value, cipher_shape, opaque, hashed_value)와 같다. 고치면 함께 고친다 (tests/test_fp_hooks.py 가 같은 자료로 비교). 가리는 규칙(xr.redact)은 이 판단보다 넓게 둔다
xr.value = (function () {
  function words(text) { return new Set(text.split(" ")); }
  const PUSH_TOKENS = words("fcm gcm push device firebase apns notification registration reg messaging hms");
  const OTHER_TOKENS = words("page next sync continuation cursor resume search csrf xsrf voip apn ad ads install installation instance tracking analytics idempotency consent request cancel " +
    "trace dedupe upload download card");
  const LISTED_TOKENS = Array.from(PUSH_TOKENS).concat(Array.from(OTHER_TOKENS)), TOKEN_WORDS = words("token tokens"), KEY_WORDS = words("passphrase key");
  const TOKEN_MATES = words("auth access refresh session bearer jwt oauth id login api secret");      // access_token: 자격증명
  const SEALED_NAMES = words("hash hashed enc encrypt encrypted crypt cipher masked mask digest md sha bcrypt salted sealed ciphertext iv nonce salt");
  const SEAL_PARTS = words("iv nonce salt"), HASH_NAMES = words("hash hashed digest md sha bcrypt salted");
  // 비밀값 자체가 아니라 그 성질을 적은 항목의 끝 낱말 (password_changed_at, passcode_type)
  const STATE_NAMES = words("alias at changed class column config consent count counter created date day days domain duration enabled event events exp expiration expire expires expiry format host kind len length method " +
    "millis mode ms policy provider rule scheme scope settings since size start started state status strength table time timeout timestamp ts type until updated version");
  // 시각을 뜻하는 이름, 숫자를 적는 항목(식별자, 크기, 횟수)의 끝 낱말
  const TIME_NAMES = words("at changed created date exp expiration expire expires expiry millis ms since time timestamp ts until updated");
  const NUMBER_NAMES = words("card cardno cardnumber cell cellphone contact handphone hp jumin mobile msisdn pan phone resident rrn sms ssn tel");      // 이름에 함께 있으면 식별자가 아니라 번호의 이름이다 (card_no)
  const COUNT_NAMES = words("amount article at available balance barcode build byte bytes capacity changed channel checksum cnt color colour count counter counts crc created cursor date disk distance downloads duration " +
    "elapsed event exp expiration expire expires expiry feed flags free hash hashcode hits id ids idx index invoice item len length limit max memory millis min ms nanos no nonce ns offset order " +
    "pixel points price product project quota rand random ref request rev revision room rowid salt score seed seq sequence serial session since size sku space start started steps sum thread time " +
    "timeout timestamp total trace tracking transaction ts tx uid until updated used ver version views visits");
  const DB_KEY_WORDS = words("db database sqlcipher sqlite realm cipher crypto wrap wrapping hive mmkv sql encrypt decrypt");
  const PHRASE_NAMES = words("passphrase phrase mnemonic seed recovery backup wallet");      // 값이 낱말 여럿인 비밀값 (복구 문구)
  // 누구의 전화번호인지 볼 때 이름에서 빼는 말, 사용자를 뜻하는 말, 함께 쓰여도 뜻을 바꾸지 않는 말 (user_phone_no, userInfo). store_user_tel 의 store 처럼 다른 말이 있으면 사용자의 것이라고 볼 수 없다
  const PHONE_WORDS = words("cell cellphone contact handphone hp hpno mobile mobilenumber msisdn no num number phone phonenumber sms tel");
  const USER_WORDS = words("account baby child customer customers login member members my owner patient person profile user users");
  const USER_MATES = words("account baby child current customer customers data id info last login main member members my name new old owner patient person profile raw saved str string user users v val value");
  // 세션 번호의 이름과, 함께 쓰여 로그인 인증에 쓰는 값이라고 말하는 낱말 (session_token, auth_session_id). 이런 말이 없는 session_id 는 분석 도구가 방문을 세는 번호일 수 있다
  const SESSION_NAMES = words("session sess sessionid sessid");
  const LOGIN_SESSION = words("access accesstoken accountno accountnumber api apikey atk auth authorization authtoken bearer cardno cardnumber cookie cookies credential credentials cvc cvv iban idtoken jsessionid jumin jwt key " +
    "login oauth otp pass passcode passphrase passwd password phpsessid pin pincode privatekey pw pwd refresh refreshtoken rrn rtk secret secretkey sessionkey sessiontoken sid ssn token userpw");
  const STATE_NAME_KO = /(?:변경|만료|등록|수정|생성)\s*(?:일|일시|일자|시각)$|(?:유형|종류|길이)$/;
  // 날짜 모양이어도 비밀값으로 보는 이름의 끝: password=20260102, last_password=2026-01-02
  const SECRET_ENDS = words("password passwd passphrase pwd pw pass passcode pin pincode otp code secret credential credentials cvv cvc ssn rrn jumin iban card account number no num token auth access refresh " +
    "session bearer jwt oauth id login api key private public aes enc encryption encrypted master hmac sign signing rsa user client app server db database hash salt new old current saved last confirm value data " +
    "type apikey privatekey secretkey authtoken accesstoken refreshtoken idtoken sessionid sessionkey sessiontoken cardno cardnumber accountno accountnumber userpw authorization cookie sid mnemonic");
  const STATE_WORDS = words("undefined empty blank missing invalid valid wrong correct incorrect required optional needed provided entered typed set unset reset resetting not no yes ok okay on off enabled disabled changed unchanged " +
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
  // 이름이 번호를 뜻하는지 (rrn, 공공·금융 앱의 IHIDNUM, crd_no). 띄어 이은 낱말로 비교한다
  const RESIDENT_RX = / (?:rrn|rrno|jumin|juminno|ssn|resident|rsdnt|ihidnum) |주민/;
  // Visa·Mastercard·UnionPay·Discover·JCB 와 국내 전용(94) 의 앞자리. checks/adb.py 의 _CARD_RUN 과 같다
  const CARD_HEAD_RX = /^(?:2[2-7]|[3-69])/;      // 카드번호가 시작하는 숫자. 1 로 시작하는 열여섯 자리는 마이크로초 시각이다
  const CARD_PREFIX_RX = /^(?:4|5[1-5]|2[2-7]|35|6(?:011|2|4[4-9]|5)|94)/;
  // 네 자리씩 나누지 않은 열여섯 자리는 주문번호·마이크로초 시각·광고 ID 도 같은 모양이라 card_id 같은 이름으로는 정하지 않는다
  const CARD_NAME_RX = /card_?(?:numbers?|num|no|pan)(?![a-z])|(?:^|[^a-z])(?:pan|card)(?![a-z_])|카드(?: ?번호)?(?=[\s:=]*\d)/i;
  // 신용카드나 카드번호라고 적은 이름은 첫 숫자를 보지 않는다 (시험용 번호 1234567812345678). card_no 는 회원 카드의 일련번호에도 쓴다
  const CARD_SAID_RX = /(?:credit|debit)[ _\-.]?card(?:[ _]?(?:numbers?|num|no))?(?![a-z_])|(?:^|[^a-z])card(?:no|number)(?![a-z_])|카드 ?번호(?=[\s:=]*\d)/i;
  // 네 자리씩 나눈 번호의 이름: 바로 앞의 말이 카드이거나(card=, card_no:), 카드번호를 뜻하는 이름이 있다. cardList 와 card_template_code 는 아니다
  const CARD_NOUN_RX = / (?:(?:credit |debit )?card(?: ?(?:no|num|numbers?|pan|value))?|cardnum|cardnumbers?|pan(?: ?(?:no|num|number))?|crd ?no|(?:credit|debit) ?card|cc ?(?:no|num|number)) $/, CARD_KO_RX = /카드(?:번호|[가-힣]?(?![가-힣]))/;
  const DIGIT_NOUN_RX = /rrn|jumin|ssn|주민|card|카드|account|계좌|cvc|cvv|otp|sms code|인증번호/;      // 원문이 숫자인 값의 이름
  const ANY_NUMBER_RX = /\d{6}-\d{7}|(?:\d{4}[- ]){3}\d{4}/;
  const RESIDENT_NOUN_RX = / (?:rrn|rrno|jumin|juminno|ssn|ihidnum) | 주민(?:등록)?번호/, CLAUSE_END_RX = /[.!?](?:\s|$)|[,;|·]\s*/;
  const RESIDENT_NOTE = "주민등록번호 형식, 법인등록번호·상품 번호일 수 있음", CARD_NOTE = "카드번호 형식, 검증 숫자 불일치", CARD_FORM = "카드번호 형식, 카드사 앞자리 아님", CARD_ALONE = "카드번호 형식, 다른 번호일 수 있음";
  const SEALED_NOTE = "암호문 추정, 암호화 여부와 키 보관 위치 확인", HASH_NOTE = "해시 추정, 알고리즘·솔트·반복 횟수 확인";
  const MASKED_NOTE = "일부를 가린 값", SEAL_PART_NOTE = "암호화·해시의 재료 추정, 비밀값 여부 확인", DATE_NOTE = "날짜 추정";
  const BLOB_NOTE = "암호문이나 서버가 발급한 토큰 추정, 암호화 여부 확인", WORDS_NOTE = "상태나 안내 문구 추정", COUNT_NOTE = "숫자뿐인 값, 비밀값 여부 확인", FRONT_NOTE = "주민등록번호의 앞부분 추정";
  const SESSION_NOTE = "세션 구분 번호 추정, 로그인 인증에 쓰는 값인지 확인", PUBLIC_NOTE = "앱에 넣어 배포하는 공개 키 형식, 키 사용 제한 확인", PHONE_NOTE = "휴대폰번호, 누구의 번호인지 확인";
  const KIND_NOTE = "용도를 적지 않은 토큰이나 세션 값, 로그인 인증에 쓰는 값인지 확인";
  // 비어 있음을 적은 값과, 객체를 그대로 글로 바꾼 값(com.example.LoginSession@1a2b3c4d)
  const BLANK_RX = /^(?:true|false|null|none|nil|undefined|\[\]|\x7b\x7d|n\/a|unknown|\(?(?:null|nil|none)\)?|<(?:null|nil|none)>?)$/i, OBJECT_NAME_RX = /^(?:[a-z_]\w*\.)+[A-Z][\w$]*@[0-9a-f]{1,8}$/;
  const CUT_WORDS = words("last first bin prefix suffix");
  const SESSION_NUMBER_RX = /^(?:[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}|[0-9A-Fa-f]{8,128})$/;
  const PUBLIC_KEY_RX = /^(?:AIza[0-9A-Za-z_-]{35}|pk\.[A-Za-z0-9._-]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})$/;      // flows/masking.py 의 PUBLIC_API_KEY_RX
  const GOOGLE_KEY_RX = /(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])/;
  // 0 이나 국가번호 82 로 시작하고 묶음 사이에 -, 빈칸, . 을 적거나 붙여 적는 휴대폰번호. 글에서 찾을 때는 소수와 판 번호의 일부를 뺀다
  const PHONE_FORM_RX = /^(?:(?:\+|00)?82[-. ]?(?:\(0\)|0)?[-. ]?|0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}$/;
  const PHONE_RX = /(?<!\w)(?<!\d\.)(?:(?:\+|00)?82[-. ]?(?:\(0\)|0)?[-. ]?|0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}(?!\w|\.\d)/g;
  const NAME_BEFORE_RX = /([A-Za-z_가-힣][\w가-힣.\-]{0,63})[\x22\x27]?[ \t]*[:=][ \t]*[\x22\x27]?$/;
  // 번호 바로 앞에 적은 이름(phone=, user_)과, 그 이름을 담은 객체의 이름(user:{, User( )
  const PHONE_NAME_RX = /(?<![\w가-힣.\-])([A-Za-z_가-힣][\w가-힣.\-]{0,63}?)(?:[_\-]|\\?[\x22\x27]?\s*[:=]\s*\\?[\x22\x27]?)$/, PHONE_OWNER_RX = /([A-Za-z_][\w.\-]{0,63})(?:\\?[\x22\x27]?\s*[:=]\s*\\?[\x22\x27]?)?[\[\x7b(]+[^\[\]\x7b\x7d()]*$/;
  // JWT: 단어 중간의 시작은 512자까지만 본다. eyJ 가 이어지는 긴 줄에서 시작마다 끝까지 훑으면 길이의 제곱 시간이 걸린다 (checks/adb.py 의 AFTER_TOKEN_START 와 같음)
  const JWT_RX = /eyJ(?:(?:(?<![A-Za-z0-9_-]eyJ)|(?<=%[0-9A-Fa-f]{2}eyJ)|(?<=\\[bfnrt]eyJ)|(?<=\\u[0-9A-Fa-f]{4}eyJ))[A-Za-z0-9_-]{10,}|[A-Za-z0-9_-]{10,512})\.[A-Za-z0-9_-]{10,}/g;
  const EMAIL_RX = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}/;
  const BEARER_RX = /Bearer\s+(?=[A-Za-z0-9._\-=]{16,})(?:([A-Za-z_][\w.\-]{0,64})=(?=[\w.\-]))?/gi;
  const PAIR_RX = /([\w가-힣.\-]{1,64})[\x22\x27]?\s*[:=]\s*[\x22\x27]?/g;
  const PAIR_END_RX = /[\x22\x27](?=[\s,;&)\]\x7d<]|$)|[,;&](?=[\x22\x27]?[\w.\-]{1,40}[\x22\x27]?[:=])|[)\]\x7d>,;]+$/;      // 이름=값 이 이어지거나 감싼 글이 끝나는 자리
  const EPOCH_RX = /^1[4-9]\d{8}(?:\d{3}|\d{6}|\d{9})?(?:\.\d+)?$/;
  const HOLDER_RX = /^(?:\$\{.*\}|\{\{.*\}\}|\{\w*\}|%[\w$.]*[sd@]|<[\w .\-]+>|@\w+\/\w+)$/;
  const LINK_RX = /^(?:[a-z][a-z0-9+.\-]*:\/\/|\/[\w.\-]+\/|[\w.\-\/]+\.(?:png|jpe?g|gif|webp|svg|js|css|json|html?|xml|txt|ttf)$)/i;
  const CLASS_NAME_RX = /^(?:[A-Za-z_$]+\d{0,3}\.){2,}[A-Za-z_$]+\d{0,3}$/;
  // 글자. Frida 의 V8 은 유니코드 속성을 몰라 정규식 리터럴로 적으면 모든 스크립트가 올라오지 않는다
  const LETTER = (function () {
    const all = "\\p{L}\\p{Nl}\\p{No}";
    try { return new RegExp("[" + all + "]", "u").test("a") ? all : ""; } catch (e) { return "A-Za-z\\u00aa\\u00b5\\u00ba\\u00c0-\\u024f\\u0370-\\u1fff\\u3041-\\u318f\\u3400-\\ud7ff\\uf900-\\ufaff"; }
  })();
  const WORDS_RX = new RegExp("^[" + LETTER + "]+(?:[\\-_./]+[" + LETTER + "]+)*[.!?:\\u2026]*$", "u");
  const LETTER_RUN_RX = /\d+|[A-Z]?[a-z]+|[A-Z]+|[가-힣]+/g;
  const SEALED_RX = /^(?:(?:enc(?:rypted)?|cipher(?:text)?|(?:aes|rsa)[\w\-]{0,20}|vault|kms|keystore|keychain)(?:\(.+\)|\[.+\]|:.+)|(?:enc(?:rypted)?|aes|rsa|vault|kms)(?:-?\d{3,4})?\/.+|\{(?:enc|cipher|(?:aes|rsa)[\w\-]{0,20})\}.+|U2FsdGVkX1[A-Za-z0-9+\/=\s]{12,})$/i;      // 끝의 것은 OpenSSL 이 암호문 앞에 붙이는 Salted__
  // 알고리즘 이름 뒤에 솔트·해시가 이어질 때만 해시이다 (md5$2026!, Bcrypt$2026 은 사람이 정한 비밀번호)
  const HASH_RX = new RegExp("^(?:\\$(?:[1256yph]|2[abxy]|argon2\\w{1,2}|pbkdf2[\\w\\-]{0,10}|scrypt|s0|md5|sha\\d{1,3})\\$.+|\\{(?:s?sha[\\-_]?\\d{0,3}|s?md5|crypt|bcrypt|pbkdf2|scrypt)\\}.+|" +
    "(?:(?:pbkdf2|bcrypt|scrypt|argon2)[\\w\\-]{0,20}|(?:hmac[\\-_]?)?s?(?:sha[\\-_]?(?:3[\\-_])?(?:1|224|256|384|512)|md5)(?:[\\-_]?crypt)?)[$:](?:.{16,}|(?=.{8})[^$:]+[$:].+))$", "i");
  const DIGEST_HEX_RX = /^(?:0x|\*)?(?:[0-9A-Fa-f]{2}){16,64}$/, HEX_RX = /^(?:[0-9A-Fa-f]{2})+$/, B64_RX = /^[A-Za-z0-9+\/_\-]{16,}={0,2}$/;
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const MASK_RUN_RX = /[*•\u25cf∙·\u25cb■＊]{3}|(?<=[가-힣])[*\u25cb＊]+(?=[가-힣]|$)/;      // 일부만 가린 값: 900101-1******. 1234-XXXX-XXXX-3456 은 maskRun 이 본다
  // 값의 자리에 적은 [REDACTED]·<hidden>·######## 과 가운데를 줄여 적은 값
  const VALUE_HOLDER_RX = /^(?:[\[<(\x7b]{1,2}[A-Za-z가-힣]{4,20}(?:[ _-][A-Za-z가-힣]{1,20}){0,3}[\])\x7d>]{1,2}|#{3,}|[\w\-.\/+=]{2,12}(?:\u2026|\.{3})[\w\-.\/+=]{0,12})$/;
  const WHEN_RX = /^(?:19|20)\d{2}(?:([-\/.])\d{2}\1\d{2}|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:[T ]?\d{2}:?\d{2}(?::?\d{2}(?:\.\d{1,9})?)?(?: ?(?:Z|[+-]\d{2}:?\d{2}))?)?$/;
  // 글로 적은 시각: Wed Dec 30 10:20:30 GMT+09:00 2026, 30 Dec 2026 10:20:30 GMT, 2026년 12월 30일, 2026. 12. 30. 오후 3:20:11
  const WHEN_TEXT_RX = new RegExp("^(?=.*\\b(?:19|20)\\d{2}\\b)(?:(?:(?:mon|tue|wed|thu|fri|sat|sun)[a-z]{0,6},? )?(?:MONTH[a-z]{0,6}\\.? \\d{1,2}|\\d{1,2} MONTH[a-z]{0,6}),? [\\w:+\\-,. ]{4,30}|".replace(/MONTH/g, "(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)") +
    "(?:19|20)\\d{2}(?:년 ?\\d{1,2}월 ?\\d{1,2}일|\\. ?\\d{1,2}\\. ?\\d{1,2}\\.?)(?:\\([월화수목금토일]\\))? ?(?:(?:오전|오후) ?)?[\\d:시분초 ]{0,14})$", "i");
  const STATE_FORM_RX = new RegExp("^(?:[" + LETTER + "]+\\d{0,3}(?:[-_./ ][" + LETTER + "]*\\d{0,3})*|\\d{1,3})$", "u");      // PIN6, NUMERIC_6, SHA256, 180

  // 서버가 토큰을 임의로 만들 때 쓰는 바이트 수, 암호화한 키의 크기(AES-KW, IV 와 태그를 붙인 AES-GCM, RSA)
  const ISSUED_SIZES = [30, 32, 40, 48, 64, 128], WRAPPED_SIZES = [40, 44, 60, 128, 256, 384, 512], KEY_SIZES = [16, 24, 32, 48, 64];
  const JOINT_RX = /::|[:.,|;#@\]]|(?<==)(?=[A-Za-z0-9+\/])/;      // IV 와 암호문을 잇는 기호. 채움(=) 뒤에 다시 이어지면 기호 없이 이은 것이다
  const MASKED_DATA_RX = /^[\d\-\s.*•\u25cf∙·\u25cb■＊xX]+$/;      // 숫자와 가린 글자뿐인 값
  const DIGIT_NAME_RX = / (?:cvc|cvv|otp|rrn|rrno|jumin|juminno|ssn|rsdnt|ihidnum)(?: (?:no|num|number|code))? $| (?:account|acct)(?: (?:no|num|number)) $| (?:sms|verification|verify) code $|(?:계좌|계좌번호|인증번호|주민번호|주민등록번호|카드번호) $/;      // 원문이 숫자인 값의 이름 (카드번호와 함께)

  // 번호나 코드의 이름이지만 비밀값 자체를 뜻하는 끝: otp_code, session_id
  const SECRET_CODE_RX = / (?:sess(?:ion)? id|(?:otp|pin|verification|secret|sms|pass|cvc|cvv) code)$/;
  // 비밀값의 이름이지만 SECRET_ENDS 에 없는 끝 낱말
  const SECRET_END_RX = /^(?:rrno|juminno|ihidnum|rsdnt|resident|cardnum|panno|crd|crdno|creditcard|debitcard|pswd|tokens|sessid)$|(?:비밀번호|패스워드|비번|암호|핀번호|토큰|인증키|인증번호|주민번호|주민등록번호|카드번호|계좌번호|계좌)\d*$/;
  // 값 대신 적은 길이와 자릿수(8-20), 상태(isValid=false, status=200), 오류 번호와 시간(3min, 02:59), 알고리즘의 이름
  const ABOUT_RX = new RegExp("^(?:(?:min|max)?[_\\-]?(?:len|length|size|count|chars?)\\s*[=:]\\s*\\d+|\\{?\\d{1,2}[\\-~,]\\d{1,2}\\}?|" +
    "[a-z_]\\w{2,30}[=:](?:true|false|null|nil|none|undefined)|\\w{0,30}(?:type|code|status|state|score|strength|level|start|end|ret|rc|result|expires_?(?:in|at)?)[=:]-?(?:\\d{1,13}|0x[0-9a-f]{1,8})|" +
    "-\\d{1,6}|\\d{1,5}[_\\-]?(?:ms|sec|min|times|chars?|digits?|bytes?|bits?|dp|sp|px)|\\d{1,2}:\\d{2}(?::\\d{2})?|(?:redacted|masked|filtered|hidden|omitted|censored)[:_]\\d{1,4}|" +
    "(?:pbkdf2with)?hmac[_\\-]?sha[_\\-]?\\d{1,3}|sha[_\\-]?(?:1|224|256|384|512)|aes[_/\\-]?(?:128|192|256)?(?:[_/\\-](?:gcm|cbc|ecb|ctr|siv|[a-z0-9]{0,20}padding))*|rsa[_/\\-]?(?:1024|2048|3072|4096)?|secp\\d{3}[rk]1|[rhep]s(?:256|384|512)|argon2(?:id?|d)?|oauth[_\\-]?[12](?:\\.0)?|md[245]|pbkdf2|blake2[bs]?|" +
    "(?:rsa|des(?:ede)?|aes|blowfish|chacha20)[_\\-]?\\d{0,4}/(?:ecb|cbc|gcm|ctr|cfb|ofb|none)/[\\w\\-]{1,40}|base(?:32|64)(?:url)?|utf[_\\-]?(?:8|16))$", "i");

  function nameWords(name) {
    // 이름을 나눈 소문자 낱말 (snake_case, camelCase, 숫자의 경계)
    return String(name).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2").toLowerCase().replace(/[a-z](?=\d)|\d(?=[a-z])/g, "$&_").split(/[^a-z0-9가-힣]+/)
      .filter(function (w) { return w !== ""; });
  }
  function anyIn(list, set) { return list.some(function (w) { return set.has(w); }); }
  function otherToken(name) {
    // 자격증명이 아닌 토큰의 이름: 푸시 등록(fcm_token), 목록의 커서(nextPageToken), 요청 위조 방지(csrf_token), 작업 취소(cancellationToken)
    // 무슨 토큰인지는 바로 앞의 낱말이 정한다: login_push_token 은 푸시 토큰이고 device_access_token 은 자격증명이다
    const all = nameWords(name), mated = anyIn(all, TOKEN_MATES);
    function other(word) { return LISTED_TOKENS.some(function (base) { return word === base || (base.length >= 6 && word.indexOf(base) === 0); }); }
    let at = all.length - 1;
    while (at >= 0 && !TOKEN_WORDS.has(all[at])) at--;
    if (at < 0) return !mated && all.some(function (w) { return /tokens?$/.test(w) && other(w.replace(/tokens?$/, "")); });
    if (all.indexOf("csrf") >= 0 || all.indexOf("xsrf") >= 0) return true;
    const near = all[at > 1 && all[at - 1] === "id" ? at - 2 : at - 1] || "";      // instance_id_token 은 설치 식별 토큰, google_id_token 은 자격증명
    if (other(near) && !all.slice(at + 1).some(function (w) { return w !== "id" && TOKEN_MATES.has(w); })) return true;
    return !mated && all.some(function (w) { return !TOKEN_WORDS.has(w) && other(w); });
  }
  function calendar(year, rest) {
    // 월과 일 네 자리가 있는 날짜이면 Date, 아니면 null
    const month = Number(rest.slice(0, 2)) - 1, day = new Date(year, month, Number(rest.slice(2, 4)));
    return day.getMonth() === month && day.getDate() === Number(rest.slice(2, 4)) ? day : null;
  }
  function born(digits) {
    // 주민등록번호 앞자리의 생년월일이 100년 전부터 오늘 사이인지 (법인등록번호와 상품 번호는 대개 여기서 걸러진다)
    const year = ("3478".indexOf(digits[6]) >= 0 ? 2000 : 1900) + Number(digits.slice(0, 2)), day = calendar(year, digits.slice(2, 6));
    return day !== null && year >= new Date().getFullYear() - 100 && day.getTime() <= Date.now();
  }
  function cardNamed(digits, said) {
    // 나누지 않고 적은 번호를 이름이나 주변 글(said)로 카드번호라고 볼 수 있는지
    const text = said.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
    return CARD_HEAD_RX.test(digits) ? CARD_NAME_RX.test(text) : !EPOCH_RX.test(digits) && CARD_SAID_RX.test(text);
  }
  function luhn(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i++) { const n = Number(digits[i]) * ((digits.length - i) % 2 === 0 ? 2 : 1); sum += n > 9 ? n - 9 : n; }
    return sum % 10 === 0;
  }
  function around(s, start, end, card) {
    // 번호의 이름이 적혔을 만한 앞뒤의 글 [앞 120자, 뒤 12자]. 같은 줄에서 다른 번호까지만 보고, 바로 앞에 무슨 번호인지 적었으면(접수번호 …) 그 말부터 본다. 줄에 번호만 있으면
    // 윗줄까지 본다. 카드번호는 뒤의 글을 괄호로 이어 적었을 때만 본다 (쿠폰 … 카드 할인과 중복 불가)
    const lines = s.slice(Math.max(0, start - 120), start).split("\n"), own = lines.pop();
    const upper = lines.length > 0 && !/[A-Za-z가-힣]/.test(own.replace(/<[^<>]{0,200}>/g, "")) ? lines.join("\n").replace(/\s+$/, "").split("\n").pop() + " " : "";
    const before = (upper + own).split(ANY_NUMBER_RX).pop(), after = s.slice(end, end + 12).split("\n")[0].split(ANY_NUMBER_RX)[0], named = Array.from(before.matchAll(/[가-힣A-Za-z]{2,}번호/g)).pop();
    if (named !== undefined) return [before.slice(named.index), ""];
    return card ? [before.slice(-40), /^\s?[(\[]/.test(after) ? after : ""] : [before, after];
  }
  function counts(name) {
    // 식별자, 크기, 시각을 적는 항목의 이름인지 (order_no, key). 카드나 전화를 뜻하는 낱말이 함께 있으면 아니다
    const list = nameWords(name);
    return (anyIn(list, COUNT_NAMES) || list.indexOf("key") >= 0 || list.indexOf("code") >= 0) && !anyIn(list, NUMBER_NAMES);
  }
  function cardSaid(near) {
    const list = nameWords(near.slice(-60)).filter(function (w) { return !/^\d+$/.test(w); });
    while (/^(?:no|num|number|value)$/.test(list[list.length - 1] || "")) list.pop();
    return /^(?:card|cardno|cardnumber|pan)$/.test(list[list.length - 1] || "") || CARD_KO_RX.test(near) || (near.match(/[\w가-힣]+/g) || []).some(function (w) { return CARD_NOUN_RX.test(" " + nameWords(w).join(" ") + " "); });
  }
  function numbers(text, name, plain) {
    // 주민등록번호·카드번호와 모양이 같은 번호 [{kind, sure, formed: 구분 기호로 나누었거나 검증 숫자가 맞는 번호인지, note: 확실하지 않은 까닭}]. 이름과 앞뒤의 글이 그 번호를
    // 뜻하거나, 네 자리씩 나눈 번호의 카드사 앞자리와 검증 숫자(Luhn)가 맞으면 확실하다. 붙여 적은 번호는 이름이 그 번호를 뜻할 때만 확실하다. 생년월일로 읽을 수 없는 번호는
    // 바로 앞의 말이 주민등록번호일 때만 그렇게 본다. plain: 붙여 적은 주민등록번호 열세 자리를 앞뒤의 글로도 본다
    const s = String(text), out = [];
    function said(words) { return " " + nameWords(words).join(" ") + " "; }
    function each(rx, card, judge) {
      for (const m of s.matchAll(rx)) {
        const end = m.index + m[0].length, near = around(s, m.index, end, card), before = NAME_BEFORE_RX.exec(s.slice(Math.max(0, m.index - 70), m.index));
        near[0] = String(name || "") + " " + (card ? "" : near[1] + " ") + near[0];
        out.push(judge(m[0].replace(/\D/g, ""), /^\d{4}(?:[- ]\d{4}){3}$|^\d{6}-/.test(m[0]), near[0], near[1], m[0],
          !/[\w.\-]/.test(s.charAt(m.index - 1)) && !/^(?:[\w\-]|\.\d)/.test(s.slice(end, end + 2)), before ? before[1] : (s.trim() === m[0] ? String(name || "") : "")));
      }
    }
    each(/\b\d{6}-?[1-4]\d{6}\b/g, false, function (digits, apart, near, _after, _raw, _alone, own) {
      const real = born(digits), clause = near.replace(/^[ .,;:|]+|[ .,;:|]+$/g, "").split(CLAUSE_END_RX).pop();
      if (!apart && !plain) return { kind: "rrn", sure: real && RESIDENT_NOUN_RX.test(said(own)), formed: false, note: "" };
      const sure = real ? RESIDENT_RX.test(said(near)) : apart && RESIDENT_NOUN_RX.test(said(clause));
      return { kind: "rrn", sure: sure, formed: apart, note: !sure && real ? RESIDENT_NOTE : "" };
    });
    each(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, true, function (digits, apart, before, after, raw, alone, own) {
      const known = (apart || alone) && CARD_PREFIX_RX.test(digits) && luhn(digits), named = (known || apart) && cardSaid(after + " " + before);
      if (!apart && counts(own)) return { kind: "card", sure: false, formed: false, note: "" };          // order_no=4539…
      const sure = apart ? known || named : named || cardNamed(digits, before + raw + after);
      return { kind: "card", sure: sure, formed: apart || known, note: sure ? "" : (apart ? (luhn(digits) ? CARD_FORM : CARD_NOTE) : (known ? CARD_ALONE : "")) };
    });
    // 열네다섯 자리 카드(Amex, Diners)는 다른 번호가 더 많은 자릿수라 바로 앞의 이름이 카드번호이고 검증 숫자가 맞을 때만 본다
    each(/\b3\d{3}[- ]?\d{6}[- ]?\d{4,5}\b/g, true, function (digits, _apart, _before, _after, _raw, alone, own) {
      const sure = alone && luhn(digits) && !counts(own) && cardSaid(own);
      return { kind: "card", sure: sure, formed: sure, note: "" };
    });
    return out;
  }
  function numbered(text, name, plain) { return numbers(text, name, plain).some(function (n) { return n.sure; }); }
  function bearer(text, rx) {
    // Bearer 뒤의 토큰. 이어 적은 이름=값 이 자격증명이 아닌 토큰이거나(tokenType=Bearer pageToken=…) 값에 공개용이라고 적힌 토큰이면 아니다
    const s = String(text);
    for (const m of s.matchAll(rx || BEARER_RX)) {
      const at = m.index + m[0].length;
      if (m[1] === undefined ? !(/^(?:pk\.)?eyJ/.test(s.slice(at, at + 6)) && publicAt(s, s.indexOf("eyJ", at))) : !otherToken(m[1])) return true;
    }
    return false;
  }
  function publicToken(text) {
    // 앱에 넣어 배포하도록 발급했음이 값에 적힌 토큰인지: Mapbox 의 공개 토큰(pk.), role 이 anon 인 JWT (checks/source_grep.py 의 public_token)
    const parts = text.split(".");
    if (parts.length !== 3) return false;
    try {
      const claims = JSON.parse(utf8(bytesOf(parts[1], false, 8192)));
      return claims !== null && typeof claims === "object" && (parts[0] === "pk" ? "u" in claims : claims.role === "anon");
    } catch (e) { return false; }      // JSON 이 아닌 값
  }
  function publicAt(s, at) {
    // s 의 at 에 있는 eyJ… 토큰이 공개용인지. 앞의 pk. 까지 읽는다
    const from = s.slice(Math.max(0, at - 3), at) === "pk." && !/[\w.\-]/.test(s.charAt(at - 4)) ? at - 3 : at, m = /^[\w\-]+(?:\.[\w\-]+){1,2}/.exec(s.slice(from, from + 16384));
    return m !== null && publicToken(m[0]);
  }
  function tokens(text) {
    // 글에 있는 JWT 마다 로그인에 쓰는 것인지. 공개용이라고 적힌 토큰은 false 이다
    const s = String(text);
    return s.indexOf("eyJ") < 0 ? [] : Array.from(s.matchAll(JWT_RX), function (m) { return !publicAt(s, m.index); });
  }
  function jwt(text) { return tokens(text).some(Boolean); }
  function publicValue(text) {
    const bare = text.replace(/^Bearer\s+/i, "");
    return PUBLIC_KEY_RX.test(bare) || (/^(?:pk\.)?eyJ/.test(bare) && publicToken(bare.replace(/[.=]+$/, "")));
  }
  function listed(same) { const list = (xr.params || {}).pii_markers; return Array.isArray(list) && list.some(function (v) { return same(String(v).trim()); }); }      // 점검자가 등록한 값에 있는지
  function registered(text) {
    // 점검자가 등록한 값(네 자 이상)이 글에 있는지. 더 긴 낱말이나 번호의 일부는 아니다
    const low = text.toLowerCase();
    return listed(function (v) {
      if (v.length < 4) return false;
      return [v.toLowerCase()].concat(/^\d[\d\-. ]{6,}\d$/.test(v) ? v.replace(/\D/g, "") : []).some(function (form) {      // 번호는 구분 기호를 뺀 글도 본다
        for (let at = low.indexOf(form); at >= 0; at = low.indexOf(form, at + 1)) {
          if (!/^[a-z0-9]{2}$/.test(low.charAt(at - 1) + form[0]) && !/^[a-z0-9]{2}$/.test(form[form.length - 1] + low.charAt(at + form.length))) return true;
        }
        return false;
      });
    });
  }
  function phoneDigits(text) { return text.replace(/\D/g, "").replace(/^(?:00)?820?(?=1)/, "0"); }
  function userNumber(path) {
    // 전화번호의 이름이 사용자의 것이라고 말하는지 (user_phone, user 안의 phone). 전화번호라는 말뿐인 이름은 그것을 담은 객체나 표의 이름을 본다
    for (const part of String(path).split(/[.?]/).reverse()) {
      const list = nameWords(part.replace(/(?:휴대폰|전화)[ _]?번호|휴대폰/g, "")).filter(function (w) { return !/^\d+$/.test(w) && !PHONE_WORDS.has(w); });
      const plain = list.every(function (w) { return USER_MATES.has(w); });
      if (!plain || anyIn(list, USER_WORDS)) return plain;
    }
    return false;
  }
  function phones(text, name) {
    // 휴대폰번호마다 사용자의 번호인지. 번호만으로는 고객센터의 번호와 구분할 수 없으므로 점검자가 등록한 번호이거나 이름이 사용자를 뜻할 때만 확실하다. name: 값의 이름. 번호 바로 앞에
    // 이름을 적었으면 그 이름부터 본다
    const s = String(text), whole = name || "";
    return Array.from(s.matchAll(PHONE_RX), function (m) {
      if (listed(function (v) { return PHONE_FORM_RX.test(v) && phoneDigits(v) === phoneDigits(m[0]); })) return true;
      const before = s.slice(Math.max(0, m.index - 120), m.index), said = PHONE_NAME_RX.exec(before), owner = said && PHONE_OWNER_RX.exec(before);
      return userNumber(said ? (owner ? owner[1] : whole) + "." + said[1] : whole);
    });
  }
  function userPhone(text, name) { return phones(text, name).some(Boolean); }
  function evident(text, name) {
    // 모양과 이름만으로 민감하다고 아는 값이 있는지: JWT, Bearer 토큰, 사용자의 휴대폰번호, 이메일, 확실한 주민등록번호·카드번호, 점검자가 등록한 값
    const s = String(text);
    return jwt(s) || bearer(s) || registered(s) || userPhone(s, name) || (s.indexOf("@") >= 0 && EMAIL_RX.test(s)) || numbered(s, name);
  }
  function looksSecret(value) {
    // 글자 종류가 섞인 한 덩어리이거나 네 자리 이상의 숫자. 낱말·문장·주소·자리표시자·시각은 아니다
    const text = value.trim().slice(0, 400);
    if (text.length < 4 || (text.length < 8 && Array.from(text).length < 4) || /\s/.test(text) || HOLDER_RX.test(text) || LINK_RX.test(text) || EPOCH_RX.test(text) || CLASS_NAME_RX.test(text)) return false;
    return !WORDS_RX.test(text) || (text.length >= 16 && (text.match(/[a-z][A-Z]/g) || []).length >= 3);
  }
  function opaque(value) {
    // 임의로 만든 값(토큰, 키, 해시)의 모양: 글자와 숫자가 자주 바뀌는 16자 이상의 한 덩어리
    const text = value.trim().slice(0, 400);
    if (text.length < 16 || !looksSecret(text) || /^\d{4}[\-\/.]\d{2}[\-\/.]\d{2}/.test(text)) return false;
    const runs = text.match(LETTER_RUN_RX) || [];
    return /^\d+$/.test(text) || (runs.length > 0 && runs.join("").length <= 3.5 * runs.length);
  }
  function bytesOf(text, hex, most) {
    // 16진수나 base64 로 적은 앞 400자(most)의 바이트
    const out = [];
    let bits = 0, held = 0;
    for (let i = 0; i < text.length && i < (most || 400); i++) {
      const v = hex ? parseInt(text[i], 16) : B64.indexOf(text[i] === "-" ? "+" : (text[i] === "_" ? "/" : text[i]));
      if (v < 0) break;      // 끝의 채움 문자
      held = ((held << (hex ? 4 : 6)) | v) & 0xffff;
      bits += hex ? 4 : 6;
      if (bits >= 8) { bits -= 8; out.push((held >> bits) & 0xff); }
    }
    return out;
  }
  function readable(bytes, cut) {
    // 바이트가 글(UTF-8, 제어 문자 없음)인지. 임의의 값은 대개 앞의 몇 바이트에서 끝난다. cut: 뒤가 잘린 자료
    let more = 0, lead = 0;
    for (const byte of bytes) {
      if (more > 0 ? (byte & 0xc0) !== 0x80 || (lead === 0xc2 && byte < 0xa0) : ((byte < 0x20 && byte !== 9 && byte !== 10 && byte !== 13) || byte === 0x7f || (byte >= 0x80 && byte < 0xc2) || byte > 0xf4)) return false;
      lead = byte;
      more = more > 0 ? more - 1 : (byte < 0x80 ? 0 : (byte < 0xe0 ? 1 : (byte < 0xf0 ? 2 : 3)));
    }
    return more === 0 || cut;
  }
  function utf8(bytes) { return decodeURIComponent(bytes.map(function (b) { return "%" + (b < 16 ? "0" : "") + b.toString(16); }).join("")); }
  function base64Text(text) { return readable(bytesOf(text, false), text.length > 400); }
  function plainOf(text) {
    // base64 로 적은 짧은 글을 푼 글. 풀리지 않거나 글이 아니면 빈 문자열
    if (text.length > 400 || !/^[A-Za-z0-9+\/_\-]{6,}={0,2}$/.test(text) || text.replace(/=+$/, "").length % 4 === 1 || !base64Text(text)) return "";
    const plain = utf8(bytesOf(text, false));
    return Array.from(plain).length >= 4 ? plain : "";
  }
  const ONE_BLOCK_RX = /^(?=.{8,16}$)(?:[A-Za-z0-9+\/]{4})+(?:[A-Za-z0-9+\/]{3}=|[A-Za-z0-9+\/]{2}==)$/;      // 12바이트까지의 base64: 짧은 PIN 을 DES 나 CTR 로 암호화한 값
  const CUT_HASH_RX = /^(?:(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{6,15}|(?=\d*[A-F])(?=[A-F]*\d)[0-9A-F]{6,15}|[0-9A-Fa-f]{4,}\*{2,}[0-9A-Fa-f]{2,})$/;      // 앞부분만 적은 해시, 가운데를 가린 해시
  function hashedValue(text) {
    // 비밀번호를 해시하거나 암호화한 결과: 해시 함수의 표기, 16진수·base64 해시, 그 앞뒤에 솔트·반복 횟수를 이어 적은 값(반복:솔트:해시).
    // 채움(=)이 없으면 해시의 길이(16·20·28바이트)이거나 40자 이상일 때만 본다. 24자나 32자는 임의로 만든 비밀번호일 때가 많다
    return HASH_RX.test(text) || text.split(/[:$.|]/).some(function (part) {
      if (part.length < 22) return false;
      return DIGEST_HEX_RX.test(part) || (B64_RX.test(part) && part.replace(/=+$/, "").length % 4 !== 1 && (part.endsWith("=") || (/^(?!0x)(?:.{22}|.{27}|.{38}|.{40,})$/.test(part) && opaque(part))) && !base64Text(part));
    });
  }
  function binarySize(part) {
    // 16진수나 base64 로 적은, 글이 아닌 자료의 바이트 수. 그런 표기가 아니거나 번호·OTP 비밀키(base32)이거나 풀면 읽을 수 있는 글이면 0
    const hex = part.length >= 16 && HEX_RX.test(part), body = part.replace(/=+$/, "");
    if (/^\d+$/.test(part) || (!hex && (/^(?:[\d\s\-]+|[A-Z2-7]{16,})$/.test(part) || !B64_RX.test(part) || body.length % 4 === 1))) return 0;
    return readable(bytesOf(part, hex), part.length > 400) ? 0 : (hex ? part.length / 2 : Math.floor(body.length * 3 / 4));
  }
  function listedBytes(text) {
    // 바이트 배열을 숫자로 적은 값([-75, -38, …])이면 그 바이트, 아니면 null
    if (text.length > 4096 || !/^\[\s*-?\d{1,3}(?:\s*,\s*-?\d{1,3}){7,}\s*\]$/.test(text) || /-?\b0\d/.test(text)) return null;
    const list = text.slice(1, -1).split(",").map(Number);
    return list.every(function (n) { return n >= -128 && n <= 255; }) ? list.map(function (n) { return n & 255; }) : null;
  }
  function shaped(text) {
    // 16진수나 base64 로 적었다고 볼 수 있는 글인지. 낱말을 이어 붙인 글은 아니다
    const n = text.length;
    return HEX_RX.test(text) || /[+\/=]/.test(text) || (opaque(text) && (n % 4 === 0 || n === 22 || n === 27 || n === 38 || n >= 40));
  }
  // 이름이 암호문·해시라고 말하는 값이 정말 그런 모양인지. chosen: 원문이 짧은 값(비밀번호, 번호). 사람이 정한 긴 비밀번호도 base64 에 쓰는 글자로만 되어 있을 수 있다
  function madeShape(text, chosen) {
    if (chosen && ONE_BLOCK_RX.test(text)) return plainOf(text) === "";
    const size = shaped(text) ? binarySize(text) : 0;
    return size >= (chosen ? (HEX_RX.test(text) ? 8 : 16) : 32) || size === 16 || size === 28;      // 한 블록, IV 와 태그를 붙인 짧은 암호문
  }
  function issuedHead(head) {
    // 서버가 만든 토큰의 앞부분인지: 앞 세 바이트가 0 이거나, 글이 있거나, 길이를 적고 그만큼의 글을 적었다(protobuf)
    return !head.slice(0, 3).some(Boolean) || /[\x20-\x7e]{7}/.test(String.fromCharCode.apply(null, head)) || head.some(function (size, at) {
      return at > 0 && size >= 3 && size < head.length - at && (head[at - 1] & 7) === 2 && head.slice(at + 1, at + 1 + size).every(function (c) { return c > 0x20 && c < 0x7f; });
    });
  }
  function joinedShape(whole, parts, chosen) {
    // IV 와 암호문(과 인증 태그)을 이어 적은 값인지. 둘로 된 값은 IV 가 앞에 있을 때만 그렇게 본다: 키:비밀값, 세션:토큰 도 임의의 값 둘을 이은 것이다
    const sizes = parts.map(binarySize), vectors = sizes.filter(function (n) { return n === 12 || n === 16; }).length;
    if (chosen && (parts.length === 3 || parts.length === 4) && vectors >= 2) {      // 인증번호나 PIN 의 암호문은 몇 바이트뿐이다
      return parts.every(function (p, i) { return sizes[i] > 0 || /^[A-Za-z0-9+\/_\-]{6,}={0,2}$/.test(p) || HEX_RX.test(p); });
    }
    if (parts.length < 2 || parts.length > 4 || vectors === 0 || Math.min.apply(null, sizes) < 12 || sizes.reduce(function (a, b) { return a + b; }) < 28) return false;
    const issued = whole.indexOf(".") >= 0 && !/[+\/=]/.test(whole) && ISSUED_SIZES.indexOf(sizes[sizes.length - 1]) >= 0;      // 식별자.비밀값
    return chosen || parts.length > 2 || ((sizes[0] === 12 || sizes[0] === 16) && sizes[1] >= 28 && !issued);
  }
  function cipherShape(value, beside, chosen, made) {
    // 암호화한 결과의 모양: 암호문이라고 적은 표기, IV 와 암호문을 이어 적은 값, 토큰의 크기가 아닌 표준 base64·16진수 덩어리. 같은 크기의 토큰과 암호문은 값만으로 가를 수
    // 없어 암호문으로 보지 않는다. beside: 이름이 암호문을 뜻해 크기를 가리지 않는다. chosen: 원문이 짧은 값의 이름, made: 임의의 바이트를 그대로 비밀값으로 쓰는 이름(DB 비밀번호)
    const text = value.replace(/^[\x22\x27]+|[\x22\x27]+$/g, "");
    let body = text.trim();
    if (SEALED_RX.test(body)) return true;
    if (/%(?:2[BbFf]|3[Dd])/.test(body)) { try { body = decodeURIComponent(body); } catch (e) { /* % 를 그대로 쓴 값 */ } }
    const listed = listedBytes(body);
    if (listed !== null && listed.length >= 16) return !readable(listed, false);
    const wrapped = text.indexOf("\n") >= 0;      // 안드로이드의 Base64.DEFAULT 는 줄을 나누고 끝에도 줄바꿈을 붙인다
    let whole = body.replace(/\r?\n/g, ""), parts = whole.length <= 4096 ? whole.replace(/^\[+/, "").split(JOINT_RX).filter(Boolean) : [whole];
    if (parts.length === 1 && /[+\/=]/.test(whole)) parts = whole.split(/[-_]/).filter(Boolean);      // 표준 base64 에는 - 와 _ 가 없다
    if (parts.length > 1 && /^[vV]?\d{1,2}$/.test(parts[0])) parts = parts.slice(1);      // v1:IV:암호문
    if (parts.length !== 1) return joinedShape(whole, parts, chosen || beside);
    whole = parts[0];
    if (beside) return madeShape(whole, chosen);
    const size = binarySize(whole);
    if (HEX_RX.test(whole)) return size > 64;
    if (size < 28) return false;
    if (/[-_]/.test(whole) || !(wrapped || /[+\/]|=$/.test(whole))) return bytesOf(whole.slice(0, 4), false)[0] === 0x80 && size >= 73 && size % 16 === 9;      // Fernet: 판, 시각, IV, 암호문, HMAC
    if (ISSUED_SIZES.indexOf(size) >= 0 && (!wrapped || (made && KEY_SIZES.indexOf(size) >= 0))) return false;
    return !issuedHead(bytesOf(whole.slice(0, 32), false)) && (chosen || wrapped || size % 16 === 0 || size >= 44);
  }
  function maskRun(value) {
    // 일부를 가린 값에서 가린 자리. 가리지 않은 토큰이 함께 있으면(서*늘|<토큰>) null
    const text = value.slice(0, 4096), run = MASK_RUN_RX.exec(text) || (MASKED_DATA_RX.test(text) ? /[xX]{4,}/.exec(text) : null);
    return run === null || text.split(/[*•\u25cf∙·\u25cb■＊|,;\s]+/).some(function (p) { return p.length >= 16 && opaque(p); }) ? null : run;
  }
  function wordEnd(list) { return list.slice().reverse().find(function (w) { return !/^\d+$/.test(w) && w !== "v"; }) || ""; }      // password2, token_v3
  // 이름 뒤에 붙어도 비밀값 자체를 뜻하는 말: accountNumberValue, 비밀번호 확인, 주민등록번호2
  const PLAIN_ENDS = words("value val plain plaintext raw text str string original new old current cur prev previous saved last temp tmp confirm again repeat");
  const KO_NOUN_RX = /(비밀번호|패스워드|비번|암호|핀번호|주민(?:등록)?번호|계좌번호|계좌|카드번호|인증번호|토큰|인증키)\d*(?:값|원문|평문|원본|확인)?\d*$/;      // 띄어 적은 이름(핀 번호)은 붙여서 본다
  function koNoun(list) { return (KO_NOUN_RX.exec(list.join("")) || ["", ""])[1]; }
  function coreWords(list) {
    let to = list.length;
    while (to > 1 && (PLAIN_ENDS.has(list[to - 1]) || /^\d+$/.test(list[to - 1]))) to--;
    return list.slice(0, to);
  }
  function digitName(all) {
    if (/^(?:주민|계좌|카드|인증번호)/.test(koNoun(all))) return true;
    const list = coreWords(all), said = " " + list.filter(function (w) { return !/^\d+$/.test(w); }).join(" ") + " ";
    return list.indexOf("key") < 0 && !anyIn(list, TOKEN_WORDS) && (CARD_NOUN_RX.test(said) || DIGIT_NAME_RX.test(said));
  }
  function endsSecret(list) {
    // 이름이 비밀값 자체를 뜻하는 말로 끝나는지 (user_password, 비밀번호). password_label, token_expires_in 은 아니다
    const end = wordEnd(list);
    if (end === "id" || end === "code") return SECRET_CODE_RX.test(" " + list.join(" ").replace(/(?: \d+)+$/, ""));      // password_field_id, pin_error_code
    return (SECRET_ENDS.has(end) && !STATE_NAMES.has(end)) || SECRET_END_RX.test(end) || koNoun(list) !== "";
  }
  function wrappedKey(value) {
    // 암호화한 키의 크기인지. DER 로 적은 개인키(0x30)와 글자·숫자로만 된 비밀값은 원문이다
    const text = value.replace(/\r?\n/g, "");
    return /[+\/=]/.test(text) && !/[-_]/.test(text) && WRAPPED_SIZES.indexOf(binarySize(text)) >= 0 && bytesOf(text.slice(0, 4), false)[0] !== 0x30;
  }
  // 이름에서 암호화나 해시를 뜻하는 우리말. 미암호화, 암호화 전, 암호화 실패, 암호화 통신은 값을 암호화했다는 말이 아니다
  const SEALED_KO = "(?<![미비])(?:암호화(?!폐|용|\\s?키)|해시|마스킹)(?!\\s?(?:(?:이?전|안)(?![가-힣])|없이|하지|할|실패|통신|모듈|대상|해제))";
  const SAID_KO_RX = new RegExp(SEALED_KO + "(?:된|한|값)?", "g"), SEALED_KO_RX = new RegExp(SEALED_KO);
  function bareWord(word) { return word.replace(SAID_KO_RX, "").replace("암호화용", "").replace(/^[비미]암호화/, ""); }
  function chosenName(name) {
    // 사람이 정하는 값(비밀번호, PIN)의 이름인지. 암호 키로 쓰는 passphrase 와 key 는 16진수나 base64 여도 비밀값 그대로이다
    const list = nameWords(name).filter(function (w) { return !SEALED_NAMES.has(w); }).map(bareWord);
    return !anyIn(list, KEY_WORDS) && (/^(?!.*암호화(?!폐)).*(?:비밀번호|패스워드|비번|암호|핀번호)\d*(?:값|원문|평문|원본|확인)?\d*$/.test(list.join("")) || list.some(function (w) { return /^(?:pin|pincode|passcode|pass)$|(?:password|passwd|pwd|pw|pswd)$/.test(w); }));
  }
  function typedName(name, list) { return endsSecret(list) && (chosenName(name) || list.indexOf("passphrase") >= 0 || list.indexOf("phrase") >= 0 || list.indexOf("secret") >= 0 || list.indexOf("credential") >= 0 || list.indexOf("credentials") >= 0); }      // 값이 낱말이나 문장, 날짜일 수도 있는 이름
  function when(text) { return text.length <= 64 && (WHEN_RX.test(text) || WHEN_TEXT_RX.test(text)); }
  function tellsWhen(name, list) {
    // 시각을 뜻하는 말로 끝나는 이름인지 (passwordExpiresOn, token_updated_at, 비밀번호 변경일)
    const all = list[list.length - 1] === "on" ? list.slice(0, -1) : list;
    return (all.length > 1 && TIME_NAMES.has(all[all.length - 1])) || /(?:변경|만료|등록|수정|생성|발급|갱신)[ _]?(?:일|일시|일자|시각)$/.test(String(name).trim());
  }
  function hashCode(text) {
    // hashCode() 의 결과로 보이는 정수인지. 여덟 자리까지와 차례대로 적은 숫자는 사람이 정한 비밀번호일 수 있다
    return /^-\d{4,19}$/.test(text) || (/^(?!123456789|987654321)[1-9]\d{8,9}$/.test(text) && Number(text) < 2147483648);
  }
  function sealedKey(name) {
    // 이름이 암호화하거나 해시한 값이라고 말하는지. enc_key 와 session_enc_key 는 암호화한 키가 아니라 암호화에 쓰는 키일 때가 많고, enc_api_key 는 암호화한 값, api_key_hash 는 키의 해시이다
    const list = nameWords(name), last = Math.max.apply(null, list.map(function (w, i) { return SEALED_NAMES.has(w) ? i : -1; }));
    const first = list.findIndex(function (w) { return SEALED_NAMES.has(w); }), issued = list.findIndex(function (w) { return w === "api" || w === "session"; }), key = list.lastIndexOf("key");
    return (last >= 0 && (last > key || list.indexOf("encrypted") >= 0 || list.indexOf("sealed") >= 0 || first < issued)) ||
      (SEALED_KO_RX.test(name) && (key < 0 || issued >= 0 || !/암호화(?![된한값]).*key/i.test(name)));
  }
  // 암호화나 해시라고 적은 이름 옆에 값 대신 적는 글: 판 번호(v1.2), 키의 이름(KEY_ALIAS_1), 128 같은 길이, 크기와 걸린 시간(120000 iterations, 180ms, 64 MiB, 50%), 시각과 날짜, 메모리 주소
  const SEAL_UNIT = "(?:ms(?:ec)?|millis|[u\u00b5\u03bc]s|[KMGkm]i?[Bb]|bits?|bytes?|blocks?|(?:k )?(?:rounds?|iterations?|iters?)|ops/s|times|chars?|digits?|seconds?|회|초|비트|바이트|자리)(?![\\w가-힣])";
  const SEAL_COUNT = "\\d{1,9}(?:[.,]\\d{1,6})?(?: ?" + SEAL_UNIT + "|k? " + SEAL_UNIT + "|%|[nu\u00b5\u03bc]s|s|secs?|mins?|B)";
  const SEAL_SETTING_RX = new RegExp("^(?:v?\\d{1,3}(?:\\.\\d{1,3}){1,3}|[A-Z]{2,}(?:_[A-Z]{2,})+_\\d{1,3}|128|160|192|224|256|384|512|[~+<(]{0,3}" + SEAL_COUNT + "(?:[~\\-]" + SEAL_COUNT + ")?[)!.]{0,3}" +
    "|\\d{1,2}:\\d{2}(?::\\d{2}(?:[.,]\\d{1,9})?)?|\\d{1,2}/\\d{1,2}/\\d{4}|20\\d{6}T\\d{6}Z?|0x[0-9A-Fa-f]{1,16}|\\$2[abxy]?\\$\\d{2}\\$?)$");
  // 알고리즘 뒤에 띄어 적은 반복 횟수와 설정: PBKDF2/120000, bcrypt/12, scrypt(N=16384
  const SEAL_TIMES_RX = /(?<=[\/\-_:, $(])(?:[A-Za-z]{1,2}=\d{1,9}|\d{1,2}|\d{2,7}00)(?=$|[\/\-_:, $)])/g;
  // 값이 들어갈 자리와 코드의 식, 객체를 출력한 글: #{encPassword, \(encPw), ^[a-f0-9]{64}$, required|min:8, @+id/et_pw, bcryptjs@2.4.3, EncryptedValue@6f1a2b, byte[32], Optional<Data>
  const SEAL_FORM_RX = new RegExp("^(?:[#$]\\{.*|\\\\\\(\\w+\\)|\\^.*\\$|[A-Za-z_]+(?::\\d+)?(?:\\|[A-Za-z_]+(?::\\d+)?)+|@\\+?(?:id|string|layout)/[\\w.]+|%5B\\w+%5D|[a-z][\\w\\-]*@v?\\d+(?:\\.\\d+){1,3}" +
    "|(?=[A-Z]\\w*[a-z]\\w*[A-Z])\\w+@[0-9a-f]{5,8}|[@:$]p?\\d{1,3}|\\w+\\[\\d{0,9}\\]|[A-Z]\\w*<[\\w<>, ?]*>\\??|\\w+:)$");
  const SEAL_STATE_RX = /^[A-Za-z]+(?:[\-_ ][A-Za-z]+)*[\-_:# ]\d{1,3}$/;      // error-14
  // 알고리즘과 방식의 이름, 그 사이에 쓰는 말. 한 글자(x, k)는 따로 적었을 때만 본다. SEAL_LONG 보다 긴 글은 나누는 방법이 많아 보지 않는다(pbewithhmacsha 는 14자)
  const SEAL_LONG = 24, SEAL_WORD_RX = new RegExp("^(?:(?:pbkdf|pbes?|hkdf|argon|[bs]?crypt|[hckg]mac|sha|shake|keccak|md|ripemd|whirlpool|blake|lsh|crc|murmur|aes|aria|seed|lea|hight|desede|des|rsa|ec(?:dsa|ies|dh|c)?|eddsa|ed|sm|rc|blowfish|twofish|camellia|x?chacha|x?salsa|poly|salt(?:ed)?|pepper|iterations?|rounds?|cost" +
    "|scram|gcm|cbc|ecb|ctr|cfb|ofb|ccm|siv|xts|oaep|pss|pkcs|(?:no)?padding|mgf|ntlmv?|hs|base|hex|tink|tls|with|and|bits?)+[bdikpxv]?|id|[a-z])$");
  const SEAL_SIZES = words("1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 20 32 64 128 160 192 224 256 320 384 448 512 521 1024 1305 2048 3072 4096 16384 25519 32768 65536");
  // 알고리즘의 이름에 바로 이어 적는 숫자: AES256, SHA-256, RSA2048. 맞지 않는 숫자(Des1024)나 숫자를 붙여 적지 않는 말(salt256, cost12)이면 사람이 정한 글일 수 있다
  const SEAL_NUMBERS = [["aes|aria|lea|camellia|twofish", "128 192 256"], ["seed|hight", "64 128 256"], ["desede", "112 168"], ["des", "56 64"], ["blowfish", "128 256 448"],
    ["ripemd", "128 160 256 320"], ["sha|shake|keccak|lsh|[hckg]mac|hkdf|hs", "1 2 3 128 160 224 256 384 512"], ["md", "2 4 5"], ["blake", "2 3 256 512"],
    ["crc|murmur", "2 3 16 32 64 128"], ["rsa", "512 1024 2048 3072 4096"], ["ec(?:dsa|ies|dh|c)?", "192 224 256 384 521"], ["ed|eddsa", "25519 448"], ["sm|rc", "2 3 4 5 6"],
    ["chacha|salsa", "8 12 20"], ["poly", "1305"], ["pbkdf|pbes?|ntlmv?|mgf|tls", "1 2"], ["pkcs", "1 5 7 8 12"], ["argon", "2"], ["id", "13"], ["base", "16 32 64"],
    ["gcm|cbc|ecb|ctr|cfb|ofb|ccm|siv|xts|oaep|pss", "1 8 16 64 128 192 256"]].map(function (row) { return [new RegExp("(?:" + row[0] + ")$"), words(row[1])]; });
  function sealMethod(text) {
    // 글 전체가 암호화나 해시 방식의 이름인지: SHA-256, AES/CBC/PKCS5Padding, PBKDF2WithHmacSHA256. 숫자까지 그 방식의 크기와 맞아야 한다
    const low = text.toLowerCase().replace(SEAL_TIMES_RX, ""), parts = low.match(/[a-z]+|\d+/g) || [];
    return /^[A-Za-z0-9\-_/ ,+.:()$=]+$/.test(text) && parts.some(function (p) { return /^[a-z]{2}/.test(p); }) && parts.every(function (p) { return /^\d/.test(p) ? SEAL_SIZES.has(p) : p.length <= SEAL_LONG && SEAL_WORD_RX.test(p); }) &&
      !/^(?!3des|\d+(?:bits?)?(?![a-z]{2}))\d+[a-z]{2}/.test(low) && Array.from(low.matchAll(/([a-z]{2,24})([-_ ]?)(\d+)/g)).every(function (m) {
        const row = SEAL_NUMBERS.find(function (r) { return r[0].test(m[1]); });
        return row !== undefined ? row[1].has(m[3]) : m[2] !== "";
      });
  }
  function sealedNamed(name) { return nameWords(name).some(function (w) { return SEALED_NAMES.has(w) && !SEAL_PARTS.has(w); }) || SEALED_KO_RX.test(name); }
  function endsSealed(name) {
    // 이름이 암호화나 해시를 뜻하는 말로 끝나는지 (password hash, 비밀번호 암호화). 그 뒤에는 결과 대신 상태나 걸린 시간을 적기도 한다
    const last = nameWords(name).pop() || "";
    return (SEALED_NAMES.has(last) && !SEAL_PARTS.has(last)) || Array.from(last.matchAll(SAID_KO_RX)).some(function (m) { return m.index + m[0].length === last.length; });
  }
  function aboutSeal(name, text) {
    // 원문이 아니라 암호화하거나 해시한 방법을 적은 글인지: PBKDF2-SHA256, SEED/CBC/PKCS5Padding, 120000 iterations, ~180ms. 끝의 ! 는 이름이 암호화나 해시라는 말로 끝날 때만 문장의 끝으로 본다
    if (text.endsWith("=") && text.length <= 24 && STATE_WORDS.has(plainOf(text).toLowerCase())) return true;      // UkVEQUNURUQ=: 값 대신 적는 REDACTED
    if (text.length > 60) return false;
    if (SEAL_SETTING_RX.test(text) || SEAL_FORM_RX.test(text) || (SEAL_STATE_RX.test(text) && nameWords(text).every(function (w) { return /^\d+$/.test(w) || STATE_WORDS.has(w); }))) return true;
    const said = /^([A-Za-z_]{2,30}):-?\d{1,3}$/.exec(text);      // len:8. 앞의 말이 설정이나 상태의 이름일 때만 본다 (Kim:7 은 아니다)
    return (said !== null && (ABOUT_RX.test(text) || nameWords(said[1]).every(function (w) { return STATE_WORDS.has(w); }))) || sealMethod(endsSealed(name) ? text.replace(/!+$/, "") : text);
  }
  function unread(name, value) {
    // 비밀값의 이름이지만 평문이라고 볼 수 없는 값의 까닭(증적에 적는 말). 평문이거나 가를 수 없으면 빈 문자열
    const list = nameWords(name), text = String(value).trim();
    if (list.length === 0 || text === "") return "";
    if (SEAL_PARTS.has(list[list.length - 1])) return SEAL_PART_NOTE;
    if (maskRun(text) !== null || (text.length <= 100 && VALUE_HOLDER_RX.test(text))) return MASKED_NOTE;
    if (publicValue(text)) return PUBLIC_NOTE;
    const keyed = list.indexOf("key") >= 0 && list.indexOf("api") < 0 && list.indexOf("session") < 0, plain = list.filter(function (w) { return !SEALED_NAMES.has(w); }).map(bareWord).filter(Boolean);
    // sk-proj-…, xoxb-… 처럼 발급한 곳을 적은 값은 암호문이 아니다
    const marked = sealedKey(name) && !(list.indexOf("api") >= 0 && /^(?!(?:enc|aes|rsa|kms|iv|ct)[-_])[a-z]{2,6}[-_][A-Za-z0-9]/.test(text));
    const closed = marked || (/암호화(?![된한값]).*key/i.test(name) && [0, 16, 24, 32].indexOf(binarySize(text)) < 0);      // 암호화 secretKey: 키로 쓰는 크기가 아니면 암호화한 값이다
    const hashed = marked && (anyIn(list, HASH_NAMES) || /해시/.test(name)), numbered = digitName(plain), typed = chosenName(name), chosen = numbered || typed, wrapping = anyIn(list, DB_KEY_WORDS);
    if (HASH_RX.test(text) || (hashed && (hashedValue(text) || madeShape(text, chosen) || CUT_HASH_RX.test(text) || (hashCode(text) && (!numbered || text[0] === "-"))))) return HASH_NOTE;
    const about = list.indexOf("encrypted") >= 0 || list.indexOf("sealed") >= 0 || list.indexOf("enc") >= 0;      // enc_api_key: 키로 쓸 수 없는 크기이면 암호화한 키이다
    const sealed = closed || !keyed ? cipherShape(String(value), closed, chosen, wrapping || list.indexOf("passphrase") >= 0 || list.indexOf("secret") >= 0)
      : (about && binarySize(text) >= 40 && binarySize(text) !== 64 && shaped(text)) || SEALED_RX.test(text) || (/[:.,|;#@\]]|=(?=[A-Za-z0-9+\/])/.test(text) && cipherShape(text)) || wrappedKey(text);
    if (sealed || (numbered && madeShape(text, true))) return closed || keyed || chosen || SEALED_RX.test(text) || !B64_RX.test(text.replace(/\s/g, "")) ? SEALED_NOTE : BLOB_NOTE;
    if (typed && !wrapping && hashedValue(text)) return HASH_NOTE;      // DB 비밀번호는 임의의 바이트를 base64 로 적은 키일 때가 많다
    if (/^\d{6}-?\d?$/.test(text) && RESIDENT_RX.test(" " + plain.join(" ") + " ") && born((text.replace("-", "") + "1").slice(0, 7))) return FRONT_NOTE;      // 뒷자리 일곱 숫자는 날짜가 아니다
    if ((text.length <= 64 && typedName(name, list) && (aboutText(list, text) || (/\d/.test(text) && sealMethod(text)))) || (sealedNamed(name) && aboutSeal(name, text))) return WORDS_NOTE;      // password_hash=SHA-256: 값 대신 적은 방법
    const end = list[list.length - 1], said = end.split(SAID_KO_RX).length > 1, ends = !/ hash code$/.test(" " + list.join(" ")) && (endsSecret(list) || (said ? chosenName(name) : !SEALED_NAMES.has(end) && endsSecret(plain)));      // enc_pin_code, pin_md5
    // 서버가 임의로 만드는 토큰은 숫자 몇 자리일 수 없다
    if (/^\d{4,15}$/.test(text) && ((text.length <= 8 && /(?: (?:\w*token|jwt|bearer|authorization|sess(?:ion)?(?: ?id)?)|토큰) (?:\d+ )*$/.test(" " + coreWords(plain).join(" ") + " ")) || (!ends && list.length > 1 && !DIGIT_NOUN_RX.test(list.join("_")))) && !tellsWhen(name, list)) return COUNT_NOTE;
    if (list.length > 1 && !ends && when(text)) return DATE_NOTE;
    const visit = SESSION_NUMBER_RX.test(text) && anyIn(list, SESSION_NAMES) && !anyIn(list, LOGIN_SESSION);
    return !(visit || kindless(name, plain)) || STATED_RX.test(text) || listed(function (v) { return v === text; }) ? "" : (visit ? SESSION_NOTE : KIND_NOTE);
  }
  // 무엇에 쓰는 토큰인지 우리말로 적은 이름, 값이 로그인 토큰의 형식이라 이름을 보지 않는 값
  const KIND_KO_RX = /(?<![미비])(?:액세스|엑세스|접근|리프레시|갱신|로그인|인증|세션|(?<![A-Za-z])(?:access|refresh|login|auth|session))[\s_\-]?토큰/i, STATED_RX = /^(?:(?:bearer|basic)\s+\S|eyJ[\w\-]{10,}\.[\w\-]{10,})/i;
  function tokenId(name) {
    // 토큰 자체가 아니라 토큰을 가리키는 번호의 이름인지 (token_id, accessTokenId). id_token 은 토큰이다
    const list = nameWords(name).filter(function (w) { return !/^\d+$/.test(w); });
    return list.length > 1 && list[list.length - 1] === "id" && list[list.length - 2].endsWith("token");
  }
  function kindless(name, plain) {
    // 이름이 토큰, 세션, auth 라고만 하고 무엇에 쓰는지 말하지 않는지 (token, user_token, session). access_token, login_session 과 쿠키의 이름은 아니다
    const core = coreWords(plain).filter(function (w) { return !/^\d+$/.test(w); }), said = " " + core.join(" ");
    if (tokenId(name)) return true;
    if (KIND_KO_RX.test(name) || otherToken(name)) return false;
    if (/토큰$| tokens?$/.test(said)) return !core.some(function (w) { return !TOKEN_WORDS.has(w) && (LOGIN_SESSION.has(w) || TOKEN_MATES.has(w)); });
    const glued = / ([a-z]+)tokens?$/.exec(said);      // usertoken 은 user_token 과, logintoken 은 login_token 과 같다
    if (glued !== null) return !Array.from(TOKEN_MATES).some(function (w) { return glued[1].endsWith(w); });
    const m = / (?:sess(?:ion)?(?: ?id)?|auth(?: header)?)$/.exec(said);
    return m !== null && !anyIn(said.slice(0, m.index).split(" "), LOGIN_SESSION);
  }
  function sealedAs(name) { return anyIn(nameWords(name), HASH_NAMES) || /해시/.test(name) ? HASH_NOTE : SEALED_NOTE; }      // 바이트를 그대로 출력하거나 뒤를 자른 값의 까닭
  function closedNote(name, value) {
    // 이름의 값이 암호문이나 해시로 보이는 까닭. 그 밖의 까닭(안내 문구, 날짜, 가린 값)과 평문은 빈 문자열
    const note = unread(name, value);
    return note === SEALED_NOTE || note === HASH_NOTE || note === BLOB_NOTE ? note : "";
  }
  function aboutText(list, text) {
    // 값이 아니라 상태나 안내를 적은 글인지: REGISTERED, 비밀번호 입력 안내. 값이 든 문장은 아니다
    if (/^[A-Za-z]+(?:[-_.\/]+[A-Za-z]+)*[.!?:]*$/.test(text)) return nameWords(text).every(function (w) { return STATE_WORDS.has(w); });
    const parts = text.split(/\s+/);
    if (parts.length < 2 || anyIn(list, PHRASE_NAMES)) return false;
    if (parts.some(function (p) { const bare = p.replace(/^[\x22\x27\\,;\x7b\x7d\[\]()<>.!?]+|[\x22\x27\\,;\x7b\x7d\[\]()<>.!?]+$/g, ""); return /\d/.test(bare) && looksSecret(bare); })) return false;
    const told = nameWords(text).filter(function (w) { return STATE_WORDS.has(w); }).length;
    if (told === parts.length || (parts.length >= 3 && (/[가-힣]/.test(text) || 2 * told >= parts.length))) return true;
    // 화면의 문구: 비밀번호 입력, Enter password. 복구 문구(열두 낱말 이상)와 임의의 값이 든 글은 아니다
    return !/^(?:[a-z]{3,10}[ ,]+){11,}[a-z]{3,10}\.?$/.test(text) && !parts.some(function (p) { return opaque(p) || /\d{4}/.test(p); }) && (/[가-힣]|[.\u2026:]$/.test(text) ||
      (parts.length >= 3 && (/^[A-Z]/.test(text) || /[!?]$/.test(text))) || parts.some(function (p) { return SECRET_ENDS.has(p.toLowerCase().replace(/^[.,:!?]+|[.,:!?]+$/g, "")); }));
  }
  function ownWords(list, text) {
    // 이름이 무엇을 적은 항목인지 말해 주지 않고, 글도 비밀값을 가리키는 말 없이 쓴 문장인지 (secret_answer=우리 집 강아지 이름)
    return !anyIn(list, STATE_NAMES) && /\s/.test(text) && !/비밀번호|암호|인증|로그인/.test(text) && !anyIn(nameWords(text), SECRET_ENDS);
  }
  function mostlyMasked(value) {
    // 가린 글자가 넷에 하나 이상인지. 카드번호의 끝 세 자리만 가린 값은 원문을 거의 알 수 있다. 이메일은 @ 앞만 센다
    const text = value.split("@")[0], signs = (text.match(/[*•\u25cf∙·\u25cb■＊]/g) || []).length;
    return 4 * (signs + (text.match(/[xX]/g) || []).length) >= (text.match(/[\w가-힣]/g) || []).length + signs;
  }
  function cookieName(name) {
    // 쿠키의 이름인지 (JSESSIONID, sid, cookie). 앱은 쿠키를 저장소에 두고 쓰므로 저장한 값은 로그인에 쓰는 것인지 확인하게 둔다. 로그에 적은 쿠키는 logging_* 가 자격증명으로 본다
    return / (?:cookies?|sid|jsessionid|phpsessid)$/.test(" " + coreWords(nameWords(name)).join(" ")) && !anyIn(nameWords(name), TOKEN_MATES);
  }
  function idleSession(name, value) {
    // session, auth, cookie 로 끝나는 이름에 적은 짧은 값과 낱말인지 (session=A-12, auth=google). 서버가 발급한 값은 길고 임의이다. 이어 적은 쿠키는 조각마다 본다
    if (!/ (?:sess(?:ion)?|auth|cookies?|sid)$/.test(" " + coreWords(nameWords(name)).join(" "))) return false;
    const text = String(value).slice(0, 4096).trim();
    return ![text].concat(text.split(/[;,&\s]+/).map(function (p) { return p.slice(p.indexOf("=") + 1); })).some(function (p) { return p.length >= 16 && looksSecret(p); });
  }
  function stateValue(name, value) {
    // 비밀값의 이름 아래 적은 상태나 성질인지: Y·N 같은 한두 글자, 상태를 뜻하는 말(pin_status=REGISTERED), 종류와 길이(password_type=PIN6), 시각, 가린 번호
    const list = nameWords(name), text = String(value).trim();
    if (list.length === 0) return false;
    if (Array.from(text).length <= 2 || OBJECT_NAME_RX.test(text)) return true;
    const typed = chosenName(name), run = typed ? null : maskRun(text), ends = endsSecret(list), last = list[list.length - 1];
    if (run !== null && mostlyMasked(text)) {
      const sign = Array.from(run[0]).pop(), rest = text.slice(run.index);
      let same = 0;
      while (rest.charAt(same) === sign) same++;
      if (MASKED_DATA_RX.test(text) || /[가-힣@]/.test(text) || same > 3) return true;
    }
    if (!ends && text.length <= 400 && LINK_RX.test(text) && !/[@?#=\s]/.test(text) && !text.split(/[\/.]/).some(opaque)) return true;      // password_reset_url
    if (text.length > 64) return false;
    if (/^\d{3}$/.test(text) && !typed && !digitName(list)) return true;
    if (aboutText(list, text)) return !typedName(name, list) && (ends || STATE_NAME_KO.test(String(name).trim()) || !ownWords(list, text));
    if (list.length < 2) return false;
    if (STATE_FORM_RX.test(text) && (STATE_NAMES.has(last) || STATE_NAME_KO.test(String(name).trim())) && !/[a-z]\d/.test(text)) return true;      // Dragon99 는 비밀번호일 수 있다
    if (ends) return false;
    const about = last === "in" || last === "on" ? list[list.length - 2] : wordEnd(list);      // token_expires_in
    if ((/^-?\d+(?:\.\d+)?$/.test(text) && text.length < 16 && COUNT_NAMES.has(about)) || ABOUT_RX.test(text)) return true;
    return when(text) && (text.length > 10 || tellsWhen(name, list));      // 날짜만 적은 값은 생일로 정한 비밀번호와 같을 수 있다
  }
  function partOfCard(name, text) {
    // 카드번호의 이름에 적은 짧은 숫자: 화면에 보이는 끝 네 자리나 앞 여섯 자리
    const list = nameWords(name);
    return /^\d[\d\- ]*$/.test(text) && !((CARD_HEAD_RX.test(text) || cardNamed(text, String(name) + " " + text)) && /^(?:\d[- ]?){13,19}$/.test(text)) && (CARD_NOUN_RX.test(" " + coreWords(list).filter(function (w) { return !/^\d+$/.test(w); }).join(" ") + " ") || koNoun(list) === "카드번호");
  }
  function storedNote(name, value) {
    // 저장하거나 복사한 비밀값을 자격증명의 평문이라고 정할 수 없는 까닭: 암호문·해시·공개 키, 용도를 적지 않은 토큰, 쿠키, 다른 번호일 수 있는 카드번호 모양(card_id=4539…)
    const text = String(value).trim(), list = nameWords(name), shaped = /^\d{16}$/.test(text) && list.indexOf("card") >= 0 && !anyIn(list, LOGIN_SESSION) ? numbers(text, name) : [];
    return unread(name, value) || (partOfCard(name, text) ? COUNT_NOTE : "") || (cookieName(name) && !STATED_RX.test(text) && !listed(function (v) { return v === text; }) ? KIND_NOTE
      : (shaped.length && !shaped.some(function (n) { return n.sure; }) ? shaped[0].note || COUNT_NOTE : ""));
  }
  function noSecret(name, value) {
    // 비밀값의 이름이지만 값이 없거나 다른 것을 적은 자리: null, 상태와 날짜, 짧은 세션 번호, 토큰의 번호, 카드라고만 적은 이름의 순번, 화면에 보이는 카드번호 끝 네 자리
    const text = String(value).trim(), list = nameWords(name);
    if (otherToken(name) || stateValue(name, value) || idleSession(name, value) || BLANK_RX.test(text)) return true;
    if (tokenId(name)) return !opaque(text) && !SESSION_NUMBER_RX.test(text);
    if (partOfCard(name, text) && ((list.length === 1 && list[0] === "card") || anyIn(list, CUT_WORDS))) return true;
    return !chosenName(name) && !digitName(list) && (EPOCH_RX.test(text) || (text.length > 10 && when(text) && !typedName(name, list)));
  }
  function credential(name, value) {
    // 비밀값의 이름 아래 적은 값을 자격증명의 평문으로 볼 수 있는지
    return !noSecret(name, value) && storedNote(name, value) === "";
  }
  function wholeName(s, m) {
    // 토큰이나 세션이라고만 적은 이름 앞에 띄어 적은 말이 무엇에 쓰는지 말하면 그 말까지 (access token, login session, push token)
    const list = nameWords(m[1]);
    if (!kindless(m[1], list)) return m[1];
    const lead = /([\w가-힣.\-]{1,30}) $/.exec(s.slice(Math.max(0, m.index - 31), m.index)), whole = lead === null ? "" : lead[1] + " " + m[1];
    return lead !== null && !kindless(whole, nameWords(whole)) ? whole : m[1];
  }
  function pairs(text, named) {
    // 글에 적은 이름=값 가운데 이름의 끝이 named 에 맞는 것 [{name, value, at}]
    const s = String(text), out = [];
    for (const m of s.matchAll(PAIR_RX)) {
      if (!named.test(m[1]) && !named.test(nameWords(m[1]).filter(function (w) { return !SEALED_NAMES.has(w); }).map(bareWord).filter(Boolean).join("_"))) continue;      // password_hash, password_iv 도 password 이다
      const from = m.index + m[0].length, rest = s.slice(from, from + 4096), said = (/^\S+/.exec(rest) || [""])[0].split(PAIR_END_RX)[0];
      const next = /^(?:bearer|basic|token)$/i.test(said) && !chosenName(m[1]) ? /^\S+[ \t]+(?![\w.\-]{1,40}[\x22\x27]?[:=][^=\s])(\S+)/.exec(rest) : null;      // Authorization: Bearer <토큰>
      const value = next !== null ? said + " " + next[1].split(PAIR_END_RX)[0] : (/^(?:bearer|basic)$/i.test(said) ? "" : said);
      if (value !== "") out.push({ name: wholeName(s, m), value: value, at: m.index });
    }
    return out;
  }
  function paired(text, named, least) {
    // named 의 이름과 함께 적은 자격증명의 평문(least 자 이상)이 있는지
    return pairs(text, named).some(function (p) { return p.value.length >= least && credential(p.name, p.value); });
  }
  function doubt(text, name, named) {
    // 민감 값과 모양은 같지만 확실하지 않은 까닭 (증적에 적어 점검자가 확인한다). 이름이 비밀값을 뜻하는지는 호출자가 named 로 정한다: 참이면 name 의 값, 정규식이면 글에 적은
    // 이름=값 까지 암호문·해시·가린 값인지 본다. 없으면 빈 문자열
    const given = named instanceof RegExp ? pairs(text, named) : (named ? [{ name: name, value: text }] : []);
    const note = given.map(function (p) { return noSecret(p.name, p.value) ? "" : storedNote(p.name, p.value); }).find(Boolean);
    if (note) return note;
    const found = numbers(text, name, false).find(function (n) { return n.note !== ""; });
    return found !== undefined ? found.note : (phones(text, name).indexOf(false) >= 0 ? PHONE_NOTE : (GOOGLE_KEY_RX.test(text) || tokens(text).indexOf(false) >= 0 ? PUBLIC_NOTE : ""));
  }
  // 클립보드에 복사한 글의 이름
  const COPIED_RX = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|auth(?:orization)?|session|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민|계좌|인증번호)$/i;
  const WALLET_RX = /^(?:0x[0-9a-f]{40}|bc1[ac-hj-np-z02-9]{11,71})$/i;      // 지갑의 공개 주소
  function copied(text) {
    // 복사한 글이 민감한지: 모양이나 이름으로 아는 값, 글 전체가 임의로 만든 긴 값, 여섯~여덟 자리 인증번호. 공개 주소와 달력에 있는 날짜(20261229)는 아니다.
    // 공유 링크의 ?token=abc123 은 임의로 만든 긴 값일 때만 자격증명이다 (비밀번호 재설정 링크)
    const s = String(text);
    if (evident(s, "") || phones(s, "").length > 0) return true;
    if (/^[A-Za-z0-9+\/=]{32,}$/.test(s)) return !WALLET_RX.test(s);
    if (/^\d{6,8}$/.test(s)) return !/^(?:19|20)\d{6}$/.test(s) || calendar(Number(s.slice(0, 4)), s.slice(4)) === null;
    return pairs(s, COPIED_RX).some(function (p) {
      const linked = /[?&]/.test(s.charAt(p.at - 1)) && /:\/\/\S*$/.test(s.slice(Math.max(0, p.at - 2048), p.at)) && /(?:token|session|auth)$/i.test(p.name);
      return credential(p.name, p.value) && (!linked || opaque(p.value) || (p.value.length >= 32 && looksSecret(p.value)));
    });
  }
  function copiedDoubt(text) { return doubt(text, "", COPIED_RX); }
  function withoutOtherTokens(text) {
    // 글에서 자격증명이 아닌 토큰의 이름을 뺀 것 (이름만 보고 판단하는 곳에 쓴다)
    return String(text).replace(/[\w.\-]+/g, function (w) { return /token/i.test(w) && otherToken(w) ? " " : w; });
  }
  return { nameWords: nameWords, otherToken: otherToken, numbers: numbers, numbered: numbered, userPhone: userPhone, PHONE_RX: PHONE_RX, JWT_RX: JWT_RX, doubt: doubt, bearer: bearer, jwt: jwt, registered: registered, evident: evident, looksSecret: looksSecret,
    opaque: opaque, base64Text: base64Text, hashedValue: hashedValue, cipherShape: cipherShape, unread: unread, closedNote: closedNote, sealedAs: sealedAs, sealedKey: sealedKey, KIND_KO_RX: KIND_KO_RX, aboutSeal: aboutSeal, SEAL_UNIT: SEAL_UNIT, SEAL_SIZES: SEAL_SIZES, SEALED_KO: SEALED_KO, plainOf: plainOf, HASH_NOTE: HASH_NOTE, binarySize: binarySize, stateValue: stateValue, credential: credential, paired: paired,
    copied: copied, copiedDoubt: copiedDoubt, withoutOtherTokens: withoutOtherTokens, EPOCH_RX: EPOCH_RX, LINK_RX: LINK_RX, CLASS_NAME_RX: CLASS_NAME_RX, SEALED_RX: SEALED_RX, ABOUT_RX: ABOUT_RX, MASK_RUN_RX: MASK_RUN_RX };
})();
// 사용자 스크립트가 직접 부르는 Interceptor.attach 도 xr.attach 를 거친다: 하나만 그대로 걸려도 같은 함수를 보는 다른 스크립트까지 onLeave 를 잃는다
// defaults 는 Frida 의 객체로 전달한다: 그러지 않으면 v8 에서 스크립트가 적은 설정이 바뀐 전역에만 남고 훅에는 적용되지 않는다
if (xr._interceptor) {
  globalThis.Interceptor = Object.create(xr._interceptor, {
    attach: { value: xr.attach }, defaults: { get() { return xr._interceptor.defaults; }, set(v) { xr._interceptor.defaults = v; } }
  });
}
recv("xraygun:init", function (m) {
  xr.params = Object.assign(xr.params, (m && m.params) || {});
  xr.stage = (m && m.stage) || xr.stage;
  xr.mask = (m && m.mask) || xr.mask;
});
xr.hello();
