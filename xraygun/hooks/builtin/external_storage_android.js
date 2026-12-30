// @xraygun name: external_storage_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-03
// @xraygun tests: MASTG-TEST-0201, MASTG-TEST-0200
// @xraygun autorun: true
// @xraygun priority: 15
// @xraygun bridges: java
// @xraygun params: {"rate": 20, "head_bytes": 256, "backtrace_frames": 6, "pii_markers": []}
// @xraygun description: Environment·Context 외부 저장소 경로 API, /sdcard·/storage 파일 기록(FileOutputStream·libc open), MediaStore insert 관측, 앱 전용·공유 영역 구분과 읽을 수 있는 민감 값 태그
// @xraygun version: 1
//
// MASTG-TEST-0201 (runtime use of external storage APIs) with the file list MASTG-TEST-0200 asks for. Every path under the external
// storage roots is classified app-specific (Android/data|obb/<pkg>) or shared; the head of each write is pattern-scanned when it is
// printable text (binary payloads such as images are skipped) and tagged external-sensitive when it holds a readable sensitive value.
// A file name alone (card_news.jpg, map_cache.db) never sets that tag. Nothing is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 20);
  const HEAD = Number(P.head_bytes || 256);
  const BT = Number(P.backtrace_frames || 6);
  const PKG = String(xr.package || "");
  const EXT_PREFIXES = ["/sdcard", "/storage/", "/mnt/sdcard", "/mnt/media_rw", "/mnt/user", "/external_sd"];
  const SECRET_NAME_RX = /(?:pass(?:word|wd|phrase)?|pwd|secret|token|auth(?:orization)?|session(?:[_-]?id)?|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민(?:등록)?(?:번호)?|계좌(?:번호)?)$/i;
  const PW_RX = /(?:^|[^A-Za-z])(?:pw|Pw|PW)$|[a-z]P[wW]$/;      // pw, login_pw, loginPw. 다른 낱말의 끝(hpw)은 아니다
  const SESSION_NAME_RX = /(?:token|session(?:[_-]?id)?|cookie|auth(?:orization)?)$/i;
  const PRIVATE_KEY_RX = /-----BEGIN (?:[A-Z]+ ){0,2}PRIVATE KEY-----/;
  const O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0x40;
  const streams = {};        // identityHashCode(FileOutputStream) → external path
  const streamOrder = [];
  const javaOpenAt = {};     // tid → Date.now() of the last Java-level open (suppresses the duplicate libc event)
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function wrapOverloads(cls, method, onDone) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    try {
      cls[method].overloads.forEach(function (ov) {
        ov.implementation = function () {
          let ret, thrown = null;
          try { ret = ov.apply(this, arguments); } catch (e) { thrown = e; }
          try { onDone(Array.prototype.slice.call(arguments), ret, thrown, this); } catch (e2) { xr.log("warn", method + " 관측 오류: " + e2); }
          if (thrown !== null) throw thrown;
          return ret;
        };
      });
      hooked++;
      xr.applied(cls, method);
      return true;
    } catch (e) { failed++; xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); return false; }
  }
  function isExternal(path) {
    if (!path) return false;
    for (let i = 0; i < EXT_PREFIXES.length; i++) { if (path.indexOf(EXT_PREFIXES[i]) === 0) return true; }
    return false;
  }
  function classify(path) {
    const p = String(path || "");
    const m = /\/Android\/(data|obb)\/([^\/]+)/.exec(p);
    if (m && (PKG === "" || m[2] === PKG)) return "app-specific";
    return "shared";
  }
  function pathOf(v) {
    try {
      if (v == null) return null;
      if (typeof v === "string") return String(v);
      if (v.getAbsolutePath) return String(v.getAbsolutePath());
      if (v.getPath) return String(v.getPath());
      return String(v.toString());
    } catch (e) { return null; }
  }
  function baseName(path) { return path.substring(path.lastIndexOf("/") + 1); }
  function secretName(name) { return SECRET_NAME_RX.test(name) || PW_RX.test(name); }
  function fieldsOf(text, cut) {
    // 이름=값 이 아닌 모양으로 적은 비밀값의 이름과 값: XML(<password>값<, name="password">값<, name="pin" value="1234")과 첫 줄이 열 이름인 표(CSV).
    // 뒤가 잘린 값은 암호문의 앞부분일 수 있어 뺀다
    const out = [];
    for (const m of text.matchAll(/<([\w.:\-]{1,64})([^<>]*)>([^<]*)(?=(<?))/g)) {
      const attrs = {};
      for (const a of m[2].matchAll(/(name|key|value)\s*=\s*(?:\x22([^\x22]*)\x22|\x27([^\x27]*)\x27)/gi)) attrs[a[1].toLowerCase()] = a[2] || a[3] || "";
      out.push({ name: attrs.name || attrs.key || m[1], value: attrs.value || (m[4] ? m[3].trim() : "") });
    }
    const lines = text.replace(/^\ufeff/, "").split(/\r?\n/), mark = [",", ";", "\t", "|"].find(function (s) { return lines[0].indexOf(s) >= 0; });
    function cells(line) { return line.split(mark).map(function (c) { return c.trim().replace(/^\x22([^\x22]*)\x22$/, "$1"); }); }
    const names = mark ? cells(lines.shift()) : [];
    if (names.length > 1 && names.every(function (n) { return /^[A-Za-z_가-힣][\w가-힣.\-]{0,63}$/.test(n); })) {
      lines.slice(0, cut ? -1 : undefined).map(cells).forEach(function (row) {
        if (row.length === names.length) row.forEach(function (value, i) { out.push({ name: names[i], value: value }); });
      });
    }
    return out.filter(function (f) { return f.value !== "" && secretName(f.name); });
  }
  function secretField(f) {
    // 화면 문구나 설정 항목일 수도 있는 자리이므로 값의 모양까지 본다. 행사의 session 이나 자산의 token 열은 임의로 만든 값일 때만 자격증명이다
    return (SESSION_NAME_RX.test(f.name) ? xr.value.opaque(f.value) : xr.value.looksSecret(f.value)) && xr.value.credential(f.name, f.value);
  }
  function sensitiveText(text, name, fields) {
    // 읽을 수 있는 민감 값이 있는지: 모양으로 아는 값, 이름=값, XML·CSV 의 값, 개인키, 비밀값의 이름을 붙인 파일(auth_token.txt)에 값 하나만 적은 내용
    const stem = name.replace(/\.\w+$/, "");
    return xr.value.evident(text, name) || xr.value.paired(text, SECRET_NAME_RX, 1) || xr.value.paired(text, PW_RX, 1) || fields.some(secretField) || PRIVATE_KEY_RX.test(text) ||
      (secretName(stem) && !/[\x7b\x7d<>\x22]/.test(text) && xr.value.looksSecret(text) && xr.value.credential(stem, text.trim()));
  }
  function doubtOf(text, name, fields) {
    return xr.value.doubt(text, name, SECRET_NAME_RX) || xr.value.doubt(text, name, PW_RX) || fields.map(function (f) { return xr.value.doubt(f.value, f.name, true); }).find(Boolean) || "";
  }
  function identity(obj) {
    try { return String(obj.hashCode()); } catch (e) { return "0"; }
  }
  function remember(key, path) {
    streams[key] = path;
    streamOrder.push(key);
    if (streamOrder.length > 64) { const old = streamOrder.shift(); delete streams[old]; }
  }
  function headText(bytes, offset, length) {
    // byte[] arguments arrive as arrays of signed ints; only printable text is decoded, anything else counts as binary.
    // 한글은 UTF-8 로 읽는다: 번호 앞에 적은 이름(주민등록번호)이 판단의 근거이다
    if (bytes == null || typeof bytes.length !== "number") return null;
    const start = Number(offset || 0), n = Math.min(Number(length == null ? bytes.length : length), HEAD, bytes.length - start);
    if (n <= 0) return "";
    let printable = 0, out = "";
    for (let i = 0; i < n; i++) {
      const b = bytes[start + i] & 0xff;
      if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) printable++;
      out += String.fromCharCode(b);
    }
    let text = null;
    try { text = decodeURIComponent(escape(out.replace(/(?:[\xc2-\xdf]|[\xe0-\xef][\x80-\xbf]?|[\xf0-\xf4][\x80-\xbf]{0,2})$/, ""))); } catch (e) { /* UTF-8 이 아니다 */ }
    if (printable / n < 0.9 && (text === null || /[\x00-\x08\x0e-\x1f\x7f]/.test(text))) return null;      // 한글이 많은 글은 아스키가 적다
    return text === null ? out : text;
  }
  function pathEvent(api, args, path, extraTags, ret) {
    if (!xr.ratelimit("external", RATE)) return;
    const tags = ["external", classify(path)].concat(extraTags || []);
    xr.evidence(api, args, { ret: ret, tags: tags, test: "MASTG-TEST-0201", items: ["STORAGE-03"],
      backtrace: tags.indexOf("external-sensitive") >= 0 ? xr.bt(undefined, BT) : [] });
  }

  Java.perform(function () {
    const Environment = xr.javaUse("android.os.Environment");
    if (!Environment) { xr.progress("unsupported", { detail: "android.os.Environment 클래스 미발견" }); return; }
    ["getExternalStorageDirectory", "getExternalStoragePublicDirectory"].forEach(function (m) {
      javaHook(Environment, m, function (args, ret) {
        const path = pathOf(ret) || "?";
        pathEvent("android.os.Environment." + m, args.map(xr.str), path, [], path);
      });
    });
    javaHook(Environment, "getExternalStorageState", function (args, ret) {
      if (!xr.ratelimit("external", RATE)) return;
      xr.evidence("android.os.Environment.getExternalStorageState", args.map(xr.str), { ret: xr.str(ret), tags: ["external"],
        test: "MASTG-TEST-0201", items: ["STORAGE-03"] });
    });

    const ContextImpl = xr.javaUse("android.app.ContextImpl");
    ["getExternalFilesDir", "getExternalFilesDirs", "getExternalCacheDir", "getExternalCacheDirs", "getExternalMediaDirs", "getObbDir", "getObbDirs"].forEach(function (m) {
      javaHook(ContextImpl, m, function (args, ret) {
        let path = "?";
        try {
          if (ret != null && typeof ret.length === "number") path = ret.length > 0 ? (pathOf(ret[0]) || "?") : "[]";
          else path = pathOf(ret) || "?";
        } catch (e) { path = "?"; }
        const tags = m === "getExternalMediaDirs" ? ["shared"] : [];
        if (!xr.ratelimit("external", RATE)) return;
        xr.evidence("android.content.Context." + m, args.map(xr.str), { ret: path, tags: ["external"].concat(tags.length ? tags : ["app-specific"]),
          test: "MASTG-TEST-0201", items: ["STORAGE-03"] });
      });
    });

    const FileOutputStream = xr.javaUse("java.io.FileOutputStream");
    wrapOverloads(FileOutputStream, "$init", function (args, ret, thrown, self) {
      const path = pathOf(args[0]);
      if (!isExternal(path)) return;
      javaOpenAt[Process.getCurrentThreadId()] = Date.now();
      if (thrown === null) remember(identity(self), path);
      pathEvent("java.io.FileOutputStream.$init", [path, "append=" + (args.length > 1 && typeof args[1] === "boolean" ? args[1] : false)], path, [],
        thrown === null ? "opened" : "threw " + xr.trunc(String(thrown), 60));
    });
    javaHook(FileOutputStream, "write", function (args, ret, self) {
      if (args.length === 0 || typeof args[0] === "number") return;      // write(int) is not observed
      const path = streams[identity(self)];
      if (!path) return;
      const text = headText(args[0], args[1], args[2]);
      const len = args.length >= 3 ? Number(args[2]) : (args[0] != null && typeof args[0].length === "number" ? args[0].length : 0);
      const fields = text === null ? [] : fieldsOf(text, len > HEAD);
      const tags = text !== null && sensitiveText(text, baseName(path), fields) ? ["external-sensitive"] : [];
      const shown = text === null ? "<binary>" : xr.maskLike(xr.trunc(text.replace(/[\r\n]+/g, " "), 120));
      const note = text === null || tags.length > 0 ? "" : doubtOf(text, baseName(path), fields);
      pathEvent("java.io.FileOutputStream.write", [path, "len=" + len, shown].concat(note ? [note] : []), path, tags);
    });
    const FileWriter = xr.javaUse("java.io.FileWriter");
    wrapOverloads(FileWriter, "$init", function (args, ret, thrown) {
      const path = pathOf(args[0]);
      if (!isExternal(path)) return;
      javaOpenAt[Process.getCurrentThreadId()] = Date.now();
      pathEvent("java.io.FileWriter.$init", [path], path, [],
        thrown === null ? "opened" : "threw " + xr.trunc(String(thrown), 60));
    });

    const ContentResolver = xr.javaUse("android.content.ContentResolver");
    wrapOverloads(ContentResolver, "insert", function (args, ret, thrown) {
      const uri = xr.str(args[0]);
      if (uri.indexOf("content://media/") !== 0) return;
      const values = args[1];
      const picked = [];
      ["_display_name", "mime_type", "relative_path", "title", "_data"].forEach(function (k) {
        try {
          if (values != null && values.containsKey(k)) picked.push(k + "=" + xr.str(values.get(k)));
        } catch (e) { /* ignore */ }
      });
      pathEvent("android.content.ContentResolver.insert", [uri, picked.join(" ")], uri, [],
        thrown === null ? xr.str(ret) : "threw " + xr.trunc(String(thrown), 60));
    });
    const MediaImages = xr.javaUse("android.provider.MediaStore$Images$Media");
    if (MediaImages) {
      javaHook(MediaImages, "insertImage", function (args, ret) {
        const title = args.length >= 3 ? xr.str(args[args.length - 2]) : "";
        pathEvent("android.provider.MediaStore$Images$Media.insertImage", [title, xr.trunc(xr.str(args[args.length - 1]), 80)], "/storage/emulated/0/Pictures", [], xr.str(ret));
      });
    }

    // libc open/openat with O_CREAT on the external roots: the catch-all for native and NDK writers
    const libc = Process.findModuleByName("libc.so");
    function attachOpen(name, pathIndex) {
      const target = libc ? libc.findExportByName(name) : null;
      if (!target) { failed++; return; }
      try {
        xr.attach(target, {
          onEnter: function (args) {
            this.path = null;
            const t = javaOpenAt[this.threadId];
            if (t !== undefined && Date.now() - t < 50) return;
            const flags = args[pathIndex + 1].toInt32();
            if ((flags & O_CREAT) === 0 || (flags & (O_WRONLY | O_RDWR)) === 0) return;
            let path = null;
            try { path = args[pathIndex].readUtf8String(); } catch (e) { return; }
            if (isExternal(path)) { this.path = path; this.flags = flags; }
          },
          onLeave: function (retval) {
            if (this.path == null || retval.toInt32() < 0) return;
            if (!xr.ratelimit("external", RATE)) return;
            xr.evidence("libc." + name, [this.path, "flags=0x" + this.flags.toString(16)], { ret: "fd=" + retval.toInt32(),
              tags: ["external", classify(this.path)], test: "MASTG-TEST-0200", items: ["STORAGE-03"], module: "libc.so" });
          }
        });
        hooked++;
        xr.applied("libc " + name);
      } catch (e) { failed++; xr.log("warn", "libc " + name + " 후킹 실패: " + e); }
    }
    attachOpen("openat", 1);
    attachOpen("open", 0);
    xr.log("info", "외부 저장소 루트: " + EXT_PREFIXES.join(", ") + " (앱 전용 영역: Android/data|obb/" + (PKG || "<pkg>") + ")");
    xr.require(["android.os.Environment.getExternalStorageDirectory", "android.os.Environment.getExternalStoragePublicDirectory",
      "android.app.ContextImpl.getExternalFilesDirs", "android.app.ContextImpl.getExternalCacheDirs", "java.io.FileOutputStream.$init",
      "android.content.ContentResolver.insert", "libc openat", "libc open"]);
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
