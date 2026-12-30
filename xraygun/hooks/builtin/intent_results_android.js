// @xraygun name: intent_results_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: CODE-12
// @xraygun tests: MASTG-TEST-0375
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"window_seconds": 30, "backtrace_frames": 8}
// @xraygun description: 암시적 Intent 결과 수신(onActivityResult·ActivityResultCallback)과 반환 URI 의 DISPLAY_NAME 조회(ContentResolver.query·Cursor.getString), 그 값이 검증 없이 File 경로로 쓰이는 싱크 관측
// @xraygun version: 1
//
// MASTG-TEST-0375 / MASTG-DEMO-0139 pattern: result intents are read on the framework paths (Activity.dispatchActivityResult and
// androidx ActivityResultRegistry.dispatchResult); a DISPLAY_NAME read through Cursor.getString for a returned URI is remembered
// for window_seconds and tagged path-separator / dotdot when it contains "/" or a ".." path segment ("report..final.pdf" has none). A
// java.io.File constructed with such a name is only a trace: it is also the first step of a getCanonicalPath check. path-traversal-sink is a
// FileOutputStream opened on a path that still contains the name unchanged and leaves the folder the name was appended to. The correlation is
// heuristic across async handlers. Nothing is altered.
(function () {
  const P = xr.params || {};
  const WINDOW = Number(P.window_seconds || 30) * 1000;
  const BT = Number(P.backtrace_frames || 8);
  const recentUris = {};        // uri string → Date.now()
  const cursorUri = {};         // identityHashCode(Cursor) → uri
  const displayCol = {};        // identityHashCode(Cursor) → column index of _display_name
  const recentNames = [];       // { name, t }
  let hooked = 0, failed = 0;

  function javaHook(cls, method, fn) {
    if (!cls || typeof cls[method] === "undefined") { failed++; return false; }
    let n = 0;
    try { n = xr.hookAll(cls, method, fn); } catch (e) { xr.log("warn", "후킹 실패: " + method + " (" + e + ")"); }
    if (n > 0) { hooked++; return true; }
    failed++;
    return false;
  }
  function identity(obj) {
    try { return String(obj.hashCode()); } catch (e) { return "0"; }
  }
  function maskedUri(uri) {
    if (xr.mask === "off") return xr.trunc(String(uri), 160);
    return xr.maskLike(xr.trunc(String(uri).replace(/\?.*$/, "?…"), 120));
  }
  function extraShown(extras, key) {
    // 마스킹 사용 시 키 이름만
    if (xr.mask !== "off") return key;
    try { return key + "=" + xr.trunc(xr.str(extras.get(key)), 80); } catch (e) { return key + "=?"; }
  }
  function pathOf(v) {
    try {
      if (v == null) return null;
      if (typeof v === "string") return String(v);
      if (v.getPath) return String(v.getPath());
      return String(v.toString());
    } catch (e) { return null; }
  }
  function nameTags(name) {
    const tags = ["result-intent"];
    if (name.indexOf("/") >= 0 || name.indexOf("\\") >= 0) tags.push("path-separator");
    if (/(^|[\/\\])\.\.([\/\\]|$)/.test(name)) tags.push("dotdot");
    return tags;
  }
  function resolved(path) {
    const out = [];
    path.split("/").forEach(function (seg) { if (seg === "..") out.pop(); else if (seg !== "" && seg !== ".") out.push(seg); });
    return "/" + out.map(function (seg) { return seg + "/"; }).join("");
  }
  function leavesFolder(path, name) {
    // 이름을 이어 붙인 경로가 이름 앞의 폴더 밖인지 ("img_" 같은 접두어는 폴더가 아니다). 이름이 곧 전체 경로이면 폴더를 앱이 정하지 않은 것이다
    const at = path.indexOf(name);
    return at === 0 ? name.charAt(0) === "/" : resolved(path).indexOf(resolved(path.slice(0, path.lastIndexOf("/", at - 1) + 1))) !== 0;
  }
  function rememberName(name) {
    const now = Date.now();
    for (let i = recentNames.length - 1; i >= 0; i--) { if (now - recentNames[i].t > WINDOW) recentNames.splice(i, 1); }
    recentNames.push({ name: name, t: now });
    if (recentNames.length > 16) recentNames.shift();
  }
  function isRecentUri(uri) {
    const t = recentUris[uri];
    return t !== undefined && Date.now() - t <= WINDOW;
  }
  function onResult(api, data, detail) {
    if (data == null) return;
    let uri = null, clip = 0, keys = [];
    try { const u = data.getData(); uri = u == null ? null : String(u.toString()); } catch (e) { uri = null; }
    try { const c = data.getClipData(); if (c != null) { clip = Number(c.getItemCount()); for (let i = 0; i < clip && i < 8; i++) { const u = c.getItemAt(i).getUri(); if (u != null) recentUris[String(u.toString())] = Date.now(); } } } catch (e) { clip = 0; }
    try { const extras = data.getExtras(); if (extras != null) { const it = extras.keySet().iterator(); while (it.hasNext() && keys.length < 16) keys.push(extraShown(extras, String(it.next()))); } } catch (e) { /* ignore */ }
    if (uri == null && clip === 0 && keys.length === 0) return;
    if (uri != null) recentUris[uri] = Date.now();
    const args = [detail, "uri=" + (uri == null ? "null" : maskedUri(uri)), "clipItems=" + clip].concat(xr.argList("extras=", keys));
    xr.evidence(api, args, { tags: ["result-intent"], test: "MASTG-TEST-0375", items: ["CODE-12"], backtrace: xr.bt(undefined, BT) });
  }
  function sink(api, path, writes) {
    if (!path || recentNames.length === 0) return;
    const now = Date.now();
    for (let i = recentNames.length - 1; i >= 0; i--) {
      const r = recentNames[i];
      if (now - r.t > WINDOW || r.name.length < 2 || path.indexOf(r.name) < 0) continue;
      const tags = nameTags(r.name);
      if (writes && leavesFolder(path, r.name)) tags.push("path-traversal-sink");
      const args = [xr.maskLike(xr.trunc(path, 160)), "displayName=" + xr.maskLike(xr.trunc(r.name, 80)), "unchanged=true"];
      xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0375", items: ["CODE-12"], backtrace: xr.bt(undefined, BT) });
      return;
    }
  }

  Java.perform(function () {
    const Activity = xr.javaUse("android.app.Activity");
    if (!Activity) { xr.progress("unsupported", { detail: "android.app.Activity 클래스 미발견" }); return; }
    javaHook(Activity, "dispatchActivityResult", function (args) {
      // (String who, int requestCode, int resultCode, Intent data[, String reason])
      // 권한 요청과 자동 완성 인증의 응답도 이 경로로 오지만 앱의 onActivityResult 에는 전달되지 않는다
      if (/^@android:(?:requestPermissions|autoFillAuth):/.test(String(args[0]))) return;
      let data = null, requestCode = "?", resultCode = "?";
      for (let i = 0; i < args.length; i++) { if (args[i] != null && typeof args[i] === "object" && args[i].getData) { data = args[i]; break; } }
      if (typeof args[1] === "number") requestCode = String(args[1]);
      if (typeof args[2] === "number") resultCode = String(args[2]);
      onResult("android.app.Activity.onActivityResult", data, "requestCode=" + requestCode + " resultCode=" + resultCode);
    });
    const Registry = xr.javaUse("androidx.activity.result.ActivityResultRegistry");
    if (Registry) {
      javaHook(Registry, "dispatchResult", function (args) {
        if (args.length === 3 && args[2] != null && typeof args[2] === "object" && args[2].getData) {
          onResult("androidx.activity.result.ActivityResultCallback.onActivityResult", args[2], "requestCode=" + xr.str(args[0]) + " resultCode=" + xr.str(args[1]));
        }
      });
    }

    const ContentResolver = xr.javaUse("android.content.ContentResolver");
    javaHook(ContentResolver, "query", function (args, ret) {
      let uri = null;
      try { uri = args[0] == null ? null : String(args[0].toString()); } catch (e) { uri = null; }
      if (uri == null || !isRecentUri(uri) || ret == null) return;
      let projection = [];
      try { projection = args[1] == null ? [] : Array.prototype.map.call(args[1], String); } catch (e) { projection = []; }
      cursorUri[identity(ret)] = uri;
      xr.evidence("android.content.ContentResolver.query", [maskedUri(uri), "projection=" + projection.join(",")],
        { tags: ["result-intent"], test: "MASTG-TEST-0375", items: ["CODE-12"] });
    });
    ["openInputStream", "openFileDescriptor", "openAssetFileDescriptor"].forEach(function (m) {
      javaHook(ContentResolver, m, function (args) {
        let uri = null;
        try { uri = args[0] == null ? null : String(args[0].toString()); } catch (e) { uri = null; }
        if (uri == null || !isRecentUri(uri)) return;
        xr.evidence("android.content.ContentResolver." + m, [maskedUri(uri)], { tags: ["result-intent"], test: "MASTG-TEST-0375", items: ["CODE-12"] });
      });
    });
    const CursorWrapper = xr.javaUse("android.database.CursorWrapper");
    ["getColumnIndex", "getColumnIndexOrThrow"].forEach(function (m) {
      javaHook(CursorWrapper, m, function (args, ret, self) {
        const key = identity(self);
        if (cursorUri[key] === undefined) return;
        if (String(args[0]) === "_display_name" && typeof ret === "number" && ret >= 0) displayCol[key] = ret;
      });
    });
    javaHook(CursorWrapper, "getString", function (args, ret, self) {
      const key = identity(self);
      if (displayCol[key] === undefined || Number(args[0]) !== displayCol[key] || ret == null) return;
      const name = String(ret);
      rememberName(name);
      const args2 = [maskedUri(cursorUri[key] || "?"), "displayName=" + xr.maskLike(xr.trunc(name, 80))];
      xr.evidence("android.database.Cursor.getString", args2, { tags: nameTags(name), test: "MASTG-TEST-0375", items: ["CODE-12"], backtrace: xr.bt(undefined, BT) });
    });

    const File = xr.javaUse("java.io.File");
    javaHook(File, "$init", function (args) {
      if (recentNames.length === 0) return;
      let path = null;
      try {
        if (args.length === 1) path = pathOf(args[0]);
        else if (args.length === 2) path = (pathOf(args[0]) || "") + "/" + String(args[1]);
      } catch (e) { path = null; }
      sink("java.io.File.$init", path, false);
    });
    const FileOutputStream = xr.javaUse("java.io.FileOutputStream");
    javaHook(FileOutputStream, "$init", function (args) {
      if (recentNames.length === 0) return;
      sink("java.io.FileOutputStream.$init", pathOf(args[0]), true);
    });
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
