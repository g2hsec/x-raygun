// @xraygun name: pasteboard_ios
// @xraygun platforms: ios
// @xraygun mode: observe
// @xraygun items: PLATFORM-03
// @xraygun tests: MASTG-TEST-0277, MASTG-TEST-0276, MASTG-TEST-0279, MASTG-TEST-0280
// @xraygun autorun: true
// @xraygun priority: 52
// @xraygun bridges: objc
// @xraygun params: {"rate": 10, "poll_seconds": 5, "summary_seconds": 60, "backtrace_frames": 6}
// @xraygun description: UIPasteboard 일반·이름 지정 pasteboard 기록(setString·setItems·setData 등)과 localOnly·만료 옵션 관측, 기록 문자열 민감 패턴 태그, 앱 전경 중 changeCount 변화 감시(내용은 읽지 않음)
// @xraygun version: 1
//
// MASTG-TEST-0277 (sensitive data in the iOS general pasteboard at runtime; MASTG-TECH-0134 pasteboard monitoring) with the option
// evidence of MASTG-TEST-0279/0280 (expiration, local-only). Every write the app performs is recorded with the pasteboard name, the
// written type and the head of the text (masked unless mask_mode is off); secret shapes are tagged sensitive in-script
// by the rule clipboard_android uses (xr.value.copied; an e-mail address, a mobile number or a bare 6-8 digit number alone is
// contact-or-code, review). poll_seconds > 0
// additionally watches the general pasteboard changeCount and has* flags on the main queue while the app stays in the foreground (changes
// made by other apps while it is in the background are ignored); the content is never read by the poll, so no paste prompt appears. Nothing
// is altered.
(function () {
  const P = xr.params || {};
  const RATE = Number(P.rate || 10);
  const POLL = Number(P.poll_seconds === undefined ? 5 : P.poll_seconds);
  const SUMMARY_MS = Math.max(0, Number(P.summary_seconds === undefined ? 60 : P.summary_seconds)) * 1000;
  const BT = Number(P.backtrace_frames || 6);
  const GENERAL = "com.apple.UIKit.pboard.general";
  const GUARDED_RX = /(pass(word|wd|phrase)?|pwd|secret|token|auth(orization)?|session|cookie|otp|pin|api[_-]?key|private[_-]?key|비밀번호|주민|계좌|인증번호)[\x22\x27]?\s*[:=]\s*\S+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._\-=]{16,}|\b\d{6}-[1-4]\d{6}\b|\b(?:\d{4}[- ]?){3}\d{4}\b|\b01[016789]-?\d{3,4}-?\d{4}\b|^[A-Za-z0-9+\/=]{32,}$|^\d{6,8}$/i;
  const CONTACT_RX = new RegExp("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\\.[A-Za-z]{2,}|" + xr.value.PHONE_RX.source, "g");
  const CONTACT_NOTE = "연락처나 숫자뿐인 글, 누구의 어떤 값인지 확인";
  const JS_TID = Process.getCurrentThreadId();
  const depth = {};       // tid → 쓰기 API 중첩 (setString → setItems 내부 호출 중복 제거)
  const stats = {};
  let ownChangeCount = -1, lastSeen = -1, lastActive = false;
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
  const attachedImps = {};
  function objcAttach(cls, sel, callbacks) {
    let klass = null;
    try { klass = ObjC.classes[cls]; } catch (e) { klass = null; }
    if (!klass) return false;
    let method = null;
    try { method = klass[sel]; } catch (e) { method = null; }
    if (!method) return false;
    try {
      const imp = method.implementation;
      const key = imp.toString() + "|" + sel;
      if (attachedImps[key]) { xr.applied(cls, sel); return true; }
      const out = {};
      if (callbacks.onEnter) out.onEnter = guard(cls + " " + sel, callbacks.onEnter);
      if (callbacks.onLeave) out.onLeave = guard(cls + " " + sel, callbacks.onLeave);
      xr.attach(imp, out);
      attachedImps[key] = true;
      hooked++;
      xr.applied(cls, sel);
      return true;
    } catch (e) { failed++; xr.log("warn", cls + " " + sel + " 후킹 실패: " + e); return false; }
  }
  function raw(p, n) {
    if (!p || p.isNull()) return null;
    try { const s = new ObjC.Object(p).toString(); return s.length > (n || 512) ? s.slice(0, n || 512) : s; } catch (e) { return null; }
  }
  function count(line) { stats[line] = (stats[line] || 0) + 1; dirty = true; }
  function optionKey(symbol, fallback) {
    // UIPasteboardOptionLocalOnly·ExpirationDate 상수 값은 런타임에 읽고, 없으면 이름 일부로 비교한다
    try {
      const p = Module.findGlobalExportByName(symbol);
      if (p) { const v = p.readPointer(); if (!v.isNull()) return new ObjC.Object(v).toString(); }
    } catch (e) { /* 대체 비교 */ }
    return fallback;
  }
  const LOCAL_ONLY_KEY = optionKey("UIPasteboardOptionLocalOnly", "localOnly");
  const EXPIRATION_KEY = optionKey("UIPasteboardOptionExpirationDate", "expirationDate");
  function pasteboardName(selfPtr) {
    try { const n = new ObjC.Object(selfPtr).name(); return n === null ? "?" : n.toString(); } catch (e) { return "?"; }
  }
  function guarded(text) { return GUARDED_RX.test(text) || xr.looksSensitive(text); }      // 마스킹 사용 시 가릴 글: 태그의 근거(xr.value.copied)보다 넓다
  function dataText(dataPtr) {
    // NSData 의 ASCII 출력 가능 구간 (민감 판단 전용)
    try {
      const d = new ObjC.Object(dataPtr);
      const n = Math.min(Number(d.length()), 256);
      if (n <= 0) return "";
      const u8 = new Uint8Array(d.bytes().readByteArray(n));
      let s = "";
      for (let i = 0; i < u8.length; i++) s += (u8[i] >= 0x20 && u8[i] < 0x7f) ? String.fromCharCode(u8[i]) : " ";
      return s.replace(/\s+/g, " ").trim();
    } catch (e) { return ""; }
  }
  function itemsText(arrPtr) {
    // setItems: 의 [{type: value}] 사전 배열 → 타입 목록과 문자열 값 (원문은 판단 전용)
    const types = [], texts = [];
    try {
      const arr = new ObjC.Object(arrPtr);
      const n = Math.min(Number(arr.count()), 8);
      for (let i = 0; i < n; i++) {
        const item = arr.objectAtIndex_(i);
        if (!item.respondsToSelector_(ObjC.selector("allKeys"))) continue;
        const keys = item.allKeys();
        const kn = Math.min(Number(keys.count()), 8);
        for (let j = 0; j < kn; j++) {
          const k = keys.objectAtIndex_(j);
          types.push(k.toString());
          const v = item.objectForKey_(k);
          if (v === null) continue;
          if (v.respondsToSelector_(ObjC.selector("bytes"))) texts.push(dataText(v.handle));
          else texts.push(xr.trunc(v.toString(), 256));
        }
      }
    } catch (e) { /* 항목 해석 불가 */ }
    return { types: types, text: texts.join(" ") };
  }
  function optionFlags(optsPtr) {
    const out = { localOnly: false, expires: false };
    if (!optsPtr || optsPtr.isNull()) return out;
    try {
      const d = new ObjC.Object(optsPtr);
      const keys = d.allKeys();
      const n = Math.min(Number(keys.count()), 8);
      for (let i = 0; i < n; i++) {
        const k = keys.objectAtIndex_(i).toString();
        if (k === LOCAL_ONLY_KEY || /localOnly/i.test(k)) { const v = d.objectForKey_(keys.objectAtIndex_(i)); out.localOnly = v !== null && !!v.boolValue(); }
        if (k === EXPIRATION_KEY || /expiration/i.test(k)) out.expires = true;
      }
    } catch (e) { /* 옵션 해석 불가 */ }
    return out;
  }

  // ---------------------------------------------------------------- 기록 보고
  function contactOrCode(text) {
    // 민감하다고 본 근거가 이메일 주소·휴대폰 번호나 여섯~여덟 자리 숫자뿐인지. 연락처의 자리에 비밀번호로 볼 수 있는 글을 넣어, password=kim@demo.test 처럼
    // 비밀값의 이름과 함께 적은 것은 그대로 민감하게 둔다
    const rest = text.replace(CONTACT_RX, "Ab9#x");
    return /^\d{6,8}$/.test(rest) || !xr.value.copied(rest);
  }
  function write(api, selfPtr, type, text, flags, ctx) {
    const name = pasteboardName(selfPtr);
    const general = name === GENERAL;
    const tags = ["pasteboard", general ? "general" : "named"];
    const found = !!text && xr.value.copied(text), contact = found && contactOrCode(text), note = !text ? "" : contact ? CONTACT_NOTE : found ? "" : xr.value.copiedDoubt(text);
    if (found) tags.push(contact ? "contact-or-code" : "sensitive");
    if (flags && flags.localOnly) tags.push("local-only");
    if (flags && flags.expires) tags.push("expires");
    count(api + " " + (general ? "general" : "named") + (tags.indexOf("sensitive") >= 0 ? " sensitive" : ""));
    if (!xr.ratelimit("pasteboard", RATE)) return;
    const flat = text ? text.replace(/\s+/g, " ") : "";
    const shownText = !text ? "-" : (xr.mask !== "off" && (found || guarded(text)) ? "<masked:" + flat.length + ">" : xr.maskLike(xr.trunc(flat, 48)));
    const shown = [general ? "general" : "named:" + xr.maskLike(xr.trunc(name, 60)), "type=" + type, "text=" + shownText,
      "localOnly=" + !!(flags && flags.localOnly), "expires=" + !!(flags && flags.expires)].concat(note ? [note] : []);
    xr.evidence(api, shown, { tags: tags, test: "MASTG-TEST-0277", items: ["PLATFORM-03"], backtrace: xr.bt(ctx, BT) });
  }
  function writer(sel, describe) {
    const api = "-[UIPasteboard " + sel.slice(2) + "]";
    const callbacks = {
      onEnter: function (args) {
        depth[this.threadId] = (depth[this.threadId] || 0) + 1;
        if (depth[this.threadId] !== 1) return;
        const d = describe(args);
        write(api, args[0], d.type, d.text, d.flags, this.context);
        this.selfPtr = args[0];
      },
      onLeave: function () {
        const n = (depth[this.threadId] || 1) - 1;
        if (n <= 0) delete depth[this.threadId]; else depth[this.threadId] = n;
        if (this.selfPtr && pasteboardName(this.selfPtr) === GENERAL) { try { ownChangeCount = Number(new ObjC.Object(this.selfPtr).changeCount()); } catch (e) { /* 무시 */ } }
      }
    };
    ["UIPasteboard", "_UIConcretePasteboard"].forEach(function (cls) { objcAttach(cls, sel, callbacks); });
  }
  writer("- setString:", function (args) { return { type: "string", text: raw(args[2], 512) || "" }; });
  writer("- setStrings:", function (args) { return { type: "strings", text: raw(args[2], 512) || "" }; });
  writer("- setURL:", function (args) { return { type: "url", text: raw(args[2], 512) || "" }; });
  writer("- setURLs:", function (args) { return { type: "urls", text: raw(args[2], 512) || "" }; });
  ["- setImage:", "- setImages:", "- setColor:", "- setColors:"].forEach(function (sel) {
    writer(sel, function () { return { type: sel.slice(5, -1).toLowerCase(), text: "" }; });
  });
  writer("- setItems:", function (args) { const it = itemsText(args[2]); return { type: "items(" + xr.trunc(it.types.join(","), 80) + ")", text: it.text }; });
  writer("- addItems:", function (args) { const it = itemsText(args[2]); return { type: "items(" + xr.trunc(it.types.join(","), 80) + ")", text: it.text }; });
  writer("- setItems:options:", function (args) {
    const it = itemsText(args[2]);
    return { type: "items(" + xr.trunc(it.types.join(","), 80) + ")", text: it.text, flags: optionFlags(args[3]) };
  });
  writer("- setData:forPasteboardType:", function (args) { return { type: "data:" + xr.trunc(raw(args[3], 80) || "?", 60), text: args[2].isNull() ? "" : dataText(args[2]) }; });
  writer("- setValue:forPasteboardType:", function (args) { return { type: "value:" + xr.trunc(raw(args[3], 80) || "?", 60), text: raw(args[2], 512) || "" }; });
  ["- setItemProviders:localOnly:expirationDate:", "- setObjects:localOnly:expirationDate:"].forEach(function (sel) {
    writer(sel, function (args) {
      return { type: sel.indexOf("Providers") > 0 ? "itemProviders" : "objects", text: sel.indexOf("Objects") > 0 ? (raw(args[2], 512) || "") : "",
        flags: { localOnly: (args[3].toInt32() & 0xff) !== 0, expires: !args[4].isNull() } };
    });
  });

  // ---------------------------------------------------------------- 이름 지정 pasteboard 생성 (프리루드 xr.objcHook: 호출 뒤 관측)
  const named = xr.objcHook("UIPasteboard", "+ pasteboardWithName:create:", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID) return;
    const name = raw(a[2], 120) || "?";
    if (name === GENERAL || !xr.once("named:" + name)) return;
    count("pasteboardWithName " + name);
    const shown = ["named:" + xr.maskLike(xr.trunc(name, 60)), "create=" + ((a[3].toInt32() & 0xff) !== 0)];
    xr.evidence("+[UIPasteboard pasteboardWithName:create:]", shown, { tags: ["pasteboard", "named"], test: "MASTG-TEST-0276", items: ["PLATFORM-03"], backtrace: xr.bt(ctx.context, BT) });
  });
  if (named) hooked++;
  const unique = xr.objcHook("UIPasteboard", "+ pasteboardWithUniqueName", function (a, ret, ctx) {
    if (ctx.threadId === JS_TID || !xr.once("unique_named")) return;
    count("pasteboardWithUniqueName");
    const shown = ["named:unique"];
    xr.evidence("+[UIPasteboard pasteboardWithUniqueName]", shown, { tags: ["pasteboard", "named"], test: "MASTG-TEST-0276", items: ["PLATFORM-03"], backtrace: xr.bt(ctx.context, BT) });
  });
  if (unique) hooked++;

  // ---------------------------------------------------------------- changeCount 감시 (주 큐, 앱 전경 중에만, 내용 미열람)
  function poll() {
    ObjC.schedule(ObjC.mainQueue, guard("poll", function () {
      const app = ObjC.classes.UIApplication.sharedApplication();
      const active = app !== null && Number(app.applicationState()) === 0;
      const pb = ObjC.classes.UIPasteboard.generalPasteboard();
      const cc = Number(pb.changeCount());
      const changed = lastSeen >= 0 && cc !== lastSeen;
      const wasActive = lastActive;
      lastSeen = cc;
      lastActive = active;
      if (!changed || !active || !wasActive || cc === ownChangeCount) return;
      const shown = ["changeCount=" + cc, "hasStrings=" + !!pb.hasStrings(), "hasURLs=" + !!pb.hasURLs(), "hasImages=" + !!pb.hasImages(), "items=" + Number(pb.numberOfItems())];
      count("changeCount (미관측 기록)");
      xr.evidence("UIPasteboard.changeCount", shown, { tags: ["pasteboard", "general"], test: "MASTG-TEST-0277", items: ["PLATFORM-03"] });
    }));
  }
  if (POLL > 0 && ObjC.classes.UIPasteboard && ObjC.classes.UIApplication) setInterval(guard("poll_timer", poll), Math.max(1, POLL) * 1000);

  // ---------------------------------------------------------------- 기록 요약 (주기 파일 증적)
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
    const lines = Object.keys(stats).sort().map(function (k) { return xr.maskLike(k) + "\tcount=" + stats[k]; });
    xr.file("pasteboard_writes.txt", "text/plain", utf8("# pasteboard 기록 API 관측 요약 (내용 없음)\n" + lines.join("\n") + "\n"),
      { note: "pasteboard 기록 API·대상·민감 패턴 일치 횟수", items: ["PLATFORM-03"], test: "MASTG-TEST-0277" });
  }
  if (SUMMARY_MS > 0) setInterval(guard("summary", sendSummary), SUMMARY_MS);

  xr.require(["- setString:", "- setItems:options:", "- setData:forPasteboardType:"].map(function (sel) { return "UIPasteboard " + sel + "|_UIConcretePasteboard " + sel; }));
  if (hooked === 0) xr.progress("unsupported", { detail: "UIPasteboard 미로드" });
  else xr.progress("hooked", { hooked: hooked, failed: failed });
})();
