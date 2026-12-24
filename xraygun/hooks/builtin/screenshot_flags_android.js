// @xraygun name: screenshot_flags_android
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: PLATFORM-13
// @xraygun tests: MASTG-TEST-0291, MASTG-TEST-0289
// @xraygun autorun: true
// @xraygun priority: 50
// @xraygun bridges: java
// @xraygun params: {"backtrace_frames": 6}
// @xraygun description: Window.setFlags/addFlags/clearFlags/setAttributes 의 FLAG_SECURE 설정·해제, Activity.setRecentsScreenshotEnabled, SurfaceView.setSecure, WindowManager.addView 보안 창 추가를 Activity 단위로 관측
// @xraygun version: 1
//
// Evidence for adb.flag_secure (static MASTG-TEST-0291; the dynamic MASTG-TEST-0289 reads the screenshot files): every FLAG_SECURE
// transition is recorded with the Activity class that owns the window, so the reviewer can see which screens are protected and where
// the protection is cleared again. Single-Activity (Compose/Flutter) apps show one class for every screen.
(function () {
  const P = xr.params || {};
  const BT = Number(P.backtrace_frames || 6);
  const FLAG_SECURE = 0x2000;
  const windowSecure = {};   // identityHashCode(Window) → last known FLAG_SECURE state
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
  function activityOf(obj, viaContext) {
    try { return String((viaContext ? obj.getContext() : obj).getClass().getName()); } catch (e) { return "?"; }
  }
  function secureEvent(api, activity, set, detail) {
    const tags = [set ? "secure-set" : "secure-cleared"];
    const args = [activity, set ? "FLAG_SECURE 설정" : "FLAG_SECURE 해제", detail];
    xr.evidence(api, args, { tags: tags, test: "MASTG-TEST-0291", items: ["PLATFORM-13"], backtrace: xr.bt(undefined, BT) });
  }

  Java.perform(function () {
    const Window = xr.javaUse("android.view.Window");
    if (!Window) { xr.progress("unsupported", { detail: "android.view.Window 클래스 미발견" }); return; }
    javaHook(Window, "setFlags", function (args, ret, self) {
      const flags = Number(args[0]), mask = Number(args[1]);
      if ((mask & FLAG_SECURE) === 0) return;
      const set = (flags & FLAG_SECURE) !== 0;
      windowSecure[identity(self)] = set;
      secureEvent("android.view.Window.setFlags", activityOf(self, true), set, "flags=0x" + flags.toString(16) + " mask=0x" + mask.toString(16));
    });
    javaHook(Window, "addFlags", function (args, ret, self) {
      const flags = Number(args[0]);
      if ((flags & FLAG_SECURE) === 0) return;
      windowSecure[identity(self)] = true;
      secureEvent("android.view.Window.addFlags", activityOf(self, true), true, "flags=0x" + flags.toString(16));
    });
    javaHook(Window, "clearFlags", function (args, ret, self) {
      const flags = Number(args[0]);
      if ((flags & FLAG_SECURE) === 0) return;
      windowSecure[identity(self)] = false;
      secureEvent("android.view.Window.clearFlags", activityOf(self, true), false, "flags=0x" + flags.toString(16));
    });
    javaHook(Window, "setAttributes", function (args, ret, self) {
      let flags = 0;
      try { flags = Number(args[0].flags.value); } catch (e) { return; }
      const set = (flags & FLAG_SECURE) !== 0;
      const key = identity(self);
      if (windowSecure[key] === set) return;
      if (windowSecure[key] === undefined && !set) { windowSecure[key] = false; return; }   // first attributes without the flag: no transition
      windowSecure[key] = set;
      secureEvent("android.view.Window.setAttributes", activityOf(self, true), set, "flags=0x" + flags.toString(16));
    });
    const Activity = xr.javaUse("android.app.Activity");
    if (Activity && typeof Activity.setRecentsScreenshotEnabled !== "undefined") {
      javaHook(Activity, "setRecentsScreenshotEnabled", function (args, ret, self) {
        const enabled = args[0] === true;
        secureEvent("android.app.Activity.setRecentsScreenshotEnabled", activityOf(self, false), !enabled, "enabled=" + enabled);
      });
    }
    const SurfaceView = xr.javaUse("android.view.SurfaceView");
    javaHook(SurfaceView, "setSecure", function (args, ret, self) {
      secureEvent("android.view.SurfaceView.setSecure", activityOf(self, true), args[0] === true, "secure=" + (args[0] === true));
    });
    const WindowManagerImpl = xr.javaUse("android.view.WindowManagerImpl");
    if (WindowManagerImpl) {
      javaHook(WindowManagerImpl, "addView", function (args) {
        let flags = 0;
        try { flags = Number(Java.cast(args[1], Java.use("android.view.WindowManager$LayoutParams")).flags.value); } catch (e) { return; }
        if ((flags & FLAG_SECURE) === 0) return;
        secureEvent("android.view.WindowManager.addView", activityOf(args[0], true), true, "flags=0x" + flags.toString(16));
      });
    }
    xr.progress("hooked", { hooked: hooked, failed: failed });
  });
})();
