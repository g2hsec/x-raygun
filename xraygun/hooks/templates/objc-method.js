// @xraygun name: __NAME__
// @xraygun platforms: ios
// @xraygun mode: __MODE__
// @xraygun items: __ITEMS__
// @xraygun autorun: true
// @xraygun bridges: objc
// @xraygun description: 설명 작성 필요 (Objective-C 메서드 관측, 200자 이내)
// Objective-C 메서드 관측 골격: __CLASS__ / __SELECTOR__ / __TAG__ 를 실제 값으로 바꾼다. args 는 네이티브 포인터 (args[2] 부터 인자).
if (!ObjC.available) {
  xr.progress("unsupported", { detail: "ObjC 런타임 없음" });
} else {
  const listener = xr.objcHook("__CLASS__", "- __SELECTOR__", function (args, ret) {
    xr.evidence("__CLASS__ __SELECTOR__", [xr.objcStr(args[2])], { ret: xr.str(ret), tags: ["__TAG__"] });
  });
  xr.progress("hooked", { hooked: listener ? 1 : 0, failed: listener ? 0 : 1 });
}
