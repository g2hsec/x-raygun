// @xraygun name: __NAME__
// @xraygun platforms: __PLATFORMS__
// @xraygun mode: __MODE__
// @xraygun items: __ITEMS__
// @xraygun autorun: true
// @xraygun bridges: none
// @xraygun description: 설명 작성 필요 (네이티브 내보내기 함수 관측, 200자 이내)
// 네이티브 함수 관측 골격 (Frida 17 Module API): 모듈 이름을 null 로 두면 Module.findGlobalExportByName 으로 전역 검색한다.
// __MODULE__ / __EXPORT__ / __TAG__ 를 실제 값으로 바꾼다. args 는 NativePointer 배열이며 문자열 인자는 readUtf8String 으로 읽는다.
const listener = xr.cHook(null, "__EXPORT__", function (args, ret) {
  let first = xr.str(args[0]);
  try { first = xr.str(args[0].readUtf8String()); } catch (e) { /* 문자열 인자가 아닐 때 포인터 값 유지 */ }
  xr.evidence("__EXPORT__", [first], { ret: xr.str(ret), tags: ["__TAG__"] });
});
xr.progress("hooked", { hooked: listener ? 1 : 0, failed: listener ? 0 : 1 });
