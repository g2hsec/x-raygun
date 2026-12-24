// @xraygun name: __NAME__
// @xraygun platforms: android
// @xraygun mode: __MODE__
// @xraygun items: __ITEMS__
// @xraygun autorun: true
// @xraygun bridges: java
// @xraygun description: 설명 작성 필요 (Java 메서드 관측, 200자 이내)
// Java 메서드 관측 골격: __CLASS__ / __METHOD__ / __TAG__ 를 실제 값으로 바꾼다. 모든 오버로드가 원본 실행 뒤 관측된다.
Java.perform(function () {
  const C = xr.javaUse("__CLASS__");
  if (!C) { xr.progress("unsupported", { detail: "클래스 미발견" }); return; }
  const hooked = xr.hookAll(C, "__METHOD__", function (args, ret) {
    xr.evidence("__CLASS__.__METHOD__", args, { ret: xr.str(ret), tags: ["__TAG__"], backtrace: xr.bt() });
  });
  xr.progress("hooked", { hooked: hooked, failed: hooked > 0 ? 0 : 1 });
});
