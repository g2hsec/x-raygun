// @xraygun name: ok_script
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: CRYPTO-01, STORAGE-01
// @xraygun tests: MASTG-TEST-0232
// @xraygun priority: 10
// @xraygun bridges: java
// @xraygun params: {"algorithms": ["AES", "DES"]}
// @xraygun description: Cipher.getInstance 변환식 관측 (lint 고정 파일)
Java.perform(function () {
  const Cipher = xr.javaUse("javax.crypto.Cipher");
  if (!Cipher) { xr.progress("unsupported", { detail: "Cipher 미발견" }); return; }
  xr.hookAll(Cipher, "getInstance", function (args, ret) {
    xr.evidence("javax.crypto.Cipher.getInstance", args, { ret: xr.str(ret), tags: ["cipher"], backtrace: xr.bt() });
  });
  xr.progress("hooked", { hooked: 1, failed: 0 });
});
Interceptor.attach(Module.findGlobalExportByName("open"), { onEnter(args) { this.p = args[0].readUtf8String(); } });
