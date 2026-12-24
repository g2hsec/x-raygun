// @xraygun name: module16
// @xraygun platforms: android
// @xraygun mode: custom
// @xraygun bridges: none
// Frida 16 전용 API 를 쓰는 옛 스니펫 (lint 힌트 검증용)
const open = Module.findExportByName(null, "open");
const base = Module.findBaseAddress("libc.so");
Interceptor.attach(open, {
  onEnter(args) { this.path = Memory.readUtf8String(args[0]); send({ path: this.path, base: base }); }
});
const mods = Process.enumerateModulesSync();
const dec = new TextDecoder("utf-8");
recv("cfg", function (m) { send({ ack: m }); }).wait();
