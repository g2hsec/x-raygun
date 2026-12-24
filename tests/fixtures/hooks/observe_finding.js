// @xraygun name: observe_finding
// @xraygun platforms: android
// @xraygun mode: observe
// @xraygun items: STORAGE-01
Java.perform(function () {
  xr.finding("fail", "관측 스크립트가 보내면 안 되는 판정 메시지");
});
