// @xraygun name: __NAME__
// @xraygun platforms: __PLATFORMS__
// @xraygun mode: __MODE__
// @xraygun items: __ITEMS__
// @xraygun autorun: true
// @xraygun bridges: auto
// @xraygun description: 설명 작성 필요 (관측 대상 API 와 목적, 200자 이내)
// xraygun 후킹 스크립트 골격. xr.* 헬퍼는 프리루드가 제공한다 (xr.evidence / xr.finding / xr.verdict / xr.log / xr.file / xr.progress).
// 관측 스크립트(mode: observe)는 finding/verdict 를 보내지 않는다. 인자 문자열은 xr.str 로 256자 절단된다 (mask_mode 가 off 가 아니면 민감 형태는 <masked:N> 치환).
xr.log("info", "스크립트 시작");
// 예: 관측 1건 송신 (api, args, { ret, tags, test, items, backtrace })
// xr.evidence("android.app.SharedPreferencesImpl$EditorImpl.putString", ["key", "value"], { tags: ["prefs-write"], backtrace: xr.bt() });
xr.progress("hooked", { hooked: 0, failed: 0 });
