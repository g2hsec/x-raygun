"""Frida 17 브리지 번들 처리 (DESIGN §4.6): 번들 탐색(hooks.bridges_dir → 내장 번들(MANIFEST sha256 검증) → frida_tools 대체 → 없음),
지연 로더 프리루드(REPL 호환 frida:load-bridge / frida:bridge-loaded 프로토콜), 선행 삽입(prepend) 래퍼, 스크립트 조립.

Frida 17 은 Java/ObjC/Swift 전역을 제공하지 않는다. 고전 스크립트는 다음 순서로 조립한다 (assemble_source):
  init_const(1줄) + 브리지 블록(lazy: 접근자 설치 / prepend: 번들 래핑 / none: 없음) + _prelude.js + 사용자 소스
ESM 번들(첫 줄이 U+1F4E6 마커)은 그대로 전달한다 (앞에 무엇을 붙이면 구문 오류, R1 §5.6). 반환되는 line_offset 은 앞에 붙인 줄 수이며
런타임 오류의 lineNumber 를 사용자 줄 번호로 되돌릴 때 쓴다.

java.js 는 파일을 바꾸지 않고 읽은 본문에 공유 훅·적용·해제 보정(patch_java_bridge)을 적용해 내보낸다. sha256 은 원본 파일 기준이다.

frida_tools 는 모듈 수준에서 import 하지 않는다 (importlib.util.find_spec 으로 경로만 찾는다).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

BRIDGE_NAMES = ("java", "objc", "swift")
BRIDGE_GLOBALS = {"java": "Java", "objc": "ObjC", "swift": "Swift"}
GLOBAL_TO_BRIDGE = {v: k for k, v in BRIDGE_GLOBALS.items()}
AUTO_BRIDGES = {"android": ("java",), "ios": ("objc", "swift")}
LOAD_BRIDGE_TYPE = "frida:load-bridge"          # 스크립트 → 호스트: 번들 요청 {"type": ..., "name": "Java"}
BRIDGE_LOADED_TYPE = "frida:bridge-loaded"      # 호스트 → 스크립트: {"type": ..., "filename": "java.js", "source": "..."}
RELEASE_HOOKS_TYPE = "xraygun:release-hooks"    # 호스트 → 스크립트: 해제 전에 Java 훅을 되돌리는 요청 (보정한 java.js 가 받는다)
HOOKS_STARTED_TYPE = "xraygun:hooks-started"    # 스크립트 → 호스트: 앱 초기화 뒤로 미룬 Java.perform 본문 실행 시작 (실제로 훅이 걸리는 순서)
HOOKS_RELEASED_TYPE = "xraygun:hooks-released"  # 스크립트 → 호스트: {"type": ..., "count": 되돌린 훅 수}
MANIFEST_FILE = "MANIFEST.json"
LICENCE_FILE = "COPYING"
PRELUDE_FILE = "_prelude.js"
VIRTUAL_PATH_PREFIX = "/xraygun/"               # 스택 추적·오류 fileName 에 보이는 가상 파일 이름 접두어 (/xraygun/<name>.js)

# ESM 번들 마커 (U+1F4E6 + 줄바꿈). 런타임에 만들어 어떤 모듈에도 픽토그램 상수가 들어가지 않게 한다 (tests/test_core_tone.py).
ESM_MARKER = chr(0x1F4E6) + "\n"

# 지연 로더 (R1 §2.5 Recipe B). 접근자는 __BRIDGE_GLOBALS__ 에 나열된 전역에만 설치되며 첫 접근에서 frida:load-bridge 를 보내고
# 호스트의 frida:bridge-loaded 응답을 recv().wait() 로 기다린다 (호스트는 콜백 안에서 동기적으로 post 해야 한다). 프리루드와
# 사용자 스크립트는 typeof Java 조차 쓰지 않아야 한다 (접근자 호출 → 번들 로드).
LAZY_PRELUDE = (
    "(function () {\n"
    "  function __xraygunLoadBridge(name) {\n"
    "    send({ type: \"" + LOAD_BRIDGE_TYPE + "\", name: name });\n"
    "    let bridge;\n"
    "    recv(\"" + BRIDGE_LOADED_TYPE + "\", function (m) {\n"
    "      bridge = Script.evaluate(\"/frida/bridges/\" + m.filename, \"(function () { \" + [m.source, "
    "\"Object.defineProperty(globalThis, '\" + name + \"', { value: bridge });\", \"return bridge;\"].join(\"\\n\") + \" })();\");\n"
    "    }).wait();\n"
    "    return bridge;\n"
    "  }\n"
    "  for (const name of __BRIDGE_GLOBALS__) {\n"
    "    Object.defineProperty(globalThis, name, { enumerable: true, configurable: true, get() { return __xraygunLoadBridge(name); } });\n"
    "  }\n"
    "})();\n"
)

# 번들을 서비스할 수 없을 때 보내는 대체 소스: 전역 접근 시 'Java' is not defined 형태의 ReferenceError 를 내어 §4.6 규칙으로 처리된다
UNAVAILABLE_BUNDLE = ("var bridge = new Proxy({}, { get: function (t, p) { throw new ReferenceError(\"'__NAME__' is not defined "
                      "(bridge bundle unavailable)\"); } });")

# 공유 훅 보정: 스크립트마다 브리지가 따로 적재되므로, 같은 Java 메서드를 두 스크립트가 후킹하면 각 브리지는 바로 위 프레임이 자기 대체
# 메서드일 때만 원본을 부른다. 그 자리에 다른 스크립트의 대체 메서드가 있으면 서로를 번갈아 불러 스택이 넘치고 앱이 종료된다 (Android 15 실기기
# 확인). 같은 메서드의 다른 대체 메서드는 건너뛰며 연결된 스택을 거슬러 올라가 자기 대체 메서드를 찾도록 바꾼다. 대체 메서드는 원본 ArtMethod 의
# 복제본이라 선언 클래스(0), API 31 이상의 dex 메서드 번호 또는 그 이하의 코드 위치(8), 그다음 번호의 아래 16비트(12)가 원본과 같다.
# ART 는 스택 포인터의 아래 두 비트를 표식(1: 일반 JNI, 2: JIT 로 만든 JNI 스텁)으로 쓰므로 둘 다 지운다. 1 만 지우면 2 바이트 어긋난 값을
# 메서드 주소로 읽어 앱이 종료된다 (Android 15 실기기 확인).
_JAVA_QUICK_CODE_CHECK = r"""  link_top_quick_frame = GSIZE_TO_POINTER (*((gsize *) (link_managed_stack + ${r.topQuickFrame})) & ~((gsize) 1));
  if (link_top_quick_frame == NULL || *link_top_quick_frame != replacement_method)
    return replacement_method;

  return NULL;
}
"""
_JAVA_QUICK_CODE_CHECK_SHARED = r"""  while (link_managed_stack != NULL)
  {
    link_top_quick_frame = GSIZE_TO_POINTER (*((gsize *) (link_managed_stack + ${r.topQuickFrame})) & ~((gsize) 3));
    if (link_top_quick_frame == NULL)
      return replacement_method;
    if (*link_top_quick_frame == replacement_method)
      return NULL;
    if (!is_sibling_replacement (*link_top_quick_frame, method))
      return replacement_method;
    link_managed_stack = *((gpointer *) (link_managed_stack + ${r.link}));
  }

  return replacement_method;
}
"""
_JAVA_QUICK_CODE_HEAD = "gpointer\nfind_replacement_method_from_quick_code (gpointer method,\n"
_JAVA_SIBLING_HELPER = r"""static gboolean
is_sibling_replacement (gpointer candidate,
                        gpointer method)
{
  const guint32 * a = candidate;
  const guint32 * b = method;

  return candidate != NULL && candidate != method && a[0] == b[0] && a[2] == b[2] && (a[3] & 0xffff) == (b[3] & 0xffff);
}

"""

# 해제 보정 1: 훅을 되돌리는 순간 앱 스레드가 그 훅 안에 있으면, 되돌리면서 함께 해제된 대체 메서드로 복귀해 앱이 종료된다 (Android 15 실기기
# 확인). 해제 전에 요청을 받아 적용의 역순으로 되돌리고, 대체 메서드는 스크립트가 끝날 때까지 참조를 남긴다. 호스트는 응답을 받고 잠시 기다린 뒤 해제한다.
# 그사이 타이머가 훅이나 UI 스레드 Runnable 을 새로 만들지 못하게 Java.perform 을 먼저 멈추고, 스크립트가 등록한 정리(xr.onRelease)를 부른다.
# 연결 대기나 긴 화면 초기화처럼 훅 안에 오래 머무는 스레드는 브리지가 대체 메서드마다 적어 두는 목록(_c)이 빌 때까지 기다렸다 응답한다.
# 앱 스레드가 훅을 거는 도중이면(네이티브 호출에서 JS 잠금이 풀린다) 그 훅은 아직 목록에 없으므로 끝나기를 기다렸다 되돌린다. 모든 스크립트의 요청을
# 한 스레드가 차례로 처리하므로, 기다리는 동안 앞 스크립트가 먼저 되돌려 순서가 뒤집히는 일도 없다.
RELEASE_BUSY_LIMIT_MS = 2000
RELEASE_INSTALL_WAITS = 100                      # 10ms 씩
_JAVA_EXPORT = "return Script.bindWeak(ti,()=>{ti._dispose()}),ti}();"
_JAVA_RELEASE_HOOKS = (
    'recv("' + RELEASE_HOOKS_TYPE + '",()=>{const t=So.released=[];ti.perform=ti.performNow=()=>{},ti._pendingVmOps.length=0;'
    'for(let e=0;0<So.installing&&e<' + str(RELEASE_INSTALL_WAITS) + ';e++)Thread.sleep(.01);'
    'const n=Date.now(),r=()=>{const e=t.filter(e=>0!==e._c.size).length;0!==e&&Date.now()-n<' + str(RELEASE_BUSY_LIMIT_MS) + '?setTimeout(r,20):'
    'send({type:"' + HOOKS_RELEASED_TYPE + '",count:t.length,busy:e})};try{ti._initialized&&ti.vm.perform(()=>{'
    '((globalThis.xr||{})._release||[]).forEach(e=>{try{e()}catch(e){}});xrSuspended(()=>{So.factories.forEach(e=>{'
    'Array.from(e._patchedMethods).reverse().forEach(e=>{t.push(e._r),e.implementation=null})})})})}'
    'finally{r()}});')
# 같은 스레드가 훅에 다시 들어가면 안쪽 호출이 끝날 때 그 목록에서 지워지므로, 바깥 호출이 끝날 때만 지우게 한다.
_JAVA_HOOK_ENTRY = "let _=!0;No.link(p,n);"
_JAVA_HOOK_ENTRY_OUTER = "let _=!0;const xrOuter=!d.has(p);No.link(p,n);"
_JAVA_HOOK_EXIT = "d.delete(p),u.forEach("
_JAVA_HOOK_EXIT_OUTER = "xrOuter&&d.delete(p),u.forEach("
_JAVA_INSTALL_HOOK = "if(null!==e){const[r,o,i,a,s,l]=t,c=Jo("
_JAVA_INSTALL_HOOK_UNLESS_RELEASED = "if(null!==e&&!So.released){So.installing=(So.installing||0)+1;try{const[r,o,i,a,s,l]=t,c=Jo("
_JAVA_HOOK_INSTALLED = "n.$f._patchedMethods.add(this)}"
_JAVA_HOOK_INSTALLED_MARKED = "n.$f._patchedMethods.add(this)}finally{So.installing--}}"
# 순서 보정: 여러 스크립트가 같은 컴파일된 메서드를 후킹하면 앞 스크립트의 점프 코드 위에 뒤 스크립트가 덧쓴다. 걸린 순서의 역순으로 되돌리지 않으면
# 앞 스크립트가 원래 코드를 되돌린 뒤 뒤 스크립트가 저장해 둔 점프 코드를 다시 써서, 다음 호출에서 앱이 종료된다 (Android 15 실기기 확인). 그 자리가
# 이미 점프 코드(둘째 명령 br x16)가 아니면 되돌릴 것이 없으므로 그대로 둔다. spawn 에서는 Java.perform 본문이 앱 재개 뒤로 미뤄져 적용 순서와 다르게
# 실행되므로(처음 적용한 스크립트가 마지막), 실행을 시작할 때 호스트에 알려 그 순서로 해제하게 한다.
_JAVA_RESTORE_CODE = "deactivate(){const{quickCodeAddress:e,overwrittenPrologueLength:t}=this,n=pt[Process.arch];"
_JAVA_RESTORE_CODE_IF_PATCHED = (_JAVA_RESTORE_CODE + 'if("arm64"===Process.arch&&3592356352!==e.add(4).readU32())return void this._destroyTrampoline();')
_JAVA_POSTPONED = "_performPendingVmOps(){const{vm:e,_pendingVmOps:t}=this;let n;"
_JAVA_POSTPONED_REPORTED = _JAVA_POSTPONED + '0!==t.length&&send({type:"' + HOOKS_STARTED_TYPE + '"});'
# 해제 보정 2: 브리지는 해제할 때 자기 스레드를 VM 에서 분리하고도 저장해 둔 JNIEnv 를 남긴다. 그 뒤에 실행되는 참조 정리가 분리된 스레드에서
# 그 값을 써서 앱이 종료된다 (Android 15 실기기 확인). 저장한 값을 지우고, 이후의 접근은 다시 연결했다가 끝나면 분리한다.
_JAVA_VM_DISPOSE = "Q.dispose=function(e){!0===W.get(q)&&(W.delete(q),e.detachCurrentThread())}"
_JAVA_VM_DISPOSE_CLEARED = "Q.dispose=function(e){W.disposed=!0,K.delete(q),!0===W.get(q)&&(W.delete(q),e.detachCurrentThread())}"
_JAVA_VM_KEEP_ATTACHED = "const e=t===q;if(e||this.unlink(t),!o&&!e)"
_JAVA_VM_KEEP_UNTIL_DISPOSED = "const e=t===q&&!0!==W.disposed;if(e||this.unlink(t),!o&&!e)"
# 브리지 스레드는 모든 스크립트가 함께 쓰고, 처음 연결한 스크립트가 내려갈 때 분리된다. 남은 스크립트가 저장해 둔 JNIEnv 를 그대로 쓰면 앱이
# 종료되므로 (Android 15 실기기 확인) 그 스레드에서는 지금 값과 같을 때만 쓰고, 다르면 지우고 다시 연결한다.
_JAVA_VM_CACHED_ENV = "n=a(t);if(null!==n)return e(n);let r=this._tryGetEnv();"
_JAVA_VM_CHECKED_ENV = ("n=a(t);if(null!==n){if(t!==q)return e(n);const r=this.tryGetEnvHandle(65542);if(null!==r&&r.equals(n.handle))return e(n);"
                        "K.delete(t),W.delete(t)}let r=this._tryGetEnv();")
# 적용·해제 보정: 브리지는 훅을 걸고 되돌릴 때 ART 진입 코드의 앞 16 바이트를 실행 중에 바꾼다. 앱 스레드가 그 사이를 지나면 절반만 바뀐 코드를
# 실행해 앱이 종료되고, 스크립트마다 반복하므로 위험이 커진다 (Android 15 실기기 확인). 브리지에 있는 ART 스레드 일시 정지(it)로 감싼다.
# 멈춘 스레드가 다시 부르면 그대로 진행하고(두 번 멈추면 교착), 다른 스레드(앱 스레드가 훅 콜백에서 훅을 거는 경우)는 자기 차례에 따로 멈춘다:
# 정지를 기다리는 동안 JS 잠금이 풀리므로 호출 횟수만 세면 멈추기 전에 코드를 바꾼다. 그 기능이 없는 기기에서는 원래 방식대로 바꾼다.
_JAVA_SUSPEND = "function it(e){"
_JAVA_SUSPENDED = ('let xrOwner=0;function xrSuspended(e){const t=Fe(),n=Process.getCurrentThreadId();if(xrOwner===n||'
                   'void 0===t["art::ThreadList::SuspendAll"]||void 0===t["art::ThreadList::ResumeAll"]||!t.artThreadList)return e();'
                   'it(()=>{xrOwner=n;try{e()}finally{xrOwner=0}})}')
_JAVA_CODE_PATCHES = (
    ('n.forEach(t=>{Memory.protect(t,32,"rwx");const n=new Rt(t);n.activate(e),Ie.push(n)})',
     'xrSuspended(()=>{n.forEach(t=>{Memory.protect(t,32,"rwx");const n=new Rt(t);n.activate(e),Ie.push(n)})})'),
    ("for(const e of Ie.splice(0))e.deactivate();", "0!==Ie.length&&xrSuspended(()=>{for(const e of Ie.splice(0))e.deactivate()});"),
    ("const e=new Rt(u);e.activate(r),this.interceptor=e", "const e=new Rt(u);xrSuspended(()=>{e.activate(r)}),this.interceptor=e"),
    ("null!==n&&(n.deactivate(),this.interceptor=null)", "null!==n&&(xrSuspended(()=>{n.deactivate()}),this.interceptor=null)"))
SHARED_HOOK_UNPATCHED = ("공유 훅 보정 미적용: java.js 형식 다름 → 같은 Java 메서드를 두 스크립트가 후킹하거나 앱 동작 중에 해제하면 앱 종료 가능, "
                         "hooks.bridges_dir 해제 후 내장 번들 사용 권고")


def patch_java_bridge(source: str) -> str | None:
    """java.js 본문에 공유 훅·해제 보정을 적용해 돌려준다. 보정할 자리가 정확히 한 곳씩 있지 않으면 None (번들 안의 C 소스는 줄바꿈이 \\n 로 적혀 있다)."""
    def escaped(text: str) -> str:
        return text.replace("\n", "\\n")
    head = escaped(_JAVA_QUICK_CODE_HEAD)
    changes = ((escaped(_JAVA_QUICK_CODE_CHECK), escaped(_JAVA_QUICK_CODE_CHECK_SHARED)), (head, escaped(_JAVA_SIBLING_HELPER) + head),
               (_JAVA_EXPORT, _JAVA_RELEASE_HOOKS + _JAVA_EXPORT), (_JAVA_INSTALL_HOOK, _JAVA_INSTALL_HOOK_UNLESS_RELEASED), (_JAVA_HOOK_INSTALLED, _JAVA_HOOK_INSTALLED_MARKED),
               (_JAVA_RESTORE_CODE, _JAVA_RESTORE_CODE_IF_PATCHED), (_JAVA_POSTPONED, _JAVA_POSTPONED_REPORTED),
               (_JAVA_HOOK_ENTRY, _JAVA_HOOK_ENTRY_OUTER), (_JAVA_HOOK_EXIT, _JAVA_HOOK_EXIT_OUTER),
               (_JAVA_VM_DISPOSE, _JAVA_VM_DISPOSE_CLEARED), (_JAVA_VM_CACHED_ENV, _JAVA_VM_CHECKED_ENV),
               (_JAVA_VM_KEEP_ATTACHED, _JAVA_VM_KEEP_UNTIL_DISPOSED), (_JAVA_SUSPEND, _JAVA_SUSPENDED + _JAVA_SUSPEND),
               *_JAVA_CODE_PATCHES)
    if any(source.count(found) != 1 for found, _ in changes):
        return None
    for found, corrected in changes:
        source = source.replace(found, corrected)
    return source


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_esm_bundle(source: str) -> bool:
    """frida-compile ESM 번들 여부 (첫 줄이 U+1F4E6 마커). BOM 은 무시한다."""
    return source.lstrip("\ufeff").startswith(ESM_MARKER)


def vendored_dir() -> Path | None:
    try:
        root = resources.files("xraygun") / "hooks" / "bridges"
        path = Path(str(root))
    except (TypeError, ModuleNotFoundError, OSError):
        return None
    return path if path.is_dir() else None


def frida_tools_bridges_dir() -> Path | None:
    """설치된 frida_tools 의 bridges 디렉터리 (대체 공급원). 모듈을 import 하지 않고 경로만 찾는다."""
    try:
        spec = importlib.util.find_spec("frida_tools")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.origin:
        return None
    path = Path(spec.origin).parent / "bridges"
    return path if path.is_dir() else None


def read_manifest(directory: Path | None) -> dict[str, Any]:
    if directory is None:
        return {}
    path = directory / MANIFEST_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def prelude_source() -> str:
    """내장 프리루드(_prelude.js) 본문."""
    root = resources.files("xraygun") / "hooks" / "builtin" / PRELUDE_FILE
    return root.read_text(encoding="utf-8")


@dataclass
class BridgeBundles:
    """번들 공급원 결정 + 번들 본문 캐시 + 해시 검증.

    origin: config(hooks.bridges_dir) | vendored(xraygun/hooks/bridges) | frida_tools | none.
    warnings: 공급원 결정 중 생긴 경고 (브리지 번들 해시 불일치 / 브리지 번들 없음 / 공유 훅 보정 미적용).
    """

    bridges_dir: str | None = None
    directory: Path | None = None
    origin: str = "none"
    manifest: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    _cache: dict[str, str] = field(default_factory=dict, repr=False)
    _hashes: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._locate()

    def _locate(self) -> None:
        candidates: list[tuple[str, Path | None]] = []
        if self.bridges_dir:
            candidates.append(("config", Path(self.bridges_dir)))
        candidates.append(("vendored", vendored_dir()))
        candidates.append(("frida_tools", frida_tools_bridges_dir()))
        for origin, path in candidates:
            if path is None or not path.is_dir():
                continue
            if not all((path / f"{name}.js").is_file() for name in BRIDGE_NAMES):
                continue
            self.directory, self.origin = path, origin
            self.manifest = read_manifest(path) if origin == "vendored" else {}
            if origin == "vendored":
                self._verify_manifest()
            java = self._raw("java")
            if java is not None and patch_java_bridge(java) is None:
                self.warnings.append(SHARED_HOOK_UNPATCHED)
            return
        self.directory, self.origin = None, "none"
        self.warnings.append("브리지 번들 없음 → 패키지 재설치 또는 hooks.bridges_dir 지정")

    def _verify_manifest(self) -> None:
        files = self.manifest.get("files") if isinstance(self.manifest.get("files"), dict) else {}
        for name in BRIDGE_NAMES:
            filename = f"{name}.js"
            expected = (files.get(filename) or {}).get("sha256") if files else None
            actual = self.sha256(name)
            if expected and actual and expected != actual:
                self.warnings.append(f"브리지 번들 해시 불일치: {filename} → 패키지 재설치 권고")

    @property
    def available(self) -> bool:
        return self.directory is not None

    @property
    def releases_java_hooks(self) -> bool:
        """내보내는 java.js 가 훅 되돌림 요청(RELEASE_HOOKS_TYPE)에 응답하는지."""
        return RELEASE_HOOKS_TYPE in (self.get("java") or "")

    def filename(self, name: str) -> str:
        return f"{name.lower()}.js"

    def _raw(self, key: str) -> str | None:
        if key not in BRIDGE_NAMES or self.directory is None:
            return None
        try:
            return (self.directory / self.filename(key)).read_text(encoding="utf-8")
        except OSError:
            return None

    def get(self, name: str) -> str | None:
        """스크립트에 넣을 번들 본문 (이름은 java|objc|swift 또는 Java|ObjC|Swift, java 는 공유 훅·해제 보정 적용). 없으면 None."""
        key = GLOBAL_TO_BRIDGE.get(name, name.lower())
        if key not in self._cache:
            text = self._raw(key)
            if text is None:
                return None
            self._cache[key] = (patch_java_bridge(text) or text) if key == "java" else text
        return self._cache[key]

    def sha256(self, name: str) -> str | None:
        key = GLOBAL_TO_BRIDGE.get(name, name.lower())
        if key not in self._hashes:
            text = self._raw(key)
            if text is None:
                return None
            self._hashes[key] = sha256_text(text)
        return self._hashes[key]

    def reply_for(self, global_name: str) -> dict[str, Any]:
        """frida:load-bridge 요청에 대한 응답 메시지. 번들이 없으면 접근 시 ReferenceError 를 내는 대체 소스를 보낸다."""
        key = GLOBAL_TO_BRIDGE.get(global_name, str(global_name).lower())
        source = self.get(key) if key in BRIDGE_NAMES else None
        if source is None:
            source = UNAVAILABLE_BUNDLE.replace("__NAME__", BRIDGE_GLOBALS.get(key, str(global_name)))
        return {"type": BRIDGE_LOADED_TYPE, "filename": f"{key}.js", "source": source}

    def info(self) -> dict[str, Any]:
        """doctor 출력용: 공급원, 라이선스, 번들별 버전·해시·검증 결과."""
        files = self.manifest.get("files") if isinstance(self.manifest.get("files"), dict) else {}
        vendored = vendored_dir()
        vendored_manifest = read_manifest(vendored) if vendored else {}
        ref_files = vendored_manifest.get("files") if isinstance(vendored_manifest.get("files"), dict) else {}
        bundles: dict[str, Any] = {}
        for name in BRIDGE_NAMES:
            filename = f"{name}.js"
            entry = (files.get(filename) if files else None) or (ref_files.get(filename) if ref_files else None) or {}
            actual = self.sha256(name)
            expected = entry.get("sha256")
            bundles[name] = {
                "file": filename, "present": actual is not None, "sha256": actual, "expected_sha256": expected,
                "match": (actual == expected) if (actual and expected) else None,
                "package": entry.get("package"), "version": entry.get("version"),
                "size": len(self.get(name) or "") if actual else 0,
            }
        return {
            "origin": self.origin, "directory": str(self.directory) if self.directory else None,
            "source": self.manifest.get("source") or vendored_manifest.get("source"),
            "licence": self.manifest.get("licence") or vendored_manifest.get("licence"),
            "licence_file": str(vendored / LICENCE_FILE) if vendored and (vendored / LICENCE_FILE).is_file() else None,
            "bundles": bundles, "warnings": list(self.warnings),
        }

    def summary(self) -> str:
        """한 줄 요약 (doctor detail): 'java 7.0.13 · objc 8.0.6 · swift (frida-tools 14.13.1)'."""
        info = self.info()
        parts = []
        for name in BRIDGE_NAMES:
            b = info["bundles"][name]
            parts.append(f"{name} {b['version']}" if b.get("version") else name)
        src = info.get("source")
        return " · ".join(parts) + (f" ({src})" if src else "")


def script_resource_name(name: str) -> str:
    """create_script(name=) 에 넘길 이름. Frida 는 앞에 '/' 를, 뒤에 '.js' 를 붙여 스택 추적에 보이므로 'xraygun/<name>' 을 넘기면
    가상 파일 이름이 VIRTUAL_PATH_PREFIX + '<name>.js' (= /xraygun/<name>.js) 가 된다 (실측: frida 17.26.2)."""
    return VIRTUAL_PATH_PREFIX.strip("/") + "/" + str(name)


def bridge_names_for(bridges: Any, platform: str) -> list[str]:
    """머리말 bridges 값(auto|none|목록)을 실제 번들 이름 목록으로 바꾼다."""
    if bridges in (None, "auto", ["auto"], ("auto",)):
        return list(AUTO_BRIDGES.get(platform, ()))
    if bridges in ("none", ["none"], ("none",), [], ()):
        return []
    if isinstance(bridges, str):
        bridges = [b.strip() for b in bridges.split(",") if b.strip()]
    out: list[str] = []
    for b in bridges:
        key = GLOBAL_TO_BRIDGE.get(str(b), str(b).lower())
        if key == "auto":
            out.extend(n for n in AUTO_BRIDGES.get(platform, ()) if n not in out)
        elif key in BRIDGE_NAMES and key not in out:
            out.append(key)
    return out


def lazy_block(names: list[str]) -> str:
    """지정한 번들 이름들에 대해서만 접근자를 설치하는 지연 로더 블록. 이름이 없으면 빈 문자열."""
    globals_ = [BRIDGE_GLOBALS[n] for n in names if n in BRIDGE_GLOBALS]
    if not globals_:
        return ""
    return LAZY_PRELUDE.replace("__BRIDGE_GLOBALS__", json.dumps(globals_))


def wrap_prepend(name: str, bundle_source: str) -> str:
    """선행 삽입(Recipe A) 래퍼: 번들을 즉시 실행 함수로 감싸 전역 정의 (번들 1줄 + 래퍼 2줄 = 3줄 이상)."""
    global_name = BRIDGE_GLOBALS.get(GLOBAL_TO_BRIDGE.get(name, name.lower()), name)
    return "(function () { " + bundle_source.rstrip("\n") + "\nObject.defineProperty(globalThis, '" + global_name + "', { value: bridge });\n})();\n"


def build_init_const(init: dict[str, Any]) -> str:
    """`const __XRAYGUN__ = {...};` 한 줄 (§4.7)."""
    return "const __XRAYGUN__ = " + json.dumps(init, ensure_ascii=False, separators=(",", ":")) + ";"


def assemble_source(meta: Any, user_source: str, cfg: Any, init_const: str | dict[str, Any], *,
                    bundles: BridgeBundles | None = None, platform: str | None = None,
                    bridge_mode: str | None = None, prelude: str | None = None) -> tuple[str, int]:
    """스크립트 소스 조립 (§4.6). 반환 (source, line_offset).

    meta: ScriptMeta 또는 bridges/platforms 속성이 있는 객체. cfg: HooksConfig(bridges 설정) 또는 None.
    bridge_mode 가 주어지면 cfg.bridges 대신 쓴다 (ReferenceError 후 lazy 재적용). init_const 는 사전이면 한 줄 상수로 만든다.
    ESM 번들은 그대로 돌려준다 (line_offset 0).
    """
    source = user_source.lstrip("\ufeff")
    if is_esm_bundle(source):
        return source, 0
    mode = bridge_mode or (getattr(cfg, "bridges", None) if cfg is not None else None) or "lazy"
    plat = platform or (getattr(meta, "platforms", None) or ["android"])[0]
    names = bridge_names_for(getattr(meta, "bridges", "auto"), plat)
    if isinstance(init_const, dict):
        init_const = build_init_const(init_const)
    head = init_const.rstrip("\n") + "\n"
    if mode == "lazy":
        head += lazy_block(names)
    elif mode == "prepend":
        bundles = bundles or BridgeBundles()
        for name in names:
            text = bundles.get(name)
            if text is not None:
                head += wrap_prepend(name, text)
            else:
                head += lazy_block([name])      # 번들 없음 → 해당 전역만 지연 접근자 (호스트가 대체 소스로 응답)
    head += (prelude if prelude is not None else prelude_source()).rstrip("\n") + "\n"
    return head + source, head.count("\n")


def remap_line(line_number: Any, line_offset: int) -> int | None:
    """런타임 오류 lineNumber → 사용자 줄 번호 (양수일 때만)."""
    try:
        n = int(line_number) - int(line_offset)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


__all__ = ["BRIDGE_NAMES", "BRIDGE_GLOBALS", "GLOBAL_TO_BRIDGE", "AUTO_BRIDGES", "LOAD_BRIDGE_TYPE", "BRIDGE_LOADED_TYPE",
           "RELEASE_HOOKS_TYPE", "HOOKS_STARTED_TYPE", "HOOKS_RELEASED_TYPE", "MANIFEST_FILE", "LICENCE_FILE", "ESM_MARKER", "LAZY_PRELUDE", "UNAVAILABLE_BUNDLE", "VIRTUAL_PATH_PREFIX", "script_resource_name",
           "BridgeBundles",
           "is_esm_bundle", "vendored_dir", "frida_tools_bridges_dir", "read_manifest", "prelude_source", "bridge_names_for",
           "lazy_block", "wrap_prepend", "build_init_const", "assemble_source", "remap_line", "sha256_text"]
