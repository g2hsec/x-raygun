"""CODE 항목·SDK 인벤토리·네이티브 라이브러리 점검의 교차 검토에서 확인한 결함의 회귀.

로더와 명령을 다른 형태로 적은 코드가 '패턴 없음' 이 되던 경우, 손상되거나 크기를 속인 APK, 실행 시간, 사실과 다른 증적 문구를 시험한다.
코드와 값은 모두 지어낸 것이다.
"""
from __future__ import annotations

import re
import struct
import sys
import time
import tracemalloc
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_gap_code import apk, elf, java_line, min_sdk, native, osv
from tests.test_unproven_static import APP, PKG, is_proven, is_support, manifest, write_tree
from xraygun.checks import native_libs, sca
from xraygun.checks import source_grep as sg


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- CODE-10: 도구 이름이 든 코드 파일을 다른 API 로 읽는 코드 ---------------------------------------------

OTHER_LOADERS = [
    ("Runtime 변수", java_line('Runtime rt = Runtime.getRuntime();\n    rt.load(new File(dir, "frida-gadget.so").getPath());')),
    ("Runtime 변수와 경로 변수", java_line("Runtime rt = Runtime.getRuntime();\n    rt.load(host);")),
    ("줄바꿈 체인", java_line('Runtime.getRuntime()\n        .load(new File(dir, "libsubstrate.so").getPath());')),
    ("Kotlin 범위 함수", k('fun a(dir: File) = with(Runtime.getRuntime()) { load(File(dir, "libsubstrate.so").path) }')),
    ("Kotlin run", k("fun a(p: String) = Runtime.getRuntime().run { load(p) }")),
    ("load0 리플렉션", java_line('Method m = Runtime.class.getDeclaredMethod("load0", Class.class, String.class);')),
    ("클래스 로더 내부", java_line('Object list = field(getClassLoader(), "pathList");\n    setField(list, "dexElements", merged);')),
    ("dalvikvm 실행", java_line('new ProcessBuilder("dalvikvm", "-cp", "/data/app/eu.chainfire.supersu/base.apk", "x.Main").start();')),
    ("addAssetPath", java_line('m.invoke(assets, "/data/app/com.example.magisk/base.apk");')),
    ("다른 로더 라이브러리", java_line('SoLoader.load("/system/lib64/libriru.so");')),
    ("설치", java_line('installer.write("kingroot.apk", in);')),
    ("설치 명령 목록", java_line('String[] cmd = {"pm", "install", "/system/app/Superuser.apk"};')),
    ("이름에 exists 가 든 로더", java_line('loadIfExists("/system/lib64/libxposed_art.so");')),
    ("이름 붙인 인자의 목록", k('fun a() = bridge.start(paths = listOf("/system/lib64/libriru.so", "/system/lib64/libfrida.so"))')),
    ("삼항 연산자", java_line('bridge.start(ok ? "/system/lib64/libriru.so" : "/system/lib64/libfrida.so");')),
    ("긴 경로", java_line('bridge.start("/data/app/com.example.magisk/' + "a" * 240 + '/base.apk");')),
]


@pytest.mark.parametrize("name, files", OTHER_LOADERS, ids=[n for n, _ in OTHER_LOADERS])
def test_tool_named_code_file_outside_a_detection_list_is_not_a_proven_pass(tmp_path, name, files):
    """루팅·후킹 도구 이름의 코드 파일이라도 존재 확인·비교·문자열 목록이 아닌 호출에 넘기면 확인필요이다."""
    r = grep_item(tmp_path, "CODE-10", files)
    assert r.status == "review" and any("Box." in e for e in r.evidence), (name, r.summary)


DETECTION = [
    ("필드 배열", {f"{APP}/Box.java": f'package {PKG};\nclass Box {{\n  private static final String[] P = {{\n    "/system/app/Superuser.apk",\n    // 시험\n    "/sbin/su", Names.X, "/data/app/com.example.magisk-1/base.apk"\n  }};\n}}\n'}),
    ("자바 목록", java_line('List<String> q = Arrays.asList("/system/app/Superuser.apk", "/sbin/su");')),
    ("디컴파일된 listOf", java_line('List q = CollectionsKt.listOf((Object[]) new String[]{"/system/app/SuperSU.apk", "/sbin/su"});')),
    ("Kotlin 집합", k('val paths = setOf(\n  "/system/app/Superuser.apk",\n  "/sbin/su",\n)')),
    ("반복문 안의 배열", java_line('for (String s : new String[]{"/system/app/Superuser.apk", "/sbin/su"}) {\n      found |= new File(s).exists();\n    }')),
    ("직접 확인", java_line('found = new File("/system/app/Superuser.apk").exists() || m17exists("/system/app/SuperSU.apk");')),
    ("맵 파일 비교", java_line('if (line.contains("libfrida-gadget.so")) { found = true; }')),
    ("Runtime 의 다른 메서드", java_line("Runtime rt = Runtime.getRuntime();\n    long f = rt.freeMemory();\n    Images.get().load(host).into(view);")),
]


@pytest.mark.parametrize("name, files", DETECTION, ids=[n for n, _ in DETECTION])
def test_root_detection_shapes_stay_free_of_loading_evidence(tmp_path, name, files):
    """도구 파일의 존재 확인, 문자열 비교, 선언한 문자열 목록과 Runtime 의 다른 메서드는 로딩 후보로 적지 않는다."""
    r = grep_item(tmp_path, "CODE-10", files)
    assert is_proven(r), (name, r.summary, r.evidence)


# --- CODE-12: 상수 Uri 제외 범위, 긴 줄, 명령 실행의 다른 형태 ---------------------------------------------

U = 'Uri uri = Uri.parse("https://x.example/z");\n    '
OTHER_URI = [
    ("같은 이름의 필드", java_line(U + "String s = this.uri.getLastPathSegment();")),
    ("다른 객체의 필드", java_line(U + 'String s = request.uri.getQueryParameter("f");')),
    ("Kotlin 필드", k('fun a(r: Req) {\n  val uri = Uri.parse("https://x.example/z")\n  println(r.uri.getQueryParameter("f"))\n}')),
    ("반복문 변수", k('fun a(l: List<Uri>) {\n  val u = Uri.parse("https://x.example/z")\n  for (u in l) println(u.getLastPathSegment())\n}')),
    ("Kotlin 접근자", k('private var base = Uri.parse("https://x.example/z")\nval id: String? get() = base.getQueryParameter("id")')),
]


@pytest.mark.parametrize("name, files", OTHER_URI, ids=[n for n, _ in OTHER_URI])
def test_constant_uri_does_not_hide_another_uri_of_the_same_name(tmp_path, name, files):
    """상수로 만든 지역 Uri 와 이름만 같은 필드·반복문 변수의 값은 외부 입력일 수 있으므로 확인필요로 남는다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert r.status == "review" and any("외부 입력" in e for e in r.evidence), (name, r.summary)


@pytest.mark.parametrize("statement", [
    'File f = new File(join({pad}), source.getPath());',
    "ZipEntry e = z.getNextEntry(); log({pad}); File f = child(e.getName());",
    'f.setFeature({pad} + "external-general-entities", true);',
])
def test_input_path_after_a_long_expression_is_still_found(tmp_path, statement):
    """한 줄에서 앞부분이 길어도 입력으로 만든 경로·외부 엔티티 허용을 놓치지 않는다."""
    r = grep_item(tmp_path, "CODE-12", java_line(statement.replace("{pad}", '"' + "x" * 320 + '"')))
    assert r.status == "review" and any("Box.java" in e for e in r.evidence), r.summary


SHELL_COMMANDS = [
    ("with", k("fun a(cmd: String) = with(Runtime.getRuntime()) { exec(cmd) }")),
    ("run", k('fun a(h: String) = Runtime.getRuntime().run { exec("ping $h") }')),
    ("su 표준 입력", java_line('Process p = Runtime.getRuntime().exec("su");\n    DataOutputStream o = new DataOutputStream(p.getOutputStream());\n    o.writeBytes(host + "\\n");')),
    ("Kotlin 표준 입력", k('fun a(c: String) {\n  val p = Runtime.getRuntime().exec("su")\n  p.outputStream.bufferedWriter().use { it.write("$c\\n") }\n}')),
]


@pytest.mark.parametrize("name, files", SHELL_COMMANDS, ids=[n for n, _ in SHELL_COMMANDS])
def test_command_through_scope_functions_and_shell_input_is_review(tmp_path, name, files):
    """Kotlin 범위 함수 안의 exec 와 셸 표준 입력에 쓰는 변수 명령도 변수로 구성한 명령이다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert r.status == "review" and "명령" in r.summary, (name, r.summary)


@pytest.mark.parametrize("files", [
    k('fun a() = with(Runtime.getRuntime()) { exec("id") }'),
    java_line('Process p = Runtime.getRuntime().exec("su");\n    DataOutputStream o = new DataOutputStream(p.getOutputStream());\n    o.writeBytes("echo $PATH\\n");\n    o.flush();'),
    java_line('Process p = Runtime.getRuntime().exec("su");\n    p.getOutputStream().close();\n    while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); }'),
])
def test_constant_shell_input_is_not_a_variable_command(tmp_path, files):
    """상수 명령만 쓰는 셸과 버퍼 복사는 변수로 구성한 명령으로 적지 않는다."""
    r = grep_item(tmp_path, "CODE-12", files)
    assert "명령" not in r.summary, r.summary


# --- CODE-08: SecureRandom 변수, 실행 시간 --------------------------------------------------------------

@pytest.mark.parametrize("files", [
    k('private val sr = SecureRandom()\nfun a(d: List<Int>) {\n  val pin = d.shuffled(sr).take(6).joinToString("")\n}'),
    {f"{APP}/Box.java": f"package {PKG};\nclass Box {{\n  private final SecureRandom random = new SecureRandom();\n  void a(List d) {{\n    List pin = CollectionsKt.shuffled(d, this.random);\n  }}\n}}\n"},
])
def test_secure_random_kept_in_a_variable_is_not_called_non_cryptographic(tmp_path, files):
    """SecureRandom 으로 선언한 변수를 넘긴 호출은 비암호학적 난수로 적지 않는다."""
    r = grep_item(tmp_path, "CODE-08", files)
    assert r.status == "pass", (r.summary, r.evidence)


@pytest.mark.parametrize("name, files", [
    ("다른 난수 변수", k("private val random = Random(5)\nfun a(d: List<Int>) {\n  val otp = d.shuffled(random)\n}")),
    ("매개변수가 가림", k("private val random = SecureRandom()\nfun a(random: Random, d: List<Int>) {\n  val otp = d.shuffled(random)\n}")),
    ("재대입", k("fun a(d: List<Int>) {\n  var r: java.util.Random = SecureRandom()\n  r = Random(5)\n  val otp = d.shuffled(r)\n}")),
    ("람다 매개변수", k("private val r = SecureRandom()\nfun a(d: List<Int>) = pick { r ->\n  val otp = d.shuffled(r)\n}")),
    ("같은 줄의 다른 난수", k('private val sr = SecureRandom()\nfun a(d: List<Int>) {\n  val otp = "" + Random.nextInt(9) + d.shuffled(sr)\n}')),
])
def test_secure_random_variable_does_not_hide_other_generators(tmp_path, name, files):
    """같은 이름의 다른 변수·재대입·같은 줄의 다른 난수는 SecureRandom 선언이 있어도 확인필요로 남는다."""
    r = grep_item(tmp_path, "CODE-08", files)
    assert r.status == "review" and "비암호학적 난수" in r.summary, (name, r.summary)


@pytest.mark.parametrize("iid", ["CODE-08", "CODE-10", "CODE-12"])
def test_every_pattern_is_fast_on_repeated_near_matches(iid):
    """여러 줄을 잇는 패턴은 비슷한 조각이 되풀이되는 16KB 에서 0.5초를 넘지 않고, 4배 길이에서 제곱으로 늘지 않는다."""
    params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")
    parts = ["x=y=z=shuffled(\n" + "abc." * 45, "x = shuffled(a);\n b c d e f g;\n", "abc def ghi ", "k=shuffled(x);", "val sr = SecureRandom()\nx.shuffled(", "Runtime r=",
             "Runtime a;a.b ", "with(Runtime.getRuntime()){a", '{"/system/app/su.apk",', '"/system/app/frida', 'listOf("a",', 'exec("su");o.writeBytes(', "new File(", "ZipEntry ",
             'setFeature("external-general-entities"', 'Uri u = Uri.parse("a");x.y(z);']
    compiled = [(d, rx) for rx, d in sg._compile(params["patterns"])]
    for group in ("usage_patterns", "review_patterns"):
        for u in sg._compile_usages(params.get(group) or []):
            compiled += [(u.desc, rx) for rx in (u.rx, *u.safe)]
    for desc, rx in compiled:
        for part in parts:
            took = []
            for size in (16384, 65536):
                text = (part * (size // len(part) + 1))[:size]
                began = time.perf_counter()
                for _ in rx.finditer(text):
                    pass
                took.append(time.perf_counter() - began)
            assert took[0] < 0.5 and took[1] < 1.5, (iid, desc, part[:40], took)


# --- 손상·적대적 APK (apk.native_libs, sca.osv) ---------------------------------------------------------

def lying_zip(path: Path, name: str, real: int, declared: int, head: bytes = b"") -> str:
    """압축을 풀면 real 바이트이나 크기를 declared 로 적은 엔트리를 담은 ZIP."""
    pack = zlib.compressobj(9, zlib.DEFLATED, -15)
    data = pack.compress(head) + b"".join(pack.compress(b"\0" * (1 << 20)) for _ in range(real >> 20)) + pack.flush()
    crc, raw = zlib.crc32((head + b"\0" * declared)[:declared]), name.encode()
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0x21, crc, len(data), declared, len(raw), 0) + raw + data
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0x21, crc, len(data), declared, len(raw), 0, 0, 0, 0, 0, 0) + raw
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(local + central + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0))
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00")
    return str(path)


def corrupt(path: str, marker: bytes) -> None:
    """저장된 엔트리 안의 표식 한 바이트를 바꿔 CRC 가 맞지 않게 한다."""
    data = Path(path).read_bytes()
    assert data.count(marker) == 1
    Path(path).write_bytes(data.replace(marker, b"!" + marker[1:]))


def peak_of(action) -> int:
    tracemalloc.start()
    try:
        action()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_entry_that_lies_about_its_size_does_not_exhaust_memory(tmp_path):
    """크기를 작게 적은 압축 폭탄은 선언한 크기까지만 풀린다."""
    path = lying_zip(tmp_path / "a.apk", "lib/arm64-v8a/libx.so", 48 << 20, len(elf()), elf())
    seen = []
    assert peak_of(lambda: seen.extend(native_libs._apk_libraries(Path(path), native_libs._Budget(), []))) < 8 << 20
    assert [lib.name for lib in seen] == ["libx.so"]
    meta = lying_zip(tmp_path / "b.apk", "META-INF/androidx.core_core.version", 48 << 20, 6, b"1.0.0\n")
    assert peak_of(lambda: seen.append(sca.inventory_from_apk(meta))) < 8 << 20
    assert [c.version for c in seen[-1]] == ["1.0.0"]


def test_damaged_asset_does_not_hide_the_libraries(tmp_path):
    """손상된 에셋 ELF 하나 때문에 lib/ 의 라이브러리를 '없음' 으로 적지 않는다."""
    path = apk(tmp_path / "apks/base.apk", {"assets/helper.bin": elf() + b"\0" * 200_000 + b"MARKER", "lib/arm64-v8a/libpay.so": elf(canary=False)})
    corrupt(path, b"MARKER")
    notes: list[str] = []
    found = {lib.name: lib.data for lib in native_libs._apk_libraries(Path(path), native_libs._Budget(), notes)}
    assert found["libpay.so"] == elf(canary=False) and found["helper.bin"] is None


def test_assets_do_not_use_up_the_budget_of_the_libraries(tmp_path):
    """크기 상한이 모자라면 에셋이 아니라 lib/ 의 라이브러리를 먼저 읽는다."""
    path = apk(tmp_path / "a.apk", {"assets/a.bin": elf() + b"\0" * 5000, "lib/arm64-v8a/libpay.so": elf()})
    left = [len(elf()) + 100]

    class Small:
        def take(self, size: int) -> bool:
            left[0] -= size
            return left[0] >= 0

    assert {lib.name: lib.data is not None for lib in native_libs._apk_libraries(Path(path), Small(), [])} == {"libpay.so": True, "a.bin": False}


def test_assets_that_were_not_examined_are_named(tmp_path, monkeypatch):
    """확인하는 에셋 수의 상한을 넘으면 확인하지 못한 수를 증적에 적는다."""
    monkeypatch.setattr(native_libs, "MAX_MAGIC_ENTRIES", 3)
    r = native(tmp_path, {**{f"assets/{i}.txt": b"text" for i in range(5)}, "assets/z.bin": elf()})
    assert any("확인하지 못한 에셋 3개" in e for e in r.evidence), r.evidence


def test_truncated_library_is_unknown_not_unprotected():
    """동적 섹션이 잘린 라이브러리는 보호 기능이 빠졌다고 적지 않고 해석 실패로 적는다."""
    whole = elf()
    assert native_libs.parse_elf(whole).gaps() == []
    for cut in range(20, len(whole)):
        with pytest.raises(native_libs.ElfError):
            native_libs.parse_elf(whole[:cut])


def test_huge_64bit_offset_is_reported_not_raised(tmp_path):
    """읽을 수 없는 범위의 프로그램 헤더 오프셋도 해석 실패이며 점검을 멈추지 않는다."""
    data = bytearray(elf())
    data[32:40] = b"\xff" * 8
    with pytest.raises(native_libs.ElfError):
        native_libs.parse_elf(bytes(data))
    assert native(tmp_path, {"lib/arm64-v8a/libx.so": bytes(data)}).status == "review"


@pytest.mark.parametrize("name, library", [("libx.so.sha256", False), ("libx.so.json", False), ("libx.so", True), ("libx.so.1.1", True), ("libx.so.xz", True), ("libx.so.enc", True)])
def test_hash_files_next_to_a_library_are_not_libraries(tmp_path, name, library):
    """해시·설명 파일은 네이티브 라이브러리 수에 넣지 않는다. 버전·압축·암호화 확장자는 라이브러리로 센다."""
    r = native(tmp_path, {f"assets/{name}": b"0" * 64})
    assert ("없음" in r.summary) is not library and is_support(r) is not library, r.summary


def test_language_split_does_not_replace_the_required_abi_split(tmp_path):
    """매니페스트가 ABI split 을 요구하면 언어 split 만 있어도 라이브러리가 없다고 적지 않는다."""
    attrs = 'android:requiredSplitTypes="base__abi,base__density"'
    r = native(tmp_path / "a", {}, root_attrs=attrs, splits={"split_config.ko.apk": {}})
    assert r.status == "review" and "ABI split" in r.summary, r.summary
    assert native(tmp_path / "b", {}, root_attrs=attrs, splits={"split_config.ko.apk": {}, "split_config.arm64_v8a.apk": {}}).status == "pass"


# --- sca.osv ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("field, value", [("flag", 1), ("method", 99), ("body", 0xFF)])
def test_unreadable_version_file_is_reported_not_raised(monkeypatch, tmp_path, field, value):
    """암호화 표시, 모르는 압축 방식, 깨진 압축 데이터의 META-INF 파일은 이름을 적고 나머지를 조회한다."""
    path = tmp_path / "a.apk"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/androidx.core_core.version", "1.0.0\n" * 50)
        zf.writestr("META-INF/androidx.activity_activity.version", "1.2.0\n")
    data = bytearray(path.read_bytes())
    local, central = 0, data.index(b"PK\x01\x02")
    if field == "body":
        data[30 + len("META-INF/androidx.core_core.version")] = value
    else:
        data[local + (6 if field == "flag" else 8)] = data[central + (8 if field == "flag" else 10)] = value
    path.write_bytes(bytes(data))
    r, asked = osv(monkeypatch, write_tree(tmp_path / "out", {"resources/AndroidManifest.xml": manifest()}), apk=str(path))
    assert asked == {"androidx.activity:activity": "1.2.0"}
    assert any("androidx.core_core.version" in e and "읽기 실패" in e for e in [r.summary, *r.evidence]), (r.summary, r.evidence)


def test_apk_that_zipfile_refuses_does_not_stop_the_check(monkeypatch, tmp_path):
    """ZIP 버전 값이 깨진 APK 도 열기 실패로 적는다."""
    path = Path(apk(tmp_path / "a.apk"))
    data = bytearray(path.read_bytes())
    data[data.index(b"PK\x01\x02") + 6] = 127
    path.write_bytes(bytes(data))
    r, _ = osv(monkeypatch, write_tree(tmp_path / "out", {"resources/AndroidManifest.xml": manifest()}), apk=str(path))
    assert r.status in ("review", "skip") and "APK 열기 실패" in " ".join([r.summary, *r.evidence])


def test_okhttp2_constant_is_looked_up_under_its_own_coordinate(monkeypatch, tmp_path):
    """OkHttp 2.x 는 com.squareup.okhttp:okhttp, 3.x 는 com.squareup.okhttp3:okhttp 로 조회한다."""
    body = 'package %s.internal;\npublic final class Version {\n  public static String userAgent() { return "okhttp/%s"; }\n}\n'
    root = write_tree(tmp_path / "out", {"resources/AndroidManifest.xml": manifest(), f"{APP}/Main.java": f"package {PKG};\nclass Main {{}}\n",
                                         "sources/com/squareup/okhttp/internal/Version.java": body % ("com.squareup.okhttp", "2.7.5"),
                                         "sources/okhttp3/internal/Version.java": body % ("okhttp3", "3.12.1")})
    _, asked = osv(monkeypatch, root)
    assert asked == {"com.squareup.okhttp:okhttp": "2.7.5", "com.squareup.okhttp3:okhttp": "3.12.1"}


@pytest.mark.parametrize("group, name, other", [
    ("com.squareup.moshi", "moshi", "com/squareup/picasso"),
    ("com.github.chrisbanes", "photoview", "com/github/barteksc"),
])
def test_one_coordinate_does_not_cover_other_libraries_under_a_shared_prefix(monkeypatch, tmp_path, group, name, other):
    """여러 라이브러리가 함께 쓰는 접두사는 한 좌표를 조회했다고 나머지까지 조회한 것으로 보지 않는다."""
    folder = group.replace(".", "/")
    root = write_tree(tmp_path / "out", {"resources/AndroidManifest.xml": manifest(), f"{APP}/Main.java": f"package {PKG};\nclass Main {{}}\n",
                                         f"resources/META-INF/maven/{group}/{name}/pom.properties": f"groupId={group}\nartifactId={name}\nversion=1.8.0\n",
                                         f"sources/{folder}/A.java": f"package {group};\npublic class A {{}}\n",
                                         f"sources/{other}/B.java": f"package {other.replace('/', '.')};\npublic class B {{}}\n"})
    r, asked = osv(monkeypatch, root)
    unknown = [e for e in r.evidence if "버전 미상" in e]
    assert asked == {f"{group}:{name}": "1.8.0"} and r.status == "review", r.summary
    assert any(other.replace("/", ".") in e for e in unknown) and not any(group in e for e in unknown), unknown


# --- manifest.min_sdk --------------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["UpsideDownCake", "@integer/min"])
def test_declared_but_unreadable_min_sdk_is_not_called_missing(tmp_path, value):
    """코드 이름·리소스 참조로 선언한 minSdkVersion 을 '선언 없음' 으로 적지 않는다."""
    r = min_sdk(tmp_path, re.sub(r"<uses-sdk[^>]*/>", f'<uses-sdk android:minSdkVersion="{value}"/>', manifest()))
    assert r.status == "review" and "선언 없음" not in " ".join(r.evidence) and "숫자로 적힌" in " ".join(r.evidence)
