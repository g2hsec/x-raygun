"""iOS 데모 픽스처 생성: 최소 구조의 Mach-O 실행파일(DemoApp, Frameworks/DemoAnalytics, PlugIns/DemoShare.appex/DemoShare)과
앱 확장의 Info.plist.

사용법: python xraygun/demo/ios/_make_fixtures.py [--out <DemoApp.app 디렉터리>]

생성 결과는 저장소에 커밋되며 재실행 시 동일한 바이트를 만든다(결정적 UUID, plistlib 의 정렬 출력).
`build_macho`/`build_fat` 는 테스트에서 양호(PIE+스택 카나리) 바이너리와 fat 바이너리를 만들 때도 사용한다.
"""
from __future__ import annotations

import argparse
import plistlib
import struct
import uuid
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_DYLDLINK = 0x4
MH_TWOLEVEL = 0x80
MH_PIE = 0x200000

CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_ARM64_ALL = 0
CPU_SUBTYPE_X86_64_ALL = 3

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_RPATH = 0x8000001C
LC_MAIN = 0x80000028

# 코드 서명 SuperBlob (빅엔디언)
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_ENTITLEMENTS = 5

S_CSTRING_LITERALS = 0x2
PLATFORM_IOS = 2
FAT_MAGIC = 0xCAFEBABE
PAGE = 0x1000
FAT_ALIGN = 14  # 2^14 = 0x4000

N_UNDF = 0x0
N_SECT = 0xE
N_EXT = 0x1

VM_BASE = 0x100000000

DEFAULT_DYLIBS = (
    "/usr/lib/libobjc.A.dylib",
    "/usr/lib/libSystem.B.dylib",
    "/usr/lib/swift/libswiftCore.dylib",
    "/System/Library/Frameworks/Foundation.framework/Foundation",
    "/System/Library/Frameworks/UIKit.framework/UIKit",
    "/System/Library/Frameworks/Security.framework/Security",
    "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication",
    "/System/Library/Frameworks/WebKit.framework/WebKit",
    "/System/Library/Frameworks/CoreLocation.framework/CoreLocation",
    "/System/Library/Frameworks/AppTrackingTransparency.framework/AppTrackingTransparency",
    "@rpath/DemoAnalytics.framework/DemoAnalytics",
)


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def _segment(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
             maxprot: int, initprot: int, sections: list[bytes]) -> bytes:
    cmdsize = 72 + 80 * len(sections)
    return struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, cmdsize, name, vmaddr, vmsize, fileoff, filesize,
                       maxprot, initprot, len(sections), 0) + b"".join(sections)


def _section(sectname: bytes, segname: bytes, addr: int, size: int, offset: int, flags: int) -> bytes:
    return struct.pack("<16s16sQQIIIIIIII", sectname, segname, addr, size, offset, 0, 0, 0, flags, 0, 0, 0)


def _lc_string(cmd: int, head_fmt: str, head_values: tuple[int, ...], name: str) -> bytes:
    """문자열을 뒤에 붙이는 load command (LC_LOAD_DYLIB, LC_LOAD_DYLINKER, LC_RPATH)."""
    raw = name.encode("utf-8") + b"\0"
    head_size = struct.calcsize(head_fmt)
    cmdsize = _align(head_size + len(raw), 8)
    return struct.pack(head_fmt, cmd, cmdsize, *head_values) + raw.ljust(cmdsize - head_size, b"\0")


def _encode_version(v: tuple[int, int, int]) -> int:
    return (v[0] << 16) | (v[1] << 8) | v[2]


def build_superblob(entitlements_xml: str) -> bytes:
    """entitlements XML 하나만 담은 코드 서명 SuperBlob (CSSLOT_ENTITLEMENTS, 빅엔디언)."""
    xml = entitlements_xml.encode("utf-8")
    blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(xml)) + xml
    index = struct.pack(">II", CSSLOT_ENTITLEMENTS, 12 + 8)
    return struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, 12 + 8 + len(blob), 1) + index + blob


def build_macho(strings: list[str], symbols: list[str] | tuple[str, ...] = (), *, pie: bool = False,
                canary: bool = False, arc: bool = True, cryptid: int | None = None, restrict: bool = False,
                cputype: int = CPU_TYPE_ARM64, cpusubtype: int = CPU_SUBTYPE_ARM64_ALL, filetype: int = MH_EXECUTE,
                dylibs: tuple[str, ...] = DEFAULT_DYLIBS, install_name: str | None = None,
                rpaths: tuple[str, ...] = ("@executable_path/Frameworks",), min_os: tuple[int, int, int] = (13, 0, 0),
                seed: str = "DemoApp", entitlements: str | None = None) -> bytes:
    """구조적으로 유효한 최소 64비트 Mach-O 를 만든다.

    strings 는 __TEXT,__cstring 영역에 NUL 구분으로 저장되고, symbols 는 LC_SYMTAB 의 문자열 테이블에 들어간다.
    canary=True 이면 ___stack_chk_fail/___stack_chk_guard, arc=True 이면 _objc_release/_objc_retain 심볼을 추가한다.
    entitlements(XML plist 문자열)를 주면 __LINKEDIT 끝에 코드 서명 SuperBlob 을 두고 LC_CODE_SIGNATURE 로 가리킨다.
    """
    sym_names = list(symbols)
    if canary:
        sym_names += ["___stack_chk_fail", "___stack_chk_guard"]
    if arc:
        sym_names += ["_objc_release", "_objc_retain"]
    sym_names = list(dict.fromkeys(sym_names))

    cstr = b"\0".join(s.encode("utf-8") for s in strings) + b"\0"
    strtab = b"\0"
    str_offsets: list[int] = []
    for name in sym_names:
        str_offsets.append(len(strtab))
        strtab += name.encode("utf-8") + b"\0"
    strtab = strtab.ljust(_align(len(strtab), 8), b"\0")
    codesign = build_superblob(entitlements) if entitlements is not None else b""

    def commands(cstring_off: int, text_size: int, linkedit_off: int, nlist_size: int) -> list[bytes]:
        cmds: list[bytes] = []
        if filetype == MH_EXECUTE:
            cmds.append(_segment(b"__PAGEZERO", 0, VM_BASE, 0, 0, 0, 0, []))
        text_base = VM_BASE if filetype == MH_EXECUTE else 0
        cmds.append(_segment(b"__TEXT", text_base, text_size, 0, text_size, 5, 5, [
            _section(b"__cstring", b"__TEXT", text_base + cstring_off, len(cstr), cstring_off, S_CSTRING_LITERALS),
        ]))
        next_addr = text_base + text_size
        if restrict:
            cmds.append(_segment(b"__RESTRICT", next_addr, PAGE, text_size, 0, 1, 1, [
                _section(b"__restrict", b"__RESTRICT", next_addr, 0, text_size, 0),
            ]))
            next_addr += PAGE
        linkedit_size = nlist_size + len(strtab)
        cs_off = linkedit_off + _align(linkedit_size, 16)
        if codesign:
            linkedit_size = _align(linkedit_size, 16) + len(codesign)
        cmds.append(_segment(b"__LINKEDIT", next_addr, _align(linkedit_size, PAGE), linkedit_off, linkedit_size, 1, 1, []))
        cmds.append(struct.pack("<IIIIII", LC_SYMTAB, 24, linkedit_off, len(sym_names), linkedit_off + nlist_size, len(strtab)))
        if codesign:
            cmds.append(struct.pack("<IIII", LC_CODE_SIGNATURE, 16, cs_off, len(codesign)))
        if cryptid is not None:
            cmds.append(struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, PAGE, 0, cryptid, 0))
        if filetype == MH_EXECUTE:
            cmds.append(_lc_string(LC_LOAD_DYLINKER, "<III", (12,), "/usr/lib/dyld"))
        if install_name:
            cmds.append(_lc_string(LC_ID_DYLIB, "<IIIIII", (24, 2, 0x00030200, 0x00010000), install_name))
        cmds.append(struct.pack("<II16s", LC_UUID, 24, uuid.uuid5(uuid.NAMESPACE_DNS, f"xraygun.{seed}").bytes))
        cmds.append(struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_IOS, _encode_version(min_os),
                                _encode_version((17, 5, 0)), 0))
        if filetype == MH_EXECUTE:
            cmds.append(struct.pack("<IIQQ", LC_MAIN, 24, cstring_off, 0))
        for d in dylibs:
            cmds.append(_lc_string(LC_LOAD_DYLIB, "<IIIIII", (24, 2, 0x00010000, 0x00010000), d))
        for rp in rpaths:
            cmds.append(_lc_string(LC_RPATH, "<III", (12,), rp))
        return cmds

    header_size = 32
    sizeofcmds = sum(len(c) for c in commands(0, PAGE, PAGE, 0))
    cstring_off = _align(header_size + sizeofcmds, 16)
    text_size = _align(cstring_off + len(cstr), PAGE)
    linkedit_off = text_size + (PAGE if restrict else 0)
    nlist = b""
    for name, off in zip(sym_names, str_offsets):
        defined = name == "_main"
        n_type = (N_SECT | N_EXT) if defined else (N_UNDF | N_EXT)
        n_value = (VM_BASE + cstring_off) if defined else 0
        nlist += struct.pack("<IBBHQ", off, n_type, 1 if defined else 0, 0, n_value)
    cmds = commands(cstring_off, text_size, linkedit_off, len(nlist))
    assert sum(len(c) for c in cmds) == sizeofcmds
    flags = MH_DYLDLINK | MH_TWOLEVEL | (MH_PIE if pie else 0)
    header = struct.pack("<IIIIIIII", MH_MAGIC_64, cputype, cpusubtype, filetype, len(cmds), sizeofcmds, flags, 0)
    body = header + b"".join(cmds)
    body = body.ljust(cstring_off, b"\0") + cstr
    body = body.ljust(linkedit_off, b"\0")
    body += nlist + strtab
    if codesign:
        body = body.ljust(linkedit_off + _align(len(nlist) + len(strtab), 16), b"\0") + codesign
    return body


def build_fat(slices: list[tuple[int, int, bytes]]) -> bytes:
    """(cputype, cpusubtype, thin 바이너리) 목록을 fat 바이너리로 묶는다 (빅엔디언 헤더)."""
    align = 1 << FAT_ALIGN
    header = struct.pack(">II", FAT_MAGIC, len(slices))
    offset = _align(8 + 20 * len(slices), align)
    entries = b""
    blobs: list[tuple[int, bytes]] = []
    for cputype, cpusubtype, data in slices:
        entries += struct.pack(">IIIII", cputype, cpusubtype, offset, len(data), FAT_ALIGN)
        blobs.append((offset, data))
        offset = _align(offset + len(data), align)
    out = bytearray(offset)
    out[:len(header) + len(entries)] = header + entries
    for off, data in blobs:
        out[off:off + len(data)] = data
    return bytes(out)


# --- 데모 앱 픽스처 내용 ---------------------------------------------------------

# 주 실행파일 DemoApp 의 __cstring 문자열. 체크리스트의 ios.binary_strings 패턴과 대조해 양호·취약·확인필요가
# 고르게 나오도록 구성한다. 의도적으로 없는 것: DCAppAttestService, userDidTakeScreenshotNotification,
# frida 관련 문자열, NSFileProtectionNone, ___stack_chk_fail.
DEMO_APP_STRINGS = [
    # 식별·경로
    "com.example.demoapp", "DemoApp", "Hello, DemoApp",
    "/Users/developer/Projects/DemoApp/Sources/LoginViewController.swift",
    # 저장소
    "NSUserDefaults", "standardUserDefaults", "setObject:forKey:", "auth_token", "refresh_token",
    "kSecClassGenericPassword", "kSecAttrAccessibleAlways", "kSecAttrAccount",
    "SecItemAdd", "SecItemCopyMatching", "SecItemDelete", "NSURLIsExcludedFromBackupKey",
    # 로그
    "NSLog", "login user=%@ password=%@", "LoginService request user=%@",
    # 암호
    "CC_MD5", "CC_SHA256", "kCCAlgorithmAES",
    # 인증
    "LAContext", "canEvaluatePolicy:error:", "evaluatePolicy:localizedReason:reply:", "access_token", "Bearer %@",
    "https://api.example.com/v1/auth/login", "https://api.example.com/v1/auth/logout",
    "textContentType", "secureTextEntry",
    # 네트워크
    "http://legacy-api.example.com/v1/status", "NSURLSession", "didReceiveChallenge",
    "NSURLAuthenticationMethodServerTrust", "SecTrustEvaluate",
    # 플랫폼
    "application:openURL:options:", "demoapp://callback", "UIPasteboard", "generalPasteboard",
    "WKWebView", "WKWebViewConfiguration", "javaScriptEnabled", "loadRequest:",
    # 탈옥·디버거 검사 흔적
    "/Applications/Cydia.app", "/bin/bash", "ptrace",
    # 업데이트
    "https://itunes.apple.com/lookup?bundleId=com.example.demoapp",
    # 프라이버시
    "CLLocationManager", "requestWhenInUseAuthorization", "kCLLocationAccuracyBest", "AVCaptureDevice",
    "ATTrackingManager", "requestTrackingAuthorizationWithCompletionHandler:", "identifierForVendor",
    # 하드코딩 시크릿 (AWS 문서의 예시 키)
    "aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
]

DEMO_APP_SYMBOLS = [
    "_main", "_objc_msgSend", "_objc_autoreleaseReturnValue", "_swift_release", "_swift_retain",
    "_NSLog", "_CC_MD5", "_CC_SHA256", "_SecTrustEvaluate", "_SecItemAdd", "_SecItemCopyMatching", "_SecItemDelete",
    "_ptrace",
    "_$s7DemoApp13CipherServiceC7encrypt4dataSo6NSDataCAF_tF",
    "_$s7DemoApp19LoginViewControllerC9viewDidLoadyyF",
    "dyld_stub_binder",
]

ANALYTICS_STRINGS = [
    "DemoAnalytics", "com.example.demoanalytics",
    "https://analytics.example.com/v1/events", "https://api.amplitude.com/2/httpapi",
    "advertisingIdentifier", "ASIdentifierManager", "identifierForVendor", "setUserId:",
    "device_id", "session_id", "NSUserDefaults", "sqlite3_open",
]

ANALYTICS_SYMBOLS = ["_objc_msgSend", "_sqlite3_open", "_CC_SHA256", "_NSLog", "_SecRandomCopyBytes"]

# 앱 확장 PlugIns/DemoShare.appex (Share Extension). 의도한 특성:
# - Swift 전용 실행파일(ObjC 런타임 참조 없음), PIE 적용, 스택 카나리 심볼 없음 → ios.binary_protections 가 확장을 언어 특성(확인필요)으로 둠
# - Info.plist 의 ATS 가 NSAllowsArbitraryLoads 와 NSAllowsArbitraryLoadsInWebContent 를 함께 선언 → iOS 10 이상에서 전자는 무시(정보)
# - PrivacyInfo.xcprivacy 없음 + systemUptime(시스템 부팅 시간 Required Reason API) → 앱 매니페스트 미선언 불일치
# - 코드서명 블록 entitlements: get-task-allow=true, 공유 Keychain 그룹·App Group
SHARE_STRINGS = [
    "DemoShare", "com.example.demoapp.share", "ShareViewController", "group.com.example.demoapp",
    "https://api.example.com/v1/share", "NSExtensionContext", "completeRequestReturningItems:completionHandler:",
    "NSUserDefaults", "systemUptime", "kSecAttrAccessGroup",
]
SHARE_SYMBOLS = ["_main", "_swift_release", "_swift_retain", "_NSLog", "_SecItemAdd",
                 "_$s9DemoShare19ShareViewControllerC13didSelectPostyyF", "dyld_stub_binder"]
SHARE_ENTITLEMENTS_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
    '<key>application-identifier</key><string>ABCDE12345.com.example.demoapp.share</string>'
    '<key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>'
    '<key>com.apple.security.application-groups</key><array><string>group.com.example.demoapp</string></array>'
    '<key>keychain-access-groups</key><array><string>ABCDE12345.com.example.shared</string></array>'
    '<key>get-task-allow</key><true/>'
    '</dict></plist>'
)
SHARE_INFO_PLIST = {
    "CFBundleDevelopmentRegion": "ko", "CFBundleDisplayName": "DemoApp 공유", "CFBundleExecutable": "DemoShare",
    "CFBundleIdentifier": "com.example.demoapp.share", "CFBundleInfoDictionaryVersion": "6.0", "CFBundleName": "DemoShare",
    "CFBundlePackageType": "XPC!", "CFBundleShortVersionString": "1.4.2", "CFBundleVersion": "142",
    "MinimumOSVersion": "13.0",
    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True, "NSAllowsArbitraryLoadsInWebContent": True},
    "NSExtension": {
        "NSExtensionPointIdentifier": "com.apple.share-services",
        "NSExtensionPrincipalClass": "ShareViewController",
        "NSExtensionAttributes": {"NSExtensionActivationRule": {"NSExtensionActivationSupportsWebURLWithMaxCount": 1}},
    },
}


def write_fixtures(app_dir: Path) -> list[Path]:
    """DemoApp.app 디렉터리에 Mach-O 픽스처(와 앱 확장 Info.plist)를 생성한다. 반환: 생성 파일 목록."""
    app_dir = Path(app_dir)
    app_dir.mkdir(parents=True, exist_ok=True)
    main_exe = app_dir / "DemoApp"
    # PIE 없음, 스택 카나리 없음, ARC(_objc_release) 있음, cryptid=0, __RESTRICT 없음
    main_exe.write_bytes(build_macho(DEMO_APP_STRINGS, DEMO_APP_SYMBOLS, pie=False, canary=False, arc=True,
                                     cryptid=0, seed="DemoApp"))
    fw_dir = app_dir / "Frameworks" / "DemoAnalytics.framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    fw_exe = fw_dir / "DemoAnalytics"
    fw_exe.write_bytes(build_macho(ANALYTICS_STRINGS, ANALYTICS_SYMBOLS, pie=True, canary=True, arc=True,
                                   filetype=MH_DYLIB, install_name="@rpath/DemoAnalytics.framework/DemoAnalytics",
                                   dylibs=DEFAULT_DYLIBS[:5], rpaths=(), seed="DemoAnalytics"))
    ext_dir = app_dir / "PlugIns" / "DemoShare.appex"
    ext_dir.mkdir(parents=True, exist_ok=True)
    ext_plist = ext_dir / "Info.plist"
    ext_plist.write_bytes(plistlib.dumps(SHARE_INFO_PLIST))
    ext_exe = ext_dir / "DemoShare"
    # PIE 적용, 스택 카나리 없음, ObjC 런타임 참조 없음(Swift 전용), cryptid=0, 코드서명 블록 entitlements
    ext_exe.write_bytes(build_macho(SHARE_STRINGS, SHARE_SYMBOLS, pie=True, canary=False, arc=False, cryptid=0,
                                    dylibs=DEFAULT_DYLIBS[:5], seed="DemoShare", entitlements=SHARE_ENTITLEMENTS_XML))
    return [main_exe, fw_exe, ext_plist, ext_exe]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="iOS 데모 Mach-O 픽스처 생성")
    parser.add_argument("--out", default=str(Path(__file__).resolve().parent / "DemoApp.app"),
                        help="DemoApp.app 디렉터리 (기본: 스크립트 옆 DemoApp.app)")
    args = parser.parse_args(argv)
    for p in write_fixtures(Path(args.out)):
        print(f"생성: {p} ({p.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
