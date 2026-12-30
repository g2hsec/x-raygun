"""SSH 시험용 가짜 iPhone 의 폴더: 앱 데이터, App Group, 확장 폴더, 앱 번들, 오류 보고서. 가짜 stat 으로 BSD stat 만 있는 기기와 ls 만 있는 기기도 흉내 낸다."""
from __future__ import annotations

import plistlib
import shutil
import sqlite3
import struct
from pathlib import Path
from typing import Any

PKG = "com.example.bank"
GROUP = f"group.{PKG}"
PASSWORD, TOKEN, CARD = "hunter2!x", "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u", "4111-1111-1111-1111"
MOBILE = "private/var/mobile"
METADATA = ".com.apple.mobile_container_manager.metadata.plist"
ENTITLEMENTS = {"application-identifier": f"TEAM123456.{PKG}", "com.apple.security.application-groups": [GROUP, "group.gone"], "com.apple.developer.default-data-protection": "NSFileProtectionComplete",
                "com.apple.developer.icloud-container-identifiers": ["iCloud.com.example.bank"]}


def signed_macho(entitlements: dict[str, Any], size: int = 600_000) -> bytes:
    """코드 서명에 권한이 든 최소 arm64 Mach-O. 서명은 파일 끝에 있다."""
    xml = plistlib.dumps(entitlements)
    blob = struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml
    directory = struct.pack(">II", 0xFADE0C02, 70_000) + bytes(69_992)
    index = struct.pack(">III", 0xFADE0CC0, 28 + len(directory) + len(blob), 2) + struct.pack(">IIII", 0, 28, 5, 28 + len(directory))
    signature = index + directory + blob
    command = struct.pack("<IIII", 0x1D, 16, size, len(signature))
    head = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(command), 0x200000, 0) + command
    return head.ljust(size, b"\0") + signature


def fat_macho(entitlements: dict[str, Any], size: int = 600_000) -> bytes:
    thin = signed_macho(entitlements, size)
    return struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iIIII", 0x0100000C, 0, 0x8000, len(thin), 15).ljust(0x8000 - 8, b"\0") + thin


def core_data(folder: Path, name: str, card: str) -> None:
    """방금 넣은 행이 아직 -wal 에만 있는 DB."""
    work = folder / "work"
    work.mkdir(parents=True)
    conn = sqlite3.connect(work / name)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZCARDNUMBER VARCHAR)")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("INSERT INTO ZACCOUNT VALUES (1, ?)", (card,))
    conn.commit()
    for path in work.glob(name + "*"):
        shutil.copy(path, folder / path.name)
    conn.close()
    shutil.rmtree(work)


class IPhone:
    """root 아래의 가짜 iPhone. path(...)는 기기 경로에 해당하는 PC 경로."""

    def __init__(self, root: Path, *, signed: bool = True, rootless: bool = True) -> None:
        self.root = root
        self.bin = root / "bin"
        self.container = self.install("DATA-1", PKG)
        self.group = self.folder(f"{MOBILE}/Containers/Shared/AppGroup/GROUP-1", GROUP)
        self.folder(f"{MOBILE}/Containers/Shared/AppGroup/GROUP-2", "group.com.example.other")
        self.widget = self.folder(f"{MOBILE}/Containers/Data/PluginKitPlugin/PLUGIN-1", f"{PKG}.widget")
        self.install("DATA-2", "com.example.other")
        self.install("DATA-3", f"{PKG}2")                       # 이름이 비슷한 다른 앱
        self.write(f"{self.container}/Library/Preferences/{PKG}.plist", plistlib.dumps({"user_pw": PASSWORD, "auth_token": TOKEN, "launchCount": 12}, fmt=plistlib.FMT_BINARY))
        self.write(f"{self.container}/Library/Caches/profile.json", '{"name": "김데모", "phone": "010-1234-5678"}'.encode())
        self.write(f"{self.container}/Documents/메모 1.txt", b"pin=482913\n")
        self.write(f"{self.container}/Library/SplashBoard/Snapshots/a.ktx", b"\xabKTX 11\xbb\r\n\x1a\n" + bytes(64))
        self.folder_path(f"{self.container}/Library/Application Support")
        core_data(self.path(f"{self.container}/Library/Application Support"), "Bank.sqlite", CARD)
        self.write(f"{self.group}/Library/Preferences/{GROUP}.plist", plistlib.dumps({"session_token": TOKEN}, fmt=plistlib.FMT_BINARY))
        self.write(f"{self.widget}/Documents/widget.json", b'{"balance": 1000}')
        bundle = self.folder("private/var/containers/Bundle/Application/BUNDLE-1", PKG)
        self.write(f"{bundle}/Bank.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": PKG, "CFBundleExecutable": "Bank"}, fmt=plistlib.FMT_BINARY))
        self.write(f"{bundle}/Bank.app/Bank", signed_macho(ENTITLEMENTS) if signed else b"\0" * 5000)
        self.write(f"{MOBILE}/Library/Logs/CrashReporter/Bank-2026-12-29-101010.ips", b'{"app_name": "Bank"}\n{"procName": "Bank", "note": "token"}\n')
        self.write(f"{MOBILE}/Library/Logs/CrashReporter/Other-2026-12-29-101010.ips", b"{}")
        self.write(f"{MOBILE}/Library/Mobile Documents/iCloud~com~example~bank/Documents/sync.txt", b"synced note\n")
        self.write("System/Library/CoreServices/SystemVersion.plist", plistlib.dumps({"ProductVersion": "16.5"}))
        self.folder_path("var/jb/usr/bin" if rootless else "Applications/Cydia.app")
        self.folder_path("bin")

    def path(self, name: str) -> Path:
        return self.root / name

    def folder_path(self, name: str) -> Path:
        self.path(name).mkdir(parents=True, exist_ok=True)
        return self.path(name)

    def write(self, name: str, data: bytes) -> Path:
        self.folder_path(name).rmdir() if not self.path(name).exists() else None
        self.path(name).write_bytes(data)
        return self.path(name)

    def folder(self, name: str, identifier: str) -> str:
        self.write(f"{name}/{METADATA}", plistlib.dumps({"MCMMetadataIdentifier": identifier, "MCMMetadataUUID": "0"}, fmt=plistlib.FMT_BINARY))
        return name

    def install(self, uuid: str, identifier: str) -> str:
        return self.folder(f"{MOBILE}/Containers/Data/Application/{uuid}", identifier)

    def tool(self, name: str, script: str) -> None:
        path = self.bin / name
        path.write_bytes(b"#!/bin/sh\n" + script.encode() + b"\n")
        path.chmod(0o755)

    def bsd_stat(self) -> None:
        """BSD stat 만 있는 기기. -f 형식을 GNU 형식으로 바꿔 PC 의 stat 을 부른다."""
        self.tool("stat", 'if [ "$1" != -f ]; then echo "stat: illegal option -- c" >&2; exit 1; fi; f=$(printf "%s" "$2" | sed "s/%z/%s/; s/%m/%Y/; s/%Fm/%.9Y/; s/%Sp/%A/; s/%N/%n/"); shift 2; '
                          'exec /usr/bin/stat -c "$f" "$@"')

    def only_ls(self) -> None:
        self.tool("stat", 'echo "stat: not found" >&2; exit 127')
