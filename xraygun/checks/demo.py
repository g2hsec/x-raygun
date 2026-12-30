"""기기 없이 동작을 확인하기 위한 adb 시뮬레이션 백엔드."""
from __future__ import annotations

import base64
import binascii
import http.server
import json
import os
import posixpath
import random
import re
import shlex
import shutil
import socket
import sqlite3
import struct
import subprocess
import threading
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .adb import AdbError

PKG = "com.example.demoapp"
OTHER_PKG = "com.example.other"       # 같은 기기의 다른 서드파티 앱 (pull --list 용)
WORK_PKG = "com.example.workapp"      # 업무 프로필(user 10) 전용 설치 앱



def _pb_varint(n: int) -> bytes:
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def _pb_bytes(field: int, payload: bytes) -> bytes:
    """protobuf length-delimited 필드 (태그 = 필드 번호 << 3 | 2)."""
    return bytes([(field << 3) | 2]) + _pb_varint(len(payload)) + payload


def _datastore_entry(key: str, value: str) -> bytes:
    """PreferenceMap.preferences(필드 1) 의 map 항목: key(필드 1) + Value{string=5}(필드 2)."""
    return _pb_bytes(1, _pb_bytes(1, key.encode("utf-8")) + _pb_bytes(2, _pb_bytes(5, value.encode("utf-8"))))


# DataStore Preferences(files/datastore/session.preferences_pb) 의 실제 protobuf 바이트: refresh_token(세션 토큰 평문) + last_screen
DATASTORE_PB = _datastore_entry("refresh_token", "rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1") + _datastore_entry("last_screen", "home")

# PREFS_SCRIPT(find shared_prefs files ... | head -c 20000) 출력: 파일별 "== <경로>" 구분자 + 내용 (DataStore 는 바이너리 그대로)
PREFS = ("""== shared_prefs/auth.xml
<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="auth_token">eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig</string>
    <string name="user_pw">P@ssw0rd!</string>
    <string name="user_id">demo_user</string>
</map>
== shared_prefs/settings.xml
<map><boolean name="dark_mode" value="true" /></map>
== files/datastore/session.preferences_pb
""" + DATASTORE_PB.decode("utf-8", "replace") + "\n")

LOG_NORMAL = [
    "D/MainActivity: onResume",
    "I/OkHttp: --> GET https://api.example.com/v1/accounts",
    "I/OkHttp: <-- 200 OK (123ms)",
    "D/Analytics: screen_view home",
    "V/Lifecycle: AccountFragment visible",
]
LOG_LEAK = [
    "D/LoginManager: login request user=demo_user password=P@ssw0rd!",
    "D/AuthInterceptor: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789",
    "I/Transfer: 계좌이체 요청 card=1234-5678-9012-3456",
    "D/Profile: phone=010-1234-5678 rrn=900101-1234567",
]

# getprop 응답 (에뮬레이터 지표 ro.kernel.qemu=1, ro.hardware=ranchu 포함)
PROPS = {
    "ro.product.model": "Pixel 6 (demo)",
    "ro.product.device": "generic_x86_64",
    "ro.product.manufacturer": "Google",
    "ro.build.version.release": "13",
    "ro.build.version.sdk": "33",
    "ro.build.tags": "test-keys",
    "ro.build.type": "userdebug",
    "ro.build.characteristics": "emulator",
    "ro.build.fingerprint": "google/sdk_gphone64_x86_64/emu64x:13/TE1A.220922.034/9690311:userdebug/dev-keys",
    "ro.debuggable": "1",
    "ro.secure": "0",
    "ro.kernel.qemu": "1",
    "ro.boot.qemu": "1",
    "ro.hardware": "ranchu",
}

MAIN_PID = 12345
SYNC_PID = 12346  # 보조 프로세스 com.example.demoapp:sync

DUMPSYS_PACKAGE = (f"Package [{PKG}] (abc123):\n"
                   "  userId=10123\n"
                   f"  pkg=Package{{1a2b3c {PKG}}}\n"
                   f"  codePath=/data/app/~~Zx1Q==/{PKG}-abc==\n"
                   "  versionCode=142 minSdk=21 targetSdk=28\n"
                   "  versionName=1.4.2\n"
                   "  flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]\n"
                   "  targetSdk=28\n"
                   f"  dataDir=/data/user/0/{PKG}\n")

PM_PATH = f"package:/data/app/~~Zx1Q==/{PKG}-abc==/base.apk\n"

# Android 11 이하 형식: ClipData.toString() 이 텍스트 원문을 출력
CLIPBOARD_SENSITIVE = ('Clipboard for user 0:\n'
                       '  mPrimaryClip=ClipData { text/plain "계좌번호" {T:1234-5678-9012-3456} }\n'
                       f'  mPrimaryClipPackage={PKG}\n')
CLIPBOARD_BENIGN = ('Clipboard for user 0:\n'
                    '  mPrimaryClip=ClipData { text/plain "메모" {T:demo bank memo} }\n'
                    f'  mPrimaryClipPackage={PKG}\n')
# Android 13/14 형식: ClipData.toString() 이 내용을 길이로 치환({T:19}), 소유 uid·패키지 병기 (실기기 dumpsys clipboard)
CLIPBOARD_REDACTED = ('Clipboard for user 0:\n'
                      '  mPrimaryClip=ClipData { text/plain "계좌번호" {T:19} }\n'
                      '  mPrimaryClipUid=10123\n'
                      f'  mPrimaryClipPackage={PKG}\n'
                      '  mPrimaryClipTimestamp=1715500000000\n')
CLIPBOARD_REDACTED_BENIGN = CLIPBOARD_REDACTED.replace('"계좌번호" {T:19}', '"메모" {T:14}')

# Android 13(API 33) 형식의 dumpsys window windows: fl= 은 심볼릭 플래그 목록, FLAG_SECURE 는 "SECURE" 토큰
WINDOW_FLAGS_INSECURE = "LAYOUT_IN_SCREEN LAYOUT_INSET_DECOR SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS"
WINDOW_FLAGS_SECURE = "LAYOUT_IN_SCREEN SECURE LAYOUT_INSET_DECOR SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS"
# Android 12 이상의 Splash Screen 창(ty=APPLICATION_STARTING)은 앱 패키지명을 제목에 포함하지만 자체 flags 에 SECURE 가 없다
WINDOW_DUMP = ("WINDOW MANAGER WINDOWS (dumpsys window windows)\n"
               "  Window #4 Window{s1a u0 Splash Screen PKG}:\n"
               "    mDisplayId=0 rootTaskId=12 mSession=Session{def 12345:u0a123} mClient=android.os.BinderProxy@spl\n"
               "    mOwnerUid=10123 showForAllUsers=false package=PKG appop=NONE\n"
               "    mAttrs={(0,0)(fillxfill) sim={adjust=pan} ty=APPLICATION_STARTING fmt=TRANSLUCENT\n"
               "      fl=LAYOUT_IN_SCREEN NOT_FOCUSABLE NOT_TOUCHABLE LAYOUT_INSET_DECOR HARDWARE_ACCELERATED\n"
               "      pfl=NO_MOVE_ANIMATION USE_BLAST FIT_INSETS_CONTROLLED\n"
               "      fitSides=}\n"
               "  Window #3 Window{abc u0 PKG/PKG.MainActivity}:\n"
               "    mDisplayId=0 rootTaskId=12 mSession=Session{def 12345:u0a123} mClient=android.os.BinderProxy@ghi\n"
               "    mOwnerUid=10123 showForAllUsers=false package=PKG appop=NONE\n"
               "    mAttrs={(0,0)(fillxfill) sim={adjust=resize} ty=BASE_APPLICATION fmt=TRANSLUCENT\n"
               "      fl=FLAGS\n"
               "      pfl=NO_MOVE_ANIMATION FORCE_DRAW_STATUS_BAR_BACKGROUND USE_BLAST FIT_INSETS_CONTROLLED\n"
               "      fitSides=}\n"
               "    Requested w=1080 h=2400 mLayoutSeq=12\n"
               "    mHasSurface=true isReadyForDisplay()=true mWindowRemovalAllowed=false\n"
               "  Window #2 Window{jkl u0 NavigationBar0}:\n"
               "    mDisplayId=0 rootTaskId=0 mSession=Session{mno 1234:u0a10} mClient=android.os.BinderProxy@pqr\n"
               "    mOwnerUid=10010 showForAllUsers=true package=com.android.systemui appop=NONE\n"
               "    mAttrs={(0,0)(fillx126) gr=BOTTOM CENTER_VERTICAL sim={state=unchanged} ty=NAVIGATION_BAR fmt=TRANSLUCENT\n"
               "      fl=NOT_FOCUSABLE NOT_TOUCH_MODAL TOUCHABLE_WHEN_WAKING WATCH_OUTSIDE_TOUCH SPLIT_TOUCH HARDWARE_ACCELERATED\n"
               "      pfl=COLOR_SPACE_AGNOSTIC USE_BLAST FIT_INSETS_CONTROLLED TRUSTED_OVERLAY\n"
               "      fitSides=}\n"
               "  mCurrentFocus=Window{abc u0 PKG/PKG.MainActivity}\n")

# run-as/su 응답: find -perm 결과(world-readable 파일 1개) + 디렉터리 모드
FIND_PERM_OUTPUT = ("-rw-rw-r-- 1 u0_a123 u0_a123 2048 2024-05-01 10:00 ./files/debug_report.txt\n"
                    "__DIRS__\n"
                    "drwx--x--x 8 u0_a123 u0_a123 4096 2024-05-01 10:00 .\n"
                    "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 shared_prefs\n"
                    "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 files\n"
                    "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 databases\n")

DIR_LISTING = ("shared_prefs:\n"
               "total 16\n"
               "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 .\n"
               "drwx--x--x 8 u0_a123 u0_a123 4096 2024-05-01 10:00 ..\n"
               "-rw-rw---- 1 u0_a123 u0_a123  512 2024-05-01 10:00 auth.xml\n"
               "-rw-rw---- 1 u0_a123 u0_a123  128 2024-05-01 10:00 settings.xml\n"
               "\n"
               "files:\n"
               "total 16\n"
               "drwxrwx--x 3 u0_a123 u0_a123 4096 2024-05-01 10:00 .\n"
               "drwx--x--x 8 u0_a123 u0_a123 4096 2024-05-01 10:00 ..\n"
               "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 datastore\n"
               "-rw-rw-r-- 1 u0_a123 u0_a123 2048 2024-05-01 10:00 debug_report.txt\n"
               "\n"
               "databases:\n"
               "total 64\n"
               "drwxrwx--x 2 u0_a123 u0_a123 4096 2024-05-01 10:00 .\n"
               "drwx--x--x 8 u0_a123 u0_a123 4096 2024-05-01 10:00 ..\n"
               "-rw-rw---- 1 u0_a123 u0_a123 20480 2024-05-01 10:00 app.db\n"
               "-rw-rw---- 1 u0_a123 u0_a123 32768 2024-05-01 10:00 app.db-shm\n"
               "-rw-rw---- 1 u0_a123 u0_a123 WALSIZE 2024-05-01 10:00 app.db-wal\n")

# Android 9 이상 compatibility WAL / Room 기본 저널 모드: 체크포인트 전의 최근 기록은 app.db-wal 에만 존재
DB_LISTING = "app.db\napp.db-shm\napp.db-wal\n"  # ls -1 databases
DB_LISTING_LONG = ("total 64\n"                   # ls -l databases (크기는 demo_db_bytes()/demo_wal_bytes() 와 일치)
                   "-rw-rw---- 1 u0_a123 u0_a123 20480 2024-05-01 10:00 app.db\n"
                   "-rw-rw---- 1 u0_a123 u0_a123 32768 2024-05-01 10:00 app.db-shm\n"
                   "-rw-rw---- 1 u0_a123 u0_a123 WALSIZE 2024-05-01 10:00 app.db-wal\n")

# 외부 저장소에 내보낸 고객 목록 (가상 데이터: 이름·주민등록번호 평문)
EXTERNAL_CSV = "고객명,주민등록번호,잔액\n홍길동,900101-1234567,1250000\n김영희,920202-2345678,83000\n".encode("utf-8")
# 앱이 공용 폴더(Download)에 내보낸 파일. content query 응답은 MediaStore 가 만든 앱(owner_package_name)으로 거른 목록이다 (크기가 없는 줄은 폴더)
PUBLIC_CSV = "받는 사람,계좌번호,금액\n김데모,110-222-333333,50000\n".encode("utf-8")
PUBLIC_FILE = "Download/transfer_receipt.csv"
MEDIA_ROWS = (f"Row: 0 _id=41, relative_path=Download/, _display_name=transfer_receipt.csv, _size={len(PUBLIC_CSV)}, date_modified=1714525200, volume_name=external_primary\n"
              "Row: 1 _id=42, relative_path=Download/, _display_name=demoapp, _size=NULL, date_modified=1714525200, volume_name=external_primary\n")
KEYSTORE_DB = "/data/misc/keystore/persistent.sqlite"     # keystore2(Android 12 이상)의 키 목록. root 만 읽는다
EXTERNAL_LISTING = (f"/sdcard/Android/data/{PKG}/files:\n"
                    "total 24\n"
                    "drwxrwx--x 2 u0_a123 media_rw  4096 2024-05-01 10:00 .\n"
                    "drwxrwx--x 4 u0_a123 media_rw  4096 2024-05-01 10:00 ..\n"
                    "-rw-rw---- 1 u0_a123 media_rw 10240 2024-05-01 10:00 export_accounts.csv\n")

USER_CA_LISTING = "9a5ba575.0\n"
HTTP_PROXY = "192.168.0.10:8080"
JDWP_PIDS = [MAIN_PID]

# pm list users: 주 사용자 + 업무 프로필 (WORK_PKG 는 user 10 에만, PKG/OTHER_PKG 는 user 0 에만 설치)
USERS_OUTPUT = ("Users:\n"
                "\tUserInfo{0:Owner:c13} running\n"
                "\tUserInfo{10:Work profile:1030} running\n")
INSTALLED = {0: {PKG: f"/data/app/~~Zx1Q==/{PKG}-abc==/base.apk",
                 OTHER_PKG: f"/data/app/~~Qw9E==/{OTHER_PKG}-def==/base.apk",
                 "com.topjohnwu.magisk": "/data/app/~~Mg1K==/com.topjohnwu.magisk-ghi==/base.apk"},
             10: {WORK_PKG: f"/data/app/~~Wk2P==/{WORK_PKG}-jkl==/base.apk"}}
SYSTEM_PACKAGES = {"android": "/system/framework/framework-res.apk",
                   "com.android.settings": "/system_ext/priv-app/Settings/Settings.apk"}
VERSIONS = {PKG: "1.4.2", OTHER_PKG: "3.0.1", WORK_PKG: "2.2.0", "com.topjohnwu.magisk": "27.0"}
# 패키지 appId (uid = 사용자 번호 × 100000 + appId). android·Settings 는 시스템 공유 UID 1000 (android.uid.system)
APP_IDS = {PKG: 10123, OTHER_PKG: 10124, "com.topjohnwu.magisk": 10125, WORK_PKG: 10126, "android": 1000, "com.android.settings": 1000}
APP_UID = APP_IDS[PKG]                   # 대상 앱 uid (u0_a123, ps·dumpsys·run-as 응답과 같은 값)

# 소켓 소유자 조회(트래픽 귀속) 시뮬레이션: /proc/net/tcp·tcp6 행. Wi-Fi 프록시(192.168.0.10:8080, CONNECTIVITY_PROXY_LINES 와 같은 값) 로
# 가는 자바 이중 스택 소켓은 tcp6 의 IPv4 사상 주소, WireGuard 터널(10.0.0.1, mitmproxy 생성 설정의 Address) 소켓은 원 서버로 향하는 tcp 행.
DEMO_DEVICE_IP = "192.168.0.23"          # wlan0 (CONNECTIVITY_PROXY_LINES 의 LinkAddresses)
DEMO_PROXY_IP = "192.168.0.10"
DEMO_PROXY_PORT = 8080
DEMO_WG_IP = "10.0.0.1"
# (파일, 로컬 IP, 로컬 포트, 원격 IP, 원격 포트, 상태 16진, uid, inode)
DEMO_SOCKETS: tuple[tuple[str, str, int, str, int, str, int, int], ...] = (
    ("tcp", DEMO_DEVICE_IP, 41000, "142.250.196.110", 5228, "01", 1000, 81011),                       # system_server 푸시 연결 (프록시 미경유)
    ("tcp", DEMO_WG_IP, 41522, "203.0.113.10", 443, "01", APP_UID, 81410),                             # 대상 앱 → WireGuard 터널 → 원 서버
    ("tcp6", DEMO_DEVICE_IP, 40562, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", APP_UID, 81234),            # 대상 앱 → Wi-Fi 프록시 (keep-alive)
    ("tcp6", DEMO_DEVICE_IP, 40564, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", APP_UID, 81240),
    ("tcp6", DEMO_DEVICE_IP, 40571, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", APP_IDS[OTHER_PKG], 81302),  # 다른 앱
    ("tcp6", DEMO_DEVICE_IP, 40580, DEMO_PROXY_IP, DEMO_PROXY_PORT, "01", 10 * 100000 + APP_IDS[WORK_PKG], 81377),  # 업무 프로필 앱 (user 10)
    ("tcp6", DEMO_DEVICE_IP, 40555, DEMO_PROXY_IP, DEMO_PROXY_PORT, "06", 0, 0),                       # TIME_WAIT (uid·inode 0)
)
_TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
_TCP6_HEADER = ("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when "
                "retrnsmt   uid  timeout inode\n")

# dumpsys connectivity / dumpsys wifi (grep 으로 줄인 출력): Wi-Fi 설정 화면의 수동 프록시는 LinkProperties·WifiConfiguration 에 저장
CONNECTIVITY_PROXY_LINES = ("  LinkProperties{InterfaceName: wlan0 LinkAddresses: [ 192.168.0.23/24 ] DnsAddresses: [ 192.168.0.1 ] "
                            "Domains: null MTU: 0 TcpBufferSizes: 524288,1048576,4525824 Routes: [ ] HttpProxy: [192.168.0.10] 8080 xl=[] }\n"
                            "  mDefaultProxy=[192.168.0.10] 8080 xl=[]\n")
WIFI_PROXY_LINES = ("   Proxy settings: STATIC\n"
                    "   HTTP proxy: [192.168.0.10] 8080 xl=[]\n")

# /proc/net/unix: 앱 메인 프로세스의 WebView 원격 디버깅 소켓 (setWebContentsDebuggingEnabled(true)) 과 그 외 소켓
PROC_NET_UNIX = ("Num       RefCount Protocol Flags    Type St Inode Path\n"
                 "0000000000000000: 00000002 00000000 00010000 0001 01 31337 @webview_devtools_remote_12345\n"
                 "0000000000000000: 00000002 00000000 00010000 0001 01 2345 @jdwp-control\n"
                 "0000000000000000: 00000002 00000000 00010000 0001 01 2346 /dev/socket/adbd\n"
                 "0000000000000000: 00000002 00000000 00010000 0001 01 2347 @chrome_devtools_remote\n")
PROC_NET_UNIX_QUIET = "\n".join(l for l in PROC_NET_UNIX.splitlines() if "webview_devtools" not in l) + "\n"
DEVTOOLS_PAGES = [{"type": "page", "title": "계좌 조회", "url": "https://bank.example.com/accounts",
                   "id": "1", "webSocketDebuggerUrl": "ws://127.0.0.1/devtools/page/1"}]

# --- 프록시·CA 시뮬레이션 (xraygun.deviceproxy 가 보내는 명령의 응답) -------------------------------------------
# 전역 프록시 초기값 (settings put/delete 로 바뀌는 상태, ProxyTracker 와 같이 http_proxy 기록 시 숨은 키 4개 갱신)
PROXY_SETTINGS = {"http_proxy": HTTP_PROXY, "global_http_proxy_host": "192.168.0.10", "global_http_proxy_port": "8080"}
# 시뮬레이션 기기가 신뢰하는 데모 프록시 CA (공개 인증서만 포함, 개인 키는 생성 직후 폐기). CN=x-raygun Demo Proxy CA, CA:TRUE
DEMO_CA_PEM = b"""-----BEGIN CERTIFICATE-----
MIIDYzCCAkugAwIBAgIUH2+fHqy4AYMBgaYgE1G5lLkcMtwwDQYJKoZIhvcNAQEL
BQAwOTEfMB0GA1UEAwwWeC1yYXlndW4gRGVtbyBQcm94eSBDQTEWMBQGA1UECgwN
eC1yYXlndW4gZGVtbzAeFw0yNjEyMjQwOTU4MzFaFw0zNjEyMjEwOTU4MzFaMDkx
HzAdBgNVBAMMFngtcmF5Z3VuIERlbW8gUHJveHkgQ0ExFjAUBgNVBAoMDXgtcmF5
Z3VuIGRlbW8wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCHzRKcFmi6
41zXAlWHCh9w7dxgtxmzPaWi+iuZAOuHzodvuca6vAbwM3NdyHY4tXmHx73CNpRn
R/PYswrZzPa7ztUsBdEmkI9rDVPlsPBvRcshkt9Hx+LR/EyeXnDBoPnZsUKnpfNq
qkr5/xJR9PJydzzSljo1foCpZoHG0OYghVN00r4yQs+zNYZ2njDGH8avKL1DWR8y
V22QxMjCuqARjdimjG4breNucOaxvZALzlRRUmjrx70xQrtjHA4XM/1LDoOqNJRT
WOO9ndwxmyba121LF3WhkN0GZ49MMnwrm+crm7aKGsDPjjv0fo+/OI1+qdfTUdaH
csgEBBsz4ntlAgMBAAGjYzBhMB0GA1UdDgQWBBTpvkVRSQBIu9kNXb87KcV5uyLq
2zAfBgNVHSMEGDAWgBTpvkVRSQBIu9kNXb87KcV5uyLq2zAPBgNVHRMBAf8EBTAD
AQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAX/WxoJOwatdn
IvFNtJv82QkGtlBxzytsQR+w+TE9z/STxCKuPvTu/olf5bobIanteY7EfNsdDkGL
hjed5ElGhzS9tyjR9URpTN02H1Gf9ouF/qMlMTIViEH0K7Q8X6wlB6cfMTaP8yhj
cF4pal70Ig0frDHFQWxvBZ33jJCnZnpvmSJTg3A1PurHl65KtsgdAjpeQCBoE2vh
sj/5PSVPY/DgEntl4J4GY525k9sFprZ7U4L2Ge2qd+Nld5Ez7C9Byf96uzSjYugd
DeYGv2ccp15GYr7LKUjSYfrYSzO29xqyAu1NCiMzd/oOPJMaf6g4k7INNpXzjQcZ
MnwZt7gkoA==
-----END CERTIFICATE-----
"""
DEMO_CA_HASH = "c4aa7c3e"              # subject_hash_old (openssl x509 -subject_hash_old 와 일치)
ZYGOTE64_PID = 300                     # ps 출력의 앱 프로세스 PPID (64비트 전용 기기: zygote 32비트 없음)
APEX_ROOT_COUNT = 141                  # Conscrypt APEX 의 기본 루트 인증서 수 (SDK 34 이상 시뮬레이션)
DEMO_BOOT_ID = "5f0c3e9a-1b2d-4c6e-8f7a-9b0c1d2e3f4a"
DEMO_LAN_PROXY = "192.168.0.10:8080"   # Wi-Fi 대역의 점검 PC 프록시 (프로브 응답)
# mitmproxy 12.3.1 regular 모드가 GET http://probe.invalid/ 에 돌려주는 실제 응답 (head -c 300 이내)
PROBE_REPLY = ("HTTP/1.1 502 Bad Gateway\r\nServer: mitmproxy 12.3.1\r\nConnection: close\r\nContent-Type: text/html\r\n"
               "content-length: 156\r\n\r\n<html>\n<head>\n    <title>502 Bad Gateway</title>\n</head>\n<body>\n"
               "    <h1>502 Bad Gateway</h1>\n    <p>[Errno -2] Name or service not known</p>\n</body>\n</html>")
_APEX_CACERTS = "/apex/com.android.conscrypt/cacerts"
_SYSTEM_CACERTS = "/system/etc/security/cacerts"
# 시뮬레이션 기기 상태 파일 (<evidence_dir>/flows/demo_device.json): 프록시 settings, adb reverse, push 한 파일, 주입된 CA. CLI 호출마다
# 새로 만들어지는 DemoAdb 와 서버의 DemoAdb(엔진) 가 같은 파일을 읽고 쓰므로 proxy set → proxy status, ca install → ca check 가 이어진다 (E2E-10).
# 파일은 첫 상태 변경 때 생성 (조회만 하는 명령·엔진 생성은 파일을 만들지 않음).
DEMO_DEVICE_STATE_FILE = "demo_device.json"
DEMO_DEVICE_STATE_SCHEMA = "xraygun.demo_device/1"
_PERSISTED_PREFIXES = ("/data/local/tmp/", "/sdcard/", _SYSTEM_CACERTS + "/", _APEX_CACERTS + "/")
_CA_INSTALL_SCRIPT = "/data/local/tmp/xraygun_ca.sh"
_CA_UNINSTALL_SCRIPT = "/data/local/tmp/xraygun_ca_uninstall.sh"

_ECHO_MARK = re.compile(r"echo (__[A-Z0-9_]+__);")
_SH = shutil.which("sh")


def _proc_addr(ip: str, port: int, six: bool) -> str:
    """IP·포트 → /proc/net/tcp 표기 (IPv4 리틀엔디언 32비트, tcp6 은 IPv4 사상 IPv6 의 32비트 단어 4개 각각 리틀엔디언)."""
    raw = socket.inet_aton(ip)
    if six:
        raw = b"\x00" * 10 + b"\xff\xff" + raw
        text = "".join(raw[i:i + 4][::-1].hex().upper() for i in range(0, 16, 4))
    else:
        text = raw[::-1].hex().upper()
    return f"{text}:{port:04X}"


def proc_net_tcp_text(frida_on: bool = False, sockets: tuple[tuple[str, str, int, str, int, str, int, int], ...] = DEMO_SOCKETS) -> str:
    """`cat /proc/net/tcp /proc/net/tcp6` 형식 출력 (두 파일의 머리글 포함, frida_on 이면 tcp 첫 행에 27042 LISTEN)."""
    out = [_TCP_HEADER]
    rows = [("tcp", "0.0.0.0", 27042, "0.0.0.0", 0, "0A", 0, 1234)] if frida_on else []
    rows += [r for r in sockets if r[0] == "tcp"]
    for sl, (_f, lip, lport, rip, rport, st, uid, inode) in enumerate(rows):
        out.append(f"{sl:4d}: {_proc_addr(lip, lport, False)} {_proc_addr(rip, rport, False)} {st} 00000000:00000000 00:00000000 00000000 "
                   f"{uid:5d}        0 {inode} 1 0000000000000000 20 4 30 10 -1\n")
    out.append(_TCP6_HEADER)
    for sl, (_f, lip, lport, rip, rport, st, uid, inode) in enumerate(r for r in sockets if r[0] == "tcp6"):
        out.append(f"{sl:4d}: {_proc_addr(lip, lport, True)} {_proc_addr(rip, rport, True)} {st} 00000000:00000000 00:00000000 00000000 "
                   f"{uid:5d}        0 {inode} 1 0000000000000000 20 4 30 10 -1\n")
    return "".join(out)


def escape_arg(arg: str) -> str:
    """adb 클라이언트의 escape_arg: 인자를 작은따옴표로 감싸고 내부 작은따옴표는 '\\'' 로 이스케이프."""
    return "'" + arg.replace("'", "'\\''") + "'"


def _png_1x1() -> bytes:
    """최소 크기의 유효한 1x1 RGB PNG."""

    def chunk(tag: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)  # 1x1, 8bit, RGB
    raw = b"\x00" + b"\x20\x30\x40"                        # filter byte + 1 pixel
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


DEMO_PNG = _png_1x1()
_DEMO_DB: bytes | None = None
_DEMO_WAL: bytes | None = None


def _db_bytes(conn: sqlite3.Connection) -> bytes:
    """메모리 DB → SQLite 파일 바이트."""
    try:
        return conn.serialize()
    except AttributeError:  # pragma: no cover - serialize 미지원 빌드
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "copy.db"
            disk = sqlite3.connect(path)
            conn.backup(disk)
            disk.close()
            return path.read_bytes()


def demo_keystore_bytes() -> bytes:
    """keystore2 의 persistent.sqlite 와 같은 구조 (AOSP system/security/keystore2/src/database.rs). 데모 앱의 소스가 만드는 키 두 개와 다른 앱의 키 하나.
    키 값은 이 파일에 없고 속성만 있다. 태그는 KeyMint 번호를 부호 있는 32비트로 적는다."""
    aes_gcm = [(0x10000002, 32), (0x30000003, 256), (0x20000001, 0), (0x20000001, 1), (0x20000004, 32)]     # AES-256, 암호화·복호화, GCM
    no_auth, biometric = [(0x700001F7, None)], [(0xA00001F6, 77), (0x100001F8, 2)]                           # 인증 없음 / 생체 인증
    keys = [("_androidx_security_master_key_", APP_UID, aes_gcm + no_auth), ("demoapp_session_key", APP_UID, aes_gcm + biometric),
            ("other_key", APP_IDS[OTHER_PKG], aes_gcm + no_auth)]
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE keyentry (id INTEGER UNIQUE, key_type INTEGER, domain INTEGER, namespace INTEGER, alias BLOB, state INTEGER, km_uuid BLOB)")
    conn.execute("CREATE TABLE keyparameter (keyentryid INTEGER, tag INTEGER, data ANY, security_level INTEGER)")
    for key_id, (alias, uid, params) in enumerate(keys, 1):
        conn.execute("INSERT INTO keyentry VALUES (?, 0, 0, ?, ?, 1, NULL)", (key_id, uid, alias.encode()))
        conn.executemany("INSERT INTO keyparameter VALUES (?, ?, ?, 1)", [(key_id, tag - (1 << 32) if tag >= 1 << 31 else tag, data) for tag, data in params])
    conn.commit()
    data = _db_bytes(conn)
    conn.close()
    return data


def demo_db_bytes() -> bytes:
    """users(password, card_number)·sessions(auth_token) 테이블과 JWT 를 담은 실제 SQLite 파일 바이트."""
    global _DEMO_DB
    if _DEMO_DB is None:
        conn = sqlite3.connect(":memory:")
        conn.executescript(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, card_number TEXT);"
            "CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER, auth_token TEXT, created_at TEXT);"
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);")
        conn.execute("INSERT INTO users VALUES (1, 'demo_user', 'P@ssw0rd!', '1234-5678-9012-3456')")
        conn.execute("INSERT INTO sessions VALUES (1, 1, "
                     "'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig', "
                     "'2024-05-01T10:00:00')")
        conn.execute("INSERT INTO settings VALUES ('dark_mode', 'true')")
        conn.commit()
        _DEMO_DB = _db_bytes(conn)
        conn.close()
    return _DEMO_DB


def demo_wal_bytes() -> bytes:
    """WAL 저널 모드 DB 에 로그인 직후 기록된 세션 토큰 프레임을 담은 실제 app.db-wal 바이트 (체크포인트 전 상태).

    메인 파일(demo_db_bytes)에는 없는 레코드가 WAL 프레임에만 존재하므로 include_wal 스캔의 효과를 보여준다.
    """
    global _DEMO_WAL
    if _DEMO_WAL is None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.db"
            path.write_bytes(demo_db_bytes())
            conn = sqlite3.connect(path, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("INSERT INTO sessions VALUES (2, 1, 'refresh_token=rt_wal_5f4e3d2c1b0a9f8e7d6c5b4a39281706', '2024-05-01T10:05:00')")
            conn.execute("INSERT INTO users VALUES (2, 'wal_user', 'WalPass#2024', '4111-1111-1111-1111')")
            wal = (Path(tmp) / "app.db-wal").read_bytes()
            conn.close()
        _DEMO_WAL = wal
    return _DEMO_WAL


def _demo_apk_bytes() -> bytes:
    """pull 시뮬레이션용 최소 APK(zip) 바이트: 데모 매니페스트 텍스트와 자리표시 항목 포함."""
    import io
    manifest = Path(__file__).resolve().parent.parent / "demo" / "android" / "AndroidManifest.xml"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        def add(name: str, data: bytes | str) -> None:
            # 고정 시각·속성의 ZipInfo: writestr(name, …) 은 현재 시각을 찍어 바이트·sha256 이 초마다 달라진다 (pull 기록 불일치, PK-08)
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, data)

        add("AndroidManifest.xml", manifest.read_bytes() if manifest.is_file() else b"<manifest/>")
        add("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        add("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nCreated-By: x-raygun demo\n")
        add("assets/demo.txt", "x-raygun demo apk placeholder\n")
    return buf.getvalue()


def check_shell_syntax(cmd: str) -> None:
    """기기 셸에 넘길 명령을 호스트 `sh -n` 으로 구문 검사 (sh 가 없으면 생략).

    실기기와 같이 바깥 명령과 run-as/su 의 `-c` 인자(내부 스크립트) 를 모두 검사하고, 오류면 실제 adb 처럼 AdbError 를 낸다.
    """
    if not _SH:
        return
    try:
        tokens = shlex.split(cmd)
    except ValueError as e:
        raise AdbError(f"adb shell 실패(demo): 셸 명령 따옴표 오류: {e}") from e
    scripts = [cmd] + [tokens[i + 1] for i, t in enumerate(tokens[:-1])
                       if t == "-c" and i and tokens[i - 1] in ("sh", "su", "bash", "mksh")]
    for script in scripts:
        try:
            res = subprocess.run([_SH, "-n", "-c", script], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return
        if res.returncode != 0:
            raise AdbError(f"adb shell 실패(demo): 셸 구문 오류: {res.stderr.strip()[:120]}")


class SimStorage:
    """checks.android_storage 의 목록·읽기 스크립트에 toybox 와 같은 형식으로 응답하는 가상 파일 시스템 (경로 → 내용).

    셸을 실행하지 않고 스크립트의 호출부(xgl <루트>, xg <번호> <상한> <경로>)만 해석한다. 시험에서도 기기 대역으로 쓴다.
    - modes, epochs: 파일 권한 문자열과 수정 시각 (없으면 기본값)
    - denied: 읽기를 거부하는 경로, blocked: 목록을 거부하는 디렉터리
    - has_stat=False: stat -c 를 모르는 기기 (ls -laR 형식으로 응답)
    """

    def __init__(self, files: dict[str, bytes], *, modes: dict[str, str] | None = None, epochs: dict[str, int] | None = None,
                 denied: tuple[str, ...] = (), blocked: tuple[str, ...] = (), has_stat: bool = True, now: int = 1_800_000_000) -> None:
        self.files = files
        self.modes = modes or {}
        self.epochs = epochs or {}
        self.denied, self.blocked = denied, blocked
        self.has_stat = has_stat
        self.now = now
        self.reads: list[str] = []              # 내용을 요청받은 경로 (재사용 확인용)

    @staticmethod
    def _norm(path: str, cwd: str) -> str:
        full = posixpath.normpath(path if path.startswith("/") else f"{cwd}/{path}")
        return re.sub(r"^/data/user/0/", "/data/data/", full + "/").rstrip("/")

    def reply(self, script: str, cwd: str = "/", visible: str = "/") -> bytes:
        """스크립트 응답. visible 로 시작하는 경로만 접근할 수 있다 (shell uid 의 /data 접근 거부 등)."""
        head, _, calls = script.partition(": XG-CALLS; ")
        marker = re.search(r"\bm=(\w+);", head)
        sign = m.group(1) if (m := re.search(r"\bk=(\w+);", head)) else "XG"
        lexer = shlex.shlex(calls, posix=True, punctuation_chars=";}")
        lexer.whitespace_split = True
        lexer.commenters = ""
        words: list[list[str]] = [[]]
        for token in lexer:
            if set(token) <= {";", "}"}:
                words.append([])
            else:
                words[-1].append(token)
        out = b""
        for word in words:
            if word[:1] == ["xgl"]:
                out += self._list(sign, word[1], cwd, visible, self.has_stat and "xs=1;" not in head)
            elif word[:1] == ["xg"]:
                out += self._read(marker.group(1) if marker else "", word[1], int(word[2]), word[3], cwd, visible)
            elif word == ["echo", "$k-END"]:
                out += f"{sign}-END\n".encode()
        return (f"{sign}-NOW {self.now}\n".encode() if "$k-NOW" in head else b"") + out

    def _read(self, marker: str, index: str, limit: int, path: str, cwd: str, visible: str) -> bytes:
        full = self._norm(path, cwd)
        self.reads.append(full)
        body, status = b"", "0"
        if full not in self.files or not full.startswith(visible):
            status = "gone"
        elif full in self.denied:
            status = "denied"
        else:
            body = self.files[full][:limit]
        return f"\n{marker} B {index}\n".encode() + body + f"\n{marker} E {index} {status}\n".encode()

    def _list(self, sign: str, root: str, cwd: str, visible: str, use_stat: bool) -> bytes:
        base = self._norm(root, cwd)
        lines = [f"{sign}-ROOT {root}"]
        tool = "find" if use_stat else "ls"
        quoted = f"'{root}'" if use_stat else root
        inside = sorted(p for p in self.files if p.startswith(base + "/"))
        if not base.startswith(visible):
            return "\n".join(lines + [f"{tool}: {root}: Permission denied"] * 2).encode() + b"\n"
        if not inside:
            return "\n".join(lines + [f"{tool}: {quoted}: No such file or directory"] * 2).encode() + b"\n"
        shown = {p: root + p[len(base):] for p in inside}
        blocked = [b for b in self.blocked if b.startswith(base + "/")]
        inside = [p for p in inside if not any(p.startswith(b + "/") for b in blocked)]
        folders = sorted({p[len(base) + 1:].split("/", 1)[0] for p in shown if "/" in p[len(base) + 1:]})
        if use_stat:
            lines += [f"{sign}-D|{self.modes.get(base + '/', 'drwx------')}|{root}"]          # 디렉터리의 권한은 / 로 끝나는 경로에 적는다
            lines += [f"{sign}-D|{self.modes.get(f'{base}/{d}/', 'drwxrwx--x')}|{root}/{d}" for d in folders]
            lines += [f"find: {root}{b[len(base):]}: Permission denied" for b in blocked]
            for p in inside:
                epoch = self.epochs.get(p, 1_714_525_200)
                stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(epoch)) + ".000000000 +0000"
                lines.append(f"{sign}-F|{len(self.files[p])}|{epoch}|{stamp}|{self.modes.get(p, '-rw-rw----')}|{shown[p]}")
        else:
            lines += [f"{root}:", "total 8", f"{self.modes.get(base + '/', 'drwx------')} 8 u0_a123 u0_a123 4096 2024-05-01 10:00 .",
                      "drwxrwx--x 8 system system 4096 2024-05-01 10:00 .."]
            lines += [f"{self.modes.get(f'{base}/{d}/', 'drwxrwx--x')} 2 u0_a123 u0_a123 4096 2024-05-01 10:00 {d}" for d in folders]
            folder = root
            for p in sorted(inside, key=lambda p: (posixpath.dirname(p), p)):
                parent = posixpath.dirname(shown[p])
                if parent != folder:
                    lines += ["", f"{parent}:", "total 4"]
                    folder = parent
                lines.append(f"{self.modes.get(p, '-rw-rw----')} 1 u0_a123 u0_a123 {len(self.files[p])} 2024-05-01 10:00 {posixpath.basename(p)}")
            lines += [f"ls: {root}{b[len(base):]}: Permission denied" for b in blocked]
        return "\n".join(lines).encode("utf-8") + b"\n"


class DemoAdb:
    """고정/랜덤 응답을 돌려주는 가짜 adb. 실시간 상태 변화를 보여주기 위해 일부 값이 20초 주기로 바뀐다.

    기기 셸로 보내는 명령은 호스트 sh 로 구문 검사하여, 실기기에서 깨지는 스크립트가 데모에서 숨겨지지 않게 한다.
    logcat 은 가상 버퍼에 누적되며 `-T <시각>`(시각 이상, logd 와 동일), `-t N`, `--pid=` 를 실제처럼 처리한다.
    프록시·CA 상태(settings, adb reverse, push 파일, 주입 CA)는 state_file 을 주면 그 파일에 보존·공유된다 (bind_evidence_dir /
    make_adb(evidence_dir=…)): 다른 프로세스가 바꾼 파일은 다음 명령 전에 다시 읽고, 파일은 첫 상태 변경 때 만든다 (조회만 하면 파일 없음).
    state_file 없이 만들면 메모리에만 둔다 (시험용).
    """

    description = "demo(시뮬레이션)"

    def __init__(self, seed: int | None = None, clipboard_redacted: bool = False, webview_debug: bool = True, *,
                 sdk: int | None = None, clock_skew_s: int = 0, ca_installed: bool = True,
                 state_file: str | os.PathLike[str] | None = None, proc_net_root_only: bool = False, boot_id: str | None = None):
        self.rnd = random.Random(seed)
        self.calls = 0
        self.started = time.time()
        self._log_buffer: list[str] = []
        self._log_clock = self.started - 60.0
        # Android 12 이상 실기기처럼 dumpsys clipboard 가 내용을 길이로 치환한 출력을 돌려줄지 (기본: 11 이하 원문 형식)
        self.clipboard_redacted = clipboard_redacted
        # 앱 프로세스가 WebView 원격 디버깅 소켓을 열어 두었는지
        self.webview_debug = webview_debug
        # /proc/net/tcp·tcp6 을 shell 권한으로 읽지 못하는 기기 (권한 거부 → 2>/dev/null 로 빈 출력, 루트 셸로만 읽힘)
        self.proc_net_root_only = proc_net_root_only
        # 기기 식별 값 (cat /proc/sys/kernel/random/boot_id). 지정하지 않으면 DEMO_BOOT_ID (다른 기기·재부팅 시뮬레이션은 다른 값)
        self.boot_id_override = boot_id
        self._forwards: dict[int, tuple[Any, threading.Thread]] = {}   # adb forward 로 연 로컬 포트 → (DevTools 스텁 HTTP 서버, 스레드)
        self._files = {
            f"/data/data/{PKG}/databases/app.db": demo_db_bytes(),
            f"/data/data/{PKG}/databases/app.db-wal": demo_wal_bytes(),
            f"/data/data/{PKG}/databases/app.db-shm": b"\x00" * 32768,
            f"/data/data/{PKG}/shared_prefs/auth.xml": PREFS.split("== shared_prefs/settings.xml")[0].split("\n", 1)[1].encode("utf-8"),
            f"/data/data/{PKG}/shared_prefs/settings.xml": b'<map><boolean name="dark_mode" value="true" /></map>\n',
            f"/data/data/{PKG}/files/datastore/session.preferences_pb": DATASTORE_PB,
            f"/data/data/{PKG}/files/debug_report.txt": b"debug report\n",
        }
        self.storage = SimStorage({**self._files, f"/sdcard/Android/data/{PKG}/files/export_accounts.csv": EXTERNAL_CSV,
                                   f"/sdcard/{PUBLIC_FILE}": PUBLIC_CSV, KEYSTORE_DB: demo_keystore_bytes()},
                                  modes={f"/data/data/{PKG}/files/debug_report.txt": "-rw-rw-r--"})
        # 프록시·CA 시뮬레이션 상태: sdk 기본 33 (Android 13, /system 저장소), 34 이상이면 Conscrypt APEX 저장소
        self.props = dict(PROPS)
        if sdk is not None:
            self.props["ro.build.version.sdk"] = str(int(sdk))
            self.props["ro.build.version.release"] = "14" if int(sdk) >= 34 else self.props["ro.build.version.release"]
        self.sdk = int(self.props["ro.build.version.sdk"])
        self.clock_skew_s = int(clock_skew_s)   # date +%s 가 호스트 시각보다 앞선 초
        self._settings = dict(PROXY_SETTINGS)
        self._reverse: dict[str, str] = {}      # adb reverse: 기기 원격 → 호스트 로컬
        self._state_lock = threading.Lock()
        self._state_file: Path | None = None
        self._state_stamp: tuple[int, int] | None = None
        if ca_installed:                        # DemoTraffic 의 cap-demo(ca_trust=system) 와 같은 상태: 시스템 저장소에 데모 CA
            self._inject_ca(DEMO_CA_HASH, DEMO_CA_PEM)
        if state_file is not None:
            self.bind_state_file(state_file)

    def available(self):
        return True, "ok"

    def __del__(self):  # pragma: no cover - 정리용
        try:
            self._stop_forwards()
        except Exception:  # noqa: BLE001
            pass

    def _stop_forwards(self) -> None:
        for port in list(self._forwards):
            self._remove_forward(port)

    def _remove_forward(self, port: int) -> None:
        entry = self._forwards.pop(port, None)
        if entry is None:
            return
        server, thread = entry
        if thread.is_alive():
            server.shutdown()   # serve_forever 루프 종료 대기 (0.5초 폴링)
        server.server_close()

    def _tick(self) -> int:
        return int((time.time() - self.started) // 20)  # 20초마다 상황이 바뀜

    # ------------------------------------------------------------------ shell
    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.calls += 1
        cmd = cmd.strip()
        check_shell_syntax(cmd)
        t = self._tick()
        frida_on = t % 3 != 1          # 3구간 중 2구간은 frida-server 실행 중
        secure_on = t % 4 == 3         # 가끔 FLAG_SECURE 가 켜진 화면
        clip_sensitive = t % 3 == 0    # 3구간 중 1구간은 클립보드에 카드번호
        if "XG-CALLS" in cmd:
            return self._storage_shell(cmd)
        handled = self._proxy_ca_shell(cmd)
        if handled is not None:
            return handled
        if cmd.startswith("content query"):
            return MEDIA_ROWS if "content://media/external/file" in cmd and f"owner_package_name='{PKG}'" in shlex.split(cmd) else "No result found.\n"
        if cmd.startswith("pidof"):
            return f"{MAIN_PID}\n" if PKG in cmd else ""
        if cmd.startswith("pm path"):
            m = re.search(r"--user (\d+)", cmd)
            user = int(m.group(1)) if m else 0
            pkg = cmd.split()[-1]
            path = INSTALLED.get(user, {}).get(pkg)
            return f"package:{path}\n" if path else ""
        if cmd.startswith("pm list users"):
            return USERS_OUTPUT
        if cmd.startswith("dumpsys package packages"):
            return self._dumpsys_packages(cmd)
        if cmd.startswith("dumpsys package"):
            return DUMPSYS_PACKAGE
        if cmd.startswith("dumpsys clipboard"):
            if self.clipboard_redacted:
                return CLIPBOARD_REDACTED if clip_sensitive else CLIPBOARD_REDACTED_BENIGN
            return CLIPBOARD_SENSITIVE if clip_sensitive else CLIPBOARD_BENIGN
        if cmd.startswith("dumpsys window windows"):
            return WINDOW_DUMP.replace("PKG", PKG).replace("FLAGS", WINDOW_FLAGS_SECURE if secure_on else WINDOW_FLAGS_INSECURE)
        if cmd.startswith("dumpsys connectivity"):
            return CONNECTIVITY_PROXY_LINES
        if cmd.startswith("dumpsys wifi"):
            return WIFI_PROXY_LINES
        if "/proc/net/unix" in cmd:
            return PROC_NET_UNIX if self.webview_debug else PROC_NET_UNIX_QUIET
        if cmd.startswith("which su"):
            return "/system/xbin/su\n"
        if cmd.startswith("ls -l /system/xbin/su"):
            return "-rwsr-sr-x 1 root root 108752 2024-01-01 /system/xbin/su\n"
        if cmd.startswith("ls /data/adb/magisk"):
            return "busybox\nmagisk64\n"
        if cmd.startswith("getprop"):
            parts = cmd.split()
            if len(parts) == 1:
                return "".join(f"[{k}]: [{v}]\n" for k, v in self.props.items())
            return self.props.get(parts[1], "") + "\n"
        if cmd.startswith("pm list packages"):
            return self._pm_list_packages(cmd)
        if cmd == "id -u":
            return "2000\n"  # adb shell 사용자 (비 root)
        if cmd.startswith("ps"):
            base = ("USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
                    "root 1 0 10 10 0 0 S init\n"
                    f"u0_a123 {MAIN_PID} 300 100 100 0 0 S {PKG}\n"
                    f"u0_a123 {SYNC_PID} 300 80 80 0 0 S {PKG}:sync\n")
            if frida_on:
                base += "root 4242 1 50 50 0 0 S frida-server\n"
            return base
        if cmd.startswith("cat /proc/net/tcp"):
            # frida-server 기본 포트 27042(0x69A2) LISTEN 행은 3구간 중 2구간에만, 앱·다른 앱·시스템 소켓 행(DEMO_SOCKETS)은 항상.
            # 같은 cat 에 boot_id 파일이 있으면 마지막 줄로 기기 식별 값 (shell 권한으로 읽히는 파일)
            if self.proc_net_root_only:
                return self._boot_line(cmd)
            return proc_net_tcp_text(frida_on) + self._boot_line(cmd)
        if "cacerts-added" in cmd:
            if cmd.startswith(("su -c", "su 0")):
                return USER_CA_LISTING
            raise AdbError("adb shell ls 실패: ls: /data/misc/user/0/cacerts-added: Permission denied")  # shell uid 는 접근 불가
        if "/sdcard/" in cmd:
            return EXTERNAL_LISTING
        if "/storage/emulated/" in cmd:
            raise AdbError("adb shell ls 실패: ls: /storage/emulated/10: Permission denied")
        if cmd.startswith(("run-as", "su -c", "su 0 ", "cd /data/data/", "cd /data/user/")):
            if cmd.startswith("run-as"):
                m = re.match(r"run-as (\S+)(?: --user (\d+))?", cmd)
                pkg, user = (m.group(1), int(m.group(2) or 0)) if m else ("", 0)
                if pkg != PKG or user != 0:
                    raise AdbError(f"adb shell run-as 실패: run-as: Package '{pkg}' is not installed for user {user}")
            elif "/data/user/" in cmd and f"/data/user/0/{PKG}" not in cmd:
                raise AdbError("adb shell su 실패: sh: cd: /data/user/10: No such file or directory")
            m = _ECHO_MARK.search(cmd)
            prefix = m.group(1) + "\n" if m else ""
            if "find shared_prefs files" in cmd:
                return prefix + PREFS
            if "find" in cmd and "-perm" in cmd:
                return prefix + FIND_PERM_OUTPUT
            if re.search(r"\bls -1 databases\b", cmd):
                return prefix + DB_LISTING
            if re.search(r"\bls -l databases\b", cmd):
                return prefix + DB_LISTING_LONG.replace("WALSIZE", str(len(demo_wal_bytes())))
            if re.search(r"\bls -l", cmd):
                return prefix + DIR_LISTING.replace("WALSIZE", str(len(demo_wal_bytes())))
            if re.search(r"\bcat\b|\bhead\b", cmd):
                return prefix
            return prefix + PREFS
        return ""

    def _storage_shell(self, cmd: str) -> str:
        """저장소 목록 스크립트: run-as·su 는 앱 데이터 디렉터리에서, 그 외는 shell 권한으로 외부 저장소에서 실행한다."""
        tokens = shlex.split(cmd)
        home = f"/data/data/{PKG}"
        if tokens[0] == "run-as":
            user = int(tokens[3]) if tokens[2] == "--user" else 0
            if tokens[1] != PKG or user != 0:
                raise AdbError(f"adb shell run-as 실패: run-as: Package '{tokens[1]}' is not installed for user {user}")
            script, cwd, visible = tokens[-1], home, "/data/"
        elif tokens[0] == "su":
            script, visible = tokens[-1], "/"
            m = re.match(r"cd (/data/(?:data|user/\d+)/\S+) && ", script)
            cwd = m.group(1) if m else "/"
            if m and self.storage._norm(cwd, "/") != home:
                raise AdbError(f"adb shell su 실패: sh: cd: {cwd}: No such file or directory")
        else:
            script, cwd, visible = cmd, "/", "/sdcard/"
        mark = _ECHO_MARK.search(script)
        return (mark.group(1) + "\n" if mark else "") + self.storage.reply(script, cwd, visible).decode("utf-8", "replace")

    # ------------------------------------------------------------------ 상태 파일 (프록시·CA 상태 보존, E2E-10)
    @property
    def state_file(self) -> Path | None:
        return self._state_file

    def bind_evidence_dir(self, evidence_dir: str | os.PathLike[str] | None) -> bool:
        """증적 디렉터리의 flows/demo_device.json 에 상태를 연결 (deviceproxy 헬퍼·make_adb 가 호출). 실기기 Adb 에는 없는 메서드."""
        if not evidence_dir:
            return False
        return self.bind_state_file(Path(evidence_dir) / "flows" / DEMO_DEVICE_STATE_FILE)

    def bind_state_file(self, path: str | os.PathLike[str]) -> bool:
        """상태 파일 연결: 파일이 있으면 읽어 적용, 없으면 현재 상태 유지 (파일은 첫 상태 변경 때 _save_state 가 생성 → 조회 명령·엔진 생성은
        증적 디렉터리에 파일을 만들지 않음). 같은 파일에 이미 연결돼 있으면 변경분만 다시 읽고 False."""
        target = Path(path)
        if self._state_file is not None and self._state_file == target:
            self._refresh_state()
            return False
        self._state_file = target
        self._state_stamp = None
        if target.is_file():
            self._load_state()
        return True

    def _stamp(self) -> tuple[int, int] | None:
        if self._state_file is None:
            return None
        try:
            st = self._state_file.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def _state_doc(self) -> dict[str, Any]:
        with self._state_lock:
            files = {k: base64.b64encode(v).decode("ascii") for k, v in sorted(self._files.items()) if k.startswith(_PERSISTED_PREFIXES)}
            return {"schema": DEMO_DEVICE_STATE_SCHEMA, "saved": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "sdk": self.sdk,
                    "settings": dict(self._settings), "reverse": dict(self._reverse), "files": files}

    def _save_state(self) -> None:
        """상태 파일 원자적 기록 (임시 파일 후 교체). 기록 실패(권한·디스크)는 시뮬레이션 동작을 막지 않는다."""
        if self._state_file is None:
            return
        doc = self._state_doc()
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_file.with_name(f".{self._state_file.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self._state_file)
        except OSError:
            return
        self._state_stamp = self._stamp()

    def _load_state(self) -> None:
        """상태 파일 적용: settings·reverse·보존 접두사 아래 파일(push 파일·주입 CA)을 파일 내용으로 바꾼다. 손상 파일은 무시한다."""
        if self._state_file is None:
            return
        try:
            doc = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(doc, dict) or doc.get("schema") != DEMO_DEVICE_STATE_SCHEMA:
            return
        settings, reverse, files = doc.get("settings"), doc.get("reverse"), doc.get("files")
        with self._state_lock:
            if isinstance(settings, dict):
                self._settings = {str(k): str(v) for k, v in settings.items()}
            if isinstance(reverse, dict):
                self._reverse = {str(k): str(v) for k, v in reverse.items()}
            if isinstance(files, dict):
                for key in [k for k in self._files if k.startswith(_PERSISTED_PREFIXES)]:
                    del self._files[key]
                for key, value in files.items():
                    try:
                        self._files[str(key)] = base64.b64decode(str(value), validate=True)
                    except (ValueError, binascii.Error):
                        continue
        self._state_stamp = self._stamp()

    def _refresh_state(self) -> None:
        """다른 프로세스(CLI 호출·서버)가 바꾼 상태 파일을 반영: mtime·크기가 바뀌었을 때만 다시 읽는다."""
        if self._state_file is None:
            return
        stamp = self._stamp()
        if stamp is None or stamp == self._state_stamp:
            return
        self._load_state()

    # ------------------------------------------------------------------ 프록시·CA (deviceproxy)
    def _inject_ca(self, ca_hash: str, data: bytes) -> None:
        """시스템 저장소(SDK 34 이상은 APEX 포함)에 <hash>.0 이 보이는 상태 (tmpfs 주입 결과와 같은 보기)."""
        with self._state_lock:
            self._files[f"{_SYSTEM_CACERTS}/{ca_hash}.0"] = data
            if self.sdk >= 34:
                self._files[f"{_APEX_CACERTS}/{ca_hash}.0"] = data
        self._save_state()

    def _clear_injected(self) -> int:
        with self._state_lock:
            keys = [k for k in self._files if k.startswith((_SYSTEM_CACERTS + "/", _APEX_CACERTS + "/"))]
            for key in keys:
                del self._files[key]
        self._save_state()
        return len(keys)

    @property
    def boot_id(self) -> str:
        """기기 식별 값 (/proc/sys/kernel/random/boot_id): 생성 시 지정값, 없으면 모듈 DEMO_BOOT_ID (호출 시점 값)."""
        return self.boot_id_override or DEMO_BOOT_ID

    def _boot_line(self, cmd: str) -> str:
        """cat 명령에 boot_id 파일이 들어 있으면 그 내용 한 줄 (소켓 표 명령의 기기 식별 값), 아니면 빈 문자열."""
        return self.boot_id + "\n" if "/proc/sys/kernel/random/boot_id" in cmd else ""

    def _proxy_ca_shell(self, cmd: str) -> str | None:
        """xraygun.deviceproxy 의 명령 응답 (해당 없으면 None → 기존 분기). 상태 파일이 바뀌었으면 먼저 반영한다."""
        self._refresh_state()
        if cmd.startswith("settings "):
            return self._settings_cmd(cmd)
        if cmd.startswith("pidof zygote"):
            return f"{ZYGOTE64_PID}\n" if cmd.split()[1:2] == ["zygote64"] else ""
        if cmd == "date +%s":
            return f"{int(time.time()) + self.clock_skew_s}\n"
        if cmd.startswith("cat /proc/sys/kernel/random/boot_id"):
            return self.boot_id + "\n"
        if cmd.startswith("(printf ") and "| nc -w" in cmd:
            return self._nc_probe(cmd)
        if "/dev/tcp/" in cmd:
            m = re.search(r"/dev/tcp/\S+?/\d+", cmd)
            return f"/system/bin/sh: can't create {m.group(0) if m else '/dev/tcp'}: No such file or directory\n"   # mksh: /dev/tcp 없음
        if cmd.startswith(f"ls {_APEX_CACERTS} ") and "wc -l" in cmd:
            injected = sum(1 for k in self._files if k.startswith(_APEX_CACERTS + "/"))
            return f"{APEX_ROOT_COUNT + injected if self.sdk >= 34 else 0}\n"
        m = re.match(r"^ls -l (/\S+)/([0-9a-f]{8})\.\* 2>&1$", cmd)
        if m:
            return self._ls_ca(m.group(1), m.group(2))
        if cmd.startswith("su -c ") and "cacerts-added" not in cmd:
            try:
                tokens = shlex.split(cmd)
            except ValueError:
                return None
            return self._root_shell(tokens[2] if len(tokens) > 2 else "")
        return None

    def _settings_cmd(self, cmd: str) -> str | None:
        """settings get|put|delete global KEY [VALUE]. http_proxy 기록은 ProxyTracker 처럼 숨은 키를 갱신 (호스트가 비면 해제)."""
        try:
            parts = shlex.split(cmd)
        except ValueError:
            return None
        if len(parts) < 4 or parts[2] != "global":
            return None
        op, key = parts[1], parts[3]
        out: str | None = None
        changed = False
        with self._state_lock:
            if op == "get":
                value = self._settings.get(key)
                return ("null" if value is None else value) + "\n"
            if op == "put" and len(parts) >= 5:
                value = parts[4]
                self._settings[key] = value
                if key == "http_proxy":
                    host, _sep, port = value.partition(":")
                    if host:
                        self._settings.update(global_http_proxy_host=host, global_http_proxy_port=port or "8080",
                                              global_http_proxy_exclusion_list="")
                    else:
                        self._settings.update(global_http_proxy_host="", global_http_proxy_port="0", global_http_proxy_exclusion_list="")
                out, changed = "", True
            elif op == "delete":
                removed = self._settings.pop(key, None) is not None
                out, changed = f"Deleted {1 if removed else 0} rows\n", removed
        if changed:
            self._save_state()
        return out

    def _nc_probe(self, cmd: str) -> str:
        """(printf 'GET http://probe.invalid/ ...'; sleep 3 &) | nc -w 3 HOST PORT: 도구 reverse 포트·LAN 프록시는 mitmproxy 502, 그 밖은 toybox 오류 문구."""
        m = re.search(r"nc -w \d+ '?([^'\s]+)'? (\d+)", cmd)
        if not m:
            return "nc: bad address\n"
        host, port = m.group(1), m.group(2)
        with self._state_lock:
            reversed_port = f"tcp:{port}" in self._reverse
        if (host in ("127.0.0.1", "localhost") and reversed_port) or f"{host}:{port}" == DEMO_LAN_PROXY:
            return PROBE_REPLY[:300]
        if host in ("127.0.0.1", "localhost"):
            return "nc: connect: Connection refused\n"
        return "nc: Timeout\n"

    def _ls_ca(self, directory: str, ca_hash: str) -> str:
        if directory == _APEX_CACERTS and self.sdk < 34:
            return f"ls: {directory}/{ca_hash}.*: No such file or directory\n"
        names = sorted(k for k in self._files if k.startswith(f"{directory}/{ca_hash}."))
        if not names:
            return f"ls: {directory}/{ca_hash}.*: No such file or directory\n"
        return "".join(f"-rw-r--r-- 1 root root {len(self._files[k])} 2024-05-01 10:00 {k}\n" for k in names)

    def _root_shell(self, inner: str) -> str | None:
        """su -c '<inner>' (Magisk su, uid 0): id, 도구 확인, zygote 네임스페이스 ls, cacerts-removed, 주입·해제 스크립트."""
        if inner == "id":
            return "uid=0(root) gid=0(root) groups=0(root) context=u:r:magisk:s0\n"
        if inner.startswith("cat /proc/net/tcp"):
            return proc_net_tcp_text(self._tick() % 3 != 1) + self._boot_line(inner)
        if inner.startswith("for c in ") and "command -v" in inner:
            names = inner.split(";", 1)[0].split()[3:]
            return "".join(f"ok:{name}\n" for name in names)
        m = re.match(r"^nsenter --mount=/proc/(\d+)/ns/mnt -- ls -l (\S+)$", inner)
        if m:
            if int(m.group(1)) != ZYGOTE64_PID:
                return f"nsenter: cannot open /proc/{m.group(1)}/ns/mnt: No such file or directory\n"
            path = m.group(2)
            if path in self._files:
                return f"-rw-r--r-- 1 root root {len(self._files[path])} 2024-05-01 10:00 {path}\n"
            return f"ls: {path}: No such file or directory\n"
        if "cacerts-removed" in inner:
            return ""                                   # 사용자가 비활성화한 시스템 CA 없음
        if inner == f"sh {_CA_INSTALL_SCRIPT}":
            return self._run_ca_install()
        if inner == f"sh {_CA_UNINSTALL_SCRIPT}":
            script = self._files.get(_CA_UNINSTALL_SCRIPT)
            if script is None:
                return f"sh: {_CA_UNINSTALL_SCRIPT}: No such file or directory\n"
            check_shell_syntax(script.decode("utf-8"))
            self._clear_injected()
            return "XRAYGUN_CA_UNINSTALL remaining:0\n"
        return None

    def _run_ca_install(self) -> str:
        """push 된 주입 스크립트를 sh -n 으로 검사(실기기와 같은 구문 오류 처리)하고, 스크립트가 가리키는 <hash>.0 을 저장소에 반영."""
        script = self._files.get(_CA_INSTALL_SCRIPT)
        if script is None:
            return f"sh: {_CA_INSTALL_SCRIPT}: No such file or directory\n"
        text = script.decode("utf-8")
        check_shell_syntax(text)
        m = re.search(r"^CA=/data/local/tmp/([0-9a-f]{8})\.0$", text, re.M)
        data = self._files.get(f"/data/local/tmp/{m.group(1)}.0") if m else None
        if m is None or data is None:
            return f"XRAYGUN_CA_INSTALL_FAIL: /data/local/tmp/{m.group(1) if m else '<hash>'}.0 없음 (xraygun ca push 먼저 실행)\n"
        self._inject_ca(m.group(1), data)
        return f"XRAYGUN_CA_INSTALL_OK {m.group(1)}\n"

    def _reverse_cmd(self, args: list[str]) -> str:
        """adb reverse --list | --remove tcp:P | --remove-all | [--no-rebind] tcp:A tcp:B (호출 간·프로세스 간 상태 유지)."""
        self._refresh_state()
        out, changed = self._reverse_apply(args)
        if changed:
            self._save_state()
        return out

    def _reverse_apply(self, args: list[str]) -> tuple[str, bool]:
        with self._state_lock:
            if args[:1] == ["--list"]:
                return "".join(f"UsbFfs {remote} {local}\n" for remote, local in sorted(self._reverse.items())), False
            if args[:1] == ["--remove-all"]:
                changed = bool(self._reverse)
                self._reverse.clear()
                return "", changed
            if args[:1] == ["--remove"] and len(args) >= 2:
                if self._reverse.pop(args[1], None) is None:
                    raise AdbError(f"adb reverse --remove 실패: adb: error: listener '{args[1]}' not found")
                return "", True
            no_rebind = args[:1] == ["--no-rebind"]
            rest = args[1:] if no_rebind else args
            if len(rest) == 2 and all(re.match(r"^tcp:\d+$", a) for a in rest):
                if no_rebind and rest[0] in self._reverse:
                    raise AdbError("adb reverse 실패: adb: error: cannot rebind existing socket")
                self._reverse[rest[0]] = rest[1]
                return "", True
        raise AdbError(f"adb reverse 실패: 지원하지 않는 인자 {' '.join(args)}")

    def _push(self, local: str, remote: str) -> str:
        """adb push LOCAL REMOTE: 기기 파일 사전(_files)에 기록 (원격이 / 로 끝나면 파일 이름을 붙인다)."""
        try:
            data = Path(local).read_bytes()
        except OSError as e:
            raise AdbError(f"adb push 실패: adb: error: cannot stat '{local}': {e.strerror or e}") from e
        target = remote.rstrip("/") + "/" + Path(local).name if remote.endswith("/") else remote
        self._refresh_state()
        with self._state_lock:
            self._files[target] = data
        if target.startswith(_PERSISTED_PREFIXES):
            self._save_state()
        return f"{local}: 1 file pushed, 0 skipped. 0.1 MB/s ({len(data)} bytes in 0.001s)\n"

    def _pm_list_packages(self, cmd: str) -> str:
        """`pm list packages [-f] [-3] [--user N] [FILTER]` (grep 이 이어지면 루팅·후킹 앱 조회로 처리)."""
        if "grep" in cmd:
            return "package:com.topjohnwu.magisk\n" if "magisk" in cmd else ""
        tokens = [t for t in shlex.split(cmd.split("2>", 1)[0]) if t]
        user = int(tokens[tokens.index("--user") + 1]) if "--user" in tokens and tokens.index("--user") + 1 < len(tokens) else 0
        positional = [t for i, t in enumerate(tokens[3:], start=3) if not t.startswith("-") and tokens[i - 1] != "--user"]
        filt = positional[-1] if positional else ""
        pkgs = dict(INSTALLED.get(user, {}))
        if "-3" not in tokens:
            pkgs.update(SYSTEM_PACKAGES)
        lines = []
        for name in sorted(pkgs):
            if filt and filt not in name:
                continue
            line = f"package:{pkgs[name]}={name}" if "-f" in tokens else f"package:{name}"
            if "-U" in tokens and name in APP_IDS:
                line += f" uid:{user * 100000 + APP_IDS[name]}"         # PackageManagerShellCommand: " uid:" + applicationInfo.uid
            lines.append(line)
        return "".join(l + "\n" for l in lines)

    def _dumpsys_packages(self, cmd: str) -> str:
        """`dumpsys package packages | grep -E 'Package \\[|versionName='` 형식의 패키지별 버전 줄. grep 패턴에 userId=·appId= 가 있으면
        (소켓 소유자 조회의 uid 대체 경로) Android 10 이상 형식의 appId= 줄을 낸다. grep 이 없으면 두 줄 모두."""
        want_uid = "userId" in cmd or "appId" in cmd or "grep" not in cmd
        want_version = "versionName" in cmd or "grep" not in cmd
        out = []
        for user_pkgs in INSTALLED.values():
            for name in sorted(user_pkgs):
                out.append(f"  Package [{name}] (1a2b3c):\n")
                if want_uid and name in APP_IDS:
                    out.append(f"    appId={APP_IDS[name]}\n")
                if want_version:
                    out.append(f"    versionName={VERSIONS.get(name, '1.0')}\n")
        return "".join(out)

    # ------------------------------------------------------------------ 기타 명령
    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        """`adb exec-out` 시뮬레이션. 실제 adb 클라이언트처럼 첫 인자 이후의 각 인자를 작은따옴표로 인용해 한 줄로 만든 뒤
        기기 셸(sh)이 다시 해석하고, run-as / su 0 은 셸 없이, `su -c` 는 `sh -c` 로 명령을 실행한다.

        exec: 서비스와 같이 종료 코드는 전달하지 않고 기기 측 오류 문구(stderr)를 출력 바이트에 섞어 돌려준다. 따라서 호출자가
        인자를 미리 인용하면(su -c 이중 인용) 실기기와 같이 `sh: head -c N ...: inaccessible or not found` 가 돌아온다.
        """
        self.calls += 1
        if not args:
            return b""
        self._refresh_state()
        line = args[0] + "".join(" " + escape_arg(str(a)) for a in args[1:])
        try:
            argv = shlex.split(line)
        except ValueError as e:
            return f"/system/bin/sh: syntax error: {e}\n".encode("utf-8")
        return self._device_exec(argv, uid=2000)

    def _device_exec(self, argv: list[str], uid: int) -> bytes:
        """기기 측 프로세스 실행 시뮬레이션 (uid 2000=shell, 10123=앱, 0=root)."""
        if not argv:
            return b""
        name = argv[0]
        if name == "screencap":
            return DEMO_PNG
        if name in ("sh", "su") and "XG-CALLS" in argv[-1]:       # 저장소 묶음 읽기 스크립트
            home = f"/data/data/{PKG}"
            check_shell_syntax(argv[-1])
            return self.storage.reply(argv[-1], home if uid == 10123 or "cd /data/" in argv[-1] else "/",
                                      "/" if name == "su" or uid == 0 else ("/data/" if uid == 10123 else "/sdcard/"))
        if name == "run-as":
            rest = argv[1:]
            if not rest:
                return b"run-as: usage: run-as <package-name> [--user <uid>] <command> [<args>]*\n"
            pkg, rest = rest[0], rest[1:]
            user = 0
            if rest[:1] == ["--user"] and len(rest) >= 2:
                user, rest = int(rest[1]) if rest[1].isdigit() else -1, rest[2:]
            if pkg != PKG or user != 0:
                return f"run-as: Package '{pkg}' is not installed for user {user}\n".encode("utf-8")
            return self._device_exec(rest, uid=10123)  # run-as 는 execvp (셸 없음)
        if name == "su":
            if len(argv) >= 3 and argv[1] == "-c":           # Magisk/SuperSU: su -c <명령 문자열> → sh -c
                script = " ".join(argv[2:])
                try:
                    inner = shlex.split(script)
                except ValueError as e:
                    return f"sh: syntax error: {e}\n".encode("utf-8")
                return self._device_exec(inner, uid=0)
            if len(argv) >= 3 and argv[1] == "0":            # AOSP su: su 0 <cmd> <args> → execvp
                return self._device_exec(argv[2:], uid=0)
            return b"su: invalid uid/gid '-c'\n"
        if name in ("cat", "head"):
            return self._device_read(argv, uid)
        return f"/system/bin/sh: {name}: inaccessible or not found\n".encode("utf-8")

    def _device_read(self, argv: list[str], uid: int) -> bytes:
        """cat <파일...> / head -c N <파일...> (toybox 형식 오류 문구)."""
        name = argv[0]
        files = argv[1:]
        limit: int | None = None
        if name == "head":
            if len(argv) >= 3 and argv[1] == "-c" and argv[2].isdigit():
                limit, files = int(argv[2]), argv[3:]
            elif len(argv) >= 2 and argv[1].startswith("-"):
                return f"head: invalid option -- {argv[1][1:2]}\n".encode("utf-8")
        out = b""
        for f in files:
            path = f if f.startswith("/") else f"/data/data/{PKG}/{f}"
            path = re.sub(r"^/data/user/0/", "/data/data/", path)
            data = self._files.get(path)
            if data is None:
                out += f"{name}: {f}: No such file or directory\n".encode("utf-8")
            elif uid == 2000 and path.startswith("/data/"):
                out += f"{name}: {f}: Permission denied\n".encode("utf-8")
            else:
                out += data[:limit] if limit is not None else data
        return out

    def jdwp(self, timeout: float = 3.0) -> list[int]:
        self.calls += 1
        return list(JDWP_PIDS)

    def run(self, args: list[str], timeout: int = 20) -> str:
        """`adb <args>` 시뮬레이션 (shell/logcat/jdwp/pull/push/get-state/forward/reverse)."""
        self.calls += 1
        if not args:
            return ""
        if args[0] == "shell":
            return self.shell(" ".join(args[1:]), timeout)
        if args[0] == "logcat":
            return self.logcat(args[1:], timeout)
        if args[0] == "jdwp":
            return "".join(f"{p}\n" for p in JDWP_PIDS)
        if args[0] == "get-state":
            return "device\n"
        if args[0] == "devices":
            return "List of devices attached\nemulator-5554\tdevice\n"
        if args[0] == "pull" and len(args) >= 3:
            dest = Path(args[2])
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(_demo_apk_bytes())
            return f"{args[1]}: 1 file pulled, 0 skipped.\n"
        if args[0] == "forward":
            return self._forward(args[1:])
        if args[0] == "reverse":
            return self._reverse_cmd(args[1:])
        if args[0] == "push" and len(args) >= 3:
            return self._push(args[1], args[2])
        return ""

    # ------------------------------------------------------------------ adb forward (DevTools 스텁)
    def _forward(self, args: list[str]) -> str:
        """`adb forward tcp:<port> localabstract:<socket>` → 실제 adb 처럼 호스트 포트를 열어 DevTools /json 을 제공하고,
        `adb forward --remove tcp:<port>` 로 닫는다 (`--remove-all`, `--list` 포함)."""
        if args[:1] == ["--list"]:
            return "".join(f"emulator-5554 tcp:{p} localabstract:webview_devtools_remote_{MAIN_PID}\n" for p in self._forwards)
        if args[:1] == ["--remove-all"]:
            self._stop_forwards()
            return ""
        if args[:1] == ["--remove"] and len(args) >= 2 and args[1].startswith("tcp:"):
            self._remove_forward(int(args[1][4:]))
            return ""
        if len(args) >= 2 and args[0].startswith("tcp:") and args[1].startswith("localabstract:"):
            port = int(args[0][4:])
            sock = args[1].split(":", 1)[1]
            if not self.webview_debug or sock != f"webview_devtools_remote_{MAIN_PID}":
                raise AdbError(f"adb forward 실패: cannot bind listener: {sock}")  # 기기에 없는 소켓
            pages = json.dumps(DEVTOOLS_PAGES).encode("utf-8")

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    body = pages if self.path.startswith("/json") else b"[]"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *a):  # 조용히
                    return

            try:
                server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
            except OSError as e:
                raise AdbError(f"adb forward 실패: cannot bind listener tcp:{port}: {e}") from e
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, name=f"demo-devtools-{port}", daemon=True)
            thread.start()
            self._forwards[port] = (server, thread)
            return ""   # 실제 adb 는 명시 포트 forward 에 출력이 없다 (tcp:0 일 때만 할당 포트 출력)
        raise AdbError(f"adb forward 실패: 지원하지 않는 인자 {' '.join(args)}")

    # ------------------------------------------------------------------ logcat
    def _log_advance(self) -> None:
        """가상 로그 버퍼에 3–8줄 추가 (시각 단조 증가, 메인 프로세스 pid)."""
        for _ in range(self.rnd.randint(3, 8)):
            self._log_clock += self.rnd.uniform(0.2, 2.5)
            ts = time.strftime("%m-%d %H:%M:%S", time.localtime(self._log_clock)) + f".{int(self._log_clock * 1000) % 1000:03d}"
            msg = self.rnd.choice(LOG_LEAK) if self.rnd.random() < 0.25 else self.rnd.choice(LOG_NORMAL)
            self._log_buffer.append(f"{ts} {MAIN_PID} {MAIN_PID} {msg}")
        del self._log_buffer[:-500]

    def logcat(self, args: list[str], timeout: int = 20) -> str:
        self.calls += 1
        pid = next((a.split("=", 1)[1] for a in args if a.startswith("--pid=")), None)
        if pid in (None, str(MAIN_PID)):
            self._log_advance()  # 로그를 내는 프로세스는 메인뿐이므로 보조 프로세스 조회는 버퍼를 전진시키지 않음
        lines = list(self._log_buffer)
        if pid:
            lines = [l for l in lines if l.split()[2] == pid]
        if "-T" in args and args.index("-T") + 1 < len(args):
            cursor = args[args.index("-T") + 1]
            lines = [l for l in lines if l[:18] >= cursor]  # logd 와 같이 지정 시각 이상(≥) 포함 → 경계 라인 재출력
        elif "-t" in args and args.index("-t") + 1 < len(args):
            try:
                lines = lines[-int(args[args.index("-t") + 1]):]
            except ValueError:
                pass
        return "\n".join(lines) + ("\n" if lines else "")


def make_adb(device: str | None, *, evidence_dir: str | os.PathLike[str] | None = None, state_file: str | os.PathLike[str] | None = None):
    """target.device 값에 따라 실제 adb 또는 시뮬레이션 백엔드 생성. 시뮬레이션은 state_file 또는 <evidence_dir>/flows/demo_device.json 에
    프록시·CA 상태를 보존한다 (둘 다 없으면 메모리에만: 호출마다 초기 상태). 프로젝트 증적 디렉터리를 아는 호출부(CLI·엔진·트래픽 샘플러·
    doctor)는 evidence_dir 을 넘겨 CLI 호출과 서버가 같은 시뮬레이션 기기를 보게 한다 (호출부 구조 검사: tests/test_adb_demo.py).
    실기기 Adb 는 두 키워드를 쓰지 않는다."""
    if device == "demo":
        if state_file is None and evidence_dir:
            state_file = Path(evidence_dir) / "flows" / DEMO_DEVICE_STATE_FILE
        return DemoAdb(state_file=state_file)
    from .adb import Adb
    return Adb(serial=device or None)
