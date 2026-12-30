"""DemoAdb 시뮬레이션 백엔드 응답 테스트 (기기 불필요)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import re
import shlex
import shutil
import socket
import sqlite3
import struct
import subprocess
import zipfile
import zlib

import pytest

import json
import urllib.request

from xraygun.checks.adb import (ACCESS_ADB_ROOT, ACCESS_RUN_AS, ACCESS_SU_0, ACCESS_SU_C, DATA_DIR_MARK, PREFS_SCRIPT, Adb,
                                AdbError, _read_args, data_dir_commands, read_failure_text, shell_quote)
from xraygun.checks.android_extra import FIND_WORLD_SCRIPT
from xraygun.checks.android_storage import list_script, read_script
from xraygun.checks.demo import (CLIPBOARD_REDACTED, DATASTORE_PB, DEMO_PNG, HTTP_PROXY, MAIN_PID, OTHER_PKG, PKG, SYNC_PID,
                                 WORK_PKG, DemoAdb, check_shell_syntax, demo_db_bytes, demo_wal_bytes, escape_arg, make_adb)
from xraygun.checks.demo import APEX_ROOT_COUNT, DEMO_BOOT_ID, DEMO_CA_HASH, DEMO_CA_PEM, PROBE_REPLY, ZYGOTE64_PID

SHELLS = [sh for sh in ("dash", "bash", "sh") if shutil.which(sh)]

COMMANDS = [
    f"pidof {PKG}", "ps -A", f"dumpsys package {PKG}", "getprop ro.kernel.qemu", "getprop ro.hardware",
    "getprop ro.product.model", "which su", "ls -l /system/xbin/su /system/bin/su /sbin/su /su/bin/su 2>/dev/null",
    "ls /data/adb/magisk 2>/dev/null | head -3", "pm list packages 2>/dev/null | grep -E 'magisk|supersu|superuser|kingroot' ",
    "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null", "dumpsys window windows", "dumpsys clipboard",
    "settings get global http_proxy", "su -c 'ls /data/misc/user/0/cacerts-added' 2>&1",
    f"run-as {PKG} sh -c 'echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'",
    f"ls -la /sdcard/Android/data/{PKG}/files 2>/dev/null", f"pm path {PKG}", f"pm path --user 0 {PKG}",
    "pm list users 2>/dev/null", f"pm list packages --user 0 {PKG} 2>/dev/null", "pm list packages -f -3",
    "cat /proc/net/unix 2>/dev/null", "dumpsys connectivity 2>/dev/null | grep -iE 'HttpProxy|Proxy' || true",
    "dumpsys wifi 2>/dev/null | grep -iE 'HTTP proxy|Proxy settings|PAC' || true",
    "dumpsys package packages 2>/dev/null | grep -E 'Package \\[|versionName=' || true",
    # xraygun.deviceproxy 명령 (프록시·CA). 상태가 바뀌는 put/delete 는 끝에 두며 두 인스턴스에서 같은 순서로 실행되어 결과가 같다.
    # date +%s 는 벽시계 응답이라 두 인스턴스 호출 사이에 초 경계가 지나면 달라지므로 test_demo_date_boot_id_and_root_shell 에서 따로 확인
    "settings get global global_http_proxy_host", "settings get global global_http_proxy_port",
    "settings get global global_http_proxy_exclusion_list", "settings get global global_proxy_pac_url",
    "getprop ro.build.version.sdk", "getprop system.certs.enabled", "ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l",
    f"ls -l /system/etc/security/cacerts/{DEMO_CA_HASH}.* 2>&1", f"ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.* 2>&1",
    "su -c id 2>&1", "su -c 'ls /data/misc/user/0/cacerts-removed' 2>&1",
    "su -c 'for c in nsenter mount umount chcon pidof; do command -v $c >/dev/null 2>&1 && echo ok:$c || echo missing:$c; done' 2>&1",
    "pidof zygote64", "pidof zygote", "ps -A -o PID,PPID,NAME", "cat /proc/sys/kernel/random/boot_id",
    # 소켓 소유자 조회 (트래픽 귀속): /proc/net/tcp·tcp6 (shell·su), uid → 패키지 (pm -U, 사용자별, 구형 pm 대체 dumpsys)
    "su -c 'cat /proc/net/tcp /proc/net/tcp6' 2>&1", "pm list packages -U 2>/dev/null", "pm list packages -U --user 10 2>/dev/null",
    # 소켓 표 + 기기 식별 값 (deviceproxy.PROC_NET_TCP_CMD·PROC_NET_TCP_ROOT: boot_id 를 같은 cat 으로 읽어 기기 교체·재부팅 판별)
    "cat /proc/net/tcp /proc/net/tcp6 /proc/sys/kernel/random/boot_id 2>/dev/null",
    "su -c 'cat /proc/net/tcp /proc/net/tcp6 /proc/sys/kernel/random/boot_id' 2>&1",
    "dumpsys package packages 2>/dev/null | grep -E 'Package \\[|userId=|appId=' || true",
    f"su -c 'nsenter --mount=/proc/{ZYGOTE64_PID}/ns/mnt -- ls -l /system/etc/security/cacerts/{DEMO_CA_HASH}.0' 2>&1",
    "(printf 'GET http://probe.invalid/ HTTP/1.0\\r\\nHost: probe.invalid\\r\\n\\r\\n'; sleep 3 2>/dev/null &) | nc -w 3 192.168.0.10 8080 2>&1 | head -c 300",
    "(printf 'GET http://probe.invalid/ HTTP/1.0\\r\\nHost: probe.invalid\\r\\n\\r\\n'; sleep 3 2>/dev/null &) | nc -w 3 127.0.0.1 8080 2>&1 | head -c 300",
    "(exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET http://probe.invalid/ HTTP/1.0\\r\\nHost: probe.invalid\\r\\n\\r\\n' >&3 && head -c 300 <&3) 2>&1",
    "chmod 444 /data/local/tmp/c4aa7c3e.0", "rm -f /data/local/tmp/xraygun_ca.sh",
    "settings put global http_proxy 127.0.0.1:8080", "settings put global http_proxy :0", "settings delete global http_proxy",
]


def at_tick(n: int, seed: int = 7) -> DemoAdb:
    adb = DemoAdb(seed=seed)
    adb._tick = lambda: n
    return adb


@pytest.fixture
def adb() -> DemoAdb:
    return at_tick(0)


def _png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    pos, chunks = 8, []
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        tag = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
        assert crc == zlib.crc32(tag + body) & 0xFFFFFFFF, tag
        chunks.append((tag, body))
        pos += 12 + length
    return chunks


def test_demo_apk_bytes_are_deterministic():
    """PK-08: pull 시뮬레이션 APK 는 초가 바뀌어도 같은 바이트(sha256) 다 (artifact.json 과 pull --json 의 해시 일치, 고정 ZipInfo 시각)."""
    import hashlib
    import io
    import zipfile
    from xraygun.checks.demo import _demo_apk_bytes
    first = _demo_apk_bytes()
    second = _demo_apk_bytes()
    assert first == second and hashlib.sha256(first).hexdigest() == hashlib.sha256(second).hexdigest()
    with zipfile.ZipFile(io.BytesIO(first)) as z:
        assert [i.filename for i in z.infolist()] == ["AndroidManifest.xml", "classes.dex", "META-INF/MANIFEST.MF", "assets/demo.txt"]
        assert all(i.date_time == (1980, 1, 1, 0, 0, 0) and i.compress_type == zipfile.ZIP_DEFLATED for i in z.infolist())
        assert z.read("assets/demo.txt") == b"x-raygun demo apk placeholder\n"


def test_make_adb_selects_backend():
    assert isinstance(make_adb("demo"), DemoAdb)
    assert isinstance(make_adb(None), Adb)
    assert make_adb("emulator-5554").serial == "emulator-5554"


def test_available_and_description(adb):
    assert adb.available() == (True, "ok")
    assert "demo" in adb.description


def test_process_commands(adb):
    assert adb.shell(f"pidof {PKG}").strip() == "12345"
    ps = adb.shell("ps -A")
    assert PKG in ps and "frida-server" in ps  # tick 0: frida-server 실행 중
    assert "frida-server" not in at_tick(1).shell("ps -A")


def test_dumpsys_package_flags_and_target_sdk(adb):
    out = adb.shell(f"dumpsys package {PKG}")
    assert "DEBUGGABLE" in out and "ALLOW_BACKUP" in out and "targetSdk=28" in out
    assert re.search(r"flags=\[\s*[A-Z_ ]+\]", out)


def test_getprop_keys_including_emulator_indicators(adb):
    assert adb.shell("getprop ro.kernel.qemu").strip() == "1"
    assert adb.shell("getprop ro.hardware").strip() == "ranchu"
    assert adb.shell("getprop ro.product.model").strip() == "Pixel 6 (demo)"
    assert adb.shell("getprop ro.build.tags").strip() == "test-keys"
    assert adb.shell("getprop ro.build.version.sdk").strip() == "33"
    assert adb.shell("getprop ro.debuggable").strip() == "1"
    assert adb.shell("getprop ro.unknown.key").strip() == ""
    assert "[ro.hardware]: [ranchu]" in adb.shell("getprop")


def test_root_indicators(adb):
    assert adb.shell("which su").strip() == "/system/xbin/su"
    assert adb.shell("ls -l /system/xbin/su /system/bin/su 2>/dev/null").startswith("-rwsr")
    assert "magisk64" in adb.shell("ls /data/adb/magisk 2>/dev/null | head -3")
    assert "com.topjohnwu.magisk" in adb.shell("pm list packages 2>/dev/null | grep -E 'magisk|supersu'")
    assert adb.shell("pm list packages 2>/dev/null | grep -iE 'xposed|lsposed|frida'") == ""


def test_proc_net_tcp_frida_port_toggle():
    assert ":69A2" in at_tick(0).shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
    out = at_tick(1).shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
    assert ":69A2" not in out and out.startswith("  sl")


def test_flag_secure_toggle():
    # Android 13 형식: fl= 은 심볼릭 플래그 목록이며 FLAG_SECURE 는 SECURE 토큰으로 표기된다
    insecure = at_tick(0).shell("dumpsys window windows")
    secure = at_tick(3).shell("dumpsys window windows")
    app_fl = lambda dump: re.search(rf"Window{{\w+ u0 {re.escape(PKG)}/.*?\n(?:.*\n)*?\s+fl=([A-Z_ ]+)", dump).group(1)  # noqa: E731
    assert "SECURE" not in app_fl(insecure).split() and "LAYOUT_IN_SCREEN" in app_fl(insecure).split()
    assert "SECURE" in app_fl(secure).split()
    assert "fl=#" not in insecure and not re.search(r"fl=[0-9a-f]{8}", insecure)  # 16진수 형식(API 27 이하) 아님
    assert "mCurrentFocus" in insecure and "NavigationBar0" in insecure  # 다른 앱 창도 포함


def test_clipboard_toggle():
    sensitive = at_tick(0).shell("dumpsys clipboard")
    assert "1234-5678-9012-3456" in sensitive and "{T:" in sensitive
    benign = at_tick(1).shell("dumpsys clipboard")
    assert "1234-5678-9012-3456" not in benign and "demo bank memo" in benign
    assert "1234-5678-9012-3456" in at_tick(3).shell("dumpsys clipboard")


def test_proxy_settings_and_user_ca(adb):
    assert adb.shell("settings get global http_proxy").strip() == HTTP_PROXY == "192.168.0.10:8080"
    assert adb.shell("settings get global global_http_proxy_host").strip() == "192.168.0.10"
    assert adb.shell("settings get global global_http_proxy_port").strip() == "8080"
    assert adb.shell("settings get global global_http_proxy_exclusion_list").strip() == "null"
    # 실기기와 같이 shell uid 는 cacerts-added 를 읽지 못하고(SELinux) su 경유로만 목록이 나온다
    with pytest.raises(AdbError, match="Permission denied"):
        adb.shell("ls /data/misc/user/0/cacerts-added 2>&1")
    assert adb.shell("su -c 'ls /data/misc/user/0/cacerts-added' 2>&1").split() == ["9a5ba575.0"]
    assert adb.shell("su 0 ls /data/misc/user/0/cacerts-added 2>&1").split() == ["9a5ba575.0"]
    # 네트워크별 프록시: LinkProperties(dumpsys connectivity) 와 WifiConfiguration(dumpsys wifi) 형식
    assert "HttpProxy: [192.168.0.10] 8080" in adb.shell("dumpsys connectivity 2>/dev/null | grep -iE 'HttpProxy|Proxy' || true")
    assert "HTTP proxy: [192.168.0.10] 8080" in adb.shell("dumpsys wifi 2>/dev/null | grep -iE 'HTTP proxy|Proxy settings|PAC' || true")


def test_run_as_listings(adb):
    # 플러그인이 실제로 만드는 명령 문자열을 그대로 사용한다 (손으로 쓴 변형이 실제 스크립트의 오류를 가리지 않도록)
    prefs_cmd = data_dir_commands(PKG, f"echo {DATA_DIR_MARK}; {PREFS_SCRIPT}")[0][0]
    prefs = adb.shell(prefs_cmd)
    assert prefs.startswith(f"{DATA_DIR_MARK}\n") and "== shared_prefs/auth.xml" in prefs and "auth_token" in prefs
    find_cmd = data_dir_commands(PKG, f"echo {DATA_DIR_MARK}; {FIND_WORLD_SCRIPT}")[0][0]
    find_out = adb.shell(find_cmd)
    assert find_out.startswith("__XRAYGUN_OK__\n")
    assert "-rw-rw-r--" in find_out and "debug_report.txt" in find_out and "__DIRS__" in find_out
    assert find_out.count("-rw-rw-r--") == 1  # world-readable 파일은 1개
    assert "== files/datastore/session.preferences_pb" in prefs and "refresh_token" in prefs  # 재귀 수집 (DataStore)
    assert "== databases" not in prefs
    dbs = adb.shell(f"run-as {PKG} sh -c 'echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")
    assert dbs.split() == ["__XRAYGUN_OK__", "app.db", "app.db-shm", "app.db-wal"]  # Android 9 이상 compatibility WAL
    long = adb.shell(f"run-as {PKG} sh -c 'echo __XRAYGUN_OK__; ls -l databases 2>/dev/null'")
    assert long.startswith("__XRAYGUN_OK__\ntotal 64\n") and f"{len(demo_db_bytes())} 2024-05-01 10:00 app.db\n" in long
    assert f"{len(demo_wal_bytes())} 2024-05-01 10:00 app.db-wal\n" in long
    listing = adb.shell(f"run-as {PKG} ls -la shared_prefs files databases")
    assert "shared_prefs:" in listing and "auth.xml" in listing and "app.db" in listing and "datastore" in listing
    su_dbs = adb.shell(f"su -c 'cd /data/data/{PKG} && echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")
    assert su_dbs == dbs
    su0_dbs = adb.shell(f"su 0 sh -c 'cd /data/data/{PKG} && echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")
    assert su0_dbs == dbs
    assert adb.shell("id -u").strip() == "2000"  # adbd 비 root
    # 다중 사용자: 앱은 user 0 에만 설치되어 있으므로 user 10 경로·run-as --user 10 은 실기기처럼 실패한다
    with pytest.raises(AdbError, match="not installed for user 10"):
        adb.shell(f"run-as {PKG} --user 10 sh -c 'echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")
    with pytest.raises(AdbError):
        adb.shell(f"su -c 'cd /data/user/10/{PKG} && echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")
    assert adb.shell(f"su -c 'cd /data/user/0/{PKG} && echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'") == dbs


@pytest.mark.skipif(not SHELLS, reason="호스트 sh 없음")
def test_embedded_device_scripts_are_valid_posix_sh():
    """플러그인이 기기 셸에 보내는 모든 스크립트(run-as/adb root/su 변형과 -c 내부 스크립트)가 sh -n 을 통과한다."""
    scripts = [PREFS_SCRIPT, FIND_WORLD_SCRIPT, "ls -l databases 2>/dev/null", "ls -lR . 2>/dev/null",
               list_script([".", f"/data/user_de/0/{PKG}"], guard=True), list_script([f"/sdcard/Android/data/{PKG}"], use_ls=True),
               read_script("XG0123456789abcdef", [("./files/a b's \"$HOME\" `id`.txt", 4097), ("./databases/app.db", 10)])]
    for script in scripts:
        for cmd, how in data_dir_commands(PKG, f"echo {DATA_DIR_MARK}; {script}", root_shell=True):
            tokens = shlex.split(cmd)
            inner = [tokens[i + 1] for i, t in enumerate(tokens[:-1]) if t == "-c" and tokens[i - 1] in ("sh", "su")]
            assert inner or how == "adb root(shell uid 0)", (how, cmd)
            for sh in SHELLS:
                for text in [cmd] + inner:
                    res = subprocess.run([sh, "-n", "-c", text], capture_output=True, text=True)
                    assert res.returncode == 0, (sh, how, text, res.stderr)


@pytest.mark.skipif(not SHELLS, reason="호스트 sh 없음")
def test_prefs_script_runs_against_real_directory(tmp_path):
    """PREFS_SCRIPT 를 실제 sh 로 앱 데이터 디렉터리 모양의 폴더에서 실행하면 shared_prefs·files 를 재귀 수집해 내용을 출력한다
    (DataStore 하위 디렉터리 포함, 200 KB 이상 파일과 databases 디렉터리는 제외)."""
    (tmp_path / "shared_prefs").mkdir()
    (tmp_path / "files" / "datastore").mkdir(parents=True)
    (tmp_path / "files" / "vendor sdk").mkdir()
    (tmp_path / "databases").mkdir()
    (tmp_path / "shared_prefs" / "auth.xml").write_text('<map><string name="user_pw">P@ssw0rd!</string></map>\n')
    (tmp_path / "files" / "note.txt").write_text("hello\n")
    (tmp_path / "files" / "datastore" / "session.preferences_pb").write_bytes(DATASTORE_PB)
    (tmp_path / "files" / "vendor sdk" / "config with space.json").write_text('{"api_key": "x"}\n')
    (tmp_path / "files" / "big.bin").write_bytes(b"\x00" * 300_000)
    (tmp_path / "databases" / "app.db").write_bytes(b"SQLite format 3\x00")
    res = subprocess.run([SHELLS[0], "-c", PREFS_SCRIPT], cwd=tmp_path, capture_output=True, text=True, errors="replace")
    assert res.returncode == 0, res.stderr
    assert "== shared_prefs/auth.xml" in res.stdout and "user_pw" in res.stdout
    assert "== files/note.txt" in res.stdout and "hello" in res.stdout
    assert "== files/datastore/session.preferences_pb" in res.stdout and "refresh_token" in res.stdout
    assert "== files/vendor sdk/config with space.json" in res.stdout and "api_key" in res.stdout  # 공백 포함 경로
    assert "big.bin" not in res.stdout and "== databases" not in res.stdout and "app.db" not in res.stdout
    empty = subprocess.run([SHELLS[0], "-c", PREFS_SCRIPT], cwd=tmp_path / "databases", capture_output=True, text=True)
    assert empty.returncode == 0 and empty.stdout == ""  # 디렉터리 없음도 정상 종료 (stderr 억제)


@pytest.mark.skipif(not SHELLS, reason="호스트 sh 없음")
def test_demo_rejects_shell_syntax_errors_like_a_device(adb):
    bad = f"run-as {PKG} sh -c 'for f in shared_prefs/*.xml files/* 2>/dev/null; do echo; done'"
    with pytest.raises(AdbError, match="구문 오류"):
        adb.shell(bad)
    with pytest.raises(AdbError, match="구문 오류"):
        check_shell_syntax("su -c 'cd /data/data/x && echo \"unterminated'")
    with pytest.raises(AdbError):
        check_shell_syntax("echo 'unbalanced")
    check_shell_syntax(f"run-as {PKG} sh -c 'echo __XRAYGUN_OK__; ls -1 databases 2>/dev/null'")  # 정상 명령은 통과
    check_shell_syntax("pm list packages 2>/dev/null | grep -E 'magisk|supersu|superuser|kingroot' ")


def test_ps_lists_main_and_secondary_process(adb):
    ps = adb.shell("ps -A")
    assert re.search(rf"\b{MAIN_PID}\b.* {re.escape(PKG)}$", ps, re.M)
    assert re.search(rf"\b{SYNC_PID}\b.* {re.escape(PKG)}:sync$", ps, re.M)
    assert adb.shell(f"pidof {PKG}").strip() == str(MAIN_PID)
    assert adb.shell("pidof com.absent") == ""


def test_shell_quote_keeps_valid_package_unquoted():
    assert shell_quote(PKG) == PKG
    assert shell_quote("com.x; rm -rf /sdcard/*") == "'com.x; rm -rf /sdcard/*'"


def test_external_storage_listing(adb):
    out = adb.shell(f"ls -la /sdcard/Android/data/{PKG}/files /sdcard/Android/data/{PKG}/cache 2>/dev/null")
    assert "export_accounts.csv" in out and out.startswith("/sdcard/Android/data/")


def test_pm_path(adb):
    out = adb.shell(f"pm path {PKG}")
    assert out.startswith("package:/") and out.strip().endswith("base.apk")
    assert adb.shell("pm path com.absent") == ""


def test_exec_out_database_is_valid_sqlite(adb, tmp_path):
    data = adb.exec_out(["run-as", PKG, "cat", "databases/app.db"])
    assert data.startswith(b"SQLite format 3\x00")
    assert b"CREATE TABLE users" in data and b"password" in data and b"card_number" in data
    assert b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" in data
    path = tmp_path / "app.db"
    path.write_bytes(data)
    conn = sqlite3.connect(path)
    assert conn.execute("select username, password, card_number from users").fetchall() == \
        [("demo_user", "P@ssw0rd!", "1234-5678-9012-3456")]
    assert conn.execute("select auth_token from sessions").fetchone()[0].startswith("eyJ")
    conn.close()
    assert adb.exec_out(["su", "-c", f"cat /data/data/{PKG}/databases/app.db"]) == data   # su -c: 명령 문자열 원문
    assert adb.exec_out(["run-as", PKG, "head", "-c", "64", "databases/app.db"]) == data[:64]  # 기기 측 크기 제한
    assert adb.exec_out(["su", "0", "head", "-c", "100", f"/data/data/{PKG}/databases/app.db"]) == data[:100]
    assert adb.exec_out(["su", "-c", f"head -c 32 /data/user/0/{PKG}/databases/app.db"]) == data[:32]  # /data/user/0 별칭
    assert demo_db_bytes() is demo_db_bytes()  # 캐시
    wal = adb.exec_out(["run-as", PKG, "cat", "databases/app.db-wal"])
    assert wal == demo_wal_bytes() and wal[:4] == b"\x37\x7f\x06\x82" and b"rt_wal_" in wal  # WAL 프레임에만 있는 레코드
    assert b"rt_wal_" not in data


def test_exec_out_quotes_arguments_like_the_adb_client(adb):
    """실제 adb exec-out 은 첫 인자 이후를 escape_arg 로 작은따옴표 인용해 기기 셸에 넘긴다. 호출자가 `su -c` 의 명령 문자열을
    미리 인용하면(이전 _read_args) 기기 셸 해석 후 따옴표가 남아 Magisk su 가 명령 전체를 한 단어로 실행해 실패한다."""
    assert escape_arg("a b") == "'a b'" and escape_arg("it's") == "'it'\\''s'"
    old_style = ["su", "-c", shell_quote(f"head -c 64 /data/data/{PKG}/databases/app.db")]  # 이중 인용 (수정 전 형태)
    out = adb.exec_out(old_style)
    assert out.startswith(b"/system/bin/sh: head -c 64 /data/data/") and b"inaccessible or not found" in out
    assert read_failure_text(out) is not None and not out.startswith(b"SQLite")
    # 수정된 _read_args 는 접근 방식마다 기기 측 명령이 올바르게 해석된다
    expected = demo_db_bytes()[:64]
    for how in (ACCESS_RUN_AS, ACCESS_SU_C, ACCESS_SU_0):
        args = _read_args(PKG, how, "databases/app.db", ["head", "-c", "64"])
        assert all("'" not in a for a in args), (how, args)  # 호출자는 인자를 인용하지 않음 (adb 가 인용)
        assert adb.exec_out(args) == expected, how
    # 비 root 셸(uid 2000)의 직접 읽기는 실기기처럼 Permission denied 문구가 데이터로 돌아온다
    root_args = _read_args(PKG, ACCESS_ADB_ROOT, "databases/app.db", ["head", "-c", "64"])
    denied = adb.exec_out(root_args)
    assert b"Permission denied" in denied and read_failure_text(denied).startswith("head:")
    # run-as 로 다른 사용자·다른 패키지를 지정하면 run-as 오류 문구
    assert b"not installed for user 10" in adb.exec_out(["run-as", PKG, "--user", "10", "cat", "databases/app.db"])
    assert b"not installed" in adb.exec_out(["run-as", "com.absent", "cat", "databases/app.db"])
    assert b"No such file" in adb.exec_out(["run-as", PKG, "cat", "databases/missing.db"])
    assert adb.exec_out(["run-as", PKG, "cat", "shared_prefs/auth.xml"]).startswith(b"<?xml")


def test_exec_out_screencap_is_valid_png(adb):
    png = adb.exec_out(["screencap", "-p"])
    assert png == DEMO_PNG and len(png) < 200
    chunks = _png_chunks(png)
    assert [tag for tag, _ in chunks] == [b"IHDR", b"IDAT", b"IEND"]
    width, height, depth, color = struct.unpack(">IIBB", chunks[0][1][:10])
    assert (width, height, depth, color) == (1, 1, 8, 2)
    assert zlib.decompress(chunks[1][1]) == b"\x00\x20\x30\x40"


def test_logcat_lines(adb):
    out = adb.logcat(["-d", "-v", "threadtime", "--pid=12345", "-t", "500"])
    lines = out.strip().splitlines()
    assert 3 <= len(lines) <= 8
    for line in lines:
        assert re.match(r"^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} 12345 12345 [A-Z]/\w+: ", line), line
    assert lines == sorted(lines, key=lambda l: l[:18])  # 시각 단조 증가


def test_logcat_honours_cursor_pid_and_tail(adb):
    first = adb.logcat(["-d", "-v", "threadtime", "-t", "500"]).splitlines()
    cursor = first[-1][:18]
    second = adb.logcat(["-d", "-v", "threadtime", "-T", cursor]).splitlines()
    # logd 와 같이 -T 시각 이상(≥) 을 돌려주므로 경계 라인이 다시 포함되고, 그 뒤로 새 라인이 이어진다
    assert second[0] == first[-1] and len(second) >= 4
    assert all(l[:18] >= cursor for l in second)
    assert adb.logcat(["-d", "-v", "threadtime", f"--pid={SYNC_PID}", "-t", "500"]) == ""  # 보조 프로세스 로그 없음
    tail = adb.logcat(["-d", "-v", "threadtime", "-t", "2"]).splitlines()
    assert len(tail) == 2


def test_jdwp(adb):
    assert adb.jdwp() == [12345]
    assert adb.run(["jdwp"]) == "12345\n"


def test_run_dispatch_and_pull(adb, tmp_path):
    assert adb.run(["shell", "pidof", PKG]) == "12345\n"
    assert adb.run(["get-state"]).strip() == "device"
    assert "emulator-5554" in adb.run(["devices"])
    assert adb.run([]) == ""
    dest = tmp_path / "pulled" / "base.apk"
    out = adb.run(["pull", "/data/app/x/base.apk", str(dest)])
    assert "1 file pulled" in out and zipfile.is_zipfile(dest)
    with zipfile.ZipFile(dest) as z:
        names = z.namelist()
        assert "AndroidManifest.xml" in names and "classes.dex" in names
        assert b'package="com.example.demoapp"' in z.read("AndroidManifest.xml")


def test_unknown_commands_return_empty(adb):
    assert adb.shell("id") == ""
    assert adb.exec_out(["cat", "/nonexistent"]) == b"cat: /nonexistent: No such file or directory\n"  # 기기 stderr 합류
    assert adb.exec_out([]) == b""
    assert adb.run(["unknown-sub"]) == ""


def test_demo_pm_list_packages_and_users(adb):
    """pull --list·사용자 탐지가 쓰는 pm 명령: -f/-3/--user/FILTER 조합과 pm list users."""
    third = adb.shell("pm list packages -f -3").splitlines()
    assert f"package:/data/app/~~Zx1Q==/{PKG}-abc==/base.apk={PKG}" in third
    assert any(line.endswith(f"={OTHER_PKG}") for line in third) and not any("com.android.settings" in l for l in third)
    assert "package:com.android.settings" in adb.shell("pm list packages").splitlines()
    assert adb.shell(f"pm list packages --user 0 {PKG} 2>/dev/null").strip() == f"package:{PKG}"
    assert adb.shell(f"pm list packages --user 10 {PKG} 2>/dev/null") == ""
    assert adb.shell(f"pm list packages --user 10 {WORK_PKG} 2>/dev/null").strip() == f"package:{WORK_PKG}"
    assert adb.shell(f"pm path --user 10 {WORK_PKG}").startswith("package:/data/app/")
    assert adb.shell(f"pm path --user 10 {PKG}") == ""
    users = adb.shell("pm list users 2>/dev/null")
    assert "UserInfo{0:Owner" in users and "UserInfo{10:Work profile" in users
    versions = adb.shell("dumpsys package packages 2>/dev/null | grep -E 'Package \\[|versionName=' || true")
    assert f"Package [{PKG}]" in versions and "versionName=1.4.2" in versions


def test_demo_socket_table_and_package_uids_for_traffic_attribution():
    """소켓 소유자 조회용 응답: tcp(IPv4)·tcp6(IPv4 사상) 머리글 2개, 대상 앱(u0_a123 = 10123)의 Wi-Fi 프록시·WireGuard 연결, 다른 앱·업무 프로필
    앱·시스템·TIME_WAIT 행, frida 27042 LISTEN 은 구간에 따라. pm list packages -U 는 uid 를, --user 10 은 사용자 uid 를, dumpsys 대체 경로는
    appId= 를 낸다. proc_net_root_only 기기는 shell 출력이 비고 su 로만 읽힌다."""
    from xraygun.checks.demo import (
        APP_IDS,
        APP_UID,
        DEMO_DEVICE_IP,
        DEMO_PROXY_IP,
        DEMO_PROXY_PORT,
        DEMO_SOCKETS,
        DEMO_WG_IP,
        proc_net_tcp_text,
    )
    from xraygun.deviceproxy import parse_proc_net_tcp
    out = at_tick(1).shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
    assert out.count("local_address") == 2 and "remote_address" in out and ":69A2" not in out
    rows = parse_proc_net_tcp(out)
    assert len(rows) == len(DEMO_SOCKETS)
    by_port = {r["local_port"]: r for r in rows}
    assert by_port[40562] == {"local_ip": DEMO_DEVICE_IP, "local_port": 40562, "remote_ip": DEMO_PROXY_IP, "remote_port": DEMO_PROXY_PORT,
                              "state": "ESTABLISHED", "uid": APP_UID, "inode": 81234}
    assert (by_port[41522]["local_ip"], by_port[41522]["remote_port"], by_port[41522]["uid"]) == (DEMO_WG_IP, 443, APP_UID)
    assert by_port[40571]["uid"] == APP_IDS[OTHER_PKG] and by_port[40580]["uid"] == 1010126 and by_port[41000]["uid"] == 1000
    assert (by_port[40555]["state"], by_port[40555]["uid"], by_port[40555]["inode"]) == ("TIME_WAIT", 0, 0)
    assert at_tick(0).shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null") == proc_net_tcp_text(True)
    assert at_tick(0).shell("su -c 'cat /proc/net/tcp /proc/net/tcp6' 2>&1") == proc_net_tcp_text(True)
    restricted = DemoAdb(seed=1, proc_net_root_only=True)
    restricted._tick = lambda: 1
    assert restricted.shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null") == ""
    assert restricted.shell("su -c 'cat /proc/net/tcp /proc/net/tcp6' 2>&1") == proc_net_tcp_text(False)
    # boot_id 를 함께 읽는 명령: 마지막 줄이 기기 식별 값 (shell 권한으로 /proc/net/tcp 를 못 읽는 기기도 boot_id 는 읽힘)
    from xraygun.deviceproxy import PROC_NET_TCP_CMD, PROC_NET_TCP_ROOT
    assert at_tick(1).shell(PROC_NET_TCP_CMD) == proc_net_tcp_text(False) + DEMO_BOOT_ID + "\n"
    assert restricted.shell(PROC_NET_TCP_CMD) == DEMO_BOOT_ID + "\n"
    assert restricted.shell(f"su -c '{PROC_NET_TCP_ROOT}' 2>&1") == proc_net_tcp_text(False) + DEMO_BOOT_ID + "\n"
    other = DemoAdb(seed=1, boot_id="00000000-1111-2222-3333-444444444444")                 # 다른 기기·재부팅 시뮬레이션
    other._tick = lambda: 1
    assert other.shell(PROC_NET_TCP_CMD).endswith("00000000-1111-2222-3333-444444444444\n")
    assert other.shell("cat /proc/sys/kernel/random/boot_id") == "00000000-1111-2222-3333-444444444444\n"
    adb = at_tick(0)
    lines = adb.shell("pm list packages -U 2>/dev/null").splitlines()
    assert f"package:{PKG} uid:{APP_UID}" in lines and f"package:{OTHER_PKG} uid:10124" in lines and "package:android uid:1000" in lines
    assert "package:com.android.settings uid:1000" in lines and not any(WORK_PKG in l for l in lines)
    assert f"package:{WORK_PKG} uid:1010126" in adb.shell("pm list packages -U --user 10 2>/dev/null").splitlines()
    assert adb.shell("pm list packages").splitlines()[0] == "package:android"                         # -U 없으면 기존 형식
    dump = adb.shell("dumpsys package packages 2>/dev/null | grep -E 'Package \\[|userId=|appId=' || true")
    assert f"Package [{PKG}] (1a2b3c):\n    appId={APP_UID}\n" in dump and "versionName" not in dump


def test_demo_clipboard_redacted_fixture():
    """Android 13/14 실기기 형식(내용을 길이로 치환, 소유 uid·패키지 병기)을 clipboard_redacted=True 로 재현한다."""
    adb = DemoAdb(seed=1, clipboard_redacted=True)
    adb._tick = lambda: 0
    out = adb.shell("dumpsys clipboard")
    assert out == CLIPBOARD_REDACTED and "{T:19}" in out and "1234-5678" not in out
    assert f"mPrimaryClipPackage={PKG}" in out and "mPrimaryClipUid=10123" in out
    adb._tick = lambda: 1
    assert "{T:14}" in adb.shell("dumpsys clipboard")
    assert adb.shell("getprop ro.build.version.sdk").strip() == "33"


def test_demo_devtools_socket_and_forward(adb):
    """/proc/net/unix 에 앱 pid 의 WebView 디버깅 소켓이 있고, adb forward 는 실제처럼 호스트 포트를 열어 /json 을 제공한다."""
    unix = adb.shell("cat /proc/net/unix 2>/dev/null")
    assert f"@webview_devtools_remote_{MAIN_PID}" in unix and "@chrome_devtools_remote" in unix
    quiet = DemoAdb(seed=1, webview_debug=False)
    assert "webview_devtools_remote" not in quiet.shell("cat /proc/net/unix 2>/dev/null")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert adb.run(["forward", f"tcp:{port}", f"localabstract:webview_devtools_remote_{MAIN_PID}"]) == ""  # 실제 adb: 명시 포트는 출력 없음
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=5) as resp:
            pages = json.loads(resp.read().decode("utf-8"))
        assert pages and pages[0]["url"].startswith("https://bank.example.com") and pages[0]["title"]
        assert f"tcp:{port}" in adb.run(["forward", "--list"])
    finally:
        adb.run(["forward", "--remove", f"tcp:{port}"])
    assert adb.run(["forward", "--list"]) == ""
    with pytest.raises(OSError):
        urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1)  # forward 제거 후 포트 닫힘
    with pytest.raises(AdbError, match="cannot bind listener"):
        adb.run(["forward", f"tcp:{port}", "localabstract:chrome_devtools_remote_999"])  # 기기에 없는 소켓


def test_responses_deterministic_within_tick():
    a, b = at_tick(0, seed=1), at_tick(0, seed=2)
    for cmd in COMMANDS:
        assert a.shell(cmd) == b.shell(cmd), cmd
    assert a.exec_out(["screencap", "-p"]) == b.exec_out(["screencap", "-p"])
    assert a.exec_out(["run-as", PKG, "cat", "databases/app.db"]) == b.exec_out(["run-as", PKG, "cat", "databases/app.db"])
    assert a.jdwp() == b.jdwp()


def test_calls_counter_increments(adb):
    before = adb.calls
    adb.shell("pidof x")
    adb.exec_out(["screencap", "-p"])
    adb.jdwp()
    adb.run(["get-state"])
    adb.logcat(["-d"])
    assert adb.calls == before + 5


# ---------------------------------------------------------------------------- 프록시·CA 시뮬레이션 (xraygun.deviceproxy)

def test_demo_proxy_settings_follow_proxytracker_semantics(adb):
    """settings put global http_proxy 는 숨은 키 4개를 갱신하고(:0 은 해제), delete 는 'Deleted N rows' 를 낸다 (호출 간 상태 유지)."""
    assert adb.shell("settings put global http_proxy 127.0.0.1:8080") == ""
    assert [adb.shell(f"settings get global {k}").strip() for k in ("http_proxy", "global_http_proxy_host", "global_http_proxy_port")] == \
        ["127.0.0.1:8080", "127.0.0.1", "8080"]
    assert adb.shell("settings get global global_http_proxy_exclusion_list") == "\n"          # 빈 문자열 값 (null 아님)
    adb.shell("settings put global http_proxy pc.lan")                                         # 포트 생략 = AOSP 기본 8080
    assert adb.shell("settings get global global_http_proxy_port").strip() == "8080"
    adb.shell("settings put global http_proxy :0")
    assert adb.shell("settings get global http_proxy").strip() == ":0"
    assert adb.shell("settings get global global_http_proxy_host") == "\n" and adb.shell("settings get global global_http_proxy_port").strip() == "0"
    assert adb.shell("settings delete global http_proxy") == "Deleted 1 rows\n"
    assert adb.shell("settings delete global http_proxy") == "Deleted 0 rows\n"
    assert adb.shell("settings get global http_proxy").strip() == "null"
    adb.shell("settings put global global_proxy_pac_url 'http://10.0.0.2/proxy.pac'")
    assert adb.shell("settings get global global_proxy_pac_url").strip() == "http://10.0.0.2/proxy.pac"
    assert DemoAdb(seed=2).shell("settings get global http_proxy").strip() == HTTP_PROXY      # 새 인스턴스는 초기값


def test_demo_reverse_list_add_remove(adb):
    assert adb.run(["reverse", "--list"]) == ""
    assert adb.run(["reverse", "tcp:8080", "tcp:8080"]) == "" and adb.run(["reverse", "tcp:9000", "tcp:9001"]) == ""
    assert adb.run(["reverse", "--list"]) == "UsbFfs tcp:8080 tcp:8080\nUsbFfs tcp:9000 tcp:9001\n"
    with pytest.raises(AdbError, match="cannot rebind"):
        adb.run(["reverse", "--no-rebind", "tcp:8080", "tcp:8081"])
    adb.run(["reverse", "--remove", "tcp:8080"])
    with pytest.raises(AdbError, match="listener 'tcp:8080' not found"):
        adb.run(["reverse", "--remove", "tcp:8080"])
    adb.run(["reverse", "--remove-all"])
    assert adb.run(["reverse", "--list"]) == ""
    with pytest.raises(AdbError, match="지원하지 않는 인자"):
        adb.run(["reverse", "localabstract:x", "tcp:1"])


def test_demo_push_and_ca_store_listing(adb, tmp_path):
    local = tmp_path / "x.0"
    local.write_bytes(b"cert-bytes")
    assert adb.run(["push", str(local), "/data/local/tmp/"]).startswith(f"{local}: 1 file pushed")
    assert adb._files["/data/local/tmp/x.0"] == b"cert-bytes"
    adb.run(["push", str(local), "/sdcard/Download/mitmproxy-ca.cer"])
    assert adb._files["/sdcard/Download/mitmproxy-ca.cer"] == b"cert-bytes"
    with pytest.raises(AdbError, match="cannot stat"):
        adb.run(["push", str(tmp_path / "missing"), "/data/local/tmp/"])
    listing = adb.shell(f"ls -l /system/etc/security/cacerts/{DEMO_CA_HASH}.* 2>&1")
    assert listing == f"-rw-r--r-- 1 root root {len(DEMO_CA_PEM)} 2024-05-01 10:00 /system/etc/security/cacerts/{DEMO_CA_HASH}.0\n"
    assert adb.exec_out(["cat", f"/system/etc/security/cacerts/{DEMO_CA_HASH}.0"]) == DEMO_CA_PEM      # shell uid 읽기 가능
    assert "No such file" in adb.shell("ls -l /system/etc/security/cacerts/c8750f0d.* 2>&1")
    assert adb.shell("ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l").strip() == "0"   # Android 13: APEX 저장소 없음
    assert "No such file" in adb.shell(f"ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.* 2>&1")
    assert adb.shell("chmod 444 /data/local/tmp/x.0") == ""


def test_demo_sdk34_apex_store_and_zygote_view():
    adb = DemoAdb(seed=1, sdk=34)
    assert adb.shell("getprop ro.build.version.sdk").strip() == "34" and adb.shell("getprop ro.build.version.release").strip() == "14"
    assert "[ro.build.version.sdk]: [34]" in adb.shell("getprop") and adb.shell("getprop system.certs.enabled") == "\n"
    assert adb.shell("ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l").strip() == str(APEX_ROOT_COUNT + 1)
    assert adb.shell(f"ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.* 2>&1").endswith(f"/apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.0\n")
    view = adb.shell(f"su -c 'nsenter --mount=/proc/{ZYGOTE64_PID}/ns/mnt -- ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.0' 2>&1")
    assert view.startswith("-rw-r--r-- 1 root root") and view.rstrip().endswith(f"{DEMO_CA_HASH}.0")
    assert "cannot open /proc/999/ns/mnt" in adb.shell(f"su -c 'nsenter --mount=/proc/999/ns/mnt -- ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.0' 2>&1")
    empty = DemoAdb(seed=1, sdk=34, ca_installed=False)
    assert empty.shell("ls /apex/com.android.conscrypt/cacerts 2>/dev/null | wc -l").strip() == str(APEX_ROOT_COUNT)
    assert "No such file" in empty.shell(f"ls -l /apex/com.android.conscrypt/cacerts/{DEMO_CA_HASH}.* 2>&1")


def test_demo_nc_probe_answers(adb):
    probe = "(printf 'GET http://probe.invalid/ HTTP/1.0\\r\\nHost: probe.invalid\\r\\n\\r\\n'; sleep 3 2>/dev/null &) | nc -w 3 {} {} 2>&1 | head -c 300"
    reply = adb.shell(probe.format("192.168.0.10", 8080))
    assert reply == PROBE_REPLY and reply.startswith("HTTP/1.1 502 Bad Gateway\r\nServer: mitmproxy 12.3.1") and len(reply) <= 300
    assert adb.shell(probe.format("127.0.0.1", 8080)) == "nc: connect: Connection refused\n"              # adb reverse 없음
    adb.run(["reverse", "tcp:8080", "tcp:8080"])
    assert adb.shell(probe.format("127.0.0.1", 8080)) == PROBE_REPLY
    assert adb.shell(probe.format("10.9.9.9", 8080)) == "nc: Timeout\n"
    fallback = adb.shell("(exec 3<>/dev/tcp/127.0.0.1/8080 && echo x >&3) 2>&1")
    assert "can't create /dev/tcp/127.0.0.1/8080: No such file or directory" in fallback                   # mksh: /dev/tcp 미지원


def test_demo_date_boot_id_and_root_shell():
    adb = DemoAdb(seed=1, clock_skew_s=5)
    import time as _time
    assert abs(int(adb.shell("date +%s")) - (_time.time() + 5)) <= 2
    assert abs(int(DemoAdb(seed=1).shell("date +%s")) - _time.time()) <= 2
    assert adb.shell("cat /proc/sys/kernel/random/boot_id").strip() == DEMO_BOOT_ID
    assert adb.shell("su -c id 2>&1").startswith("uid=0(root)") and adb.shell("id -u").strip() == "2000"
    tools = adb.shell("su -c 'for c in nsenter mount umount chcon pidof; do command -v $c >/dev/null 2>&1 && echo ok:$c || echo missing:$c; done' 2>&1")
    assert tools.split() == ["ok:nsenter", "ok:mount", "ok:umount", "ok:chcon", "ok:pidof"]
    assert adb.shell("su -c 'ls /data/misc/user/0/cacerts-removed' 2>&1") == ""
    assert adb.shell("su -c 'ls /data/misc/user/0/cacerts-added' 2>&1").split() == ["9a5ba575.0"]           # 기존 응답 유지
    assert adb.shell("pidof zygote64").strip() == str(ZYGOTE64_PID) and adb.shell("pidof zygote") == ""
    ps = adb.shell("ps -A -o PID,PPID,NAME")
    assert f"{MAIN_PID} {ZYGOTE64_PID} " in ps and f"{SYNC_PID} {ZYGOTE64_PID} " in ps                   # 앱 프로세스의 PPID = zygote64


def test_demo_ca_install_and_uninstall_scripts_are_syntax_checked(tmp_path):
    adb = DemoAdb(seed=1, sdk=34, ca_installed=False)
    assert "No such file" in adb.shell("su -c 'sh /data/local/tmp/xraygun_ca.sh' 2>&1")
    bad = tmp_path / "xraygun_ca.sh"
    bad.write_text("if [ -d x ]; then\n  echo broken\n", encoding="utf-8")
    adb.run(["push", str(bad), "/data/local/tmp/xraygun_ca.sh"])
    with pytest.raises(AdbError, match="구문 오류"):
        adb.shell("su -c 'sh /data/local/tmp/xraygun_ca.sh' 2>&1")
    good = tmp_path / "ok.sh"
    good.write_text("set -e\nCA=/data/local/tmp/abcdef12.0\necho done\n", encoding="utf-8")
    adb.run(["push", str(good), "/data/local/tmp/xraygun_ca.sh"])
    assert adb.shell("su -c 'sh /data/local/tmp/xraygun_ca.sh' 2>&1").startswith("XRAYGUN_CA_INSTALL_FAIL")    # push 된 인증서 없음
    cert = tmp_path / "abcdef12.0"
    cert.write_bytes(b"pem")
    adb.run(["push", str(cert), "/data/local/tmp/"])
    assert adb.shell("su -c 'sh /data/local/tmp/xraygun_ca.sh' 2>&1") == "XRAYGUN_CA_INSTALL_OK abcdef12\n"
    assert adb._files["/apex/com.android.conscrypt/cacerts/abcdef12.0"] == b"pem" and adb._files["/system/etc/security/cacerts/abcdef12.0"] == b"pem"
    undo = tmp_path / "xraygun_ca_uninstall.sh"
    undo.write_text("echo XRAYGUN_CA_UNINSTALL remaining:0\n", encoding="utf-8")
    adb.run(["push", str(undo), "/data/local/tmp/xraygun_ca_uninstall.sh"])
    assert adb.shell("su -c 'sh /data/local/tmp/xraygun_ca_uninstall.sh' 2>&1") == "XRAYGUN_CA_UNINSTALL remaining:0\n"
    assert not any(k.startswith(("/apex/com.android.conscrypt/cacerts/", "/system/etc/security/cacerts/")) for k in adb._files)


# ---------------------------------------------------------------------------- 상태 파일 (E2E-10)

def test_demo_state_file_shares_proxy_ca_state_between_instances(tmp_path):
    """E2E-10: state_file 을 연결한 DemoAdb 는 settings·reverse·push 파일·주입 CA 를 파일에 보존하고, 새 인스턴스(다음 CLI 호출)가 같은 상태를
    본다. 다른 인스턴스가 바꾼 파일은 다음 명령 전에 다시 읽는다. state_file 없는 인스턴스는 메모리에만 둔다 (호출마다 초기 상태)."""
    state = tmp_path / "flows" / "demo_device.json"
    a = DemoAdb(seed=1, state_file=state)
    assert a.state_file == state and not state.exists()                                               # 연결만으로는 파일 없음
    assert a.shell("settings get global http_proxy").strip() == HTTP_PROXY and a.run(["reverse", "--list"]) == ""
    assert not state.exists()                                                                          # 조회 명령도 파일을 만들지 않음
    a.shell("settings put global http_proxy 127.0.0.1:8080")
    assert state.is_file()                                                                             # 첫 상태 변경 때 생성
    a.run(["reverse", "tcp:8080", "tcp:8080"])
    cert = tmp_path / "abcdef12.0"
    cert.write_bytes(b"pem")
    a.run(["push", str(cert), "/data/local/tmp/"])
    a._clear_injected()
    b = DemoAdb(seed=2, state_file=state)
    assert b.shell("settings get global http_proxy").strip() == "127.0.0.1:8080"
    assert b.shell("settings get global global_http_proxy_host").strip() == "127.0.0.1"
    assert b.run(["reverse", "--list"]) == "UsbFfs tcp:8080 tcp:8080\n"
    assert b._files["/data/local/tmp/abcdef12.0"] == b"pem"
    assert "No such file" in b.shell(f"ls -l /system/etc/security/cacerts/{DEMO_CA_HASH}.* 2>&1")      # 해제 상태도 공유
    b._inject_ca(DEMO_CA_HASH, DEMO_CA_PEM)
    b.shell("settings delete global http_proxy")
    assert a.shell("settings get global http_proxy").strip() == "null"                                 # a 가 b 의 변경을 다시 읽음
    assert a.exec_out(["cat", f"/system/etc/security/cacerts/{DEMO_CA_HASH}.0"]) == DEMO_CA_PEM
    b.run(["reverse", "--remove-all"])
    assert a.run(["reverse", "--list"]) == ""
    doc = json.loads(state.read_text(encoding="utf-8"))
    assert doc["schema"] == "xraygun.demo_device/1" and set(doc) >= {"saved", "sdk", "settings", "reverse", "files"}
    assert "/data/local/tmp/abcdef12.0" in doc["files"] and f"/system/etc/security/cacerts/{DEMO_CA_HASH}.0" in doc["files"]
    assert not any(k.startswith("/data/data/") for k in doc["files"])                                # 앱 데이터 픽스처는 보존 대상 아님
    assert DemoAdb(seed=3).shell("settings get global http_proxy").strip() == HTTP_PROXY               # 비연결 인스턴스: 초기 상태
    assert DemoAdb(seed=3).state_file is None


def test_demo_state_file_corrupt_or_foreign_is_ignored(tmp_path):
    state = tmp_path / "demo_device.json"
    state.write_text("{not json", encoding="utf-8")
    adb = DemoAdb(seed=1, state_file=state)
    assert adb.shell("settings get global http_proxy").strip() == HTTP_PROXY                           # 손상 파일 → 초기 상태 유지
    adb.shell("settings put global http_proxy 10.0.0.1:8080")
    assert json.loads(state.read_text(encoding="utf-8"))["settings"]["http_proxy"] == "10.0.0.1:8080"   # 다음 기록이 파일을 바로잡음
    state.write_text(json.dumps({"schema": "other/1", "settings": {"http_proxy": "9.9.9.9:1"}}), encoding="utf-8")
    assert adb.shell("settings get global http_proxy").strip() == "10.0.0.1:8080"                       # 다른 스키마 파일은 무시


def test_make_adb_binds_the_evidence_dir_state_file(tmp_path):
    bound = make_adb("demo", evidence_dir=tmp_path)
    assert isinstance(bound, DemoAdb) and bound.state_file == tmp_path / "flows" / "demo_device.json"
    assert not bound.state_file.exists() and not (tmp_path / "flows").exists()                       # 엔진·조회 명령의 연결은 기록 없음
    bound.shell("settings put global http_proxy 10.1.2.3:8080")
    assert bound.state_file.is_file()
    assert make_adb("demo", evidence_dir=tmp_path).shell("settings get global http_proxy").strip() == "10.1.2.3:8080"
    assert make_adb("demo").state_file is None                                                         # 증적 디렉터리 없음 → 메모리
    assert make_adb("demo", state_file=tmp_path / "x.json").state_file == tmp_path / "x.json"
    assert bound.bind_evidence_dir(tmp_path) is False and bound.bind_evidence_dir(None) is False       # 같은 파일 재연결 → 변경 없음
    assert bound.bind_evidence_dir(tmp_path / "other") is True and bound.state_file == tmp_path / "other" / "flows" / "demo_device.json"


def test_every_project_make_adb_call_binds_the_evidence_dir():
    """GAP F1 (E2E-10 후속): 패키지 안의 make_adb 호출은 모두 evidence_dir(또는 state_file)을 넘긴다. 빠뜨린 호출부(cli._adb_backend·doctor 행·
    Engine.__init__ 였던 자리)는 메모리 전용 DemoAdb 를 만들어, proxy set --demo 뒤 새 프로세스의 proxy status·probe·doctor·서버 점검이 초기값을 보였다."""
    import ast

    calls: list[tuple[str, int, set[str]]] = []
    for path in sorted((ROOT / "xraygun").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
                if name == "make_adb":
                    calls.append((path.relative_to(ROOT).as_posix(), node.lineno, {kw.arg for kw in node.keywords if kw.arg}))
    where = {c[0] for c in calls}
    assert {"xraygun/cli.py", "xraygun/engine.py", "xraygun/flows/service.py", "xraygun/hooks/doctor.py"} <= where, calls
    unbound = [(f, line) for f, line, kws in calls if not kws & {"evidence_dir", "state_file"}]
    assert unbound == [], f"evidence_dir 없는 make_adb 호출: {unbound}"

