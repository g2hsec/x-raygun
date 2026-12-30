"""SSH 계정 저장소 시험 (xraygun/ssh_accounts.py, askpass.py): 형식, 비밀번호 보관 방법, 호스트 키, 파일 권한."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from xraygun import askpass
from xraygun import ssh_accounts as sa

SECRET = "시험 p&w\"%1^' $x"
KEY = sa.HostKey("ssh-ed25519", b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32)), "OpenSSH_9.9")
OTHER = sa.HostKey("ssh-ed25519", b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32), "dropbear_2022.83")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch) -> Path:
    folder = tmp_path / "홈 폴더"
    monkeypatch.setenv(sa.HOME_ENV, str(folder))
    monkeypatch.setattr(sa, "_memory", {})
    return folder


def saved_text(home: Path) -> str:
    return (home / sa.ACCOUNTS_FILE).read_text(encoding="utf-8")


def network(name: str = "iphone", **over) -> sa.Account:
    return sa.build(name, **{"way": "network", "host": "192.0.2.7", "user": "mobile", "auth": "password", **over})


# ---------------------------------------------------------------------------- 형식

def test_defaults_are_usb_root_and_port_22(tmp_path):
    key = tmp_path / "id"
    key.write_text("x")
    a = sa.build("Phone-1", key=str(key))
    assert (a.way, a.user, a.port, a.udid, a.auth, a.alias) == ("usb", "root", 22, "", "key", "xraygun-phone-1") and a.address == "root, USB, 기기 포트 22"
    assert network(port=2222).address == "mobile, 192.0.2.7:2222"


@pytest.mark.parametrize("name,over", [
    ("", {}), ("-oProxyCommand=x", {}), ("a b", {}), ("a" * 33, {}), ("한글", {}), ("ok", {"host": "-oProxyCommand=calc"}), ("ok", {"host": "a b"}), ("ok", {"host": ""}), ("ok", {"host": "fe80::1"}),
    ("ok", {"port": 0}), ("ok", {"port": 65536}), ("ok", {"port": "x"}), ("ok", {"user": "-l root"}), ("ok", {"user": "a;id"}), ("ok", {"way": "wifi"}), ("ok", {"auth": "none"}),
    ("ok", {"way": "usb", "udid": "--help"}), ("ok", {"auth": "key", "key": ""}), ("ok", {"auth": "key", "key": "/no/such/key"})])
def test_values_that_could_change_the_ssh_command_line_are_refused(name, over):
    with pytest.raises(sa.AccountError) as e:
        network(name, **over)
    assert e.value.kind == "invalid"


def test_key_paths_with_percent_are_refused_because_ssh_expands_them(tmp_path):
    key = tmp_path / "50%d"
    key.write_text("x")
    with pytest.raises(sa.AccountError, match="%"):
        network(auth="key", key=str(key))


# ---------------------------------------------------------------------------- 저장과 조회

def test_accounts_live_in_the_home_folder_and_names_ignore_case(home):
    assert sa.accounts() == [] and sa.find("iphone") is None and not home.exists()
    sa.save(network("iPhone"), SECRET)
    sa.save(network("b-phone", host="192.0.2.8"), SECRET)
    assert [a.name for a in sa.accounts()] == ["b-phone", "iPhone"] and sa.get("IPHONE").host == "192.0.2.7"
    sa.save(network("IPHONE", host="192.0.2.9"), SECRET)
    assert [(a.name, a.host) for a in sa.accounts()] == [("b-phone", "192.0.2.8"), ("IPHONE", "192.0.2.9")]
    sa.remove("iphone")
    assert [a.name for a in sa.accounts()] == ["b-phone"]
    with pytest.raises(sa.AccountError) as e:
        sa.get("iphone")
    assert e.value.kind == "missing" and "xraygun ssh add" in str(e.value)


def test_a_broken_accounts_file_is_reported_without_its_content(home):
    home.mkdir()
    (home / sa.ACCOUNTS_FILE).write_text('{"accounts": [{"name": "x", "secret": "hunter2', encoding="utf-8")
    with pytest.raises(sa.AccountError) as e:
        sa.accounts()
    assert e.value.kind == "store" and "hunter2" not in str(e.value) and e.value.__cause__ is None


@pytest.mark.skipif(os.name != "posix", reason="파일 권한은 POSIX 에만 있음")
def test_files_are_private_on_posix(home):
    sa.trust(sa.save(network(), SECRET), KEY)
    assert home.stat().st_mode & 0o777 == 0o700
    assert {p.name: p.stat().st_mode & 0o777 for p in home.iterdir()} == {sa.ACCOUNTS_FILE: 0o600, sa.KNOWN_HOSTS: 0o600}


# ---------------------------------------------------------------------------- 비밀번호

def test_password_round_trip_and_never_shown(home):
    a = sa.save(network(), SECRET)
    assert sa.password_of(sa.get("iphone")) == SECRET
    if sys.platform == "win32":
        assert a.kept == "dpapi" and SECRET.encode("utf-8").hex() not in saved_text(home)
    elif sys.platform != "darwin":
        assert a.kept == "file" and "0600" in a.public()["kept_label"]
    public = a.public()
    assert public["has_password"] is True and "secret" not in public and "password" not in public
    for text in (saved_text(home), repr(a), str(a), json.dumps(public, ensure_ascii=False)):
        assert SECRET not in text
    assert a.secret.get("value", "없음") not in repr(a) + json.dumps(public)


def test_password_not_remembered_stays_in_memory_only(home):
    a = sa.save(network(remember=False), SECRET)
    assert a.kept == "memory" and sa.password_of(a) == SECRET and "secret" not in saved_text(home)
    sa._memory.clear()                                          # 다음 실행
    a = sa.get("iphone")
    assert a.public()["has_password"] is False
    with pytest.raises(sa.AccountError) as e:
        sa.password_of(a)
    assert e.value.kind == "password"
    sa.remember_for_now("IPHONE", SECRET)
    assert sa.password_of(a) == SECRET


def test_a_password_typed_now_comes_before_the_stored_one():
    a = sa.save(network(), "stored")
    sa.remember_for_now(a.name, SECRET)
    assert sa.password_of(a) == SECRET
    sa.forget_for_now("IPHONE")
    assert sa.password_of(a) == "stored"
    sa.remember_for_now(a.name, "typed")
    assert sa.password_of(sa.save(network(), SECRET)) == SECRET and not sa._memory       # 새로 저장하면 전에 입력한 값은 버린다


def test_password_from_another_pc_is_reported(home):
    sa.save(network(), SECRET)
    doc = json.loads(saved_text(home))
    doc["accounts"][0]["secret"] = {"how": "dpapi", "value": "AQAAANCMnd8BFdERjHoAwE/Cl+s="}
    (home / sa.ACCOUNTS_FILE).write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(sa.AccountError, match="다시 등록") as e:
        sa.password_of(sa.get("iphone"))
    assert e.value.kind == "password"


@pytest.mark.parametrize("bad", ["", "a\nb", "a\rb", "a\0b", "x" * 1025])
def test_passwords_ssh_cannot_carry_are_refused_without_echo(bad):
    with pytest.raises(sa.AccountError) as e:
        sa.save(network(), bad)
    assert e.value.kind == "password" and (not bad or bad not in str(e.value)) and sa.accounts() == []


def test_changing_to_key_auth_drops_the_password(home, tmp_path):
    sa.save(network(), SECRET)
    key = tmp_path / "id"
    key.write_text("x")
    a = sa.save(network(auth="key", key=str(key)))
    assert a.kept == "" and "secret" not in saved_text(home) and a.key == str(key.resolve())


def test_macos_keychain_gets_the_password_through_stdin_only(monkeypatch):
    calls, chain = [], {}

    def run(argv, *, input=None, **_):
        calls.append(argv)
        if argv[1] == "-i":
            words = input.split('"')
            chain[words[1]] = words[5]
            return SimpleNamespace(returncode=0, stdout="")
        if argv[1] == "delete-generic-password":
            chain.pop(argv[3], None)
            return SimpleNamespace(returncode=0, stdout="")
        value = chain.get(argv[3])
        return SimpleNamespace(returncode=0 if value else 44, stdout=(value or "") + "\n")

    monkeypatch.setattr(sa.sys, "platform", "darwin")
    monkeypatch.setattr(sa._security, "__kwdefaults__", {"lines": None, "run": run})
    a = sa.save(network(), SECRET)
    assert a.kept == "keychain" and a.secret == {"how": "keychain"} and sa.password_of(sa.get("iphone")) == SECRET
    hexed = SECRET.encode("utf-8").hex()
    assert chain == {"iphone": hexed} and not any(SECRET in part or hexed in part for argv in calls for part in argv)
    sa.save(network(remember=False), SECRET, KEY)               # 저장하지 않기로 바꾸면 키체인에도 남기지 않는다
    assert chain == {} and sa.get("iphone").secret == {} and sa.password_of(sa.get("iphone")) == SECRET
    sa.save(network(), SECRET)
    sa.remove("iphone")
    assert chain == {}


def test_macos_without_a_usable_keychain_falls_back_to_the_private_file(monkeypatch, home):
    monkeypatch.setattr(sa.sys, "platform", "darwin")
    monkeypatch.setattr(sa._security, "__kwdefaults__", {"lines": None, "run": lambda *a, **k: SimpleNamespace(returncode=1, stdout="")})
    a = sa.save(network(), SECRET)
    assert a.kept == "file" and a.public()["kept_label"].startswith("암호화 없이") and sa.password_of(a) == SECRET


# ---------------------------------------------------------------------------- 호스트 키

def test_host_keys_are_stored_under_the_alias(home):
    a = sa.save(network("iPhone"), SECRET)
    assert sa.host_key(a) is None and a.public()["host_key"] is None
    a = sa.trust(a, KEY)
    b = sa.trust(network("other"), OTHER)
    assert (home / sa.KNOWN_HOSTS).read_text().splitlines()[0].startswith("xraygun-iphone ssh-ed25519 ")
    assert sa.host_key(sa.get("iphone")).fingerprint == KEY.fingerprint and sa.get("iphone").server == "OpenSSH_9.9"
    sa.trust(a, OTHER)
    assert sa.host_key(a).fingerprint == OTHER.fingerprint and sa.host_key(b).fingerprint == OTHER.fingerprint
    assert sa.password_of(sa.get("iphone")) == SECRET           # 키를 바꿔도 비밀번호는 그대로
    sa.remove("iphone")
    assert sa.host_key(a) is None and sa.host_key(b) is not None


def test_fingerprint_matches_ssh_keygen(home, tmp_path):
    tool = __import__("shutil").which("ssh-keygen")
    if tool is None:
        pytest.skip("ssh-keygen 없음")
    sa.trust(network(), KEY)
    done = subprocess.run([tool, "-l", "-f", sa.KNOWN_HOSTS], capture_output=True, text=True, cwd=home, timeout=20)
    assert KEY.fingerprint in done.stdout


# ---------------------------------------------------------------------------- 비밀번호 도우미

def run_helper(prompt: str, value: str | None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != askpass.VALUE_ENV} | ({askpass.VALUE_ENV: value.encode("utf-8").hex()} if value is not None else {})
    return subprocess.run([sys.executable, "-I", "-S", askpass.__file__, prompt], capture_output=True, env=env, timeout=30)


def test_askpass_answers_password_prompts_only():
    assert run_helper("mobile@192.0.2.7's password: ", SECRET).stdout == SECRET.encode("utf-8") + b"\n"
    for prompt, value in (("Are you sure you want to continue connecting (yes/no/[fingerprint])? ", SECRET), ("mobile@192.0.2.7's password: ", None)):
        done = run_helper(prompt, value)
        assert done.returncode == 1 and done.stdout == b"" and SECRET.encode("utf-8") not in done.stderr
