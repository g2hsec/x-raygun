"""로그에 적은 암호화·해시 이름의 값(enc_pin=123456)과 비밀번호 해시의 회귀 시험.

이름에 enc·hash 가 있으면 보지 않고 비밀번호 이름의 해시도 버리던 결함: 기기 파일에서는 취약과 확인필요인 값이 로그에서는 표시 없이 지나갔다. 같은 줄을 logcat 점검, iOS
시스템 로그 점검, 로그 후킹 스크립트 두 개에 넣어 답과 까닭이 같은지 확인하고, 해가 없는 줄을 바로 옆에 함께 고정한다. 값은 모두 지어낸 시험 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json

import pytest

from tests.test_builtin_scripts_android import node_only, run_with_stubs
from tests.test_phone_recheck_scripts_a import LOG_SCRIPTS, account, device, events, log_rows  # noqa: F401 (device 는 픽스처)
from tests.test_unproven_hooks import replay
from xraygun import exposure, known
from xraygun.checks import adb
from xraygun.checks import android_storage as storage
from xraygun.checks.ios_dynamic import scan_syslog_sensitive

MD5, SHA1 = "2ab96390c7dbe3439de74d0c9b0b1767", "f3bbbd66a63d4bf1747940578ec3d0103530e21d"
SHA256 = "f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7"
BCRYPT = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
BLOB = "yMnKy8zNzs/Q0dLTH0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1MCq9Zt3wF5cXkL2mN8pQ=="
KEY48 = "rZdM2W7agJXH2GK9JcxDlxijIRzuLEEmjgLMwtyPC0hnHAwL8Px+h4RFhC7KQ3Zt"          # 서버가 발급한 토큰과 크기가 같은 암호문
CERT = "afwiKY3RxoMmLkuRW1l7QsPZTJPwDS2pdDROQjXw8ig="
UUID = "3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b"
HASH, SEALED, CODE, PLAIN, NONE = storage.HASH_NOTE, storage.SEALED_NOTE, adb.CODE_NOTE, "", None

# 이름이 무엇이라고 하든 그대로 읽을 수 있는 값
READABLE = ["enc_pin=123456", "encrypted_pin: 4829", '{"encPassword":"Summer2026!"}', "password_hash=Summer2026!", "hashed password: Dragon99", "암호화된 비밀번호: Hong!234", "비밀번호 해시: Hong!234",
            "encrypted_rrn=900101-1234568", "enc_account_no=110-234-567890", "enc_secret=x7Kq2mPz9vRt4wLs8nYb", "pin encrypted: 482913", account("enc_pin", "123456"), account("password_hash", "Summer2026!"),
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('enc_pin','123456')",
            # 기호가 든 낱말, 암호화에 쓰는 키, 발급한 곳을 적은 키, 해시라는 이름의 짧은 숫자, 앞에 다른 낱말이 붙은 이름
            'Encrypt password: "Dragon fly 2026!"', f"session_enc_key={SHA256}", f"apiEncKey={CERT}", f"암호화 secretKey={CERT}",
            f"암호화용 aesKey={SHA256}", "enc_api_key=sk-proj-NqVwYS81VP7HAbCdEfGh1234567890IjKlMnOpQrStUvWxYz0987654321abcdefghijklmnop", "enc_api_key=xoxb-483920175634-5820194736281-Zk3Qw8Rt5Yp1Lm7Nb2Vc9Xd4", "hashed_ssn=123456789", "hashed_password=12345678",
            "pin hash: 1509442", "회원 암호화 비밀번호: 482913", "기존 암호화 계좌번호: 20261228001234", "enc_sms_code=482913", "encPswd=482913", "비밀번호_hash=123456", "비밀번호 hash: Hong!234", "password 해시=482913", "password 해시: Hong!234", "enc_pin_code=1234567", "enc_otp=482913"]
# 평문이라고 단정할 수 없는 값과 그 까닭
DOUBTFUL = {
    HASH: [f"password={MD5}", f"password: {SHA256}", f"password_hash={SHA256}", f"passwordHash: {BCRYPT}", f"Password hash: {MD5}", f"user_pw={SHA1}", f"pin_hash={MD5}", f"비밀번호 해시: {SHA256}", f"비밀번호={SHA256}",
           f"access_token_hash={SHA256}", f"api_key_hash={SHA256}", f"md5 of password: {MD5}", "암호화된 otp_hash=FHF7hVVPDN86F3X+HCcezIDxKuhltNHM", f'{{"password":"{BCRYPT}"}}', "password_hash=-1861353340", "password_hash=1861353340", "otp_hash=-1861353340", "rrn_hash: -970064998", f"핀번호={SHA256}", f"비밀번호_hash={SHA256}", f"비밀번호 hash: {MD5}", f"비밀번호_sha256={SHA256}", f"password 해시: {SHA256}", f"pin sha256: {SHA256}",
           account("password", MD5), account("password_hash", SHA256), f"INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('password_hash','{SHA256}')"],
    SEALED: [f"enc_pin={BLOB}", f"encrypted password: {BLOB}", "enc_pin=Zk3J9x0aQLc=", "password=[-12, 49, -50, 51, 82, -53, 54, 105, -112, 9, -90, 71, 2, 53, -4, 35]", "password=ENC(ab12cd34ef)", f"card_no_enc={BLOB}", f"enc_access_token={BLOB}", f"enc_api_key={KEY48}", f"enc_session_key={KEY48}", f"암호화된 비밀번호: {BLOB}", "암호화_주민번호: ea5c42f7751388d5", "암호화된 비밀번호=e346cb6a0b818f09", account("enc_password", BLOB)]}
# 상태와 알고리즘의 이름, 비밀값이 아닌 것의 해시, 가린 값
HARMLESS = ["password_hash=SHA-256", "password hash: MD5", "password hash: PBKDF2", "password hash: Argon2", "password cipher: RSA/ECB/PKCS1Padding", "password cipher: AES/GCM/NoPadding", "password cipher: RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "password encrypted: base64", "password_encrypted=true", "password encrypted: done", "password hash: computing", "password hash matches: true", "password_hash_length=64", "password_hash_iterations: 10000",
            "encrypted password length: 24", "password_hash=null", "비밀번호 암호화: 완료", "비밀번호 해시 알고리즘: SHA-256", f"hash={MD5}", f"file hash: {SHA256}", "KeyHash: 2jmj7l5rSw0yVb/vlWAYkK/YBwk=", f"cert_sha256={SHA256}", f"commit_hash: {SHA1}",
            f"image md5: {MD5}", f'pin-sha256="{CERT}"; max-age=5184000', f"pin: sha256/{CERT}", f"token_hash={SHA256}", f"session_hash={SHA256}", f"server key hash: {CERT}", f"card_hash={MD5}", f"card={MD5}", f"card_해시: {SHA256}", "masked_password=********",
            "password hash: PBKDF2-SHA256", "password_hash=pbkdf2_sha256", "password hash: SHA3-256", "password_hash=SHA-512/256", "password_hash=sha512crypt", "password_hash=NTLMv2", "password cipher: ChaCha20-Poly1305", "password cipher: SEED/CBC/PKCS5Padding",
            "access_token_enc=AES256GCM", "password_enc=RSA-OAEP-256", "password_enc=3DES", "비밀번호 암호화: ARIA256", "password hash: iterations=120000", "password hash: cost=12", "password hash: 1.5s", "password encrypted: took=12ms", '"password_hash": "varchar(255)"',
            "enc_password=KEY_ALIAS_1", "password hash: v1.2", "enc_password=success", "OTP hash: FA+9qCX9VSu", "otp_hash=FA+9qCX9VSu", f"certificate pin hash: {CERT}", f"Certificate pin: {CERT}", f"SSL pin sha1: {SHA1}", f"account_no={UUID}", f"cardNumber: {UUID}",
            f"app signing key sha256: {SHA256}", f"signing_key_sha1={SHA1}", f"cookie_hash={SHA256}",
            "masked_card_no=1234-56**-****-3456", "enc_pin=****56", "password hash took: 35ms", "enc_key_alias=master", "push_api_token=UmK2J1SpRk4XTDJ0mIgovY:APA91bJ1XMDwVPqv7TBPsQDV076Bww32nbcgwLmQ0pZ7rT5yN8cVxK3sD6fG9hJ2", "암호화 방식: AES256-GCM"]
# 결과를 이름표·함수·이스케이프로 감싼 줄, 바이트를 그대로 출력하거나 뒤를 자른 줄, 두 낱말로 된 이름, 한 블록짜리 암호문
IV16, CT16, HEX16 = "yjY2RefaSWykM8rmxkxAlg==", "DtxnOhBdnc0pDc2G3IO0UA==", "7a9c01ff23b84de0"
DOUBTFUL[HASH] += [f"password hash: sha256={SHA256}", f"password hash: salt=a81fc93e, hash={SHA256}", f"password hash: hex({SHA256})", f"password hash: value={SHA256}", f"비밀번호 해시: SHA256({SHA256})", f'{{"password_hash":"{CERT[:-1]}\\u003d"}}',
                   "password hash: 7a:9c:01:ff:23:b8:4d:e0:11:5a:6b:7c:8d:9e:af:b0", "password_hash=5f4dcc3b5aa765d61d83...", f"PIN code: {SHA256}", f"비밀번호 확인: {SHA256}", f"비밀번호 값: {MD5}", f"password value: {SHA256}", f"password 2: {SHA256}", f"핀 번호: {SHA256}",
                   f"비밀번호확인={SHA256}", f"비밀번호값={MD5}", f"login pin hash: {CERT}"]
DOUBTFUL[SEALED] += [f"encrypted password: data={BLOB}", f"비밀번호 암호화: result={BLOB}", f"encrypted password: iv={IV16}, ct={BLOB}", f"encrypted password: B64({BLOB})", f'{{"encPassword":"{IV16[:-2]}\\u003d\\u003d"}}', f'{{"encPin":"{CT16}\\n"}}',
                     '{"encPassword":"yjY2Refa\\/WykM8rmxkxAlg=="}', "encPassword=c5212f47f1cb7a...", "encrypted password: <89b83ed2 9286c3e1 85074fb1 b46e5b59>", "encPassword: {length = 256, bytes = 0x8d7c1c49a5b0c2f4 ... dd05a17be2c49301 }",
                     "encPassword: D2:17:6C:36:9A:0B:F1:44:83:21:5E:7C:AA:10:9F:E3", "encrypted password: d2 17 6c 36 9a 0b f1 44 83 21 5e 7c aa 10 9f e3", f"card number: {IV16}", f"account number: {IV16}", f"OTP code: {SHA256}", f"인증 번호: {SHA256}",
                     f"암호화된 비밀번호 값: {BLOB}", f"암호화 계좌번호 값: {HEX16}", f"주민등록번호2={IV16}", f"accountNumberValue={IV16}", f"enc_access_token={IV16}", f"enc_access_token={IV16}:{CT16}", f"enc_secret={MD5}", f"enc_client_secret={MD5}", f"enc_api_key={MD5}",
                     f"enc_sms_code={IV16}", f"encrypted verification code: {IV16}", f"sms_code={SHA256}"]
READABLE += ["encPinCode=482913", "Encrypted PIN code: 482913", account("enc_pin_code", "482913"), "비밀번호_확인: 482913", "암호화된 accessToken=qwer1234", "마스킹된 accessToken: qwer1234", "encrypt login: id=kim, password=Summer2026!",
             "password hash: password=Summer2026!", f"access_token={MD5}"]
# 설정, 크기와 시간, 진행 상태, 메모리 주소, 화면에 가려 보이는 틀, 서버 인증서를 고정하는 해시
HARMLESS += ["encrypt password: alias=login_key", "encrypt password: userId=kim01, keyVersion=3", "encrypt password: transformation=RSA/ECB/PKCS1Padding", "비밀번호 암호화: status=OK", "encrypt access token: alias=tok_key_1", "encrypt key: alias=master1", "encrypt password: mode=GCM",
             "password encrypted: 100%", "password hash: ~180ms", "password encrypted: 14:03:11.482", "encPassword: 0x16f2b3c40", "password hash: (12ms)", "password hash: 182ms!", "password hash: 200ms~300ms", "enc_password=0x7f0a012b", "password hash: PBKDF2/120000", "password hash: bcrypt/12",
             "password_hash=pbkdf2-sha512-310000", "password hash: HMAC-SHA256+salt", "password hash: 120000 iterations", "password hash: 482913ns", "encrypted password: 1024 bits", "OTP encrypted: 482913 bytes", "enc_password=error-14", "pincode=560001",
             "account_no_mask=999-999-999999", "ssn_mask=999-99-9999", "cvc_mask=999", "계좌번호 마스킹: 999-999-999999", "gpio_pin_mask=32768", f"CertificatePinner: pin={CERT}", f"TrustKit: domain api.example.com, pin: {CERT}", f"backup pin: {CERT}",
             f"INSERT INTO ssl_pins (host, pin) VALUES ('api.example.com', '{CERT}')", f"INSERT INTO certificate_pins (host, pin_hash) VALUES ('api.example.com', '{CERT}')"]
# 읽을 수 있는 글이지만 짧은 코드나 상태의 이름, 설정일 수 있는 값. 취약이라고 단정하지 않는다
TOKEN, APP_KEY = "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "2jmj7l5rSw0yVb/vlWAYkK/YBwk="
DOUBTFUL[CODE] = ["Encrypt password: hunter2x", "암호화_비밀번호=20261230", "Encrypt password: Dragon!", "encrypted password=iloveyou!", "Encrypt password: a1!", "pin_hash=19900101", "내 암호화된 비밀번호=19900101", "암호화 비밀번호=482", "enc_password=a1b",
                  account("enc_password", "Dragon!"),
                  "암호화 비밀번호=dragonfly", "암호화 비밀번호: iloveyou", "encPassword: 0000", "비밀번호 암호화: 0000", "encPwd: E1001", "encPassword: S000", "encPassword: NF-0001", "encPassword: ERR-4012",
                  "encryptPassword: E2E_SUCCESS_0000", "encryptPassword: step1", "encryptPassword: key1", "encPassword: step#2", "encryptPassword: thread#12",
                  "LoginUiState(encPassword=EncState1, loading=true)", "Remote config enc_password=group_b2", "feature flag encrypted_pin: 20261228", "encPassword: 344",
                  "encrypt password: login_key_2048", "encrypt password: rsa-key-2024", "encrypt password: android-keystore-v2", "encrypt password: AndroidKeyStoreBCWorkaround",
                  "encryptPassword: RSA_PUBKEY_2048_v3", "비밀번호 암호화: INISAFE5.1", "비밀번호 암호화: TransKey4.6.9.3", "비밀번호 암호화: transkey_v4", "비밀번호 암호화: TK_RSA2048", "비밀번호 암호화: mVaccine2.0",
                  "encPassword: nfilter_v5.2", "password hash: 310000", "비밀번호 해시: 20261228153000", "encPin: 1024", "pin hash: 120000", "cvc encrypted: 100", "password encrypted: X25519",
                  "encPassword: CryptoKit.SHA256Digest", "encPassword: algid:encrypt:RSA:OAEP:SHA256", "{ encPassword: [Function: bound encrypt2] }", "enc_password: VARCHAR2",
                  "password_hash=t2.password_hash"]
DOUBTFUL[storage.COUNT_NOTE] = ["password hashCode: 48690", "password hashCode: 987654", "passwordHashCode=48690"]
DOUBTFUL[HASH] += ["password_hash=5f4dcc3b5aa765d61d8327deb882cf99", "password hash: 5f4dcc3b", "pw hash: 1a2b3c4d", "pwHash=7f3a9c21", "비밀번호 해시: 7f3a9c21", "password_hash=5f4dcc3b5aa7",
                   "password hash: 5f4dcc**cf99", "password_hash=5f4dcc3b5aa765d61d83", f"TLS connected; user pin hash: {SHA256}", f"certificate login ok, pin_hash={SHA256}",
                   f"INSERT INTO user_pins (user_id, pin_hash) VALUES (1, '{SHA256}')", f"INSERT INTO accounts (domain, pin_hash) VALUES ('corp', '{SHA256}')"]
DOUBTFUL[SEALED] += ["enc_key: <89b83ed2 9286c3e1 85074fb1 b46e5b59>", "암호화된 토큰: D2:17:6C:36:9A:0B:F1:44:83:21:5E:7C:AA:10:9F:E3",
                     "암호화된 토큰: iv=yjY2RefaSWykM8rmxkxAlg==, data=yMnKy8zNzs/Q0dLT1NXW19jZ2tvc3d7f4OHi4+Tl5ufo6err7O3u7/Dx8vP09fb3pQ==", "enc_password=qL8+Zw==", "enc_password=x3Fq9ZkP2mA=",
                     '{"enc_pin":"qL8+Zw=="}']
READABLE += ["enc_pin=482913", f"미암호화 accessToken={TOKEN}", f"암호화 전 accessToken: {TOKEN}", f"암호화 없이 refreshToken={TOKEN}", f"암호화 통신 accessToken={TOKEN}", f"마스킹 전 apiKey={TOKEN}",
             f"해시 전 client_secret={TOKEN}", "암호화 실패 password=dragonfly", "암호화 전 비밀번호=dragonfly", "미암호화 비밀번호=dragonfly", "마스킹 없이 비밀번호=iloveyou", "암호화할 비밀번호: dragonfly", "암호화 실패 비밀번호: Summer2026!",
             "enc_key=D2:17:6C:36:9A:0B:F1:44:83:21:5E:7C:AA:10:9F:E3", "enc_key=D2176C369A0BF14483215E7CAA109FE3", "session_enc_key=D2:17:6C:36:9A:0B:F1:44:83:21:5E:7C:AA:10:9F:E3",
             "암호화 전 비밀번호: Dragon=2026", "encCvc: 344", "enc_password=Summer2026!", "enc_password=shadow123", "enc_password=qwer1234", "enc_password=Summer2026", "encPassword: Dragon!fly1",
             "password hash: Dragon!fly1", "pin_hash=482913", "enc_password=U3VtbWVyMjAyNiE=", "password=qwer1234", "password=admin", "pwd=123", "user pin=482913", "password: step1"]
HARMLESS += ["Encrypt password: Qwer=1234!", "password hash: ready!", "password hash: computed!", "'password hash:', 'bcryptjs@2.4.3'", "password hash: 65536 KiB", "password hash: 19456 KB",
             "password hash: 64MB", "password hash: 64MiB", "password hash: 12345 us", "password hash: 1234 µs", "password hash: 182msec", "password hash: 182millis",
             "password hash: 120k iterations", "password hash: 1500 ops/s", "password encrypted: 344B", "password encrypted: 1024 blocks", "password encrypted: 12/28/2026",
             "password encrypted: 20261228T100000Z", "password hash: argon2id(m=65536,t=3,p=4)", "password hash: scrypt(N=16384,r=8,p=1)", "password hash: Argon2id13",
             "password hash: sha256-base64", "password hash: sha256_hex", "password hash: SCRAM-SHA-256", "password hash: HKDF-SHA256", "password hash: LSH256", "password hash: crc32",
             "password hash: murmur3", "password hash: MD5!", "password_hash=pbkdf2_sha256$120000", "password encrypted: A256GCM", "password_enc: A128CBC-HS256",
             "password encrypted: PBEWithMD5AndDES", "password encrypted: PKCS1v15", "password encrypted: tink/AES128_GCM", "인증서 비밀번호 암호화: PBES2", "password_hash=scrypt:32768:8:1",
             "password hash: argon2id$v=19$m=65536,t=3,p=4", "password hash: $2b$12$", "password encrypted: PBEWithHmacSHA256AndAES_256", "password encrypted: AES256/RSA2048",
             '{"users":[{"localId":"kX3","email":"a@b.co","passwordHash":"UkVEQUNURUQ=","version":0,"validSince":"1735430400"}]}', "encPassword: Optional<Data>",
             "encPassword=EncryptedValue@6f1a2b", "passwordHash=BCryptPasswordEncoder@6f1a2b", "password hash: byte[32]", "password hash: Data(32 bytes)", '{"password_hash":"^[a-f0-9]{64}$"}',
             '{"enc_password":"required|min:8"}', "enc_password=@+id/et_password2", "encPassword=%5BFiltered%5D", 'encPassword=\\(encPw)', "UPDATE users SET password_hash = @p1 WHERE id=@p2",
             "UPDATE users SET password_hash = sha2(?, 256)", "UPDATE users SET enc_password = #{encPassword,jdbcType=VARCHAR} WHERE id = #{id}", f"server pin: {CERT}",
             f"expected pin: {CERT}, actual pin: {CERT}", f"pin mismatch for api.example.com, pin: {CERT}", f"pinned hosts: api.example.com pin={CERT}",
             f'{{"domain":"api.example.com","pin":"{CERT}"}}', f'{{"host":"api.example.com","pins":[{{"pin":"{CERT}"}}]}}', f"leaf pin={CERT} intermediate pin={CERT}", f"CertPin pin={SHA256}",
             f"x509 pin={SHA256}", f"INSERT INTO server_pin (name, pin) VALUES ('api', '{CERT}')", f"app sign key hash: {APP_KEY}", f"signKeyHash: {APP_KEY}", f"release sign key SHA1: {SHA1}",
             f"kakao api key hash: {APP_KEY}", "Google API key SHA-1: 5E:8F:16:06:2E:A3:CD:2C:4A:0D:54:78:76:BA:A6:F3:8C:AB:F6:25", f"account no: {UUID.replace('-', '')}",
             f"cardNumber: {UUID.replace('-', '')}", f"password.db md5: {MD5}", f"pin.db sha256: {SHA256}", f"pw.db md5={MD5}", f"secret.key md5: {MD5}"]
SAMPLES = {**{line: PLAIN for line in READABLE}, **{line: note for note, lines in DOUBTFUL.items() for line in lines}, **{line: NONE for line in HARMLESS}}


def logcat(line: str) -> str | None:
    """logcat 점검의 답: 취약이면 빈 문자열, 확인이 필요하면 그 까닭, 표시하지 않으면 None."""
    if adb.scan_sensitive(line):
        return PLAIN
    shown = adb.alike_lines([line])
    return shown[0][1:].partition("] ")[0] if shown else NONE


def wrong(answers: dict[str, str | None]) -> dict[str, tuple[str | None, str | None]]:
    return {line: (SAMPLES[line], said) for line, said in answers.items() if said != SAMPLES[line]}


def test_logcat_shows_readable_values_and_hashes_under_encrypted_names():
    assert wrong({line: logcat(line) for line in SAMPLES}) == {}
    assert wrong({line: logcat(f"12-28 10:00:00.123  1234  1234 D Login: {line}") for line in SAMPLES}) == {}


def test_the_ios_system_log_gives_the_same_answer():
    def syslog(line: str) -> str | None:
        if scan_syslog_sensitive([line])[0]:
            return PLAIN
        shown = adb.alike_lines([line])
        return shown[0][1:].partition("] ")[0] if shown else NONE

    assert wrong({line: syslog(line) for line in SAMPLES}) == {}
    # 암호문이라는 판단을 거치지 않아 logcat 에서는 확인필요인 줄이 여기에서만 취약이던 결함
    sealed = f"enc_key={BLOB}"
    assert (adb.scan_sensitive(sealed), scan_syslog_sensitive([sealed])[0], logcat(sealed)) == ([], [], SEALED)
    assert scan_syslog_sensitive(["Login(1): encrypted_password=<private>"]) == ([], 1)


@node_only
@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_the_log_hooks_give_the_same_answer(tmp_path, device, script):  # noqa: F811
    def answer(row: dict) -> str | None:
        notes = [arg for arg in row["args"] if arg in (*DOUBTFUL, storage.BLOB_NOTE)]
        return PLAIN if "sensitive" in row["tags"] else notes[0] if notes else NONE

    lines = list(SAMPLES)          # 스크립트가 1초에 200줄까지만 보내므로 나누어 넣는다
    rows = [row for at in range(0, len(lines), 100) for row in log_rows(tmp_path, script, lines[at:at + 100], rate=200)]
    assert len(rows) == len(SAMPLES)
    assert wrong({line: answer(row) for line, row in zip(SAMPLES, rows)}) == {}


NAMES = ["enc_pin", "encrypted_pin", "pinHash", "enc_password", "encryptedPassword", "password_hash", "hashed_password", "user_pw", "password", "비밀번호_해시"]
VALUES = {"Summer2026!": PLAIN, "shadow123": PLAIN, MD5: HASH, SHA256: HASH, BCRYPT: HASH}


@pytest.mark.parametrize("name", NAMES)
def test_a_log_line_is_judged_as_the_same_value_in_a_device_file(name):
    """PIN 의 이름은 로그에서 숫자만 평문으로 본다."""
    values = {"123456": PLAIN, "1509442": PLAIN, **{v: want for v, want in VALUES.items() if want}} if "pin" in name else VALUES
    for value in values:
        stored = {"strong": PLAIN, "weak": storage.unread(name, value), None: NONE}[storage.stored_level(name, value)]
        assert logcat(f"{name}={value}") == stored, (name, value)


def test_a_stored_encryption_key_stays_readable():
    """로그의 규칙을 맞추면서 기기 파일의 판정이 낮아지지 않게 고정한다."""
    issued = "sk-proj-NqVwYS81VP7HAbCdEfGh1234567890IjKlMnOpQrStUvWxYz0987654321abcdefghijklmnop"
    strong = [("session_enc_key", CERT), ("sessionEncKey", CERT), ("apiEncryptKey", CERT), ("암호화 secretKey", CERT), ("enc_api_key", issued), ("hashed_ssn", "123456789"), ("hashed_password", "12345678"), ("pin_hash", "19900101"), ("enc_password", "Dragon!"), ("password 해시", "482913"), ("비밀번호_hash", "482913")]
    assert [storage.stored_level(name, value) for name, value in strong] == ["strong"] * len(strong)
    assert [storage.stored_level(name, KEY48) for name in ("enc_api_key", "enc_session_key", "암호화된 secretKey")] == ["weak"] * 3


def test_words_typed_under_encrypted_names_stay_plain_in_a_device_file():
    assert [storage.stored_level(name, "dragonfly") for name in ("enc_비번", "enc_암호", "hashed_비번")] == ["strong"] * 3
    assert [storage.stored_level(name, KEY48) for name in ("암호화 secretKey", "암호화 aesKey")] == ["weak"] * 2          # 키로 쓰는 크기가 아니다
    assert [storage.stored_level("암호화 aesKey", value) for value in (CERT, SHA256)] == ["strong"] * 2


def test_a_name_the_assessor_chose_is_read_as_written():
    lines = ["enc_client_ip=10.0.2.15", "enc_lat=37.566", "member_hash=MBR_VIP_12"]
    assert [logcat(line) for line in lines] == [NONE] * 3
    with known.using(names=["enc_client_ip", "enc_lat", "member_hash"]):
        assert [logcat(line) for line in lines] == [PLAIN] * 3


@pytest.mark.parametrize("text", ["enc pin: ", "password hash="])
def test_a_long_line_that_repeats_a_name_is_read_quickly(text):
    from time import perf_counter

    line, start = text * (500_000 // len(text)), perf_counter()
    assert adb.scan_sensitive(line) == [] and adb.alike_lines([line]) == []
    assert perf_counter() - start < 2          # 고치기 전에는 이름마다 다시 판단해 3초


SLOW = {"words": "password hash: " + "id" * 28 + "q", "dots": 'enc_password="aaaaaaaa' + "... ... " * 14 + 'z"', "escapes": " ".join("password=x" + "\\n" * 4000 + "y" for _ in range(60)), "forms": "enc_password=" + "a|" * 4000 + "!"}


@pytest.mark.parametrize("kind", SLOW)
def test_a_value_that_fits_a_pattern_in_many_ways_is_read_quickly(kind):
    """알고리즘의 이름 여러 개로 나눌 수 있는 72자 한 줄에 69초가 걸리던 결함."""
    from time import perf_counter

    start = perf_counter()
    adb.scan_sensitive(SLOW[kind], doubtful=True)
    list(exposure.spans(SLOW[kind]))
    assert perf_counter() - start < 2


@node_only
def test_the_log_hooks_read_such_a_value_quickly(tmp_path, device):  # noqa: F811
    from time import perf_counter

    start = perf_counter()
    assert len(log_rows(tmp_path, "logging_ios", list(SLOW.values()), rate=200)) == len(SLOW)
    assert perf_counter() - start < 20


# (태그, 메시지, 답): Log.d("enc_pin", "123456") 은 이름이 태그에 있다
TAGGED = [("enc_pin", "123456", PLAIN), ("encPassword", "Summer2026!", PLAIN), ("passwordHash", SHA256, HASH), ("Password", MD5, HASH), ("password", BCRYPT, HASH), ("enc_password", BLOB, SEALED), ("enc_key", BLOB, SEALED),
          ("PasswordHash", "onCreate", NONE), ("password_hash", "done", NONE), ("KeyHash", "2jmj7l5rSw0yVb/vlWAYkK/YBwk=", NONE)]


@node_only
def test_a_tag_that_names_an_encrypted_value_is_judged_alike(tmp_path, device):  # noqa: F811
    assert [logcat(f"12-28 10:00:00.123  1234  1234 D {tag}: {text}") for tag, text, _want in TAGGED] == [want for _tag, _text, want in TAGGED]
    for hook, first in (("android.util.Log.d", []), ("libc:__android_log_print", [4])):
        rows = events(run_with_stubs(tmp_path, "logging_android", [{"hook": hook, "args": [*first, tag, text]} for tag, text, _want in TAGGED], mask="off"))
        said = [PLAIN if "sensitive" in m["tags"] else next((a for a in m["args"] if a in (HASH, SEALED)), NONE) for m in rows]
        assert said == [want for _tag, _text, want in TAGGED], hook


@node_only
def test_the_hook_row_fails_for_a_readable_value_and_stays_at_review_for_a_hash(tmp_path, device):  # noqa: F811
    def verdict(lines: list[str]) -> str:
        sent = run_with_stubs(tmp_path, "logging_android", [{"hook": "android.util.Log.d", "args": ["Login", line]} for line in lines], mask="off")
        return replay(sent, "logging_android", "STORAGE-07", "android").status

    doubtful = [line for lines in DOUBTFUL.values() for line in lines[:3]]
    assert verdict(doubtful) == "review" and verdict([*doubtful, "enc_pin=123456"]) == "fail"


@node_only
@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_hashes_and_encrypted_names_are_hidden_when_masked(tmp_path, device, script):  # noqa: F811
    lines = {"enc_pin=123456": "123456", f"password={SHA256}": SHA256, f"password_hash: {BCRYPT}": BCRYPT, "Encrypt password: hunter2x": "hunter2x"}
    for (line, value), row in zip(lines.items(), log_rows(tmp_path, script, list(lines), "full")):
        assert value not in json.dumps(row["args"], ensure_ascii=False), line


def test_the_screen_marks_the_readable_value_and_not_the_hash():
    for line, value in (("enc_pin=123456", "123456"), ("enc_password=Summer2026!", "Summer2026!"), ("password_hash=Summer2026!", "Summer2026!")):
        assert [line[start:end] for start, end, _label in exposure.spans(line)] == [value], line
    for line in (f"password={MD5}", f"password_hash={SHA256}", f"enc_password={BLOB}", f"enc_access_token={BLOB}", f"api_key_hash={SHA256}"):
        assert list(exposure.spans(line)) == [], line
    said = {("password_hash", "SHA-256"): 0, ("enc_password", "AES256"): 0, ("enc_password", "cost=12"): 0, ("encryptedPassword", "KEY_ALIAS_1"): 0, ("pin_hash", "482913"): 1, ("password_hash", "482913"): 1, ("password_hash", SHA256): 0}
    assert {pair: len(exposure.parts(*pair)[1]) for pair in said} == said
