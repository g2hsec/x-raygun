"""AndroidManifest.xml 정적 점검 (디코딩된 XML 또는 APK)."""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import code_scope
from .base import CheckContext, failed, passed, register, review, skipped, errored, supported

ANDROID_NS = "http://schemas.android.com/apk/res/android"
A = "{%s}" % ANDROID_NS

# Android 17(API 37)·Android XR 까지의 protectionLevel=dangerous 런타임 권한 (권한 그룹 순: 연락처·캘린더·SMS·저장소·미디어·위치·
# 통화 기록·전화·마이크·신체 활동·카메라·센서·근거리 기기·알림·XR 추적). 공식 참조(Manifest.permission, Android XR 권한 문서)와 대조한 이름만 넣는다:
# 이 표의 권한으로 막은 컴포넌트는 보호 미흡(취약)으로 판정하므로, 일반 앱이 얻지 못하는 권한을 넣으면 오탐이 된다
RUNTIME_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS",
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH", "android.permission.RECEIVE_MMS", "android.permission.READ_CELL_BROADCASTS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS", "android.permission.CALL_PHONE",
    "android.permission.ADD_VOICEMAIL", "android.permission.USE_SIP", "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.ACCEPT_HANDOVER", "com.android.voicemail.permission.ADD_VOICEMAIL",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.CAMERA",
    "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_ADVERTISE", "android.permission.BLUETOOTH_CONNECT",
    "android.permission.UWB_RANGING", "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.RANGING", "android.permission.ACCESS_LOCAL_NETWORK",                              # Android 16·17 에서 추가
    "android.permission.EYE_TRACKING_COARSE", "android.permission.EYE_TRACKING_FINE", "android.permission.FACE_TRACKING",      # Android XR
    "android.permission.HAND_TRACKING", "android.permission.HEAD_TRACKING", "android.permission.BODY_TRACKING",
    "android.permission.SCENE_UNDERSTANDING_COARSE", "android.permission.SCENE_UNDERSTANDING_FINE",
    "com.google.android.gms.permission.ACTIVITY_RECOGNITION",                                             # android.permission 밖의 이름
}
HEALTH_PERMISSION_PREFIX = "android.permission.health."          # 헬스 커넥트: 심박수·걸음 수 등 데이터 종류마다 권한이 하나씩 있고 아래 둘을 뺀 모두가 런타임 권한이다
HEALTH_OTHER_LEVELS = {"android.permission.health.WRITE_DEVICE_UDI": "normal", "android.permission.health.START_ONBOARDING": "signature"}
# 플랫폼(AOSP core/res/AndroidManifest.xml)이 정의하며 일반 앱에는 부여되지 않는 권한. 이름이 정확히 같을 때만 적용한다:
# android.permission.* 에는 누구나 얻는 normal·dangerous 권한도 많고, 잘못 넣은 이름은 노출된 컴포넌트를 보호된 것으로 만든다.
# 사용자가 설정에서 허용할 수 있는 권한(PACKAGE_USAGE_STATS, SYSTEM_ALERT_WINDOW, REQUEST_INSTALL_PACKAGES 등)은 넣지 않는다.
# 권한이 추가되기 전의 Android 에서는 다른 앱이 같은 이름을 먼저 정의해 얻을 수 있으므로, 모두 이 표의 권한이어도 판정은 확인필요까지만이다.
PLATFORM_SIGNATURE_PERMISSIONS = frozenset(f"android.permission.{name}" for name in (
    "BIND_ACCESSIBILITY_SERVICE", "BIND_AUTOFILL_SERVICE", "BIND_CALL_REDIRECTION_SERVICE", "BIND_CARRIER_MESSAGING_SERVICE",
    "BIND_CARRIER_SERVICES", "BIND_CHOOSER_TARGET_SERVICE", "BIND_COMPANION_DEVICE_SERVICE", "BIND_CONDITION_PROVIDER_SERVICE",
    "BIND_CONTROLS", "BIND_CREDENTIAL_PROVIDER_SERVICE", "BIND_DEVICE_ADMIN", "BIND_DREAM_SERVICE", "BIND_INCALL_SERVICE",
    "BIND_INPUT_METHOD", "BIND_JOB_SERVICE", "BIND_MIDI_DEVICE_SERVICE", "BIND_NFC_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE",
    "BIND_PRINT_SERVICE", "BIND_QUICK_SETTINGS_TILE", "BIND_REMOTEVIEWS", "BIND_SCREENING_SERVICE", "BIND_TELECOM_CONNECTION_SERVICE",
    "BIND_TEXT_SERVICE", "BIND_TV_INPUT", "BIND_VISUAL_VOICEMAIL_SERVICE", "BIND_VOICE_INTERACTION", "BIND_VPN_SERVICE",
    "BIND_VR_LISTENER_SERVICE", "BIND_WALLPAPER",
    "BROADCAST_PACKAGE_REMOVED", "BROADCAST_SMS", "BROADCAST_WAP_PUSH",
    "DUMP", "INSTALL_PACKAGES", "MANAGE_DOCUMENTS", "SEND_RESPOND_VIA_MESSAGE",
))
# 매니페스트에 적기만 하면 부여되는 플랫폼 권한. 컴포넌트를 이 권한으로 막아도 다른 앱이 호출할 수 있다
PLATFORM_NORMAL_PERMISSIONS = frozenset(f"android.permission.{name}" for name in (
    "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "BLUETOOTH", "BLUETOOTH_ADMIN", "BROADCAST_STICKY", "CHANGE_NETWORK_STATE",
    "CHANGE_WIFI_STATE", "FOREGROUND_SERVICE", "INTERNET", "MODIFY_AUDIO_SETTINGS", "NFC", "RECEIVE_BOOT_COMPLETED",
    "USE_BIOMETRIC", "USE_FINGERPRINT", "VIBRATE", "WAKE_LOCK",
))
# 런타임 대화상자가 아닌 설정 화면·appop 으로 부여되는 특수 권한 (과다 권한 판단에 함께 포함)
SPECIAL_PERMISSIONS = {
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.WRITE_SETTINGS", "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.MANAGE_MEDIA", "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "android.permission.BIND_VPN_SERVICE",
}
DANGEROUS_PERMISSIONS = RUNTIME_DANGEROUS_PERMISSIONS | SPECIAL_PERMISSIONS


def normalize_permission(name: str) -> str:
    """체크리스트 params(extra_dangerous)의 권한 이름 정규화: 점이 없으면 android.permission. 접두를 붙인다."""
    text = str(name).strip()
    return text if "." in text else f"android.permission.{text}"


def is_runtime_permission(name: str) -> bool:
    """실행 중 사용자에게 묻는 dangerous 권한인지."""
    return name in RUNTIME_DANGEROUS_PERMISSIONS or name.startswith(HEALTH_PERMISSION_PREFIX) and name not in HEALTH_OTHER_LEVELS


def extra_dangerous_permissions(params: dict) -> set[str]:
    raw = params.get("extra_dangerous") or []
    if isinstance(raw, str):
        raw = [raw]
    return {normalize_permission(n) for n in raw if str(n).strip()}


@dataclass
class Component:
    kind: str
    name: str
    exported: bool
    explicit: bool
    has_intent_filter: bool
    permission: str | None
    is_launcher: bool
    schemes: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    autoverify: bool = False
    authorities: str | None = None                        # provider android:authorities
    grant_uri_permissions: bool = False                   # provider android:grantUriPermissions
    grant_uri_patterns: list[dict[str, str]] = field(default_factory=list)  # <grant-uri-permission> 속성
    read_permission: str | None = None
    write_permission: str | None = None
    meta_data: dict[str, str] = field(default_factory=dict)  # <meta-data name → resource|value>
    actions: list[str] = field(default_factory=list)      # intent-filter 의 동작 이름
    entry: tuple[str, ...] = ()                           # 권한으로 막으면 제 기능을 못 하는 입구만 열린 컴포넌트의 입구 종류 (ENTRIES 의 이름)
    enabled: bool | None = None                           # android:enabled (미지정·미해석이면 None, 기본값 true). alias 는 대상이 아닌 자신의 속성을 따른다


@dataclass
class ManifestInfo:
    package: str = ""
    debuggable: bool | None = None
    allow_backup: bool | None = None
    cleartext: bool | None = None
    network_security_config: bool = False
    target_sdk: int | None = None
    min_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    source: str = ""
    network_security_config_ref: str | None = None       # "@xml/network_security_config"
    data_extraction_rules: str | None = None             # android:dataExtractionRules (API 31+)
    full_backup_content: str | None = None               # android:fullBackupContent
    app_permission: str | None = None                    # <application android:permission>
    app_enabled: bool | None = None                      # <application android:enabled> (false 이면 모든 컴포넌트가 꺼진 상태)
    declared_permissions: dict[str, str] = field(default_factory=dict)  # <permission name → protectionLevel>
    sdk_source: str | None = None                        # min/targetSdk 를 보조 파일(apktool.yml, build.gradle)에서 읽은 경우 그 경로
    extra_sources: list[str] = field(default_factory=list)  # 병합한 feature split 매니페스트 경로 (target.extra.manifests)
    has_application: bool = False                        # <application> 요소 존재 여부
    unresolved: dict[str, str] = field(default_factory=dict)  # 불리언으로 해석하지 못한 속성 ("application@debuggable" → "@bool/x")
    partial: str | None = None                           # 앱 전체 선언이 아닌 매니페스트로 볼 이유 (병합 전 소스, split APK 등)
    direct_boot: bool = False                            # 기기 암호화 저장소 사용 표식 (directBootAware, defaultToDeviceProtectedStorage)
    split: str = ""                                      # split APK 의 이름 (base 이면 빈 문자열)
    split_required: bool = False                         # split APK 없이는 설치되지 않는 base (App Bundle 배포)
    split_types: str = ""                                # 설치에 꼭 필요한 split 의 종류 ("base__abi,base__density")
    splits_ref: str | None = None                        # 모듈별 split 목록 리소스 ("@xml/splits0")
    split_gap: str | None = None                         # 선언을 확인하지 못한 split (load_manifest 가 채움)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package, "debuggable": self.debuggable, "allow_backup": self.allow_backup,
            "cleartext": self.cleartext, "network_security_config": self.network_security_config,
            "target_sdk": self.target_sdk, "min_sdk": self.min_sdk, "permissions": self.permissions,
            "components": [c.__dict__ for c in self.components], "source": self.source,
            "network_security_config_ref": self.network_security_config_ref,
            "data_extraction_rules": self.data_extraction_rules, "full_backup_content": self.full_backup_content,
            "app_permission": self.app_permission, "app_enabled": self.app_enabled, "declared_permissions": self.declared_permissions,
            "sdk_source": self.sdk_source, "extra_sources": self.extra_sources,
            "unresolved": self.unresolved, "partial": self.partial, "split": self.split, "split_gap": self.split_gap,
        }

    @property
    def target_sdk_text(self) -> str:
        return str(self.target_sdk) if self.target_sdk is not None else "?"


# 휴대전화·태블릿 런처와 TV 런처. 런처가 다른 앱이므로 exported 여야 하고 권한으로 막을 수 없다
LAUNCHER_CATEGORIES = frozenset({"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"})
# MAIN 동작과 함께일 때 다른 앱이 여는 화면: 차량 런처가 여는 화면과 홈 화면(다른 앱도 MAIN + HOME Intent 로 홈으로 돌아간다).
# 보조 화면 홈(SECONDARY_HOME)과 도크·차량 모드(DESK_DOCK, CAR_MODE 등)는 시스템이 여는 화면이므로 넣지 않는다
MAIN_ONLY_CATEGORIES = frozenset({"android.intent.category.CAR_LAUNCHER", "android.intent.category.HOME"})
_BOOL_TEXT = {"true": True, "1": True, "-1": True, "0xffffffff": True, "false": False, "0": False, "0x0": False}


def _bool(v: str | None) -> bool | None:
    """불리언 속성값. 리소스 참조(@bool/x)·Gradle 자리표시자(${x}) 등 해석할 수 없는 값은 None (false 로 단정하지 않는다)."""
    return None if v is None else _BOOL_TEXT.get(str(v).strip().lower())


def _opened_by_launcher(intent_filter: ET.Element) -> bool:
    """런처·홈 버튼처럼 다른 앱이 여는 화면의 intent-filter 인지."""
    categories = {c.get(A + "name") for c in intent_filter.findall("category")}
    return bool(categories & LAUNCHER_CATEGORIES) or bool(
        categories & MAIN_ONLY_CATEGORIES and any(a.get(A + "name") == "android.intent.action.MAIN" for a in intent_filter.findall("action")))


# 시스템이 보내는 알림의 동작 이름. 이 이름만 받는 Receiver 는 위젯 갱신·부팅 완료처럼 플랫폼이 부르는 입구다.
# 문자 수신(SMS_RECEIVED 등)과 기기 관리자 알림은 플랫폼 문서가 보낸 쪽의 권한(BROADCAST_SMS, BIND_DEVICE_ADMIN)을 요구하므로 넣지 않는다
SYSTEM_BROADCASTS = frozenset({"com.htc.intent.action.QUICKBOOT_POWERON"} | {f"android.{area}.{name}" for area, names in {
    "intent.action": """BOOT_COMPLETED LOCKED_BOOT_COMPLETED QUICKBOOT_POWERON REBOOT ACTION_SHUTDOWN USER_PRESENT USER_UNLOCKED SCREEN_ON SCREEN_OFF
        MY_PACKAGE_REPLACED PACKAGE_ADDED PACKAGE_REMOVED PACKAGE_REPLACED PACKAGE_CHANGED PACKAGE_FULLY_REMOVED PACKAGE_DATA_CLEARED PACKAGE_RESTARTED
        TIME_SET TIME_TICK DATE_CHANGED TIMEZONE_CHANGED LOCALE_CHANGED CONFIGURATION_CHANGED AIRPLANE_MODE BATTERY_CHANGED BATTERY_LOW BATTERY_OKAY
        ACTION_POWER_CONNECTED ACTION_POWER_DISCONNECTED DEVICE_STORAGE_LOW DEVICE_STORAGE_OK HEADSET_PLUG PHONE_STATE NEW_OUTGOING_CALL MEDIA_BUTTON
        MEDIA_MOUNTED MEDIA_UNMOUNTED MEDIA_REMOVED MEDIA_EJECT DOWNLOAD_COMPLETE DOWNLOAD_NOTIFICATION_CLICKED""",
    "appwidget.action": "APPWIDGET_UPDATE APPWIDGET_ENABLED APPWIDGET_DISABLED APPWIDGET_DELETED APPWIDGET_UPDATE_OPTIONS APPWIDGET_RESTORED",
    "net": "conn.CONNECTIVITY_CHANGE wifi.STATE_CHANGE wifi.WIFI_STATE_CHANGED wifi.SCAN_RESULTS",
    "bluetooth": "adapter.action.STATE_CHANGED device.action.ACL_CONNECTED device.action.ACL_DISCONNECTED device.action.BOND_STATE_CHANGED",
    "app.action": "NEXT_ALARM_CLOCK_CHANGED SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED",
    "location": "PROVIDERS_CHANGED MODE_CHANGED", "media": "AUDIO_BECOMING_NOISY RINGER_MODE_CHANGED",
}.items() for name in names.split()})
# 시스템이나 다른 앱이 시작하도록 플랫폼 문서가 정한 동작의 이름. 이름이 정확히 같을 때만 적용하고, 앱이 정한 동작이 섞인 컴포넌트에는 적용하지 않는다.
# 문서가 권한을 함께 적도록 한 동작(VIEW_PERMISSION_USAGE 등)은 권한 없이 열려 있으면 취약이므로 넣지 않는다 (주소는 모두 https://developer.android.com 아래)
#   위젯 설정       /develop/ui/compose/glance/configuration (런처가 앱 밖에서 시작)
#   NFC 태그        /develop/connectivity/nfc/nfc (exported="true". targetSdk 37 부터는 DISPATCH_NFC_MESSAGE 권한으로 막아야 한다)
#   알림 설정       /reference/android/app/Notification (INTENT_CATEGORY_NOTIFICATION_PREFERENCES, 노출이 필요하다는 문장은 없음)
#   Health Connect  /health-and-fitness/health-connect/get-started (exported="true")
#   미디어          /media/media3/session/background-playback, /media/legacy/audio/mediabrowserservice (exported="true", 연결할 앱은 코드에서 고른다)
#   Wear OS         /training/wearables/data/events (exported="true")
#   파일 열기       /training/basics/intents/filters (다른 앱이 시작할 화면에 VIEW 와 mimeType 을 적는다)
ACTIVITY_ENTRY_ACTIONS = {
    "android.appwidget.action.APPWIDGET_CONFIGURE": "widget",
    "android.nfc.action.NDEF_DISCOVERED": "nfc", "android.nfc.action.TECH_DISCOVERED": "nfc", "android.nfc.action.TAG_DISCOVERED": "nfc",
    "androidx.health.ACTION_SHOW_PERMISSIONS_RATIONALE": "health",
}
MEDIA_SERVICES = frozenset({"androidx.media3.session.MediaSessionService", "androidx.media3.session.MediaLibraryService",
                            "android.media.browse.MediaBrowserService"})
SERVICE_ENTRY_ACTIONS = {
    "media": MEDIA_SERVICES | {"android.intent.action.MEDIA_BUTTON"},    # 미디어 버튼은 미디어 서비스가 함께 받는 동작이고, 이것만 받는 서비스는 미디어 서비스가 아니다
    "wear": {f"com.google.android.gms.wearable.{name}" for name in ("DATA_CHANGED", "MESSAGE_RECEIVED", "REQUEST_RECEIVED", "CAPABILITY_CHANGED", "CHANNEL_EVENT")},
}
NFC_GUARD_SDK = 37                                                       # 이 targetSdk 부터 NFC 입구를 DISPATCH_NFC_MESSAGE 권한으로 막는다
# 권한으로 막으면 제 기능을 못 하는 입구의 종류 → (요약에 적는 이름, 확인할 것). 다른 앱도 부를 수 있으므로 양호의 근거는 아니다
ENTRIES = {
    "app_link": ("App Link", "링크 값 처리"),
    "link": ("링크·공유", "전달된 값 처리"),
    "file": ("파일 열기", "받은 파일 주소와 내용의 처리(앱 내부 파일의 주소, 파일 이름의 ../ 포함)"),
    "widget": ("위젯 설정", "위젯 설정 화면에서 로그인 없이 보이는 정보와 바꿀 수 있는 설정"),
    "nfc": ("NFC 태그", "태그에서 읽은 것처럼 꾸민 값의 처리"),
    "notification": ("알림 설정", "알림 설정 화면에서 로그인 없이 보이는 정보와 바꿀 수 있는 설정, 노출이 필요한지"),
    "health": ("Health Connect 안내", "안내 화면이 로그인 뒤의 화면으로 이어지는지"),
    "media": ("미디어 연결", "연결을 받아 줄 앱의 확인(onGetSession·onConnect·onGetRoot)과 로그인 없이 넘겨주는 목록"),
    "wear": ("Wear OS 수신", "받은 메시지·데이터의 처리와 재정의한 onBind·onStartCommand"),
    "system": ("시스템 알림", "다른 앱이 직접 보낸 Intent 의 처리와 노출이 필요한지(시스템 알림은 exported=false 로도 수신)"),
}
INTENT_ENTRIES = ("app_link", "link", "system")                          # 요약에는 전달된 값의 확인으로 묶어 적는 입구


def _is_app_link(intent_filter: ET.Element) -> bool:
    """도메인 소유를 확인하는 https 링크(autoVerify)만 받는 intent-filter 인지."""
    names = {tag: {e.get(A + "name") for e in intent_filter.findall(tag)} for tag in ("action", "category")}
    data = intent_filter.findall("data")
    schemes, hosts = ({d.get(A + k) for d in data} - {None, ""} for k in ("scheme", "host"))
    return (bool(_bool(intent_filter.get(A + "autoVerify"))) and names["action"] == {"android.intent.action.VIEW"}
            and names["category"] == {"android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"}
            and "https" in schemes and schemes <= {"http", "https"} and bool(hosts) and "*" not in hosts)


def _actions(intent_filter: ET.Element) -> set[str]:
    return {a.get(A + "name", "") for a in intent_filter.findall("action")}


def _is_link_or_share(intent_filter: ET.Element) -> bool:
    """브라우저가 여는 링크(로그인 결과를 돌려받는 사용자 정의 스킴 포함)나 다른 앱의 공유만 받는 intent-filter 인지."""
    actions = _actions(intent_filter)
    if actions == {"android.intent.action.VIEW"}:
        return (any(c.get(A + "name") == "android.intent.category.BROWSABLE" for c in intent_filter.findall("category"))
                and any(d.get(A + "scheme") for d in intent_filter.findall("data")))
    return bool(actions) and actions <= {"android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"}


def _filter_entry(kind: str, intent_filter: ET.Element) -> str:
    """intent-filter 하나가 여는 입구의 종류(ENTRIES 의 이름). 플랫폼이 정한 입구가 아니면 빈 문자열."""
    actions = _actions(intent_filter)
    if not actions:
        return ""
    if kind == "receiver":
        return "system" if actions <= SYSTEM_BROADCASTS else ""
    if kind == "service":
        return next((entry for entry, names in SERVICE_ENTRY_ACTIONS.items() if actions <= names), "")
    if kind not in ("activity", "activity-alias"):
        return ""
    if _is_link_or_share(intent_filter):
        return "app_link" if _is_app_link(intent_filter) else "link"
    if actions <= {"android.intent.action.VIEW", "android.intent.action.SEND", "android.intent.action.SEND_MULTIPLE"}:
        return "file" if any(d.get(A + "mimeType") for d in intent_filter.findall("data")) else ""
    if actions == {"android.intent.action.MAIN"}:
        return "notification" if any(c.get(A + "name") == "android.intent.category.NOTIFICATION_PREFERENCES" for c in intent_filter.findall("category")) else ""
    kinds = {ACTIVITY_ENTRY_ACTIONS.get(action, "") for action in actions}
    return kinds.pop() if len(kinds) == 1 else ""


def _entry(kind: str, filters: list[ET.Element]) -> tuple[str, ...]:
    """intent-filter 가 모두 플랫폼이 정한 입구이면 그 종류들(ENTRIES 의 이름). 앱이 정한 동작이 하나라도 섞이면 빈 값."""
    kinds = {_filter_entry(kind, f) for f in filters}
    if "" in kinds or "media" in kinds and not any(_actions(f) & MEDIA_SERVICES for f in filters):
        return ()
    return tuple(k for k in ENTRIES if k in kinds and not (k == "app_link" and "link" in kinds))      # 검증하지 않는 링크가 섞이면 링크 입구이다


def _entry_name(c: Component) -> str:
    """요약에 적는 입구의 이름 (예: 위젯 설정 전용 액티비티)."""
    noun = {"service": "서비스", "receiver": "리시버"}.get(c.kind, "액티비티")
    return f"{'·'.join(ENTRIES[k][0] for k in c.entry)} 전용 {noun}"


def load_bools(manifest_path: str | Path) -> dict[str, bool]:
    """매니페스트 옆 res/values*/ 의 <bool> 리소스 → {이름: 값}. 구성별 값이 서로 다르면 단정하지 않고 제외한다."""
    found: dict[str, set[bool | None]] = {}
    for path in sorted(Path(manifest_path).parent.glob("res/values*/*.xml"))[:400]:
        try:
            if path.stat().st_size > 5_000_000 or b"<bool" not in path.read_bytes():
                continue
            for el in ET.parse(str(path)).getroot().findall("bool"):
                found.setdefault(el.get("name", ""), set()).add(_bool(el.text))
        except (OSError, ET.ParseError):
            continue
    return {name: value for name, values in found.items() if len(values) == 1 and (value := next(iter(values))) is not None}


def _int(v: str | None) -> int | None:
    if v is None:
        return None
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def _partial_reason(root: ET.Element, source: str) -> str | None:
    """앱 전체가 아닌 일부 선언만 담은 매니페스트인지: Gradle 병합 전 소스(src/<변형>/), split APK 의 매니페스트."""
    if root.get("split") or root.get("configForSplit") or root.get(A + "isFeatureSplit"):
        return f"split APK 의 매니페스트(split={root.get('split') or root.get('configForSplit') or '-'})"
    built = root.get("platformBuildVersionCode") or root.get(A + "compileSdkVersion")
    parts = Path(source).parts
    if not built and len(parts) >= 3 and parts[-3] == "src" and parts[-1] == "AndroidManifest.xml":
        return "빌드 병합 전 소스 매니페스트(라이브러리 선언·빌드 유형 설정 미반영)"
    return None


def parse_manifest_xml(root: ET.Element, source: str = "", sdk_hint: dict[str, int] | None = None,
                       bools: Any = None) -> ManifestInfo:
    """매니페스트 트리 → ManifestInfo. sdk_hint 는 <uses-sdk> 가 없을 때(apktool 디코딩 결과) 쓰는 {min_sdk, target_sdk},
    bools 는 불리언 리소스 해석 함수(리소스 이름 → bool | None)."""
    info = ManifestInfo(package=root.get("package", ""), source=source, partial=_partial_reason(root, source), split=root.get("split") or "")

    def flag(el: ET.Element, attr: str, label: str) -> bool | None:
        raw = el.get(A + attr)
        value = _bool(raw)
        if raw is not None and value is None:
            value = bools(raw) if bools is not None else None
            if value is None:
                info.unresolved[f"{label}@{attr}"] = raw
        return value

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        info.target_sdk = _int(uses_sdk.get(A + "targetSdkVersion"))
        info.min_sdk = _int(uses_sdk.get(A + "minSdkVersion"))
    # apktool 은 <uses-sdk> 를 제거하고 apktool.yml(sdkInfo) 에 두므로 루트 속성·보조 파일 값으로 보완
    if info.target_sdk is None:
        info.target_sdk = _int(root.get("targetSdkVersion")) or _int(root.get(A + "targetSdkVersion"))
    if sdk_hint:
        if info.target_sdk is None and sdk_hint.get("target_sdk") is not None:
            info.target_sdk = int(sdk_hint["target_sdk"])
        if info.min_sdk is None and sdk_hint.get("min_sdk") is not None:
            info.min_sdk = int(sdk_hint["min_sdk"])
    for p in root.findall("uses-permission") + root.findall("uses-permission-sdk-23"):
        name = p.get(A + "name")
        if name:
            info.permissions.append(name)
    for p in root.findall("permission"):
        name = p.get(A + "name")
        if name:
            info.declared_permissions[name] = p.get(A + "protectionLevel") or "normal"
    app = root.find("application")
    if app is None:
        return info
    info.has_application = True
    meta_data = {m.get(A + "name"): m.get(A + "resource") or m.get(A + "value") for m in app.findall("meta-data")}
    info.split_required = bool(root.get(A + "requiredSplitTypes") or _bool(root.get(A + "isSplitRequired")) or _bool(app.get(A + "isSplitRequired"))
                               or _bool(meta_data.get("com.android.vending.splits.required")))
    info.split_types = root.get(A + "requiredSplitTypes") or ""
    info.splits_ref = meta_data.get("com.android.vending.splits")
    info.debuggable = flag(app, "debuggable", "application")
    info.allow_backup = flag(app, "allowBackup", "application")
    info.cleartext = flag(app, "usesCleartextTraffic", "application")
    info.direct_boot = any(_bool(el.get(A + "directBootAware")) for el in app.iter()) or bool(
        _bool(app.get(A + "defaultToDeviceProtectedStorage")))
    info.network_security_config = app.get(A + "networkSecurityConfig") is not None
    info.network_security_config_ref = app.get(A + "networkSecurityConfig")
    info.data_extraction_rules = app.get(A + "dataExtractionRules")
    info.full_backup_content = app.get(A + "fullBackupContent")
    info.app_permission = app.get(A + "permission")
    info.app_enabled = flag(app, "enabled", "application")
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app.findall(kind):
            name = el.get(A + "name", "")
            filters = el.findall("intent-filter")
            exported_attr = flag(el, "exported", name)
            is_launcher = kind in ("activity", "activity-alias") and any(_opened_by_launcher(f) for f in filters)
            schemes: list[str] = []
            hosts: list[str] = []
            autoverify = False
            for f in filters:
                if _bool(f.get(A + "autoVerify")):
                    autoverify = True
                for d in f.findall("data"):
                    s = d.get(A + "scheme")
                    h = d.get(A + "host")
                    if s and s not in schemes:
                        schemes.append(s)
                    if h and h not in hosts:
                        hosts.append(h)
            grants: list[dict[str, str]] = []
            for g in el.findall("grant-uri-permission"):
                attrs = {k: g.get(A + k) for k in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "pathSuffix")}
                grants.append({k: v for k, v in attrs.items() if v is not None})
            meta: dict[str, str] = {}
            for md in el.findall("meta-data"):
                mname = md.get(A + "name")
                if mname:
                    meta[mname] = md.get(A + "resource") or md.get(A + "value") or ""
            if exported_attr is None:
                # exported 미지정: intent-filter 가 있으면 기본 exported (targetSdk < 31 에서 허용).
                # provider 는 targetSdk < 17 일 때만 기본 exported (PackageParser 규칙); targetSdk 미확인이면 exported 로 보지 않음
                exported = bool(filters) or (kind == "provider" and info.target_sdk is not None and info.target_sdk < 17)
            else:
                exported = exported_attr
            info.components.append(Component(
                kind=kind, name=name, exported=exported, explicit=exported_attr is not None,
                has_intent_filter=bool(filters), permission=el.get(A + "permission"),
                is_launcher=is_launcher, schemes=schemes, hosts=hosts, autoverify=autoverify,
                actions=sorted(set().union(*map(_actions, filters))), entry=_entry(kind, filters),
                authorities=el.get(A + "authorities"),
                grant_uri_permissions=bool(_bool(el.get(A + "grantUriPermissions"))),
                grant_uri_patterns=grants, read_permission=el.get(A + "readPermission"),
                write_permission=el.get(A + "writePermission"), meta_data=meta, enabled=flag(el, "enabled", name),
            ))
    return info


_APKTOOL_SDK = {"min_sdk": re.compile(r"(?m)^[^\S\n]*minSdkVersion:\s*['\"]?(\d+)"),
                "target_sdk": re.compile(r"(?m)^[^\S\n]*targetSdkVersion:\s*['\"]?(\d+)")}
_GRADLE_SDK = {"min_sdk": re.compile(r"\bminSdk(?:Version)?(?:\s*[=(]\s*|\s+)(\d+)"),
               "target_sdk": re.compile(r"\btargetSdk(?:Version)?(?:\s*[=(]\s*|\s+)(\d+)")}


def sdk_hints(manifest_path: str | Path | None, source_dir: str | Path | None = None) -> tuple[dict[str, int], str | None]:
    """apktool.yml(sdkInfo) 또는 build.gradle(.kts) 에서 min/targetSdk 보조 정보 읽기. 반환: ({min_sdk, target_sdk}, 출처 경로).

    apktool.yml 은 `!!brut.androlib.meta.MetaInfo` 태그 때문에 yaml.safe_load 가 실패하므로 정규식으로 읽는다.
    """
    cands: list[tuple[Path, dict[str, re.Pattern[str]]]] = []
    if manifest_path:
        cands.append((Path(manifest_path).parent / "apktool.yml", _APKTOOL_SDK))
    if source_dir:
        sd = Path(source_dir)
        cands += [(sd / "apktool.yml", _APKTOOL_SDK), (sd.parent / "apktool.yml", _APKTOOL_SDK)]
        for name in ("build.gradle", "build.gradle.kts"):
            cands += [(sd / name, _GRADLE_SDK), (sd / "app" / name, _GRADLE_SDK)]
            try:
                cands += [(p, _GRADLE_SDK) for p in sorted(sd.glob(f"*/{name}"))[:10]]
            except OSError:
                pass
    for path, patterns in cands:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        found = {k: int(m.group(1)) for k, rx in patterns.items() if (m := rx.search(text))}
        if found:
            return found, str(path)
    return {}, None


def load_manifest_from_xml(path: str | Path, source_dir: str | Path | None = None) -> ManifestInfo:
    root = ET.parse(str(path)).getroot()
    uses_sdk = root.find("uses-sdk")
    hints: dict[str, int] = {}
    hint_src: str | None = None
    if uses_sdk is None or uses_sdk.get(A + "targetSdkVersion") is None or uses_sdk.get(A + "minSdkVersion") is None:
        hints, hint_src = sdk_hints(path, source_dir)
    before = (None, None)
    if uses_sdk is not None:
        before = (_int(uses_sdk.get(A + "targetSdkVersion")), _int(uses_sdk.get(A + "minSdkVersion")))
    values: dict[str, bool] | None = None

    def bools(raw: str) -> bool | None:
        nonlocal values
        if not raw.startswith("@"):
            return None
        if values is None:                                # 참조가 있을 때만 리소스를 읽는다
            values = load_bools(path)
        return values.get(resource_name(raw) or "")

    info = parse_manifest_xml(root, source=str(path), sdk_hint=hints, bools=bools)
    if hint_src and (info.target_sdk, info.min_sdk) != before:
        info.sdk_source = hint_src
    return info


def _silence_androguard() -> None:
    """androguard 는 loguru 기본 설정으로 DEBUG 로그를 stderr 에 쓴다 (APK 1개에 약 2만 줄) → serve 콘솔에 섞이지 않게 끈다."""
    try:
        from loguru import logger
    except ImportError:
        return
    logger.disable("androguard")


def open_apk_manifest(path: str | Path) -> tuple[Any, ET.Element]:
    """androguard APK 객체와 디코딩한 매니페스트 루트. androguard 가 없으면 RuntimeError."""
    try:
        from androguard.core.apk import APK  # type: ignore
    except ImportError as e:  # pragma: no cover - 선택 의존성
        raise RuntimeError("APK 분석에 androguard 필요 (x-raygun 폴더에서 pip install -e '.[apk]')") from e
    _silence_androguard()
    apk = APK(str(path))
    xml = apk.get_android_manifest_xml()
    from lxml import etree  # androguard 의존성
    return apk, ET.fromstring(etree.tostring(xml))


def load_manifest_from_apk(path: str | Path) -> ManifestInfo:
    apk, root = open_apk_manifest(path)

    def bools(raw: str) -> bool | None:
        """컴파일된 참조(@7F050001)를 resources.arsc 에서 해석. 구성별 값이 다르거나 해석하지 못하면 None."""
        try:
            configs = apk.get_android_resources().get_resolved_res_configs(int(raw.lstrip("@").rsplit(":", 1)[-1], 16))
            values = {_bool(str(value)) for _config, value in configs}
        except Exception:  # noqa: BLE001 - 리소스 없는 APK, 난독화된 참조
            return None
        return values.pop() if len(values) == 1 else None

    info = parse_manifest_xml(root, source=str(path), bools=bools)
    if info.target_sdk is None:
        try:
            info.target_sdk = _int(apk.get_target_sdk_version())
        except Exception:
            pass
    if info.min_sdk is None:
        try:
            info.min_sdk = _int(apk.get_min_sdk_version())
        except Exception:
            pass
    if not info.package:
        info.package = apk.get_package() or ""
    return info


def _resolve_project_relative(path: str, anchors: list[str | None]) -> str:
    """프로젝트 파일 기준 상대 경로를 절대 경로로. 설정 로더가 target.manifest/source_dir/apk 는 절대 경로로 바꾸므로, 그 상위
    디렉터리들 중 상대 경로가 실제로 존재하는 곳(프로젝트 디렉터리)을 찾는다. 못 찾으면 원문 그대로 (호출자가 경로 없음 오류)."""
    candidate = Path(path).expanduser()
    if candidate.is_absolute() or candidate.is_file():
        return str(candidate)
    for anchor in anchors:
        if not anchor:
            continue
        for parent in Path(anchor).resolve().parents:
            if (parent / candidate).is_file():
                return str(parent / candidate)
    return path


def extra_manifest_paths(target: Any) -> list[str]:
    """target.extra.manifests: feature split(동적 기능 모듈) 의 디코딩된 AndroidManifest.xml 경로 목록 (문자열 하나도 허용).

    xraygun pull --update 는 프로젝트 기준 상대 경로를 기록하므로 manifest/source_dir/apk 의 상위 디렉터리에서 상대 경로를 해석한다.
    """
    extra = getattr(target, "extra", None)
    raw = extra.get("manifests") if isinstance(extra, dict) else None
    if not raw:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"target.extra.manifests 는 경로 목록이어야 함: {raw!r}")
    anchors = [getattr(target, "manifest", None), getattr(target, "source_dir", None), getattr(target, "apk", None)]
    return [_resolve_project_relative(str(p).strip(), anchors) for p in raw if str(p).strip()]


def merge_manifest(base: ManifestInfo, extra: ManifestInfo) -> None:
    """feature split 매니페스트의 컴포넌트·권한·선언 권한을 base 에 병합 (같은 종류·이름의 컴포넌트는 base 우선)."""
    seen = {(c.kind, c.name) for c in base.components}
    for c in extra.components:
        if (c.kind, c.name) not in seen:
            base.components.append(c)
            seen.add((c.kind, c.name))
    for perm in extra.permissions:
        if perm not in base.permissions:
            base.permissions.append(perm)
    for name, level in extra.declared_permissions.items():
        base.declared_permissions.setdefault(name, level)
    base.unresolved.update({k: v for k, v in extra.unresolved.items() if not k.startswith("application@")})
    base.extra_sources.append(extra.source)


_SPLIT_ROOT_RX = re.compile(r"<manifest\b[^>]*?\bsplit\s*=\s*[\"'](?!config\.)([^\"']+)")


def nested_manifests(source_dir: str | Path | None) -> list[Path]:
    """source_dir 바로 아래 폴더의 디코딩된 매니페스트 (xraygun pull 이 APK 마다 만드는 apktool_<이름>/, jadx_<이름>/resources/)."""
    try:
        folders = sorted(d for d in Path(source_dir).iterdir() if d.is_dir()) if source_dir else []
    except OSError:
        return []
    return [m for d in folders for m in (d / "AndroidManifest.xml", d / "resources" / "AndroidManifest.xml") if m.is_file()]


def _split_manifests(target: Any, given: Iterable[str]) -> list[str]:
    """extra.manifests 에 없지만 source_dir 에 함께 디컴파일되어 있는 feature split 의 매니페스트 (split 이름마다 하나)."""
    known = {os.path.normcase(os.path.abspath(p)) for p in given}
    names: set[str] = set()
    out: list[str] = []
    for path in nested_manifests(getattr(target, "source_dir", None)):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                m = _SPLIT_ROOT_RX.search(f.read(8192))
        except OSError:
            continue
        if m and os.path.normcase(os.path.abspath(path)) in known:
            names.add(m.group(1))
        elif m and m.group(1) not in names:
            names.add(m.group(1))
            out.append(str(path))
    return out


def _split_gap(ctx: CheckContext, info: ManifestInfo, splits: set[str]) -> str | None:
    """base 가 요구하지만 매니페스트를 확보하지 못한 feature split. ABI·언어·밀도 split 에는 컴포넌트·권한 선언이 없다.

    모듈 이름은 split 목록 리소스나 base.apk 옆에 추출된 APK 이름에서 읽고, 어느 쪽도 없으면 feature split 의 유무를 알 수 없다고 본다."""
    if not info.split_required and not info.splits_ref:
        return None
    modules: set[str] | None = None
    if (path := find_res_xml(ctx, info.splits_ref)) is not None:
        try:
            modules = {m.get("name") for m in ET.parse(str(path)).getroot().iter("module") if m.get("name")}
        except (ET.ParseError, OSError):
            modules = None
    if modules is None and ctx.target.apk:
        siblings = [p.stem for p in Path(ctx.target.apk).parent.glob("split_*.apk")]
        if siblings:
            modules = {s.removeprefix("split_") for s in siblings if not s.startswith("split_config.")}
    if modules is None:
        return None if splits else "split APK 가 필요한 base 이나 feature split 의 유무 미확인"
    missing = sorted(modules - splits)
    return f"매니페스트를 확보하지 못한 feature split {len(missing)}개({', '.join(missing[:4])})" if missing else None


def load_manifest(ctx: CheckContext):
    """컨텍스트에서 매니페스트를 로드. (ManifestInfo | None, skip/error 결과)

    target.manifest(디코딩 XML) 또는 target.apk 의 base 매니페스트에 feature split 매니페스트(target.extra.manifests 와 source_dir 에 함께
    디컴파일된 것)의 컴포넌트를 병합한다. 결과는 (경로, mtime) 기준으로 플러그인 상태에 캐시한다.
    """
    t = ctx.target
    if t.platform != "android":
        return None, skipped("Android 대상에서만 수행")
    try:
        extras = extra_manifest_paths(t)
    except ValueError as e:
        return None, errored(f"매니페스트 설정 오류: {e}")
    extras += _split_manifests(t, extras)
    cache = ctx.state.get("_manifest_cache")
    base_src = t.manifest or t.apk
    src = (base_src, tuple(extras))
    mtimes = tuple(_mtime(p) for p in (base_src, *extras))
    if cache and cache.get("src") == src and cache.get("mtime") == mtimes:
        return cache["info"], None
    splits: set[str] = set()
    try:
        if t.manifest and Path(t.manifest).exists():
            info = load_manifest_from_xml(t.manifest, source_dir=t.source_dir)
        elif t.apk and Path(t.apk).exists():
            info = load_manifest_from_apk(t.apk)
        else:
            return None, skipped("target.manifest(디코딩된 XML) 또는 target.apk 경로가 설정되지 않음")
        for extra_path in extras:
            if not Path(extra_path).is_file():
                return None, errored(f"target.extra.manifests 경로 없음: {extra_path} → feature split 의 apktool 출력 AndroidManifest.xml 경로 확인")
            split = load_manifest_from_xml(extra_path, source_dir=t.source_dir)
            splits.add(split.split)
            merge_manifest(info, split)
        info.split_gap = _split_gap(ctx, info, splits)
    except Exception as e:  # noqa: BLE001
        return None, errored(f"매니페스트 분석 실패: {e}")
    if info.extra_sources:
        info.source = f"{info.source} (+split manifest {len(info.extra_sources)}개)"
    ctx.state["_manifest_cache"] = {"src": src, "mtime": mtimes, "info": info}
    return info, None


def manifest_gap(info: ManifestInfo) -> tuple[str, str] | None:
    """선언이 없다는 결과를 근거로 쓸 수 없는 매니페스트이면 (이유, 조치). 온전한 매니페스트이면 None."""
    if info.partial:
        return info.partial, "릴리스 APK 의 디코딩된 base 매니페스트로 재점검"
    if not info.has_application:
        return "<application> 요소 없음", "디코딩된 AndroidManifest.xml 전체를 확보하여 재점검"
    if not info.components:
        return "컴포넌트 선언 0개", "디코딩된 AndroidManifest.xml 전체를 확보하여 재점검"
    if info.split_gap:
        return info.split_gap, "xraygun pull --decompile 로 모든 split APK 의 매니페스트를 확보하여 재점검"
    return None


def unresolved_text(info: ManifestInfo, *attrs: str) -> str:
    """해석하지 못한 <application> 속성을 "debuggable=@bool/x" 형식으로 나열 (없으면 빈 문자열)."""
    return ", ".join(f"{a}={info.unresolved[k]}" for a in attrs if (k := f"application@{a}") in info.unresolved)


def _mtime(p: str | None) -> float | None:
    try:
        return Path(p).stat().st_mtime if p else None
    except OSError:
        return None


# --- 리소스(res/xml) 탐색 ------------------------------------------------------

_RES_SKIP_DIRS = {".git", "node_modules", "__pycache__", "assets", "lib", "libs", "kotlin", "original", "unknown",
                  "META-INF", "sources", "build"}
_RES_MAX_DIRS = 20000


def resource_name(ref: str | None) -> str | None:
    """"@xml/name", "@com.pkg:xml/name", "res/xml/name.xml" → "name"."""
    if not ref:
        return None
    s = str(ref).strip()
    if s.startswith("@"):
        s = s[1:]
        if ":" in s:
            s = s.split(":", 1)[1]
        if "/" in s:
            s = s.split("/", 1)[1]
    s = s.rsplit("/", 1)[-1]
    if s.endswith(".xml"):
        s = s[:-4]
    return s or None


def resource_roots(ctx: CheckContext) -> list[str]:
    """res/xml 탐색 기준 디렉터리: 매니페스트 디렉터리, extra.res_dir, source_dir(및 sources/src 의 상위)."""
    t = ctx.target
    cands: list[str] = []
    if t.manifest:
        cands.append(str(Path(t.manifest).parent))
    extra_res = t.extra.get("res_dir") if isinstance(t.extra, dict) else None
    if extra_res:
        cands.append(str(extra_res))
    if t.source_dir:
        sd = Path(t.source_dir)
        cands.append(str(sd))
        if sd.name in ("sources", "src", "java", "smali"):
            cands.append(str(sd.parent))
    roots: list[str] = []
    for c in cands:
        if c not in roots and Path(c).is_dir():
            roots.append(c)
    return roots


def find_res_xml(ctx: CheckContext, ref: str | None) -> Path | None:
    """매니페스트 속성값 "@xml/<name>" 에 해당하는 <name>.xml 을 xml 디렉터리(res/xml, resources/res/xml)에서 탐색."""
    name = resource_name(ref)
    if not name:
        return None
    target = f"{name}.xml"
    for root in resource_roots(ctx):
        direct = Path(root) / "res" / "xml" / target
        if direct.is_file():
            return direct
        visited = 0
        for dirpath, dirnames, filenames in os.walk(root):
            visited += 1
            if visited > _RES_MAX_DIRS:
                break
            dirnames[:] = [d for d in dirnames if d not in _RES_SKIP_DIRS and not d.startswith("smali")]
            if os.path.basename(dirpath) == "xml" and target in filenames:
                return Path(dirpath) / target
    return None


# --- 백업 규칙(fullBackupContent / dataExtractionRules) ---------------------------

BACKUP_DOMAINS = ("root", "file", "database", "sharedpref", "external")     # 앱 데이터 디렉터리 도메인
DEVICE_BACKUP_DOMAINS = tuple(f"device_{d}" for d in BACKUP_DOMAINS[:4])       # 기기 암호화 저장소 도메인 (directBootAware 앱)
SECTION_LABELS = {"cloud-backup": "클라우드 백업", "device-transfer": "기기 간 전송(D2D)",
                  "cross-platform-transfer": "다른 플랫폼 전송", "full-backup-content": "Auto Backup"}


def section_policy(section: dict[str, Any] | None, domains: tuple[str, ...] = BACKUP_DOMAINS) -> tuple[str, str]:
    """백업 규칙 한 섹션의 효력: (none|partial|all, 설명). none 은 모든 도메인이 통째로 제외된 경우뿐이다.

    섹션이 없거나 규칙이 비면 no_backup·cache 를 뺀 전체가 대상이다. 도메인별로 따로 순회하므로 root 제외만으로는
    files·databases·shared_prefs 가 제외되지 않는다.
    """
    if section is None:
        return "all", "섹션 미선언 → 전체 허용 (no_backup·cache 제외)"
    includes, excludes = section["includes"], section["excludes"]
    if includes:
        return "partial", f"include {len(includes)}개 경로만 허용, exclude {len(excludes)}개"
    if not excludes:
        return "all", "규칙 없음 → 전체 허용 (no_backup·cache 제외)"
    whole = {d for d, p, flags in excludes if not flags and p.strip().strip("/") in ("", ".")}
    left = [d for d in domains if d not in whole]
    if not left:
        return "none", "전 도메인 제외 → 전송 대상 없음"
    return "partial", f"exclude {len(excludes)}개 경로 외 허용 (전체 제외되지 않은 도메인: {', '.join(left)})"


def parse_backup_rules(path: str | Path) -> dict[str, Any]:
    """백업 규칙 XML → {"kind": 루트 태그, "includes": [...], "excludes": [...], "flags": [...], "sections": {섹션: 규칙}}."""
    root = ET.parse(str(path)).getroot()
    includes: list[str] = []
    excludes: list[str] = []
    flags: list[str] = []
    sections: dict[str, dict[str, Any]] = {}
    for section in root.iter():
        if section.tag in SECTION_LABELS:
            platform = section.get("platform")
            key = f"{section.tag}[{platform}]" if platform else section.tag
            sections.setdefault(key, {"includes": [], "excludes": []})
        else:
            key = None
        if section.tag == "cloud-backup" and section.get("disableIfNoEncryptionCapabilities") is not None:
            flags.append(f"cloud-backup disableIfNoEncryptionCapabilities={section.get('disableIfNoEncryptionCapabilities')}")
        for rule in list(section):
            if rule.tag not in ("include", "exclude"):
                continue
            desc = f"[{section.tag}] domain={rule.get('domain') or '?'} path={rule.get('path') or '.'}"
            if rule.get("requireFlags"):
                desc += f" requireFlags={rule.get('requireFlags')}"
            (includes if rule.tag == "include" else excludes).append(desc)
            if key is not None:
                sections[key]["includes" if rule.tag == "include" else "excludes"].append(
                    (rule.get("domain") or "?", rule.get("path") or "", rule.get("requireFlags") or ""))
    return {"kind": root.tag, "includes": includes, "excludes": excludes, "flags": flags, "sections": sections}


# --- 권한 보호 수준 ------------------------------------------------------------

_LEVEL_BY_NUM = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}


def protection_level(info: ManifestInfo, permission: str) -> str | None:
    """매니페스트에 선언된 <permission> 의 protectionLevel. 선언이 없으면 이름이 확실한 플랫폼 권한만 수준을 알고, 그 밖의 권한은 None."""
    raw = info.declared_permissions.get(permission)
    if raw is None:
        if permission in PLATFORM_SIGNATURE_PERMISSIONS:
            return "signature"
        if permission in RUNTIME_DANGEROUS_PERMISSIONS:
            return "dangerous"
        return "normal" if permission in PLATFORM_NORMAL_PERMISSIONS else None
    raw = raw.strip()
    if not raw:
        return "normal"
    base = raw.split("|")[0].strip()
    try:
        num = int(base, 16) if base.lower().startswith("0x") else int(base)
    except ValueError:
        return raw
    level = _LEVEL_BY_NUM.get(num & 0xF, raw)
    flags = num & ~0xF
    return level + (f"|0x{flags:x}" if flags else "")


def is_weak_level(level: str | None) -> bool:
    return level is not None and level.split("|")[0].strip().lower() in ("normal", "dangerous")


def is_broad_grant(pattern: dict[str, str]) -> bool:
    """<grant-uri-permission> 이 전체 경로를 허용하는지 (pathPattern=".*", pathPrefix="/" 등)."""
    pat = pattern.get("pathPattern") or pattern.get("pathAdvancedPattern")
    if pat is not None and re.fullmatch(r"/?\.\*", pat.strip()):
        return True
    prefix = pattern.get("pathPrefix")
    if prefix is not None and prefix.strip() in ("", "/"):
        return True
    return False


# --- 플러그인 ---------------------------------------------------------------

@register("manifest.debuggable", "android:debuggable 설정 여부", ("android",))
def check_debuggable(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    if info.debuggable:
        return failed("android:debuggable=\"true\" 설정 → 디버거 연결·run-as 로 내부 데이터 접근 가능",
                      [f"{info.source}: <application android:debuggable=\"true\">"])
    ev = [f"{info.source}: debuggable={info.debuggable}"]
    if ref := unresolved_text(info, "debuggable"):
        return review(f"{ref} 참조 값 미해석 → res/values 의 bool 리소스 또는 설치된 앱의 DEBUGGABLE 플래그 확인", ev)
    if info.debuggable is None and (info.partial or not info.has_application):
        reason = info.partial or "<application> 요소 없음"
        return review(f"debuggable 미지정, {reason} → 릴리스 APK 의 매니페스트로 확인", ev)
    return passed("android:debuggable 비활성 → 디버거 연결·run-as 접근 차단", ev)


def _load_rules(ctx: CheckContext, attr: str, ref: str, ev: list[str]) -> dict[str, Any] | None:
    """백업 규칙 파일을 찾아 분석하고 증적을 추가. 파일이 없으면 None, 분석 실패는 ET.ParseError·OSError."""
    path = find_res_xml(ctx, ref)
    if path is None:
        return None
    rules = parse_backup_rules(path)
    ev.append(f"규칙 파일: {path} (<{rules['kind']}>, {attr})")
    ev += rules["flags"]
    ev += [f"include {d}" for d in rules["includes"]] + [f"exclude {d}" for d in rules["excludes"]]
    if not rules["includes"] and not rules["excludes"]:
        ev.append("include/exclude 규칙 없음 → 전체 데이터가 백업 대상")
    return {**rules, "file": str(path)}


def _backup_channels(info: ManifestInfo, rules: dict[str, Any] | None) -> tuple[dict[str, str], list[str]]:
    """전송 경로별 효력: ({경로: none|partial|all}, 증적). rules 는 dataExtractionRules 분석 결과 (없거나 미확인이면 None).

    allowBackup=false 는 targetSdk 30 이하에서 모든 경로를 막지만, 31 이상은 제조사에 따라 기기 간 전송을 막지 못하고
    adb backup 대상 여부는 debuggable 값으로만 정해진다 (Android 12 동작 변경).
    """
    modern = info.target_sdk is None or info.target_sdk >= 31
    off = info.allow_backup is False
    sections = (rules or {}).get("sections", {})
    domains = BACKUP_DOMAINS + (DEVICE_BACKUP_DOMAINS if info.direct_boot else ())
    policy: dict[str, str] = {}
    lines: list[str] = []
    for key in ("cloud-backup", "device-transfer"):
        if off and (key == "cloud-backup" or not modern):
            policy[key], text = "none", "allowBackup=false → 차단"
        elif rules is None:
            policy[key], text = "all", "적용되는 dataExtractionRules 규칙 없음 → 전체 허용"
        else:
            policy[key], text = section_policy(sections.get(key), domains)
        if off and key == "device-transfer" and modern and policy[key] != "none":
            text += ", allowBackup=false 로 차단되지 않는 제조사 기기 존재"
        lines.append(f"{key}({SECTION_LABELS[key]}): {text}")
    for key, section in sections.items():
        if key.startswith("cross-platform-transfer"):
            policy[key], text = section_policy(section, domains)
            lines.append(f"{key}({SECTION_LABELS['cross-platform-transfer']}): {text}")
    if info.debuggable and modern:
        policy["adb"], text = "all", "debuggable 앱 → targetSdk 31 이상이면 allowBackup 값과 무관하게 대상"
    elif off:
        policy["adb"], text = "none", "allowBackup=false → 차단"
    elif info.target_sdk is None:
        policy["adb"], text = "partial", "targetSdk 30 이하이면 대상, 31 이상 비디버그 앱이면 비대상"
    elif modern:
        policy["adb"], text = "none", "targetSdk 31 이상 비디버그 앱 → 비대상 (Android 12 이상 기기)"
    else:
        policy["adb"], text = "all", "targetSdk 30 이하, allowBackup 허용 → 대상"
    lines.append(f"adb backup: {text}")
    return policy, lines


@register("manifest.allow_backup", "android:allowBackup 설정과 백업 규칙(dataExtractionRules/fullBackupContent)", ("android",))
def check_allow_backup(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    target = info.target_sdk  # None 이면 미확인 (0 으로 간주하지 않음)
    ev = [f"{info.source}: allowBackup={'미지정' if info.allow_backup is None else str(info.allow_backup).lower()}, "
          f"targetSdk={info.target_sdk_text}" + (f" ({info.sdk_source})" if info.sdk_source else "") + ", "
          f"dataExtractionRules={info.data_extraction_rules or '-'}, fullBackupContent={info.full_backup_content or '-'}"]
    if ref := unresolved_text(info, "allowBackup"):
        return review(f"{ref} 참조 값 미해석 → res/values 의 bool 리소스에서 실제 값 확인", ev)
    if not info.has_application:
        return review("<application> 요소 없음 → 디코딩된 AndroidManifest.xml 전체를 확보하여 재점검", ev)
    if info.allow_backup is False:
        return _backup_disabled(ctx, info, ev)
    state = 'android:allowBackup="true" 설정' if info.allow_backup else "android:allowBackup 미지정(기본값 true)"
    # targetSdk 31 이상(또는 미확인)은 dataExtractionRules 가 우선, 30 이하는 fullBackupContent 가 우선
    if target is None or target >= 31:
        candidates = [("dataExtractionRules", info.data_extraction_rules), ("fullBackupContent", info.full_backup_content)]
    else:
        candidates = [("fullBackupContent", info.full_backup_content), ("dataExtractionRules", info.data_extraction_rules)]
    # fullBackupContent="true" 는 규칙 없음과 같고, "false" 는 Auto Backup 비활성 (참조가 아닌 불리언 값)
    legacy_off = _bool(info.full_backup_content) is False
    attr, ref = next(((a, v) for a, v in candidates if v and _bool(v) is None), (None, None))
    if not ref:
        policy, lines = _backup_channels(info, None)
        if legacy_off:
            return review(f'{state}, fullBackupContent="false" → Android 11 이하 Auto Backup 비활성, dataExtractionRules 없는 '
                          "Android 12 이상 기기의 전송 범위 수동 확인", ev + lines, channels=policy)
        paths = "·".join((["adb backup"] if policy["adb"] != "none" else []) + ["클라우드 백업"]
                         + (["기기 간 전송"] if target is None or target >= 31 else []))
        return failed(f"{state}, 백업 규칙 없음 → {paths}으로 shared_prefs·databases 등 앱 데이터 전체 추출 가능", ev + lines, channels=policy)
    if target is None:
        ev.append("targetSdk 미확인(apktool.yml·build.gradle 없음) → 규칙 적용 범위(fullBackupContent: 30 이하, dataExtractionRules: 31 이상) 수동 확인")
    elif target >= 31 and attr == "fullBackupContent":
        ev.append("targetSdk 31 이상에서 fullBackupContent 만 선언 → 기기 간 전송에는 미적용, dataExtractionRules 로 전환 권장")
    elif target < 31 and attr == "dataExtractionRules":
        ev.append("dataExtractionRules 는 Android 12 이상에서만 적용 → 하위 버전 기기에서는 전체 백업 허용")
    if attr == "dataExtractionRules" and not info.full_backup_content and (info.min_sdk is None or info.min_sdk < 31):
        ev.append("fullBackupContent 미선언 → Android 11 이하 기기에서는 전체 백업 허용")
    try:
        rules = _load_rules(ctx, attr, ref, ev)
        # 두 규칙이 모두 있으면 나머지 하나도 다른 OS 구간의 근거로 남긴다
        for other, value in candidates:
            if rules is not None and other != attr and value and _bool(value) is None and _load_rules(ctx, other, value, ev) is None:
                ev.append(f"{other}={value} 규칙 파일 미확인 → res/xml 수동 확인")
    except (ET.ParseError, OSError) as e:
        return errored(f"백업 규칙 파일 분석 실패: {ref}: {e}", ev)
    if rules is None:
        return review(f"{state}, {attr}={ref} 참조되나 규칙 파일 미확인 → res/xml 규칙의 exclude 범위 수동 확인",
                      ev + [f"탐색 경로: {', '.join(resource_roots(ctx)) or '-'}"])
    policy, lines = _backup_channels(info, rules if attr == "dataExtractionRules" else None)
    if attr == "fullBackupContent":
        policy["cloud-backup"], text = section_policy(rules["sections"].get("full-backup-content"))
        lines[0] = f"cloud-backup({SECTION_LABELS['cloud-backup']}): fullBackupContent {text}"
        if target is not None and target < 31:
            policy["device-transfer"] = policy["cloud-backup"]
            lines[1] = f"device-transfer({SECTION_LABELS['device-transfer']}): fullBackupContent {text}"
    ev += lines
    n_ex, n_in = len(rules["excludes"]), len(rules["includes"])
    full = [SECTION_LABELS[k] for k in ("cloud-backup", "device-transfer") if policy[k] == "all"]
    opened = f", {'·'.join(full)} 전체 허용" if full else ""
    return review(f"{state}, {attr} 규칙 적용(exclude {n_ex}개, include {n_in}개){opened} → 제외 목록이 인증 토큰·개인정보 저장 파일을 포함하는지 확인",
                  ev, excludes=rules["excludes"], includes=rules["includes"], rules_file=rules["file"], channels=policy)


def _backup_disabled(ctx: CheckContext, info: ManifestInfo, ev: list[str]) -> Any:
    """allowBackup="false" 인 앱의 판정: 기기 간 전송까지 막힌 것이 확인되어야 양호."""
    rules = None
    ref = info.data_extraction_rules
    if ref and (info.target_sdk is None or info.target_sdk >= 31):
        try:
            rules = _load_rules(ctx, "dataExtractionRules", ref, ev)
        except (ET.ParseError, OSError) as e:
            return errored(f"백업 규칙 파일 분석 실패: {ref}: {e}", ev)
        if rules is None:
            ev.append(f"dataExtractionRules={ref} 규칙 파일 미확인, 탐색 경로: {', '.join(resource_roots(ctx)) or '-'}")
    policy, lines = _backup_channels(info, rules)
    ev += lines
    state = 'android:allowBackup="false" 설정'
    if policy["device-transfer"] != "none":
        sdk = "targetSdk 미확인" if info.target_sdk is None else f"targetSdk {info.target_sdk}"
        why = ("dataExtractionRules 규칙 파일 미확인" if ref and rules is None else "dataExtractionRules 없음" if not ref
               else "device-transfer 섹션이 일부만 제외" if policy["device-transfer"] == "partial" else "device-transfer 제외 규칙 없음")
        return review(f"{state}, {sdk}, {why} → 클라우드 백업은 차단, 제조사에 따라 기기 간 전송(D2D)은 허용, 전송 대상 파일 수동 확인",
                      ev, channels=policy)
    if policy["adb"] != "none":
        return review(f"{state}, debuggable 앱 → adb backup 으로 앱 데이터 추출 가능 여부 확인", ev, channels=policy)
    if other := [k for k, v in policy.items() if k.startswith("cross-platform-transfer") and v != "none"]:
        return review(f"{state}, {', '.join(other)} 섹션이 {'전체' if policy[other[0]] == 'all' else '일부'} 허용 → "
                      "다른 플랫폼 기기로의 전송에 allowBackup 이 적용되는지 확인되지 않음, 전 도메인 제외 여부 확인", ev, channels=policy)
    if rules is None:
        return passed(f"{state}, targetSdk {info.target_sdk} → adb backup·클라우드 백업·기기 간 전송 대상 제외", ev, channels=policy)
    return passed(f"{state}, device-transfer 전 도메인 제외 → 클라우드 백업·기기 간 전송 대상 제외", ev, channels=policy)


@register("manifest.cleartext", "평문(HTTP) 통신 허용 여부", ("android",))
def check_cleartext(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    # Android 7.0 부터는 NSC 가 있으면 usesCleartextTraffic 을 읽지 않는다. 평문 허용 여부는 NSC 를 읽는 manifest.nsc 가 판정한다
    ignored = info.network_security_config and info.min_sdk is not None and info.min_sdk >= 24
    ev = [f"usesCleartextTraffic={info.cleartext}{'(미적용)' if ignored else ''}, networkSecurityConfig={info.network_security_config}, "
          f"targetSdk={info.target_sdk_text}" + (f" ({info.sdk_source})" if info.sdk_source else "")]
    if ignored:
        return supported(f"networkSecurityConfig 사용, minSdk {info.min_sdk} → usesCleartextTraffic 값은 적용되지 않음, 평문 허용 여부는 NSC 분석 결과로 확정", ev)
    if info.cleartext and info.network_security_config:
        return review(f"usesCleartextTraffic=\"true\", networkSecurityConfig 사용, minSdk {info.min_sdk if info.min_sdk is not None else '미확인'} "
                      "→ Android 7.0 이상은 NSC 가 우선, 6.0 이하는 평문 통신 허용, 지원하는 Android 버전과 NSC 값 확인", ev)
    if info.cleartext:
        return failed("android:usesCleartextTraffic=\"true\" → HTTP 평문 통신 허용", ev)
    if ref := unresolved_text(info, "usesCleartextTraffic"):
        return review(f"{ref} 참조 값 미해석 → res/values 의 bool 리소스와 빌드 설정에서 실제 값 확인", ev)
    if not info.has_application:
        return review("<application> 요소 없음 → 디코딩된 AndroidManifest.xml 전체를 확보하여 재점검", ev)
    if info.cleartext is None and not info.network_security_config:
        if info.target_sdk is None:
            return review("usesCleartextTraffic·NSC 미지정, targetSdk 미확인 → apktool.yml 또는 build.gradle 의 targetSdkVersion 확인 "
                          "(28 미만이면 평문 통신 기본 허용)", ev)
        if info.target_sdk < 28:
            return failed("targetSdk<28 이고 cleartext 설정/NSC 없음 → 기본 평문 통신 허용", ev)
    if info.network_security_config:
        return review("networkSecurityConfig 사용 중 → res/xml 의 cleartextTrafficPermitted 값 확인 필요", ev)
    if info.cleartext is None and info.target_sdk is None:
        return review("usesCleartextTraffic 미지정, targetSdk 미확인 → targetSdk 28 이상 여부 확인 후 평문 기본 허용 판정", ev)
    if note := code_scope.dart_network_note(ctx.target):
        return supported("평문 통신 기본 차단 (targetSdk>=28 또는 usesCleartextTraffic=false) → 플랫폼 통신에만 적용, Dart 통신은 트래픽 점검으로 확정",
                         ev + [note])
    return passed("평문 통신 기본 차단 (targetSdk>=28 또는 usesCleartextTraffic=false) → HTTP 평문 요청 차단", ev)


def _switched_off(info: ManifestInfo, c: Component) -> str:
    """매니페스트에서 꺼 둔 컴포넌트이면 증적에 적을 설명, 아니면 빈 문자열. 앱이 PackageManager 로 다시 켤 수 있으므로 양호의 근거로 쓰지 않는다."""
    where = "<application> 의 enabled=false" if info.app_enabled is False else "enabled=false" if c.enabled is False else ""
    return where and f"{where} 로 비활성 (실행 중 활성화 가능)"


@register("manifest.exported", "외부에 노출(exported)된 컴포넌트와 보호 권한의 protectionLevel", ("android",))
def check_exported(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    exposed = [c for c in info.components if c.exported and not c.is_launcher]
    disabled: list[Component] = []                                               # 켜져 있다면 취약인데 매니페스트에서 꺼 둔 컴포넌트
    unprotected: list[Component] = []
    weak: list[Component] = []
    unknown: list[Component] = []
    opened: list[Component] = []                                                 # 플랫폼이 정한 입구만 열려 있어 권한으로 막을 수 없는 컴포넌트
    ev: list[str] = []
    for c in exposed:
        perms: list[str] = []
        note = ""
        base = info.app_permission if c.permission is None else c.permission     # 빈 문자열은 <application> 의 권한도 해제한다
        if c.kind == "provider" and (c.read_permission is not None or c.write_permission is not None):
            # 읽기·쓰기 권한은 android:permission 보다 우선하고, 적지 않은 쪽만 android:permission 이 적용된다
            read, write = (base if p is None else p for p in (c.read_permission, c.write_permission))
            if read and write:
                perms = [read, write]
            elif read or write:
                note = f" (readPermission={read or '-'}, writePermission={write or '-'} 중 한쪽만 보호)"
        elif base:
            perms = [base]
        implied = "암시(intent-filter)" if c.has_intent_filter else "암시(targetSdk<17 provider 기본값)"
        line = f"[{c.kind}] {c.name} exported={'명시' if c.explicit else implied}"
        off = _switched_off(info, c)
        if raw := info.unresolved.get(f"{c.name}@enabled"):
            line += f" enabled={raw}(값 미해석, 켜진 것으로 판정)"
        levels = {p: protection_level(info, p) for p in perms}
        desc = ", ".join(f"{p}(protectionLevel={lv + ('' if p in info.declared_permissions else ', 플랫폼 정의') if lv else '외부 정의'})"
                         for p, lv in levels.items())
        exposed_to_all = not perms or any(is_weak_level(lv) for lv in levels.values())
        unguarded = "nfc" in c.entry and info.target_sdk is not None and info.target_sdk >= NFC_GUARD_SDK
        if unguarded:
            note = f" (targetSdk {NFC_GUARD_SDK} 이상의 NFC 입구는 android.permission.DISPATCH_NFC_MESSAGE 로 보호해야 함)"
        if exposed_to_all and c.entry and not unguarded and not off:
            opened.append(c)
            names = ",".join(a.rsplit(".", 1)[-1] for a in c.actions)
            scope = (f"autoVerify App Link 전용({','.join(c.hosts)})" if c.entry == ("app_link",) else
                     f"{'·'.join(ENTRIES[k][0] for k in c.entry)} 전용({names}{'; 스킴 ' + ','.join(c.schemes) if c.schemes else ''})")
            line += f" permission={desc or '없음'}, {scope} → {', '.join(ENTRIES[k][1] for k in c.entry)} 확인"
        elif not perms:
            (disabled if off else unprotected).append(c)
            line += f" permission=없음{note} → 보호 없음"
        elif exposed_to_all:
            (disabled if off else weak).append(c)
            line += f" permission={desc} → normal/dangerous 수준으로 보호 미흡"
        elif any(lv is None for lv in levels.values()):
            unknown.append(c)
            line += f" permission={desc} → 보호 수준 확인 필요"
        else:
            line += f" permission={desc} → signature 수준 보호"
        ev.append(line + (f", {off}" if off else ""))
    broad: list[Component] = []
    for c in info.components:
        if c.kind != "provider":
            continue
        broad_patterns = [p for p in c.grant_uri_patterns if is_broad_grant(p)]
        if broad_patterns:
            off = _switched_off(info, c)
            if not off:
                broad.append(c)
            elif c not in disabled:
                disabled.append(c)
            pats = "; ".join(", ".join(f'{k}="{v}"' for k, v in p.items()) for p in broad_patterns)
            ev.append(f"[provider] {c.name} grantUriPermissions={str(c.grant_uri_permissions).lower()} "
                      f"<grant-uri-permission {pats}> exported={str(c.exported).lower()} → 전체 경로 URI 권한 위임 가능" + (f", {off}" if off else ""))
    entrances = ", ".join(f"{name} {count}개" for name, count in Counter(map(_entry_name, opened)).items())
    kinds = {k for c in opened for k in c.entry}
    data = {"open_entries": [c.name for c in opened]} if opened else {}
    problems = []
    if unprotected:
        problems.append(f"권한 보호 없는 exported 컴포넌트 {len(unprotected)}개" + (f"({entrances} 제외)" if opened else ""))
    if weak:
        problems.append(f"normal/dangerous 권한으로만 보호된 컴포넌트 {len(weak)}개")
    if broad:
        problems.append(f"전체 경로 URI 권한 위임 provider {len(broad)}개")
    if problems:
        return failed(", ".join(problems) + f" (런처 제외 exported 총 {len(exposed)}개) → 외부 앱의 Intent 호출·URI 권한 탈취로 내부 기능·데이터 접근 가능",
                      ev, count=len(unprotected) + len(weak) + len(broad), unprotected=[c.name for c in unprotected],
                      weak=[c.name for c in weak], broad_grant=[c.name for c in broad], disabled=[c.name for c in disabled], **data)
    rest = f", 그 밖의 exported 중 {len(unknown)}개는 권한 보호 수준 미확인" if unknown else ""
    if disabled:
        return review(f"보호가 미흡한 exported 컴포넌트 {len(disabled)}개가 매니페스트에서 비활성(android:enabled=\"false\")"
                      f"{f', 권한 없이 열린 {entrances}' if opened else ''}{rest} "
                      "→ 앱이 실행 중 활성화하는지" + ("와 링크 값 등 전달된 값의 처리" if opened else "") + " 확인 (setComponentEnabledSetting 등)",
                      ev, count=0, disabled=[c.name for c in disabled], **data)
    if opened:
        asked = ["전달된 값으로 로그인·인증 절차를 건너뛰는지" + ("와 도메인 검증(assetlinks.json)" if "app_link" in kinds else "")] if kinds & {*INTENT_ENTRIES} else []
        asked += [what for kind, (_, what) in ENTRIES.items() if kind in kinds and kind not in INTENT_ENTRIES]
        return review(f"권한 없이 열린 exported 컴포넌트는 {entrances}{rest} → 다른 앱도 직접 시작할 수 있으므로 {', '.join(asked)} 확인", ev, count=0, **data)
    if exposed:
        if unknown:
            return review(f"런처 제외 exported 컴포넌트 {len(exposed)}개 중 {len(unknown)}개의 권한이 외부 정의라 보호 수준 미확인 "
                          "→ 권한을 선언한 앱의 protectionLevel 확인", ev, count=0)
        return review(f"런처 제외 exported 컴포넌트 {len(exposed)}개 모두 signature 수준 권한으로 보호 → 권한 선언 주체와 서명 검증 범위 확인",
                      ev, count=0)
    refs = [f"{k.rsplit('@', 1)[0]} exported={v}" for k, v in info.unresolved.items() if k.endswith("@exported")]
    if refs:
        return review(f"exported 값을 해석하지 못한 컴포넌트 {len(refs)}개 → res/values 의 bool 리소스에서 실제 값 확인", ev + refs, count=0)
    if gap := manifest_gap(info):
        return review(f"런처 외 exported 컴포넌트 미발견, {gap[0]} → {gap[1]}", ev + [info.source], count=0)
    ev.append(f"{info.source}: 컴포넌트 {len(info.components)}개 확인")
    # 코드에서 등록하는 Receiver 는 매니페스트에 없다. 소스가 있으면 같은 항목의 source.grep 행이 등록 호출과 소스의 공백을 판정한다
    if not ctx.target.source_dir or not Path(ctx.target.source_dir).is_dir():
        return supported("매니페스트에 런처 외 exported 컴포넌트 없음 → 코드에서 등록하는 Receiver 는 디컴파일한 소스를 확보하여 확인", ev, count=0)
    return passed("런처 외 exported 컴포넌트 없음 → 외부 Intent 진입점 부재", ev, count=0)


@register("manifest.permissions", "위험 권한(런타임 dangerous·특수 권한) 사용 목록", ("android",))
def check_permissions(ctx: CheckContext, params: dict) -> Any:
    """params.extra_dangerous: 추가로 위험 권한으로 볼 권한 이름 목록 (android.permission. 접두 생략 가능)."""
    info, r = load_manifest(ctx)
    if r:
        return r
    extra = extra_dangerous_permissions(params)
    runtime = sorted(p for p in info.permissions if is_runtime_permission(p))
    special = sorted(p for p in info.permissions if p in SPECIAL_PERMISSIONS)
    custom = sorted(p for p in info.permissions if p in extra and p not in runtime and p not in SPECIAL_PERMISSIONS)
    dangerous = sorted(set(runtime) | set(special) | set(custom))
    ev = ([f"총 권한 {len(info.permissions)}개 (런타임 위험 {len(runtime)}, 특수 {len(special)}, extra_dangerous {len(custom)})"]
          + [f"위험 권한(런타임): {p}" for p in runtime] + [f"특수 권한: {p}" for p in special]
          + [f"위험 권한(extra_dangerous): {p}" for p in custom])
    if dangerous:
        return review(f"위험 권한 {len(dangerous)}개 요청 → 서비스 기능 대비 과다 여부 수동 판단", ev, dangerous=dangerous,
                      runtime=runtime, special=special, extra=custom)
    if gap := manifest_gap(info):
        return review(f"위험 권한 요청 미발견, {gap[0]} → {gap[1]}", ev + [info.source], dangerous=[], runtime=[], special=[], extra=[])
    return passed("위험 권한 요청 없음 → 과다 권한 요인 부재", ev, dangerous=[], runtime=[], special=[], extra=[])


@register("manifest.deeplinks", "딥링크/URL 스킴 핸들러", ("android",))
def check_deeplinks(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    handlers = [c for c in info.components if c.schemes]
    ev = [f"[{c.kind}] {c.name} schemes={','.join(c.schemes)} hosts={','.join(c.hosts) or '-'} autoVerify={c.autoverify}"
          for c in handlers]
    if handlers:
        custom = [c for c in handlers if any(s not in ("http", "https") for s in c.schemes)]
        return review(f"딥링크 핸들러 {len(handlers)}개 (커스텀 스킴 {len(custom)}개) → 파라미터 검증/오픈리다이렉트/민감 기능 호출 여부 확인", ev)
    filters = sum(1 for c in info.components if c.has_intent_filter)
    ev = [f"{info.source}: 컴포넌트 {len(info.components)}개, intent-filter 보유 {filters}개, scheme 선언 0개"]
    if gap := manifest_gap(info):
        return review(f"딥링크 핸들러 미발견, {gap[0]} → {gap[1]}", ev)
    return passed("딥링크 핸들러 없음 → URL 스킴 진입점 부재", ev)


@register("manifest.target_sdk", "targetSdkVersion 최신 여부", ("android",))
def check_target_sdk(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    min_target = int(params.get("min_target", 33))
    if info.target_sdk is None:
        return review("targetSdkVersion 미확인 → apktool.yml(sdkInfo) 또는 build.gradle 의 targetSdkVersion 확인")
    ev = [f"targetSdk={info.target_sdk}, minSdk={info.min_sdk if info.min_sdk is not None else '?'}"
          + (f" ({info.sdk_source})" if info.sdk_source else "")]
    if info.target_sdk < min_target:
        return failed(f"targetSdkVersion={info.target_sdk} < {min_target} → 최신 플랫폼 보안 기능 미적용", ev)
    return passed(f"targetSdkVersion={info.target_sdk} → 최신 플랫폼 보안 기능 적용", ev)


# API 수준 → Android 버전 표기
ANDROID_RELEASES = {16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 20: "4.4W", 21: "5.0", 22: "5.1", 23: "6", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1",
                    28: "9", 29: "10", 30: "11", 31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17"}
DEFAULT_MIN_SUPPORTED = 34      # Android 14. Android 보안 게시판이 패치를 내는 가장 낮은 버전으로, 해마다 params.min_supported 로 올린다


@register("manifest.min_sdk", "minSdkVersion 이 보안 업데이트가 끝난 Android 버전을 포함하는지", ("android",))
def check_min_sdk(ctx: CheckContext, params: dict) -> Any:
    """설치를 허용하는 가장 낮은 Android 버전. 낮은 값은 실행 중 버전 검사·안내가 없을 때 취약이므로 확인필요이고, 높은 값은 보조 근거이다."""
    info, r = load_manifest(ctx)
    if r:
        return r
    supported_api = int(params.get("min_supported", DEFAULT_MIN_SUPPORTED))
    if info.min_sdk is None:
        return review("minSdkVersion 미확인 → 매니페스트의 <uses-sdk> 또는 apktool.yml(sdkInfo)·build.gradle 의 minSdkVersion 확인",
                      [f"{info.source}: 숫자로 적힌 minSdkVersion 없음 (선언이 없으면 모든 Android 버전에 설치 가능)"], min_supported=supported_api)

    def named(api: int) -> str:
        return f"{api}(Android {ANDROID_RELEASES[api]})" if api in ANDROID_RELEASES else str(api)

    ev = [f"minSdk={named(info.min_sdk)}, targetSdk={info.target_sdk_text}, 출처 {info.sdk_source or info.source}",
          f"판정 기준: 보안 업데이트가 나오는 가장 낮은 API {named(supported_api)}"]
    if info.min_sdk < supported_api:
        return review(f"minSdkVersion={info.min_sdk} < {supported_api} → 보안 업데이트가 끝난 Android 버전에 설치 가능, 실행 중 버전 검사·안내 구현 여부 확인",
                      ev, min_sdk=info.min_sdk, min_supported=supported_api)
    return supported(f"minSdkVersion={info.min_sdk} → 보안 업데이트가 끝난 Android 버전에 설치 불가", ev, min_sdk=info.min_sdk, min_supported=supported_api)
