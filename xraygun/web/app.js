/* x-raygun 웹 대시보드 (vanilla JS, 외부 의존 없음).
 * 서버의 WebSocket(/ws) 이벤트(snapshot / item / log / device / hook / hook_events / flows)를 받아 KPI, 분류별 현황, 항목 표, 상세 패널,
 * 하단 패널(로그 / 후킹 / 트래픽), 기기·후킹·트래픽 상태 배지를 갱신한다. 모든 비신뢰 데이터는 textContent 로만 삽입하고, 증적 파일은
 * 같은 출처의 /evidence/<상대 경로> 만 링크·이미지로 만든다.
 * 스냅샷에 device / environment / artifact / files / queued / history.kind / hooks / traffic / pinned 가 없는 서버(구 버전)에서도
 * 해당 표시만 생략하고 동작한다 (후킹·트래픽 패널은 비활성 안내 한 줄).
 */
(() => {
  'use strict';

  // ------------------------------------------------------------------ 상수
  const STATUS_KO = { pending: '미점검', running: '점검중', pass: '양호', fail: '취약', review: '확인필요', na: '해당없음', error: '오류' };
  const STATUS_LIST = ['pending', 'running', 'pass', 'fail', 'review', 'na', 'error'];
  const STATUS_ORDER = { fail: 0, review: 1, error: 2, running: 3, pending: 4, pass: 5, na: 6 };
  const SEVERITY_KO = { high: '상', medium: '중', low: '하', info: '정보' };
  const SEVERITY_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
  const METHOD_KO = { auto: '자동', manual: '수동', hybrid: '자동+수동' };
  const RESULT_KO = { pass: '양호', fail: '취약', review: '확인필요', error: '오류', skip: '미수행' };
  const RESULT_STATUS = { pass: 'pass', fail: 'fail', review: 'review', error: 'error', skip: 'pending' };
  const CONN_KO = { connecting: '연결 중', connected: '연결됨', disconnected: '연결 끊김', reconnecting: '연결 끊김' };
  // 상태 외 실행 단계 표시: 실행 슬롯 대기(queued) 와 기기 미연결 보류(device_wait). 직전 판정은 셀 title 과 상세 패널에 남긴다.
  const DISPLAY_KO = { queued: '대기', device_wait: '기기 대기' };
  const HISTORY_KIND_KO = { auto: '자동 판정', manual: '수동 판정', confirm: '판정 확정', note: '비고' };
  const DEVICE_KO = { connected: '기기 연결됨', disconnected: '기기 미연결', demo: '시뮬레이션', unknown: '기기 상태 확인 전' };
  const INPUT_KEYS = ['source_dir', 'manifest', 'apk', 'ipa', 'app_dir']; // 상세 패널 '입력 경로' 에 표시하는 target 경로 키
  // 엔진이 기기 감시·점검 환경 수집에서 남기는 로그 문구 (로그 패널 '기기' 분류 필터)
  const DEVICE_LOG_RX = /^(기기 연결됨|기기 연결 해제|점검 환경 기록|기기 상태 확인|기기 감시)|기기 미연결 대기/;
  const IMAGE_RX = /\.(png|jpe?g|gif|webp)$/i;
  const DATA_LIST_LIMIT = 8;   // 플러그인 data 의 목록 값 표시 상한 (초과분은 '외 N건')
  const DATA_TEXT_LIMIT = 240; // 플러그인 data 의 값 문자열 상한
  const SHORT_HASH = 12;       // 상단 바의 아티팩트 sha256 앞자리 수
  // 분류별 누적 막대의 구간. 미점검 구간은 pending + running.
  const CHART_SERIES = [['fail', '취약'], ['review', '확인필요'], ['pass', '양호'], ['pending', '미점검'], ['error', '오류']];
  const MAX_LOGS = 1000;
  const MAX_LOG_LINES = 500;
  const NOTE_EXCERPT = 72;
  const BACKOFF_BASE = 1000;
  const BACKOFF_MAX = 10000; // 로컬 도구이므로 재접속 대기 상한 10초 (1→2→4→8→10초)
  const THEME_KEY = 'xraygun.theme';
  const OVERVIEW_KEY = 'xraygun.overview';
  const LOG_KEY = 'xraygun.log';
  const COMPACT_HEIGHT = 850; // 창 높이가 이보다 낮으면 요약 영역을 기본 접음 (항목 표 행 확보)
  // 수동 판정 고정 항목의 재점검은 잠금 해제(자동 결과로 교체)를 뜻하므로 확인을 거친다. 서버는 unlock=true 없이는 409 로 거부.
  const CONFIRM_UNLOCK = '수동 판정 고정 항목 → 잠금 해제 후 자동 점검 결과로 교체, 자동 결과 없으면 수동 판정 유지 (확인 시 진행)';
  // ------------------------------------------------------------------ 후킹·트래픽 (hooks / traffic 서비스. 스냅샷 키가 null 이면 비활성 안내만)
  const HOOK_STATE_KO = { idle: '미부착', connecting: '연결 중', waiting: '앱 대기', spawned: '기동 후 부착 중', attached: '부착됨', detached: '분리됨', error: '오류' };
  const HOOK_KIND_KO = { hello: '시작', evidence: '증적', finding: '판정', verdict: '판정(항목)', log: '로그', file: '파일', progress: '진행' };
  const SCRIPT_STATE_KO = { pending: '대기', loading: '로드 중', loaded: '로드됨', unloaded: '해제', error: '오류', destroyed: '소멸', disabled: '비활성' };
  const SCRIPT_MODE_KO = { observe: '관측', probe: '프로브', technique: '우회', custom: '사용자' };
  // 캡처 세션 이름을 비웠을 때의 기본값: README 신뢰 사다리 단계 (CA 신뢰 값별)
  const LADDER_STAGE_KO = { none: 'CA 미설치 단계', user: '사용자 저장소 단계', system: '시스템 저장소 단계', unknown: 'CA 미확인 단계' };
  const PIN_MISSING_TEXT = '증적 삭제됨 → 증적 파일 참조';
  const KIND_KO = { http: 'HTTP', websocket: 'WebSocket', tls_failed: 'TLS 실패', tls_ok: 'TLS 협상', tcp: 'TCP' };
  const HOST_CLASS_KO = { first_party: '1차', app_static: '1차(정적)', third_party_sdk: '제3자 SDK', os_noise: 'OS', tracker: '추적', ip_literal: 'IP 리터럴', unknown: '미분류' };
  const ATTRIBUTION_KO = { exact: '확정', strong: '높음', probable: '중간', weak: '낮음', excluded: '제외' };
  const ATTR_RANK = { exact: 4, strong: 3, probable: 2, weak: 1, excluded: 0 };
  // 귀속 상향 근거 (flows/model.py ATTRIBUTION_SOURCE_KO 와 같은 라벨) 와 근거 객체의 match 값 표기: 플로우 상세 귀속 절의 근거별 줄
  const ATTRIBUTION_SOURCE_KO = { uid: '소켓 소유자 UID', wireguard: 'WireGuard 앱별 터널', hook: '후킹 접속 조인' };
  const SOCKET_OWNER_MATCH_KO = { app: '대상 앱 연결', shared: '대상 앱 포함 공유 UID 연결', other: '대상 앱 외 연결, 근거만 기록', unknown: '패키지 미확인 UID, 근거만 기록' };
  const WIREGUARD_MATCH_KO = { app: '대상 앱 단독 터널', shared: '대상 앱 외 앱 포함, 근거만 기록', other: '대상 앱 미포함, 근거만 기록', unknown: '대상 앱 미지정, 근거만 기록' };
  const HOOK_JOIN_KIND_KO = { url: 'URL', connect: '접속' };
  const CA_TRUST_KO = { system: '시스템 저장소', user: '사용자 저장소', none: '미설치', unknown: '미확인' };
  const FLAG_KO = {
    cleartext: '평문', ws_cleartext: 'WS 평문', tls_legacy: '레거시 TLS', weak_cipher: '취약 암호군', token_in_url: 'URL 토큰',
    basic_auth: 'Basic 인증', jwt: 'JWT', jwt_alg_none: 'JWT alg=none', jwt_no_exp: 'JWT 만료 없음', cookie_insecure: '쿠키 Secure 누락',
    cookie_nohttponly: '쿠키 HttpOnly 누락', cookie_nosamesite: '쿠키 SameSite 미지정', no_store_missing: '캐시 제어 누락', pii: '개인정보',
    marker: '마커', decrypted: '복호화', handshake_failed: '핸드셰이크 실패', third_party: '제3자', ip_literal: 'IP 리터럴',
    version_check: '버전 확인', plaintext_json: '평문 JSON', consent_before: '동의 전',
  };
  const BAD_FLAGS = new Set(['cleartext', 'ws_cleartext', 'tls_legacy', 'weak_cipher', 'token_in_url', 'basic_auth', 'jwt_alg_none', 'jwt_no_exp', 'handshake_failed']);
  const WARN_FLAGS = new Set(['cookie_insecure', 'cookie_nohttponly', 'cookie_nosamesite', 'no_store_missing', 'pii', 'marker', 'consent_before']);
  const PIN_KIND_KO = { flow: '플로우', hook: '후킹' };
  const PANES = ['log', 'hooks', 'flows'];
  const PANE_TITLE = { log: '실시간 로그', hooks: '후킹 관측', flows: '트래픽 플로우' };
  const PANE_KEY = 'xraygun.pane';
  const HOOK_EVENTS_MAX = 2000;   // 후킹 이벤트 링 버퍼 (화면에는 최신 HOOK_ROWS_SHOWN 건)
  const HOOK_ROWS_SHOWN = 300;
  const FLOWS_PAGE = 200;         // 더 보기 1회 조회 건수 (GET /api/flows?offset=)
  const FLOWS_MAX = 2000;         // 플로우 행 보관 상한 (실시간 500건 + 더 보기)
  const FLOWS_LIVE_MAX = 500;
  const OBSERVATION_LIMIT = 20;   // 상세 패널의 후킹 관찰 건수
  const CONFIRM_PROBE = '프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음 → 관측 완료 후 실행';
  const CONFIRM_RESTART = '관측 버퍼를 비우고 새 세션 시작 → 계속 진행';
  const CONFIRM_TECHNIQUE = '우회 스크립트 적용 중에는 관련 항목 판정이 보류됨 → 계속 진행';
  const ISSUE_LEVEL_KO = { error: '오류', warning: '경고', warn: '경고', info: '참고' };
  const EMPTY_HOOKS = '후킹 서비스 비활성 (hooks.enabled: false)';
  // 후킹 이벤트가 없을 때의 문구: 상태별 다음 단계 (report.HOOK_EMPTY_KO 와 같은 사전; tests 가 대조)
  const HOOK_EMPTY_KO = {
    disabled: '후킹 서비스 비활성 (hooks.enabled: false)',
    idle: '후킹 이벤트 없음 → 부착 전 (부착 버튼 또는 xraygun hooks attach)',
    waiting: '후킹 이벤트 없음 → 앱 실행 대기 (기기에서 대상 앱 실행)',
    connecting: '후킹 이벤트 없음 → 스크립트 적용 중 (잠시 후 확인)',
    spawned: '후킹 이벤트 없음 → 기동 후 부착 중 (잠시 후 확인)',
    attached: '후킹 이벤트 없음 → 앱 기능 수행 후 확인',
    detached: '후킹 이벤트 없음 → 분리됨 ({reason}), 부착 재시도',
    error: '후킹 이벤트 없음 → 오류 ({reason}), 조치 후 부착 재시도',
  };
  const HOOK_EMPTY_REASON_LIMIT = 100;
  const EMPTY_FLOWS = '플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)';
  const EMPTY_TRAFFIC = '트래픽 분석 비활성 (traffic.enabled: false)';

  // ------------------------------------------------------------------ 상태
  const state = {
    project: '', target: null, backend: '', checklist: null, standards: {},
    device: null, environment: null, artifact: null, engine: null, // 스냅샷·device 이벤트의 기기 상태·점검 환경·아티팩트
    items: new Map(), order: [], groups: [], summary: null,
    logs: [], logBuffer: [], logPaused: false, logLevel: '', logStick: true,
    selectedId: null, noteDirty: false,
    openChecks: new Set(), // 상세 패널에서 펼친 플러그인 행 ("<항목 ID>:<플러그인>")
    filters: { q: '', group: '', status: '', method: '', severity: '', platform: '', evidence: false },
    sort: { key: 'id', dir: 1 },
    conn: 'connecting', reconnectAt: null, backoff: BACKOFF_BASE, everConnected: false,
    serverTs: null, serverRx: 0, snapshots: 0,
    busy: new Set(),
    panels: { overview: true, log: true }, // 요약·로그 영역 펼침 상태
    panelPref: { overview: null, log: null }, // 사용자가 직접 고른 상태 ('open' | 'closed' | null = 창 높이에 따라 자동)
    hooks: null,            // snapshot.hooks / hook 이벤트의 status()
    hookEvents: [],         // hook_events 링 (≤ HOOK_EVENTS_MAX, 오래된 순)
    hookFilter: '',         // 스크립트 칩 필터
    hookSelected: null,     // 후킹 표에서 고른 행의 ref (키보드 탐색의 Tab 정지점)
    hookPaused: false, hookBuffer: [],
    flows: { rows: [], total: 0, stats: null, filters: { host: '', kind: '', attr: '', session: '', tag: '' }, paused: false,
      selected: null, buffer: [], hostsOpen: false, hosts: [], sessions: [], detail: null, loading: false, sessionSynced: null },
    pane: 'log',            // 하단 패널 (log | hooks | flows), 저장 키 xraygun.pane
    pin: null,              // 증적 지정 대화상자 대상 {kind, ref, label}
    pinPresence: new Map(), // 수동 지정 플로우 증적 ref → true(있음) | false(현재 저장소에 없음) | null(확인 중·불명), GET /api/flows/{id} 결과
  };
  let ws = null;
  let reconnectTimer = null;
  let renderQueued = false;
  let lastDetailId = null;
  const dirty = new Set();
  // 항목 표 행 노드 캐시. 행을 재사용해 항목 이벤트마다 표 전체를 다시 만들지 않는다 (키보드 포커스·텍스트 선택 유지).
  const rowNodes = new Map();
  const dirtyRows = new Set();
  let emptyRow = null;
  const flowRowNodes = new Map(); // 트래픽 패널 행 노드 캐시 (id → tr)

  // ------------------------------------------------------------------ DOM 유틸
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'dataset') Object.assign(node.dataset, v);
        // style 은 CSSOM 으로만 적용한다 ({flexGrow: '3'} 객체). style 속성 문자열은 Content-Security-Policy(style-src 'self') 에 막힌다.
        else if (k === 'style') Object.assign(node.style, v);
        else node.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setText(target, text) {
    const node = typeof target === 'string' ? $(target) : target;
    if (node) node.textContent = text === null || text === undefined ? '' : String(text);
  }

  // ------------------------------------------------------------------ 포맷
  const pad = (n) => String(n).padStart(2, '0');

  function parseTs(iso) {
    if (!iso) return null;
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? null : d;
  }

  const fmtClock = (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const fmtDateTime = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${fmtClock(d)}`;

  function fmtShort(iso) {
    const d = parseTs(iso);
    if (!d) return '-';
    const now = new Date();
    if (d.toDateString() === now.toDateString()) return fmtClock(d);
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  // 표의 '최근 점검': 판정 근거 갱신(updated_at)과 자동 점검 마지막 실행(evaluated_at, 결과가 같아도 실행마다 갱신) 중 나중 시각 (D14)
  function latestCheck(st) {
    const stamps = [st.updated_at, st.evaluated_at].filter(Boolean);
    if (!stamps.length) return null;
    return stamps.reduce((a, b) => ((parseTs(b) || 0) > (parseTs(a) || 0) ? b : a));
  }

  function checkTitle(st) {
    const parts = [`판정 갱신 ${st.updated_at || '-'}`];
    if (st.evaluated_at) parts.push(`최근 실행 ${st.evaluated_at}`);
    return parts.join(' / ');
  }

  // 캡처 세션 마커(flows mark consent|phase) 한 건 → 'consent 20:19:54' / 'phase 로그인 20:19:54' (CLI·리포트·TUI 와 같은 표기)
  function markerLabel(m) {
    const d = parseTs(m && m.ts);
    return [m && m.kind ? String(m.kind) : '-', m && m.label ? String(m.label) : '', d ? fmtClock(d) : ''].filter(Boolean).join(' ');
  }

  function excerpt(text, limit) {
    const s = (text || '').replace(/\s+/g, ' ').trim();
    return s.length > limit ? `${s.slice(0, limit - 1)}…` : s;
  }

  const pct = (x) => `${Math.round((x || 0) * 100)}%`;
  const shortGroupTitle = (title) => (title || '').replace(/\s*\(MASVS-[A-Z]+\)\s*$/, '');
  // 상단 바용 체크리스트 이름: 끝의 괄호(표준 버전 목록)를 뺀 짧은 표기. 전체 이름은 title 속성으로 제공.
  const shortChecklistName = (name) => (name || '').replace(/\s*\([^()]*\)\s*$/, '');
  // 체크리스트 YAML 의 refs·표준 URL 은 공유될 수 있는 입력이므로 http(s) 만 링크로 만든다 (javascript: 등은 일반 텍스트).
  const safeHref = (u) => (typeof u === 'string' && /^https?:\/\/\S+$/i.test(u.trim()) ? u.trim() : null);

  // ------------------------------------------------------------------ 상태 뱃지
  function badge(status, label) {
    return el('span', { class: `badge st-${status}` },
      el('span', { class: 'dot', 'aria-hidden': 'true' }),
      label || STATUS_KO[status] || status);
  }

  // ------------------------------------------------------------------ 렌더 스케줄
  function requestRender(...parts) {
    for (const p of parts) dirty.add(p);
    if (renderQueued) return;
    renderQueued = true;
    window.requestAnimationFrame(() => {
      renderQueued = false;
      const parts = new Set(dirty);
      dirty.clear();
      if (parts.has('top')) renderTop();
      if (parts.has('kpi')) renderKpi();
      if (parts.has('chart')) renderChart();
      if (parts.has('table')) renderTable();
      else if (parts.has('rows')) renderDirtyRows();
      if (parts.has('detail')) renderDetail();
      if (parts.has('hooks') && state.pane === 'hooks') renderHooks();
      if (parts.has('flows') && state.pane === 'flows') renderFlows();
    });
  }

  // ------------------------------------------------------------------ 상단 바
  function renderTop() {
    setText('#project-name', state.project || '-');
    const t = state.target || {};
    const parts = [t.platform, t.package, t.device ? `기기 ${t.device}` : null].filter(Boolean);
    const target = $('#target-info');
    clear(target);
    target.append(parts.join(' · ') || '-');
    const art = artifactTag();
    if (art) target.append(art);
    target.title = parts.join(' · '); // 좁은 창에서 말줄임 처리되므로 전체 값은 title 로
    setText('#backend-info', state.backend || '-');
    renderDevice();
    renderServiceChips();
    const info = $('#checklist-info');
    if (state.checklist) {
      setText(info, `${shortChecklistName(state.checklist.name)} v${state.checklist.version}`);
      info.title = `${state.checklist.name} v${state.checklist.version}`;
    } else {
      setText(info, '-');
      info.title = '';
    }
    document.title = state.project ? `x-raygun · ${state.project}` : 'x-raygun 대시보드';
    renderServerTime();
  }

  // 대상 옆 아티팩트 표기: 앱 버전과 sha256 앞 12자 (없으면 생략). 전체 경로·크기·버전 출처·참고는 title 로.
  function artifactTag() {
    const a = state.artifact;
    if (!a || typeof a !== 'object') return null;
    const hash = typeof a.sha256 === 'string' ? a.sha256.slice(0, SHORT_HASH) : '';
    const version = a.version ? `v${a.version}` : '';
    if (!hash && !version) return null;
    const lines = [a.path ? `아티팩트 ${a.path}` : null, a.sha256 ? `sha256 ${a.sha256}` : null,
      a.size ? `크기 ${a.size} bytes` : null,
      version ? `버전 ${a.version}${a.version_code !== null && a.version_code !== undefined ? ` (${a.version_code})` : ''}`
        + (a.version_source ? ` · 출처 ${a.version_source}` : '') : null,
      ...(Array.isArray(a.notes) ? a.notes : [])].filter(Boolean);
    return el('span', { class: 'artifact-tag mono', title: lines.join('\n') }, [version, hash].filter(Boolean).join(' · '));
  }

  function isSimulation() {
    const t = state.target || {};
    return String(t.device || '') === 'demo' || /시뮬레이션|^demo\b/i.test(state.backend || '');
  }

  // 배지 상태: 미연결이 시뮬레이션 표시보다 우선한다 (연결 해제 사실을 숨기지 않도록)
  function deviceState() {
    const d = state.device;
    if (!d || typeof d !== 'object') return 'unknown';
    if (d.connected === false) return 'disconnected';
    return isSimulation() ? 'demo' : 'connected';
  }

  // 점검 환경 한 줄 (Android: 모델·버전·SDK·빌드 유형, iOS: 기기 유형·버전). 수집 전이면 ''.
  function environmentLine() {
    const env = state.environment;
    if (!env || typeof env !== 'object') return '';
    const props = env.props && typeof env.props === 'object' ? env.props : null;
    if (props) {
      const parts = [props['ro.product.model'], props['ro.build.version.release'] ? `Android ${props['ro.build.version.release']}` : null,
        props['ro.build.version.sdk'] ? `SDK ${props['ro.build.version.sdk']}` : null, props['ro.build.type']].filter(Boolean);
      if (parts.length) return parts.join(' · ');
    }
    const dev = env.device && typeof env.device === 'object' ? env.device : null;
    if (dev) {
      const parts = [dev.ProductType, dev.ProductVersion ? `iOS ${dev.ProductVersion}` : null].filter(Boolean);
      if (parts.length) return parts.join(' · ');
    }
    return typeof env.summary === 'string' ? env.summary : '';
  }

  // 기기 연결 상태 배지 (WebSocket 배지와 별도). 스냅샷에 device 가 없는 서버에서는 배지를 숨긴다.
  function renderDevice() {
    const node = $('#device');
    const d = state.device;
    node.hidden = !d || typeof d !== 'object';
    if (node.hidden) return;
    const st = deviceState();
    node.dataset.state = st;
    let text = DEVICE_KO[st];
    if (st === 'disconnected' && parseTs(d.since)) text += ` · ${fmtShort(d.since)} 부터`;
    setText('#device-text', text);
    const since = parseTs(d.since);
    const lines = [d.detail ? String(d.detail) : null,
      since ? `${st === 'disconnected' ? '해제' : '연결'} 시각 ${fmtDateTime(since)}` : null,
      environmentLine() ? `점검 환경 ${environmentLine()}` : null].filter(Boolean);
    node.title = lines.join('\n') || '기기 연결 상태';
  }

  function renderServerTime() {
    if (!state.serverTs) return;
    const d = new Date(state.serverTs.getTime() + (Date.now() - state.serverRx));
    setText('#server-time', fmtDateTime(d));
  }

  function noteServerTs(iso) {
    const d = parseTs(iso);
    if (!d) return;
    if (!state.serverTs || d.getTime() >= state.serverTs.getTime() - 1000) {
      state.serverTs = d;
      state.serverRx = Date.now();
      renderServerTime();
    }
  }

  // ------------------------------------------------------------------ KPI
  function renderKpi() {
    const s = state.summary;
    if (!s) return;
    const c = s.counts || {};
    setText('#kpi-progress-value', pct(s.progress));
    $('#kpi-progress-bar').style.width = pct(s.progress);
    const running = s.running !== undefined && s.running !== null ? s.running : (c.running || 0);
    setText('#kpi-progress-sub', `${s.done} / ${s.applicable} 완료 · 점검중 ${running}`);
    setText('#kpi-fail-value', c.fail || 0);
    setText('#kpi-fail-sub', `상 ${s.fail_high || 0}건`);
    setText('#kpi-review-value', c.review || 0);
    setText('#kpi-review-sub', '수동 확인 대기');
    setText('#kpi-pass-value', c.pass || 0);
    setText('#kpi-pass-sub', `적용 대상 ${s.applicable}건 중`);
    setText('#kpi-pending-value', (c.pending || 0) + (c.running || 0));
    setText('#kpi-pending-sub', `점검중 ${running} · 대기 ${s.queued || 0} · 오류 ${c.error || 0}`);
    setText('#kpi-na-value', c.na || 0);
    setText('#kpi-na-sub', `전체 ${s.total}건 중`);
    // 요약 영역이 접힌 동안 보이는 한 줄 요약
    setText('#strip-progress', `${pct(s.progress)} (${s.done}/${s.applicable})`);
    setText('#strip-fail', `${c.fail || 0} (상 ${s.fail_high || 0})`);
    setText('#strip-review', c.review || 0);
    setText('#strip-pass', c.pass || 0);
    setText('#strip-pending', (c.pending || 0) + (c.running || 0));
    setText('#strip-na', c.na || 0);
  }

  // ------------------------------------------------------------------ 분류별 현황
  function renderLegend() {
    const ul = $('#chart-legend');
    clear(ul);
    for (const [key, label] of CHART_SERIES) {
      ul.append(el('li', { class: `legend-item st-${key}` }, el('span', { class: 'swatch', 'aria-hidden': 'true' }), label));
    }
  }

  function renderChart() {
    const s = state.summary;
    const root = $('#group-chart');
    if (!s || !state.panels.overview) return; // 접힌 동안은 그리지 않음 (펼칠 때 다시 요청)
    clear(root);
    for (const g of s.groups || []) {
      const c = g.counts || {};
      const buckets = { fail: c.fail || 0, review: c.review || 0, pass: c.pass || 0, pending: (c.pending || 0) + (c.running || 0), error: c.error || 0 };
      const applicable = g.applicable || 0;
      const aria = `${g.id}: ` + CHART_SERIES.map(([k, l]) => `${l} ${buckets[k]}`).join(', ') + `, 해당없음 ${c.na || 0}`;
      const row = el('div', { class: 'gbar-row', dataset: { group: g.id }, title: `클릭: ${g.id} 분류로 필터` });
      const label = el('div', { class: 'gbar-label' },
        el('span', { class: 'gbar-id mono' }, g.id),
        el('span', { class: 'gbar-title' }, shortGroupTitle(g.title)));
      const bar = el('div', { class: 'gbar', role: 'img', 'aria-label': aria });
      if (!applicable) {
        bar.append(el('span', { class: 'gbar-empty' }, '적용 대상 없음'));
      } else {
        for (const [key, l] of CHART_SERIES) {
          const n = buckets[key];
          if (!n) continue;
          const seg = el('div', { class: `seg st-${key}`, title: `${l} ${n}건`, style: { flexGrow: String(n) } },
            el('span', { class: 'seg-label' }, String(n)));
          bar.append(seg);
        }
      }
      const totals = el('div', { class: 'gbar-total' },
        el('span', { class: 'gbar-done mono' }, `${g.done}/${applicable}`),
        el('span', { class: 'gbar-done-label' }, '완료'),
        c.na ? el('span', { class: 'gbar-na' }, `해당없음 ${c.na}`) : null);
      row.append(label, bar, totals);
      root.append(row);
    }
    // 라벨이 들어가지 않는 좁은 구간은 측정 후 라벨 제거 (잘리는 글자 없음, 값은 title/표에 유지)
    for (const seg of $$('.seg', root)) {
      const lbl = seg.firstChild;
      if (lbl && seg.clientWidth < lbl.scrollWidth + 8) lbl.remove();
    }
  }

  // ------------------------------------------------------------------ 항목 표
  function matchesFilters(it) {
    const f = state.filters;
    const st = it.state || {};
    if (f.group && it.group !== f.group) return false;
    if (f.status && st.status !== f.status) return false;
    if (f.method && it.method !== f.method) return false;
    if (f.severity && it.severity !== f.severity) return false;
    if (f.platform && !(it.platform || []).includes(f.platform)) return false;
    const q = f.q.trim().toLowerCase();
    if (q) {
      const fields = [it.id, it.title, it.description, it.group, it.group_title, it.masvs,
        ...(it.maswe || []), ...(it.mastg || []), ...(it.mtop10 || []), ...(it.tags || []), st.note || ''];
      if (f.evidence) fields.push(...evidenceText(it)); // '증적 포함': 항목 증적 줄과 플러그인별 요약·증적
      if (!fields.join(' ').toLowerCase().includes(q)) return false;
    }
    return true;
  }

  function evidenceText(it) {
    const st = it.state || {};
    const out = Array.isArray(st.evidence) ? st.evidence.slice() : [];
    for (const r of Object.values(st.results || {})) {
      if (!r || typeof r !== 'object') continue;
      if (r.summary) out.push(String(r.summary));
      if (Array.isArray(r.evidence)) out.push(...r.evidence.map(String));
    }
    return out;
  }

  // 표·상세의 상태 표시: 점검중 > 실행 슬롯 대기(대기) > 기기 미연결 보류(기기 대기) > 판정 상태. 두 번째 값은 덮어쓴 직전 판정.
  function displayStatus(it) {
    const st = it.state || {};
    const status = st.status || 'pending';
    if (it.running || status === 'running') return ['running', null];
    if (it.queued) return ['queued', status];
    if (it.device_wait) return ['device_wait', status];
    return [status, null];
  }

  function statusBadge(it) {
    const [shown] = displayStatus(it);
    return badge(shown, DISPLAY_KO[shown] || STATUS_KO[shown] || shown);
  }

  // 정렬 키별 비교 값. null 은 체크리스트 원래 순서(2차 정렬 키와 동일). 항목 이벤트로 바뀔 수 있는 값은 status·updated·note·locked.
  function sortValue(it, key) {
    const st = it.state || {};
    switch (key) {
      case 'group': { const i = state.groups.findIndex((g) => g.id === it.group); return i < 0 ? 999 : i; }
      case 'title': return it.title || '';
      case 'severity': return SEVERITY_ORDER[it.severity] ?? 9;
      case 'method': return METHOD_KO[it.method] || it.method || '';
      case 'status': return STATUS_ORDER[st.status] ?? 9;
      case 'updated': return latestCheck(st) || '';
      case 'note': return st.note || '';
      case 'locked': return st.locked ? 0 : 1;
      default: return null;
    }
  }

  function visibleItems() {
    const idx = new Map(state.order.map((id, i) => [id, i]));
    const list = state.order.map((id) => state.items.get(id)).filter(Boolean).filter(matchesFilters);
    const { key, dir } = state.sort;
    list.sort((a, b) => {
      const ka = sortValue(a, key);
      const kb = sortValue(b, key);
      let r = 0;
      if (ka !== null && kb !== null) {
        r = (typeof ka === 'string' || typeof kb === 'string') ? String(ka).localeCompare(String(kb), 'ko') : ka - kb;
      }
      if (r === 0) r = (idx.get(a.id) ?? 0) - (idx.get(b.id) ?? 0);
      return r * dir;
    });
    return list;
  }

  // 값이 바뀐 경우에만 DOM 에 쓴다. 같은 값을 다시 써도 텍스트 노드가 교체되어 선택 영역이 사라지기 때문.
  function setCellText(node, text) {
    const t = text === null || text === undefined ? '' : String(text);
    if (node.textContent !== t) node.textContent = t;
  }

  function setAttr(node, name, value) {
    const v = value === null || value === undefined ? '' : String(value);
    if (!v) {
      if (node.hasAttribute(name)) node.removeAttribute(name);
    } else if (node.getAttribute(name) !== v) {
      node.setAttribute(name, v);
    }
  }

  function buildRow(it) {
    const tr = el('tr', { dataset: { id: it.id }, tabindex: '-1', 'aria-selected': 'false' },
      el('td', { class: 'c-id mono' }),
      el('td', { class: 'c-title' }, el('span', { class: 'title-text' })),
      el('td', { class: 'c-severity' }),
      el('td', { class: 'c-method' }),
      el('td', { class: 'c-status' }),
      el('td', { class: 'c-updated mono' }),
      el('td', { class: 'c-note' }),
      el('td', { class: 'c-lock' }));
    patchRow(tr, it);
    return tr;
  }

  // 기존 행을 제자리에서 갱신 (상태 뱃지, 점검중 표시, 최근 점검, 비고 발췌, 고정 표시).
  function patchRow(tr, it) {
    const st = it.state || {};
    const status = st.status || 'pending';
    const selected = it.id === state.selectedId;
    tr.classList.toggle('selected', selected);
    tr.classList.toggle('is-running', Boolean(it.running) || status === 'running');
    setAttr(tr, 'aria-selected', selected ? 'true' : 'false');
    const [cId, cTitle, cSeverity, cMethod, cStatus, cUpdated, cNote, cLock] = tr.children;
    setCellText(cId, it.id);
    setAttr(cId, 'title', it.group_title || it.group);
    const titleText = cTitle.firstChild;
    setCellText(titleText, it.title);
    setAttr(titleText, 'title', it.title);
    setCellText(cSeverity, SEVERITY_KO[it.severity] || it.severity);
    const severityClass = `c-severity sev-${it.severity}`;
    if (cSeverity.className !== severityClass) cSeverity.className = severityClass;
    setCellText(cMethod, METHOD_KO[it.method] || it.method);
    const [shown, underlying] = displayStatus(it);
    const current = cStatus.firstChild;
    if (!current || current.className !== `badge st-${shown}`) {
      clear(cStatus);
      cStatus.append(statusBadge(it));
    }
    setAttr(cStatus, 'title', underlying ? `${DISPLAY_KO[shown]} 중 (직전 판정 ${STATUS_KO[underlying] || underlying})` : '');
    setCellText(cUpdated, fmtShort(latestCheck(st)));
    setAttr(cUpdated, 'title', checkTitle(st));
    setCellText(cNote, excerpt(st.note, NOTE_EXCERPT));
    setAttr(cNote, 'title', st.note || '');
    const locked = Boolean(st.locked);
    if (locked !== Boolean(cLock.firstChild)) {
      clear(cLock);
      if (locked) cLock.append(el('span', { class: 'lock' }, '고정'));
    }
  }

  // 표시 중인 행 가운데 바뀐 항목만 갱신 (표 전체 재구성 없음)
  function renderDirtyRows() {
    for (const id of dirtyRows) {
      const it = state.items.get(id);
      const tr = rowNodes.get(id);
      if (it && tr && tr.isConnected) patchRow(tr, it);
    }
    dirtyRows.clear();
    syncRovingTabindex($('#items-body'), 'tr[data-id]', 'id', state.selectedId);
  }

  // 표마다 Tab 정지점은 한 행(고른 행 → 포커스된 행 → 첫 행)만 두고 나머지는 tabindex=-1 (Arrow/Home/End 로 이동).
  function syncRovingTabindex(tbody, rowSelector, key, activeId) {
    const rows = Array.from(tbody.querySelectorAll(rowSelector));
    if (!rows.length) return;
    let active = activeId ? rows.find((r) => r.dataset[key] === String(activeId)) : null;
    if (!active) active = rows.find((r) => r === document.activeElement) || rows[0];
    for (const r of rows) setAttr(r, 'tabindex', r === active ? '0' : '-1');
  }

  function siblingRow(tr, rowSelector, dir) {
    let node = dir > 0 ? tr.nextElementSibling : tr.previousElementSibling;
    while (node && !node.matches(rowSelector)) node = dir > 0 ? node.nextElementSibling : node.previousElementSibling;
    return node;
  }

  // 항목·플로우·후킹 표가 함께 쓰는 키 처리: Enter/Space 는 activate, ArrowUp/Down·Home/End 는 행 이동
  function rowKeyNav(e, tr, rowSelector, activate) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      activate(tr);
      return;
    }
    let target = null;
    if (e.key === 'ArrowDown') target = siblingRow(tr, rowSelector, 1);
    else if (e.key === 'ArrowUp') target = siblingRow(tr, rowSelector, -1);
    else if (e.key === 'Home') target = tr.parentElement.querySelector(rowSelector);
    else if (e.key === 'End') {
      const all = tr.parentElement.querySelectorAll(rowSelector);
      target = all[all.length - 1] || null;
    }
    if (target) {
      e.preventDefault();
      target.focus();
    }
  }

  // 표 전체 동기화: 행 노드를 재사용하고 순서가 바뀐 행만 옮긴다. 스냅샷, 필터·검색·정렬 변경, 항목의 표시 여부·정렬 위치 변경 시 호출.
  function renderTable() {
    const tbody = $('#items-body');
    const list = visibleItems();
    const active = document.activeElement;
    let focusedId = null;
    if (active && tbody.contains(active)) {
      const row = active.closest('tr[data-id]');
      if (row) focusedId = row.dataset.id;
    }
    let cursor = tbody.firstElementChild;
    for (const it of list) {
      let tr = rowNodes.get(it.id);
      if (!tr) {
        tr = buildRow(it);
        rowNodes.set(it.id, tr);
      } else {
        patchRow(tr, it);
      }
      if (tr === cursor) cursor = cursor.nextElementSibling;
      else tbody.insertBefore(tr, cursor);
    }
    while (cursor) {
      const next = cursor.nextElementSibling;
      cursor.remove();
      cursor = next;
    }
    for (const id of Array.from(rowNodes.keys())) if (!state.items.has(id)) rowNodes.delete(id);
    dirtyRows.clear();
    if (!list.length) {
      if (!emptyRow) emptyRow = el('tr', { class: 'empty-row' }, el('td', { colspan: '8' }, '조건에 맞는 항목 없음'));
      tbody.append(emptyRow);
    }
    // 행이 옮겨지면 포커스가 풀리므로 같은 행에 다시 포커스 (스크롤 위치는 유지)
    if (focusedId && document.activeElement !== rowNodes.get(focusedId)) {
      const tr = rowNodes.get(focusedId);
      if (tr && tr.isConnected) tr.focus({ preventScroll: true });
    }
    syncRovingTabindex(tbody, 'tr[data-id]', 'id', state.selectedId);
    setText('#row-count', `${list.length} / ${state.items.size} 항목`);
    for (const th of $$('#items-table thead th[data-sort]')) {
      const active = th.dataset.sort === state.sort.key;
      th.setAttribute('aria-sort', active ? (state.sort.dir === 1 ? 'ascending' : 'descending') : 'none');
    }
  }

  // ------------------------------------------------------------------ 상세 패널
  function stdRef(id) {
    const info = state.standards[id];
    const title = info && info.title && info.title !== id ? info.title : '';
    const href = info ? safeHref(info.url) : null;
    const link = href
      ? el('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'mono std-id' }, id)
      : el('span', { class: 'mono std-id' }, id);
    return el('span', { class: 'std-ref' }, link, title ? el('span', { class: 'std-title' }, title) : null);
  }

  function stdRow(term, nodes) {
    if (!nodes || !nodes.length) return null;
    return el('div', { class: 'std-row' }, el('dt', null, term), el('dd', null, ...nodes));
  }

  function renderStandards(it) {
    const dl = $('#standards');
    clear(dl);
    const tags = it.tags || [];
    const covers = tags.filter((t) => t.startsWith('covers:')).map((t) => t.slice(7));
    const plain = tags.filter((t) => !t.startsWith('covers:'));
    const rows = [
      stdRow('MASVS', it.masvs ? [stdRef(it.masvs)] : []),
      stdRow('MASWE', (it.maswe || []).map(stdRef)),
      stdRow('MASTG', (it.mastg || []).map(stdRef)),
      stdRow('Top 10', (it.mtop10 || []).map(stdRef)),
      stdRow('점검 코드', covers.map((c) => el('span', { class: 'std-ref' }, el('span', { class: 'mono std-id' }, c)))),
      stdRow('태그', plain.length ? [el('span', { class: 'tag-list' }, ...plain.map((t) => el('span', { class: 'tag' }, t)))] : []),
      stdRow('참고', (it.refs || []).map((u) => {
        const href = safeHref(u);
        return el('span', { class: 'std-ref' }, href
          ? el('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'ref-link' }, u)
          : el('span', { class: 'ref-link muted', title: 'http/https 외 스킴은 링크로 제공하지 않음' }, String(u)));
      })),
    ].filter(Boolean);
    if (!rows.length) dl.append(el('div', { class: 'std-row' }, el('dd', { class: 'muted' }, '표준 매핑 없음')));
    for (const r of rows) dl.append(r);
  }

  function countdownText(it) {
    const st = it.state || {};
    if (it.running || st.status === 'running') return '점검중';
    if (it.queued) return '대기 (실행 슬롯 대기)';
    // 잠금 항목은 서버가 next_run 을 null 로 보내므로 '주기 점검 없음' 보다 먼저 판정한다 (카운트다운 비표시)
    if (st.locked) return '수동 판정 고정 (주기 점검 보류)';
    if (it.device_wait) return '기기 미연결 대기 (재연결 시 실행)';
    if (it.next_run === null || it.next_run === undefined) return '주기 점검 없음 (요청 시 실행)';
    const remain = it.next_run - Math.floor((Date.now() - (it._rx || Date.now())) / 1000);
    return remain > 0 ? `다음 자동 실행 ${remain}초 후` : '다음 자동 실행 대기';
  }

  function renderChecks(it) {
    const root = $('#checks');
    const meta = $('#checks-meta');
    clear(root);
    clear(meta);
    if (!it.checks || !it.checks.length) {
      root.append(el('p', { class: 'muted' }, '자동 점검 없음 (수동 항목) → 점검 절차 수행 후 판정 버튼으로 결과 기록'));
      return;
    }
    meta.append(
      el('span', { class: 'muted' }, `플러그인 ${it.checks.length}개`),
      el('span', { class: 'muted sep' }, '·'),
      el('span', { class: 'muted countdown', dataset: { countdown: it.id } }, countdownText(it)));
    const table = el('table', { class: 'checks-table' },
      el('thead', null, el('tr', null, ...['플러그인', '주기', '최근 결과', '요약', '시각', ''].map((h) => el('th', { scope: 'col' }, h)))));
    const tbody = el('tbody');
    const results = (it.state && it.state.results) || {};
    for (const spec of it.checks) {
      const r = results[spec.name];
      const open = Boolean(r) && state.openChecks.has(`${it.id}:${spec.name}`);
      tbody.append(el('tr', { class: open ? 'check-row open' : 'check-row' },
        el('td', { class: 'mono' }, spec.name),
        el('td', { class: 'mono' }, spec.interval ? `${spec.interval}초` : '1회'),
        el('td', null, r ? badge(RESULT_STATUS[r.status] || 'pending', RESULT_KO[r.status] || r.status) : el('span', { class: 'muted' }, '결과 없음')),
        el('td', { class: 'check-summary', title: r ? r.summary : '' }, r ? r.summary : '-'),
        el('td', { class: 'mono' }, r ? fmtShort(r.ts) : '-'),
        el('td', null, r ? el('button', {
          type: 'button', class: 'btn btn-ghost btn-sm check-toggle', dataset: { check: spec.name },
          'aria-expanded': open ? 'true' : 'false', title: '플러그인의 증적 줄·data·파일 펼치기/접기',
        }, open ? '접기' : '상세') : null)));
      if (open) tbody.append(el('tr', { class: 'check-detail' }, el('td', { class: 'check-cell', colspan: '6' }, checkDetail(it, spec.name, r))));
    }
    table.append(tbody);
    root.append(table);
  }

  function toggleCheck(itemId, name) {
    const key = `${itemId}:${name}`;
    if (state.openChecks.has(key)) state.openChecks.delete(key);
    else state.openChecks.add(key);
    requestRender('detail');
  }

  // 플러그인 1건의 상세: 그 플러그인의 증적 줄 전체, data 의 키/값(목록은 앞 DATA_LIST_LIMIT 개, files 는 링크·이미지)
  function checkDetail(it, name, r) {
    const box = el('div', { class: 'check-box' });
    const ev = Array.isArray(r.evidence) ? r.evidence.map(String) : [];
    box.append(el('div', { class: 'check-sub' }, `증적 ${ev.length}줄`),
      el('pre', { class: 'evidence check-evidence' }, ev.length ? ev.join('\n') : '증적 없음'));
    const data = r.data && typeof r.data === 'object' && !Array.isArray(r.data) ? r.data : {};
    const keys = Object.keys(data);
    box.append(el('div', { class: 'check-sub' }, `data ${keys.length}건`));
    if (keys.length) {
      const dl = el('dl', { class: 'kv' });
      for (const k of keys) dl.append(el('dt', null, k), el('dd', null, ...dataValue(data[k], k, name)));
      box.append(dl);
    }
    return box;
  }

  function compactJson(v) {
    let text = '';
    try { text = JSON.stringify(v); } catch (e) { text = String(v); }
    return excerpt(text, DATA_TEXT_LIMIT);
  }

  // data 값의 압축 표시 (노드 목록). files 키의 문자열 목록은 /evidence/ 링크·썸네일.
  function dataValue(v, key, check) {
    if (v === null || v === undefined) return ['-'];
    if (Array.isArray(v)) {
      if (!v.length) return [el('span', { class: 'kv-more' }, '(비어 있음)')];
      if (key === 'files' && v.every((x) => typeof x === 'string')) {
        return v.slice(0, DATA_LIST_LIMIT).map((path) => fileNode({ check, path }, false))
          .concat(v.length > DATA_LIST_LIMIT ? [el('span', { class: 'kv-more' }, ` 외 ${v.length - DATA_LIST_LIMIT}건`)] : []);
      }
      const head = v.slice(0, DATA_LIST_LIMIT).map((x) => (typeof x === 'object' && x !== null ? compactJson(x) : String(x)));
      const nodes = [excerpt(head.join(', '), DATA_TEXT_LIMIT)];
      if (v.length > DATA_LIST_LIMIT) nodes.push(el('span', { class: 'kv-more' }, ` 외 ${v.length - DATA_LIST_LIMIT}건 (전체 ${v.length})`));
      return nodes;
    }
    if (typeof v === 'object') return [compactJson(v)];
    return [excerpt(String(v), DATA_TEXT_LIMIT)];
  }

  // 증적 파일 URL: 같은 출처의 /evidence/<상대 경로> 만. '..' 구간·절대 경로·다른 출처는 링크로 만들지 않는다.
  function evidenceUrl(f) {
    const path = typeof f === 'string' ? f : (f && f.path);
    if (typeof path !== 'string' || !path.trim()) return null;
    const rel = path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!rel || rel.split('/').some((seg) => seg === '..')) return null;
    const given = f && typeof f === 'object' && typeof f.url === 'string' ? f.url : '';
    if (/^\/evidence\/[^\s]+$/.test(given) && !given.includes('..')) return given;
    return `/evidence/${rel.split('/').map(encodeURIComponent).join('/')}`;
  }

  // 항목의 증적 파일 목록 [{check, path, url}]. 페이로드 files 가 없으면 플러그인 결과 data.files 에서 만든다.
  function itemFiles(it) {
    if (Array.isArray(it.files)) return it.files.filter((f) => f && typeof f === 'object' && typeof f.path === 'string');
    const out = [];
    const results = (it.state && it.state.results) || {};
    for (const [check, r] of Object.entries(results)) {
      const files = r && r.data && Array.isArray(r.data.files) ? r.data.files : [];
      for (const path of files) if (typeof path === 'string' && path.trim()) out.push({ check, path });
    }
    return out;
  }

  function baseName(path) {
    const parts = String(path).split('/');
    return parts[parts.length - 1] || String(path);
  }

  // 파일 1건: 이미지는 썸네일(새 창으로 원본), 그 외는 링크. 보관 수 초과로 삭제된 파일은 로드 실패 시 안내로 대체.
  // loading=lazy 는 쓰지 않는다: 스크롤 영역 안의 썸네일이 보일 때까지 로드되지 않아 증적 확인이 늦어진다.
  function fileNode(f, thumb) {
    const url = evidenceUrl(f);
    const label = `${f.check ? `${f.check} · ` : ''}${baseName(f.path)}`;
    if (!url) return el('span', { class: 'evidence-link muted', title: '제공 불가 경로' }, label);
    if (thumb && IMAGE_RX.test(f.path)) {
      const img = el('img', { src: url, alt: `${f.check || '증적'} ${f.path}`, decoding: 'async' });
      const link = el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', title: f.path }, img);
      const fig = el('figure', { class: 'evidence-thumb' }, link, el('figcaption', null, label));
      img.addEventListener('error', () => {
        link.replaceWith(el('div', { class: 'evidence-missing' }, '파일 없음 (보관 수 초과로 삭제되었거나 경로 변경)'));
      });
      return fig;
    }
    return el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'evidence-link', title: f.path }, label);
  }

  // 증적 섹션 아래의 파일 갤러리 (스크린샷 등). 파일이 없으면 영역을 숨긴다.
  function renderEvidenceFiles(it) {
    const root = $('#evidence-files');
    clear(root);
    const files = itemFiles(it);
    root.hidden = !files.length;
    for (const f of files) root.append(fileNode(f, true));
  }

  // 입력 경로: 증적 상대 경로의 기준이 되는 target 의 정적 분석 입력 (source_dir, manifest, apk, ipa, app_dir)
  function renderInputs() {
    const dl = $('#inputs');
    clear(dl);
    const t = state.target || {};
    const rows = INPUT_KEYS.filter((k) => typeof t[k] === 'string' && t[k].trim());
    if (!rows.length) {
      dl.append(el('div', { class: 'std-row' }, el('dd', { class: 'muted' }, '입력 경로 없음 (정적 점검 미수행 → xraygun.yaml target 확인)')));
      return;
    }
    for (const k of rows) dl.append(el('div', { class: 'std-row' }, el('dt', null, k), el('dd', { title: t[k] }, t[k])));
  }

  function renderHistory(it) {
    const ol = $('#history');
    clear(ol);
    const hist = (it.state && it.state.history) || [];
    if (!hist.length) {
      ol.append(el('li', { class: 'muted' }, '이력 없음'));
      return;
    }
    for (const h of hist.slice().reverse()) {
      const kind = h.kind ? (HISTORY_KIND_KO[h.kind] || String(h.kind)) : null; // 구 형식 이력(kind 없음)은 표기 생략
      ol.append(el('li', { class: 'history-item', dataset: { kind: h.kind || '' } },
        el('span', { class: 'mono history-ts', title: h.ts || '' }, fmtShort(h.ts)),
        kind ? el('span', { class: 'history-kind' }, kind) : null,
        badge(h.status || 'pending'),
        el('span', { class: 'history-by' }, h.by || ''),
        h.note ? el('span', { class: 'history-note muted', title: h.note }, excerpt(h.note, 90)) : null));
    }
  }

  function renderDetail() {
    const panel = $('#detail');
    const it = state.selectedId ? state.items.get(state.selectedId) : null;
    $('#workspace').classList.toggle('detail-open', Boolean(it));
    if (!it) {
      panel.hidden = true;
      lastDetailId = null; // 닫았다가 다시 열면 맨 위부터
      return;
    }
    panel.hidden = false;
    const st = it.state || {};
    setText('#detail-id', it.id);
    const statusNode = $('#detail-status');
    clear(statusNode);
    const [shown, underlying] = displayStatus(it);
    statusNode.append(statusBadge(it));
    if (underlying) statusNode.append(el('span', { class: 'muted' }, ` (직전 판정 ${STATUS_KO[underlying] || underlying})`));
    statusNode.title = shown === 'queued' ? '실행 슬롯 대기 (engine.max_parallel 초과분)'
      : shown === 'device_wait' ? '기기 미연결로 기기 플러그인 보류 (재연결 시 자동 실행)' : '';
    $('#detail-lock').hidden = !st.locked;
    setText('#detail-title', it.title);
    const tags = $('#detail-tags');
    clear(tags);
    tags.append(
      el('span', { class: 'tag' }, `${it.group} · ${shortGroupTitle(it.group_title || it.group)}`),
      el('span', { class: `tag sev-${it.severity}` }, `심각도 ${SEVERITY_KO[it.severity] || it.severity}`),
      el('span', { class: 'tag' }, `방식 ${METHOD_KO[it.method] || it.method}`),
      el('span', { class: 'tag' }, `플랫폼 ${(it.platform || []).join(', ') || '-'}`));
    renderStandards(it);
    renderInputs();
    setText('#description', it.description || '설명 없음');
    setText('#howto', it.howto || '점검 절차 미기재');
    renderChecks(it);
    setText('#evidence', (st.evidence && st.evidence.length) ? st.evidence.join('\n') : '증적 없음');
    renderEvidenceFiles(it);
    renderHookObservations(it);
    renderFlowObservations(it);
    renderPinned(it);
    const note = $('#note');
    if (!state.noteDirty && document.activeElement !== note) note.value = st.note || '';
    // 점검자 비고가 자동 요약을 가리므로 note_manual 이면 최근 자동 집계 요약을 비고 아래에 병기
    const auto = $('#auto-summary');
    const showAuto = Boolean(st.note_manual && st.auto_summary && st.auto_summary !== st.note);
    auto.hidden = !showAuto;
    setText(auto, showAuto ? `자동 요약: ${st.auto_summary}` : '');
    const hasChecks = Boolean(it.checks && it.checks.length);
    const rerun = $('#btn-rerun');
    rerun.disabled = !hasChecks || state.busy.has(it.id);
    if (!hasChecks) rerun.title = '수동 점검 항목 (자동 점검 없음)';
    else if (st.locked) rerun.title = '자동 점검 즉시 재실행 (수동 판정 고정 항목 → 확인 후 잠금 해제, 자동 결과로 교체)';
    else rerun.title = '자동 점검 즉시 재실행';
    for (const b of $$('.verdict')) b.disabled = state.busy.has(it.id);
    const metaParts = [];
    if (st.updated_at) metaParts.push(`최종 갱신 ${fmtDateTime(parseTs(st.updated_at) || new Date())}`);
    if (st.evaluated_at && st.evaluated_at !== st.updated_at) metaParts.push(`최근 실행 ${fmtDateTime(parseTs(st.evaluated_at) || new Date())}`);
    if (st.updated_by) metaParts.push(`처리 주체 ${st.updated_by}`);
    if (st.locked) metaParts.push('수동 판정 고정: 자동 점검이 결과를 덮어쓰지 않음');
    setText('#detail-meta', metaParts.join(' · '));
    renderHistory(it);
    if (lastDetailId !== it.id) {
      lastDetailId = it.id;
      $('.detail-body').scrollTop = 0; // 다른 항목으로 전환 시 표준 매핑부터 보이도록
    }
  }

  function selectItem(id, { focusRow = false } = {}) {
    if (state.selectedId !== id) {
      if (state.selectedId) dirtyRows.add(state.selectedId);
      dirtyRows.add(id);
      state.selectedId = id;
      state.noteDirty = false;
      state.openChecks.clear();
      setText('#detail-msg', '');
      setText('#note-state', '');
      $('#note').value = '';
    }
    requestRender('rows', 'detail');
    if (focusRow) {
      window.requestAnimationFrame(() => {
        const row = $(`#items-body tr[data-id="${CSS.escape(id)}"]`);
        if (row) row.scrollIntoView({ block: 'nearest' });
      });
    }
  }

  function closeDetail() {
    if (!state.selectedId) return;
    const id = state.selectedId;
    state.selectedId = null;
    state.noteDirty = false;
    dirtyRows.add(id);
    requestRender('rows', 'detail');
    const row = rowNodes.get(id);
    if (row && row.isConnected) row.focus();
  }

  // 검색 입력에서 Esc 로 벗어날 때 키보드 탐색이 이어지도록 선택된 행(없으면 첫 행)에 포커스
  function focusTableRow() {
    const row = $('#items-body tr.selected') || $('#items-body tr[data-id]');
    if (row) row.focus();
  }

  // ------------------------------------------------------------------ API
  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!res.ok) {
      let detail = '';
      let issues = [];
      try {
        const data = await res.json();
        detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail || data);
        if (Array.isArray(data.issues)) issues = data.issues.filter((i) => i && typeof i === 'object');
      } catch (e) { detail = ''; }
      const err = new Error(detail || `HTTP ${res.status}`);
      err.status = res.status; // 호출부가 거부 사유(409 잠금 유지 등)를 구분해 안내할 수 있도록
      err.issues = issues;     // 422 훅 스크립트 검증 실패의 줄별 검사 결과 [{level, line, message}]
      throw err;
    }
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }

  function setDetailMsg(text, kind) {
    const node = $('#detail-msg');
    node.textContent = text || '';
    node.dataset.kind = kind || '';
  }

  async function postVerdict(id, status) {
    const it = state.items.get(id);
    if (!it) return;
    const noteField = $('#note');
    const note = state.noteDirty && noteField.value !== (it.state.note || '') ? noteField.value : null;
    state.busy.add(id);
    requestRender('detail');
    try {
      const payload = await api('POST', `/api/items/${encodeURIComponent(id)}/status`, { status, note, by: 'dashboard' });
      state.noteDirty = false;
      if (payload && payload.id) applyItem(payload);
      setDetailMsg(status === 'pending' ? '초기화 완료 (수동 판정 해제, 미점검)' : `판정 저장 완료: ${STATUS_KO[status] || status}`, 'ok');
    } catch (e) {
      setDetailMsg(`판정 저장 실패: ${e.message}`, 'error');
    } finally {
      state.busy.delete(id);
      requestRender('detail');
    }
  }

  async function saveNote(id) {
    const it = state.items.get(id);
    if (!it) return;
    const note = $('#note').value;
    try {
      const payload = await api('POST', `/api/items/${encodeURIComponent(id)}/status`, { status: null, note, by: 'dashboard' });
      state.noteDirty = false;
      if (payload && payload.id) applyItem(payload);
      setText('#note-state', `저장 완료 ${fmtClock(new Date())}`);
    } catch (e) {
      setText('#note-state', `저장 실패: ${e.message}`);
    }
  }

  // 재점검. 수동 판정 고정(locked) 항목은 확인 대화상자를 거친 뒤 ?unlock=true 로 잠금을 해제하고 자동 결과로 교체한다.
  // 확인 없이 보낸 요청은 서버가 409 로 거부하므로(판정 사이의 경합 등) 거부 사유를 그대로 표시한다.
  async function rerun(id) {
    const it = state.items.get(id);
    if (!it || !it.checks || !it.checks.length) return;
    const unlock = Boolean(it.state && it.state.locked);
    if (unlock && !window.confirm(CONFIRM_UNLOCK)) {
      setDetailMsg('재점검 취소 (수동 판정 고정 유지)', '');
      return;
    }
    state.busy.add(id);
    requestRender('detail');
    try {
      await api('POST', `/api/items/${encodeURIComponent(id)}/run${unlock ? '?unlock=true' : ''}`);
      setDetailMsg(unlock ? '잠금 해제 후 재점검 요청 전송 (결과는 자동 점검 완료 후 반영)'
        : '재점검 요청 전송 (결과는 자동 점검 완료 후 반영)', 'ok');
    } catch (e) {
      if (e.status === 409) setDetailMsg(`재점검 거부: ${e.message} → 재점검 버튼 재클릭 시 잠금 해제 확인`, 'error');
      else setDetailMsg(`재점검 요청 실패: ${e.message}`, 'error');
    } finally {
      state.busy.delete(id);
      requestRender('detail');
    }
  }

  async function runAll() {
    const btn = $('#btn-run-all');
    btn.disabled = true;
    try {
      await api('POST', '/api/run-all');
    } catch (e) {
      appendLocalLog(`전체 자동점검 요청 실패: ${e.message}`, 'error');
    } finally {
      window.setTimeout(() => { btn.disabled = false; }, 1500);
    }
  }

  // ------------------------------------------------------------------ 로그
  // 로그 분류: 엔진의 기기 감시·점검 환경 로그는 'device' (로그 패널 '기기' 필터 대상)
  function logCategory(entry) {
    if (entry && entry.category) return String(entry.category);
    return entry && DEVICE_LOG_RX.test(String(entry.msg || '')) ? 'device' : '';
  }

  function logVisible(entry) {
    if (!state.logLevel) return true;
    if (state.logLevel === 'device') return logCategory(entry) === 'device';
    if (state.logLevel === 'hook' || state.logLevel === 'flow') return logCategory(entry) === state.logLevel;
    return entry.level === state.logLevel;
  }

  function logLine(entry) {
    const d = parseTs(entry.ts);
    const level = entry.level || 'info';
    return el('div', { class: 'log-line', dataset: { level, category: logCategory(entry) } },
      el('span', { class: 'log-ts mono' }, d ? fmtClock(d) : '--:--:--'),
      el('span', { class: `log-level lv-${level}` }, el('span', { class: 'dot', 'aria-hidden': 'true' }), level),
      entry.item
        ? el('button', { type: 'button', class: 'log-item mono', dataset: { item: entry.item }, title: '항목 상세 열기' }, entry.item)
        : el('span', { class: 'log-item mono' }, ''),
      el('span', { class: 'log-msg' }, entry.msg || ''));
  }

  function updateLogCount() {
    const paused = state.logPaused ? ` · 일시정지 (대기 ${state.logBuffer.length}건)` : '';
    setText('#log-count', `${state.logs.length}건${paused}`);
  }

  function renderLogs() {
    const body = $('#log-body');
    clear(body);
    const list = state.logs.filter(logVisible).slice(-MAX_LOG_LINES);
    for (const entry of list) body.append(logLine(entry));
    state.logStick = true;
    body.scrollTop = body.scrollHeight;
    updateLogCount();
  }

  function appendLog(entry) {
    const body = $('#log-body');
    if (!logVisible(entry)) {
      updateLogCount();
      return;
    }
    body.append(logLine(entry));
    while (body.children.length > MAX_LOG_LINES) body.removeChild(body.firstChild);
    if (state.logStick) body.scrollTop = body.scrollHeight;
    updateLogCount();
  }

  // 사용자가 위로 스크롤하면 고정 해제, 끝까지 내리면 다시 고정. 크기 변경(상세 패널 열림 등)으로 줄바꿈이 바뀌어도 끝을 유지.
  function bindLogScroll() {
    const body = $('#log-body');
    body.addEventListener('scroll', () => {
      state.logStick = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
    });
    if (typeof ResizeObserver === 'function') {
      new ResizeObserver(() => {
        if (state.logStick) body.scrollTop = body.scrollHeight;
      }).observe(body);
    }
  }

  function pushLog(entry) {
    state.logs.push(entry);
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
    if (state.logPaused) {
      state.logBuffer.push(entry);
      updateLogCount();
    } else {
      appendLog(entry);
    }
  }

  function appendLocalLog(msg, level) {
    pushLog({ ts: new Date().toISOString(), level: level || 'info', msg: `[대시보드] ${msg}`, item: null, local: true });
  }

  // 서버 로그 버퍼와 대시보드 자체 기록(연결 끊김·재접속)을 시각순으로 합친다. 스냅샷 재동기화가 로컬 기록을 지우지 않도록.
  function mergeLogs(serverLogs, localLogs) {
    if (!localLogs.length) return serverLogs.slice();
    const t = (l) => { const d = parseTs(l.ts); return d ? d.getTime() : 0; };
    return serverLogs.concat(localLogs).sort((a, b) => t(a) - t(b));
  }

  function setLogPaused(paused) {
    state.logPaused = paused;
    const btn = $('#log-pause');
    btn.setAttribute('aria-pressed', paused ? 'true' : 'false');
    btn.textContent = paused ? '재개' : '일시정지';
    if (!paused) {
      state.logBuffer = [];
      renderLogs();
    } else {
      updateLogCount();
    }
  }

  // ------------------------------------------------------------------ 하단 패널 (로그 / 후킹 / 트래픽)
  function readPanePref() {
    try {
      const v = window.localStorage.getItem(PANE_KEY);
      return PANES.includes(v) ? v : null;
    } catch (e) {
      return null;
    }
  }

  function updatePaneCount() {
    if (state.pane === 'hooks') {
      const paused = state.hookPaused ? ` · 일시정지 (대기 ${state.hookBuffer.length}건)` : '';
      setText('#log-count', `${state.hookEvents.length}건${paused}`);
    } else if (state.pane === 'flows') {
      const paused = state.flows.paused ? ` · 일시정지 (대기 ${state.flows.buffer.length}건)` : '';
      setText('#log-count', `${state.flows.total || state.flows.rows.length}건${paused}`);
    } else {
      updateLogCount();
    }
  }

  function setPane(name, persist = true) {
    if (!PANES.includes(name)) return;
    state.pane = name;
    for (const b of $$('#pane-tabs .pane-tab')) {
      const active = b.dataset.pane === name;
      b.setAttribute('aria-selected', active ? 'true' : 'false');
      b.setAttribute('tabindex', active ? '0' : '-1');
    }
    $('#log-body').hidden = name !== 'log';
    $('#hooks-body').hidden = name !== 'hooks';
    $('#flows-body').hidden = name !== 'flows';
    $('#log-tools').hidden = name !== 'log';
    setText('#log-title', PANE_TITLE[name]);
    $('#workspace').classList.toggle('pane-wide', name !== 'log'); // 표·상세를 담는 패널은 로그보다 높게 (격자 열 구성은 그대로)
    if (persist) savePref(PANE_KEY, name);
    if (!state.panels.log) setPanel('log', true, false); // 접힌 영역에서 탭을 고르면 펼친다
    if (name === 'log') renderLogs();
    else if (name === 'hooks') requestRender('hooks');
    else requestRender('flows');
    updatePaneCount();
  }

  // ------------------------------------------------------------------ 후킹 패널
  function hookEventTotal(counts) {
    if (!counts || typeof counts !== 'object') return 0;
    return Object.keys(HOOK_KIND_KO).reduce((n, k) => n + (Number(counts[k]) || 0), 0);
  }

  function hookStateLabel(h) {
    return h.state_ko || HOOK_STATE_KO[h.state] || h.state || '-';
  }

  // 후킹 이벤트가 없을 때의 문구 (상태별 다음 단계): 부착 전·앱 대기·분리·오류 상태에서 '앱 기능 수행' 을 권하지 않는다
  function hookEmptyText(h) {
    if (!h || typeof h !== 'object') return HOOK_EMPTY_KO.disabled;
    const stateName = String(h.state || 'idle');
    const template = HOOK_EMPTY_KO[stateName] || HOOK_EMPTY_KO.attached;
    if (stateName !== 'detached' && stateName !== 'error') return template;
    let reason = '';
    if (stateName === 'detached') {
      const d = h.detached && typeof h.detached === 'object' ? h.detached : {};
      reason = d.reason_ko || d.reason || h.detail || '사유 미상';
    } else {
      reason = h.diagnostic || h.detail || '원인 미상';
    }
    return template.replace('{reason}', excerpt(String(reason), HOOK_EMPTY_REASON_LIMIT));
  }

  function hookScripts() {
    return state.hooks && Array.isArray(state.hooks.scripts) ? state.hooks.scripts.filter((s) => s && typeof s === 'object') : [];
  }

  // 세션에서 해제할 수 있는 스크립트: 적용된(loaded) 사용자·프로브·우회 스크립트 (관측 스크립트 해제·재적용은 세션 재시작으로 수행)
  // 해제 가능한 스크립트 = 서비스가 받아 주는 것만: 적용된 사용자·프로브·우회 스크립트 + 가장 나중에 로드된(load_seq 최대) 스크립트가
  // 관측 스크립트일 때 그 하나 (서비스 규칙 _check_unload_allowed, 그 밖의 관측 스크립트는 409 UNLOAD_REFUSED → 세션 재시작으로 해제, E2E-04)
  function unloadableScripts() {
    const loaded = hookScripts().filter((s) => s.state === 'loaded');
    const seq = (s) => Number(s.load_seq) || 0;
    const last = loaded.reduce((best, s) => (best === null || seq(s) > seq(best) ? s : best), null);
    return loaded.filter((s) => s.mode !== 'observe' || (s === last && seq(s) > 0));
  }

  function applyHookStatus(hook) {
    const prev = state.hooks;
    if (!hook || typeof hook !== 'object') {
      state.hooks = null;
    } else {
      state.hooks = hook;
      if (prev && prev.state !== hook.state) {
        const level = hook.state === 'error' ? 'error' : (hook.state === 'detached' ? 'warn' : 'info');
        appendLocalLog(`후킹 세션 ${hookStateLabel(hook)}: ${hook.detail || hook.message || '-'}`, level);
      }
      // 세션 재시작(새 session_id)이면 이전 세션의 이벤트 목록은 비운다 (서버 버퍼와 동일 기준)
      if (prev && prev.session_id && hook.session_id && prev.session_id !== hook.session_id) {
        state.hookEvents = [];
        state.hookBuffer = [];
      }
    }
    requestRender('top', 'hooks');
    if (state.selectedId) requestRender('detail');
  }

  function pushHookEvents(list) {
    state.hookEvents.push(...list);
    if (state.hookEvents.length > HOOK_EVENTS_MAX) state.hookEvents.splice(0, state.hookEvents.length - HOOK_EVENTS_MAX);
    if (state.pane === 'hooks') requestRender('hooks');
    else updatePaneCount();
    if (state.selectedId) requestRender('detail');
  }

  function applyHookEvents(events) {
    if (!Array.isArray(events)) return;
    const list = events.filter((e) => e && typeof e === 'object');
    if (!list.length) return;
    if (state.hookPaused) {
      state.hookBuffer.push(...list);
      if (state.hookBuffer.length > HOOK_EVENTS_MAX) state.hookBuffer.splice(0, state.hookBuffer.length - HOOK_EVENTS_MAX);
      updatePaneCount();
      return;
    }
    pushHookEvents(list);
  }

  function setHookPaused(paused) {
    state.hookPaused = paused;
    const btn = $('#hk-pause');
    btn.setAttribute('aria-pressed', paused ? 'true' : 'false');
    btn.textContent = paused ? '재개' : '일시정지';
    if (!paused && state.hookBuffer.length) {
      const buffered = state.hookBuffer;
      state.hookBuffer = [];
      pushHookEvents(buffered);
    }
    updatePaneCount();
  }

  function hookEventRef(ev) {
    const session = ev.session || (state.hooks && state.hooks.session_id) || '';
    return `${session}:${ev.seq}`;
  }

  function hookTs(ev) {
    const n = Number(ev.ts);
    if (!Number.isFinite(n) || n <= 0) return null;
    return new Date(n > 1e11 ? n : n * 1000); // 기기 epoch ms (초 단위 값도 허용)
  }

  // 이벤트 종류별 API·인자 열 텍스트. 판정·로그·파일·진행은 요약·메시지·파일명·단계를 API 열에 쓴다.
  function hookEventCells(ev) {
    const kind = ev.kind || 'evidence';
    if (kind === 'summary') return ['배치 상한 초과', `${Number(ev.dropped) || 0}건 생략`];
    if (kind === 'finding' || kind === 'verdict') return [`${ev.status || 'review'} ${ev.summary || ''}`, ev.api || ''];
    if (kind === 'log') return [`${ev.level || 'info'}: ${ev.msg || ''}`, ''];
    if (kind === 'file') return [ev.name || '-', ev.mime || ''];
    if (kind === 'progress') return [(ev.extra && ev.extra.phase) || '-', ev.extra ? compactJson(ev.extra) : ''];
    if (kind === 'hello') {
      const x = ev.extra || {};
      return [`frida ${x.fridaVersion || '-'} ${x.runtime || ''}`, `pid ${x.pid || '-'} ${x.arch || ''}`];
    }
    let args = (ev.args || []).map(String).join(', ');
    if (ev.ret !== null && ev.ret !== undefined && ev.ret !== '') args += ` → ${ev.ret}`;
    return [ev.api || 'send', args];
  }

  function hookEventLine(ev) {
    const [api, args] = hookEventCells(ev);
    const d = hookTs(ev);
    const items = eventItems(ev);
    const tags = (ev.tags || []).map(String);
    let text = `[${d ? fmtClock(d) : '--:--:--'}] ${ev.script || '-'} ${HOOK_KIND_KO[ev.kind] || ev.kind || ''} ${api}`;
    if (args) text += ev.kind === 'evidence' || !ev.kind ? `(${args})` : ` ${args}`;
    if (tags.length) text += ` [${tags.join(', ')}]`;
    if (Number(ev.count) > 1) text += ` ×${ev.count}`;
    if (items.length) text += ` → ${items.join(', ')}`;
    return text;
  }

  function eventItems(ev) {
    const items = Array.isArray(ev.items) ? ev.items.map(String) : [];
    if (ev.item && !items.includes(String(ev.item))) items.push(String(ev.item));
    return items;
  }

  function flagNodes(tags, limit) {
    const list = (tags || []).map(String);
    const shown = limit ? list.slice(0, limit) : list;
    const nodes = shown.map((t) => el('span', {
      class: `flag${BAD_FLAGS.has(t) ? ' flag-bad' : (WARN_FLAGS.has(t) ? ' flag-warn' : '')}`, title: t,
    }, FLAG_KO[t] || t));
    if (list.length > shown.length) nodes.push(el('span', { class: 'muted' }, ` 외 ${list.length - shown.length}`));
    return nodes;
  }

  function pinButton(kind, ref, label) {
    return el('button', {
      type: 'button', class: 'btn btn-ghost btn-sm pin-btn', dataset: { pinKind: kind, pinRef: ref },
      title: '이 증적을 항목에 수동 지정 (ItemState.pinned)',
    }, '증적 지정…');
  }

  function hookEventRow(ev) {
    const kind = ev.kind || 'evidence';
    const [api, args] = hookEventCells(ev);
    const d = hookTs(ev);
    const ref = hookEventRef(ev);
    const rowClass = (kind === 'finding' || kind === 'verdict') && (ev.status === 'fail') ? 'row-fail'
      : (kind === 'log' && (ev.level === 'warn' || ev.level === 'error')) ? 'row-warn' : '';
    const items = eventItems(ev);
    return el('tr', { class: `${rowClass}${ref === state.hookSelected ? ' selected' : ''}`.trim(),
      dataset: { seq: String(ev.seq ?? ''), ref, script: ev.script || '' }, tabindex: '-1', 'aria-selected': ref === state.hookSelected ? 'true' : 'false' },
      el('td', { class: 'mono', title: d ? fmtDateTime(d) : '' }, d ? fmtClock(d) : '--:--:--'),
      el('td', { class: 'mono', title: ev.script || '' }, ev.script || '-'),
      el('td', { class: 'cell-kind' }, HOOK_KIND_KO[kind] || kind),
      // API 칸 title 은 이벤트 한 줄 요약(태그·횟수·항목 포함): 좁은 폭에서 태그·횟수 열을 숨겨도 값을 확인할 수 있다
      el('td', { class: 'mono cell-api', title: hookEventLine(ev) }, api),
      el('td', { class: 'mono cell-args', title: args }, args),
      el('td', { class: 'cell-tags' }, ...flagNodes(ev.tags, 4)),
      el('td', null, ...items.map((id) => el('button', {
        type: 'button', class: 'item-btn', dataset: { item: id }, title: '항목 상세 열기',
      }, id))),
      el('td', { class: 'mono' }, Number(ev.count) > 1 ? `×${ev.count}` : ''),
      el('td', null, kind === 'summary' ? null : pinButton('hook', ref, hookEventLine(ev))));
  }

  function renderHookStatus() {
    const root = $('#hooks-status');
    clear(root);
    const h = state.hooks;
    if (!h) {
      root.append(el('span', { class: 'pane-notice' }, EMPTY_HOOKS));
      return;
    }
    const scripts = hookScripts();
    const loaded = scripts.filter((s) => s.state === 'loaded').length;
    const errors = scripts.reduce((n, s) => n + (Number(s.errors) || 0), 0);
    const frida = h.frida || {};
    const match = frida.version_match === true ? '일치' : (frida.version_match === false ? '불일치' : '미확인');
    const stateClass = h.state === 'attached' || h.state === 'spawned' ? 'pass' : h.state === 'error' ? 'fail'
      : h.state === 'detached' ? 'review' : h.state === 'idle' ? 'pending' : 'running';
    root.append(...[
      badge(stateClass, `후킹 ${hookStateLabel(h)}`),
      el('span', { class: 'mono', title: h.detail || '' }, `pid ${h.pid || '-'}`),
      el('span', null, `스크립트 ${loaded}/${scripts.length} 적용`, errors ? el('span', { class: 'muted' }, ` · 오류 ${errors}`) : null),
      el('span', { class: 'muted', title: `정책 ${frida.policy || '-'} · 런타임 ${frida.runtime || '-'}` },
        `frida 호스트 ${frida.host || '-'} / 기기 ${frida.server || '-'} (${match})`),
      h.session_id ? el('span', { class: 'mono muted', title: h.evidence_dir || '' }, h.session_id) : null,
      ...(h.bypass_active || []).map((n) => el('span', { class: 'bypass-badge', title: '우회(technique) 스크립트 적용 중 → 관련 항목 판정 보류' }, `우회 ${n}`)),
      h.probe_active ? el('span', { class: 'bypass-badge' }, '프로브 실행 중') : null,
      h.restored_from ? el('span', { class: 'muted' }, `복원 ${h.restored_from} (${h.restored_events || 0}건)`) : null,
      h.state === 'waiting' && h.waiting_since ? el('span', { class: 'muted' }, `앱 대기 ${fmtShort(h.waiting_since)} 부터`) : null,
      h.detached && h.detached.reason_ko ? el('span', { class: 'muted' }, `분리 사유 ${h.detached.reason_ko}`) : null,
      h.diagnostic ? el('span', { class: 'muted', title: h.diagnostic }, excerpt(h.diagnostic, 120)) : null,
      Number(h.skew_ms) && Math.abs(Number(h.skew_ms)) >= 2000 ? el('span', { class: 'muted' }, `시각 차이 ${h.skew_ms}ms`) : null,
    ].filter(Boolean)); // Element.append(null) 은 'null' 문자열을 넣으므로 조건부 노드는 걸러서 붙인다
  }

  function renderHookChips() {
    const root = $('#hooks-chips');
    clear(root);
    const scripts = hookScripts();
    if (!scripts.length) return;
    const counts = new Map();
    for (const ev of state.hookEvents) counts.set(ev.script, (counts.get(ev.script) || 0) + 1);
    for (const s of scripts) {
      const active = state.hookFilter === s.name;
      root.append(el('button', {
        type: 'button', class: 'chip', dataset: { script: s.name, state: s.state || '' }, 'aria-pressed': active ? 'true' : 'false',
        title: `${SCRIPT_MODE_KO[s.mode] || s.mode || ''} · ${SCRIPT_STATE_KO[s.state] || s.state || ''}${s.items && s.items.length ? ` · 항목 ${s.items.join(', ')}` : ''}${s.error ? ` · ${s.error}` : ''}`,
      }, s.name, el('span', { class: 'chip-count' }, String(counts.get(s.name) || s.events || 0))));
    }
  }

  function renderHookScriptSelect() {
    const select = $('#hk-script');
    const current = select.value;
    while (select.options.length > 1) select.remove(1);
    for (const s of hookScripts().filter((x) => x.state !== 'disabled')) {   // 비활성(.disabled, hooks.disabled)은 서버가 409 로 거부
      select.append(el('option', { value: s.name }, `${s.name} (${SCRIPT_MODE_KO[s.mode] || s.mode || '-'} · ${SCRIPT_STATE_KO[s.state] || s.state || '-'})`));
    }
    select.value = current && Array.from(select.options).some((o) => o.value === current) ? current : '';
    // 해제: 서비스가 받아 주는 스크립트만 (적용된 사용자·프로브·우회 + 마지막으로 로드된 관측 스크립트; 그 밖의 관측 스크립트는 세션 재시작)
    const unload = $('#hk-unload');
    const chosen = unload.value;
    while (unload.options.length > 1) unload.remove(1);
    for (const s of unloadableScripts()) {
      unload.append(el('option', { value: s.name }, `${s.name} (${SCRIPT_MODE_KO[s.mode] || s.mode || '-'})`));
    }
    unload.value = chosen && Array.from(unload.options).some((o) => o.value === chosen) ? chosen : '';
  }

  function renderHooks() {
    renderHookStatus();
    renderHookChips();
    renderHookScriptSelect();
    const h = state.hooks;
    const live = Boolean(h) && (h.state === 'attached' || h.state === 'spawned');
    $('#hk-attach').disabled = !h || live;
    $('#hk-detach').disabled = !h || h.state === 'idle';
    $('#hk-restart').disabled = !h;
    $('#hk-script').disabled = !h;
    $('#hk-unload').disabled = !h || !unloadableScripts().length;
    $('#hk-probe').disabled = !h || !live || Boolean(h.probe_active);
    const tbody = $('#hooks-events');
    const focusedRef = document.activeElement && tbody.contains(document.activeElement) ? document.activeElement.closest('tr[data-ref]') : null;
    clear(tbody);
    const list = state.hookFilter ? state.hookEvents.filter((e) => e.script === state.hookFilter || e.kind === 'summary') : state.hookEvents;
    if (!list.length) {
      tbody.append(el('tr', { class: 'empty-row' }, el('td', { colspan: '9', class: 'pane-empty' }, hookEmptyText(h))));
    } else {
      for (const ev of list.slice(-HOOK_ROWS_SHOWN).reverse()) tbody.append(hookEventRow(ev));
      syncRovingTabindex(tbody, 'tr[data-ref]', 'ref', state.hookSelected || (focusedRef ? focusedRef.dataset.ref : null));
      // 행을 새로 만들었으므로 포커스가 있던 행을 같은 ref 의 새 행으로 옮긴다
      if (focusedRef) {
        const again = tbody.querySelector(`tr[data-ref="${CSS.escape(focusedRef.dataset.ref)}"]`);
        if (again) again.focus({ preventScroll: true });
      }
    }
    updatePaneCount();
  }

  // 후킹 행 활성화(Enter/Space): 이벤트의 첫 연결 항목 상세를 열고, 연결 항목이 없으면 증적 지정 대화상자를 연다
  function activateHookRow(tr) {
    const ref = tr.dataset.ref;
    const ev = state.hookEvents.find((x) => hookEventRef(x) === ref);
    state.hookSelected = ref;
    if (!ev) return;
    const items = eventItems(ev).filter((id) => state.items.has(id));
    if (items.length) selectItem(items[0]);
    else if (ev.kind !== 'summary') openPinDialog('hook', ref, hookEventLine(ev), []);
    requestRender('hooks');
  }

  // 검사 결과 한 줄 (422 issues): '  - {line}행 {level}: {message}' (행 정보가 없으면 행 생략)
  function issueLine(issue) {
    const level = String(issue.level || 'error');
    const line = Number.isInteger(issue.line) && issue.line > 0 ? `${issue.line}행 ` : '';
    return `  - ${line}${ISSUE_LEVEL_KO[level] || level}: ${String(issue.message || '')}`;
  }

  async function hookAction(path, body, okMsg, failLabel) {
    try {
      const res = await api('POST', path, body);
      if (res && typeof res === 'object' && res.state && res.state_ko) applyHookStatus(res);
      appendLocalLog(okMsg, 'info');
    } catch (e) {
      appendLocalLog(`${failLabel || '후킹 요청 실패'}: ${e.message}`, 'error');   // 스크립트 요청은 이름을 함께 남긴다
      for (const issue of e.issues || []) appendLocalLog(issueLine(issue), 'error');
    }
  }

  // 스크립트 적용… 선택: 모드별 확인 (technique → 판정 보류 안내, probe → 앱 종료 가능 안내). 취소하면 요청하지 않는다
  function confirmScriptLoad(name) {
    const meta = hookScripts().find((s) => s.name === name);
    const mode = meta ? meta.mode : '';
    if (mode === 'technique') return window.confirm(CONFIRM_TECHNIQUE);
    if (mode === 'probe') return window.confirm(CONFIRM_PROBE);
    return true;
  }

  // ------------------------------------------------------------------ 트래픽 패널
  function sortFlowRows() {
    state.flows.rows.sort((a, b) => (Number(b.ts) || 0) - (Number(a.ts) || 0)); // 최신 먼저
  }

  // 실시간 행은 최신순으로 앞에 두고 같은 id 는 갱신(웹소켓 메시지 누적 등). 보관 상한을 넘으면 가장 오래된 행부터 버린다.
  function addFlowRows(rows, { live = true } = {}) {
    for (const r of rows) {
      const idx = state.flows.rows.findIndex((x) => x.id === r.id);
      if (idx >= 0) state.flows.rows[idx] = r;
      else state.flows.rows.push(r);
    }
    sortFlowRows();
    const cap = live && state.flows.rows.length > FLOWS_LIVE_MAX && !state.flows.paged ? FLOWS_LIVE_MAX : FLOWS_MAX;
    if (state.flows.rows.length > cap) state.flows.rows.length = cap;
  }

  function applyFlows(added, stats) {
    if (stats && typeof stats === 'object') {
      state.flows.stats = Object.assign({}, state.flows.stats || {}, stats);
      if (stats.flows !== undefined && stats.flows !== null) state.flows.total = Number(stats.flows) || 0;
    }
    const rows = Array.isArray(added) ? added.filter((r) => r && typeof r === 'object' && r.id) : [];
    if (rows.length) {
      if (state.flows.paused) {
        state.flows.buffer.push(...rows);
        if (state.flows.buffer.length > FLOWS_MAX) state.flows.buffer.splice(0, state.flows.buffer.length - FLOWS_MAX);
      } else {
        addFlowRows(rows);
      }
    }
    requestRender('top', 'flows');
    if (state.selectedId) requestRender('detail');
  }

  function setFlowsPaused(paused) {
    state.flows.paused = paused;
    const btn = $('#fl-pause');
    btn.setAttribute('aria-pressed', paused ? 'true' : 'false');
    btn.textContent = paused ? '재개' : '일시정지';
    if (!paused && state.flows.buffer.length) {
      addFlowRows(state.flows.buffer);
      state.flows.buffer = [];
    }
    requestRender('flows');
  }

  function flowMatches(r) {
    const f = state.flows.filters;
    if (f.host && !String(r.host || '').toLowerCase().includes(f.host.toLowerCase())) return false;
    if (f.kind && r.kind !== f.kind) return false;
    if (f.attr && (ATTR_RANK[r.attr] ?? 0) < (ATTR_RANK[f.attr] ?? 0)) return false;
    if (f.session === 'unsessioned') { if (r.session) return false; } else if (f.session && String(r.session || '') !== f.session) return false;
    if (f.tag && !(r.tags || []).includes(f.tag)) return false;
    return true;
  }

  function flowTs(r) {
    const n = Number(r.ts);
    return Number.isFinite(n) && n > 0 ? new Date(n * 1000) : null;
  }

  function flowStatusText(r) {
    if (r.status !== null && r.status !== undefined) return String(r.status);
    if (r.kind === 'tls_failed' || r.tls_failed) return '실패';
    return '-';
  }

  function flowTlsText(r) {
    if (r.tls_version) return r.tls_version;
    if (r.kind === 'tls_failed') return 'TLS 실패';
    if (r.kind === 'tls_ok') return 'TLS';
    if (r.scheme === 'https' || r.scheme === 'wss') return 'TLS';
    if (r.scheme === 'http' || r.scheme === 'ws' || (r.tags || []).includes('cleartext')) return '평문';
    return '-';
  }

  function flowLabel(r) {
    if (!r) return '';
    if (!r.method && !r.kind) return `플로우 ${r.id || '-'}`;   // 오류 응답 등 요약이 없는 참조
    const head = r.method ? `${r.method} ${r.host || '-'}${r.path || ''}` : `${KIND_KO[r.kind] || r.kind} ${r.host || '-'}`;
    return `${head} → ${flowStatusText(r)}`;
  }

  function flowRow(r) {
    const tr = el('tr', { dataset: { flow: r.id }, tabindex: '-1', 'aria-selected': 'false' },
      el('td', { class: 'mono' }), el('td', { class: 'cell-kind' }), el('td', { class: 'mono' }), el('td', { class: 'mono cell-host' }),
      el('td', { class: 'mono cell-path' }, el('span', { class: 'path-method' }), el('span', { class: 'path-text' })),
      el('td', { class: 'mono' }), el('td', { class: 'mono' }), el('td'), el('td', { class: 'cell-tags' }));
    patchFlowRow(tr, r);
    return tr;
  }

  function patchFlowRow(tr, r) {
    const [cTs, cKind, cMethod, cHost, cPath, cStatus, cTls, cAttr, cFlags] = tr.children;
    const d = flowTs(r);
    tr.classList.toggle('selected', r.id === state.flows.selected);
    tr.classList.toggle('row-fail', r.kind === 'tls_failed' || (r.tags || []).some((t) => BAD_FLAGS.has(t)));
    setAttr(tr, 'aria-selected', r.id === state.flows.selected ? 'true' : 'false');
    setCellText(cTs, d ? fmtClock(d) : '--:--:--');
    setAttr(cTs, 'title', d ? fmtDateTime(d) : '');
    setCellText(cKind, KIND_KO[r.kind] || r.kind || '-');
    setCellText(cMethod, r.method || '-');
    setCellText(cHost, r.host || '-');
    setAttr(cHost, 'title', `${r.host || '-'} · ${HOST_CLASS_KO[r.host_class] || r.host_class || '미분류'}${r.session ? ` · 세션 ${r.session}` : ''}`);
    // 경로 칸 앞의 메서드 표기는 좁은 폭에서 메서드 열을 숨길 때만 보인다 (style.css @container flows)
    const [cPathMethod, cPathText] = cPath.children;
    setCellText(cPathMethod, r.method ? `${r.method} ` : '');
    setCellText(cPathText, r.path || '');
    setAttr(cPath, 'title', r.method ? `${r.method} ${r.path || ''}` : (r.path || ''));
    setCellText(cStatus, flowStatusText(r));
    setCellText(cTls, flowTlsText(r));
    setCellText(cAttr, ATTRIBUTION_KO[r.attr] || r.attr || '-');
    setAttr(cAttr, 'title', r.score !== undefined && r.score !== null ? `점수 ${r.score}` : '');
    const key = (r.tags || []).join(',');
    if (cFlags.dataset.key !== key) {
      clear(cFlags);
      cFlags.append(...flagNodes(r.tags, 3));
      cFlags.dataset.key = key;
    }
  }

  function fillFlowSelects() {
    const sessionSelect = $('#fl-session');
    const ids = new Set(state.flows.sessions.map((s) => s.id));
    for (const r of state.flows.rows) if (r.session) ids.add(r.session);
    const active = state.flows.stats && state.flows.stats.active_session ? state.flows.stats.active_session.id : null;
    if (active) ids.add(active);
    const options = Array.from(ids).map((id) => [id, id === active ? `${id} (활성)` : id]);
    // 세션 미배정 플로우(오래된 시각의 가져오기 등)는 'unsessioned' 로 따로 본다 (REST ?session=unsessioned, CLI --session unsessioned 와 동일)
    const unsessioned = state.flows.stats && Number(state.flows.stats.unsessioned) > 0 ? Number(state.flows.stats.unsessioned) : 0;
    if (unsessioned > 0 || state.flows.rows.some((r) => !r.session)) options.push(['unsessioned', `세션 없음${unsessioned ? ` (${unsessioned})` : ''}`]);
    fillSelect(sessionSelect, options, true);
    const tags = new Set();
    for (const r of state.flows.rows) for (const t of r.tags || []) tags.add(t);
    fillSelect($('#fl-tag'), Array.from(tags).sort().map((t) => [t, FLAG_KO[t] || t]), true);
    // 세션·플래그 필터는 폭 상한(style.css .fl-filter)이 있어 긴 선택 값이 줄어 보일 수 있으므로 선택 값 전체를 title 로 제공
    for (const select of [sessionSelect, $('#fl-tag')]) {
      select.title = select.value && select.selectedIndex >= 0 ? select.options[select.selectedIndex].textContent : '';
    }
  }

  function renderTrafficBanner() {
    const banner = $('#traffic-banner');
    const stats = state.flows.stats;
    const warning = stats && stats.warning ? String(stats.warning) : '';
    banner.hidden = !warning;
    setText('#traffic-banner-text', warning);
  }

  function renderFlowHosts() {
    const table = $('#flows-hosts');
    const tbody = $('#flows-hosts-rows');
    clear(tbody);
    if (!state.flows.hosts.length) {
      tbody.append(el('tr', { class: 'empty-row' }, el('td', { colspan: '9', class: 'pane-empty' }, '호스트 없음')));
    }
    for (const h of state.flows.hosts) {
      const first = Number(h.first_ts) ? new Date(Number(h.first_ts) * 1000) : null;
      const last = Number(h.last_ts) ? new Date(Number(h.last_ts) * 1000) : null;
      tbody.append(el('tr', { dataset: { host: h.host } },
        el('td', { class: 'mono', title: h.host }, h.host),
        el('td', null, HOST_CLASS_KO[h.class] || h.class || '미분류'),
        el('td', { class: 'mono' }, String(h.count ?? 0)),
        el('td', { class: 'mono' }, String(h.decrypted ?? 0)),
        el('td', { class: 'mono' }, String(h.tls_failed ?? 0)),
        el('td', { class: 'mono' }, String(h.cleartext ?? 0)),
        el('td', { class: 'mono' }, String(h.sensitive ?? 0)),
        el('td', { class: 'mono' }, first ? fmtShort(first.toISOString()) : '-'),
        el('td', { class: 'mono' }, last ? fmtShort(last.toISOString()) : '-')));
    }
    table.hidden = !state.flows.hostsOpen;
  }

  function renderFlows() {
    renderTrafficBanner();
    fillFlowSelects();
    const list = state.flows.rows.filter(flowMatches);
    const tbody = $('#flows-rows');
    const table = $('#flows-table');
    const total = Math.max(state.flows.total || 0, state.flows.rows.length);
    setText('#fl-count', `${list.length} / ${total} 플로우`);
    $('#fl-hosts').setAttribute('aria-pressed', state.flows.hostsOpen ? 'true' : 'false');
    $('#fl-hosts').disabled = !state.flows.stats;            // 트래픽 비활성(snapshot traffic null) → /api/flows/hosts 는 404
    table.hidden = state.flows.hostsOpen;
    $('#fl-more').hidden = state.flows.hostsOpen || !state.flows.stats || state.flows.rows.length >= total || state.flows.loading;
    $('#fl-session-start').disabled = !state.flows.stats;
    renderFlowHosts();
    let cursor = tbody.firstElementChild;
    for (const r of list) {
      let tr = flowRowNodes.get(r.id);
      if (!tr) {
        tr = flowRow(r);
        flowRowNodes.set(r.id, tr);
      } else {
        patchFlowRow(tr, r);
      }
      if (tr === cursor) cursor = cursor.nextElementSibling;
      else tbody.insertBefore(tr, cursor);
    }
    while (cursor) {
      const next = cursor.nextElementSibling;
      cursor.remove();
      cursor = next;
    }
    const ids = new Set(state.flows.rows.map((r) => r.id));
    for (const id of Array.from(flowRowNodes.keys())) if (!ids.has(id)) flowRowNodes.delete(id);
    if (!list.length) {
      tbody.append(el('tr', { class: 'empty-row' }, el('td', { colspan: '9', class: 'pane-empty' },
        !state.flows.stats ? EMPTY_TRAFFIC : (state.flows.rows.length ? '조건에 맞는 플로우 없음' : EMPTY_FLOWS))));
    } else {
      syncRovingTabindex(tbody, 'tr[data-flow]', 'flow', state.flows.selected);
    }
    renderSessionControls();
    renderFlowDetail();
    updatePaneCount();
  }

  // 캡처 세션 제어 줄: 활성 세션 표시, 세션이 바뀌면 CA 신뢰·TLS 하한·신뢰 변경 입력을 그 세션 값으로 맞춘다 (README §6.7 신뢰 사다리)
  function renderSessionControls() {
    const stats = state.flows.stats;
    const active = stats && stats.active_session && typeof stats.active_session === 'object' ? stats.active_session : null;
    const label = $('#fl-session-active');
    const full = active ? (state.flows.sessions.find((s) => s.id === active.id) || active) : null;   // /api/flows/sessions 행은 마커까지 싣는다
    const markers = full && Array.isArray(full.markers) ? full.markers : (active && Array.isArray(active.markers) ? active.markers : []);
    if (!stats) setText(label, EMPTY_TRAFFIC);
    else if (!active) setText(label, '활성 세션 없음 → 세션 시작');
    else setText(label, `활성 세션 ${active.id}${active.name ? ` ${active.name}` : ''} (CA 신뢰 ${CA_TRUST_KO[active.ca_trust] || active.ca_trust || '미확인'}`
      + `${active.tls_floor_lowered ? ', TLS 하한 하향' : ''}${markers.length ? `, 마커 ${markerLabel(markers[markers.length - 1])}` : ''})`);
    label.title = markers.length ? `마커 ${markers.length}건\n${markers.map(markerLabel).join('\n')}` : '';
    const activeId = active ? active.id : null;
    if (activeId !== state.flows.sessionSynced) {
      state.flows.sessionSynced = activeId;
      if (active) {
        if (CA_TRUST_KO[active.ca_trust]) $('#fl-ca-trust').value = active.ca_trust;
        $('#fl-tls-floor').checked = Boolean(active.tls_floor_lowered);
        $('#fl-tweak').value = Array.isArray(active.tweaks) ? active.tweaks.join(', ') : '';
        $('#fl-name').value = active.name ? String(active.name) : '';
        $('#fl-note').value = active.notes ? String(active.notes) : '';
        $('#fl-retag').checked = false;
      }
    }
    for (const id of ['#fl-name', '#fl-ca-trust', '#fl-tls-floor', '#fl-tweak', '#fl-note', '#fl-session-start']) $(id).disabled = !stats;
    $('#fl-retag').disabled = !active;
    $('#fl-session-update').disabled = !active;
    $('#fl-session-stop').disabled = !active;
  }

  // 세션 명령 본문: start 는 이름을 비우면 CA 신뢰 단계 라벨(README 사다리)을 붙이고, update 는 입력한 이름·비고만 보낸다 (빈 값으로 덮어쓰지 않음)
  function sessionFields(action) {
    const tweaks = $('#fl-tweak').value.split(',').map((t) => t.trim()).filter(Boolean);
    const fields = { ca_trust: $('#fl-ca-trust').value || 'unknown', tls_floor_lowered: $('#fl-tls-floor').checked, tweaks };
    const name = $('#fl-name').value.trim();
    const note = $('#fl-note').value.trim();
    if (action === 'start') fields.name = name || LADDER_STAGE_KO[fields.ca_trust] || fields.ca_trust;
    else if (name) fields.name = name;
    if (note) fields.notes = note;
    if (action === 'update' && $('#fl-retag').checked) fields.retag = true;   // D2: 다른 신뢰 상태에서 수락된 플로우도 재지정
    return fields;
  }

  async function selectFlow(id) {
    if (!id) return;
    state.flows.selected = id;
    state.flows.detail = { id, loading: true };
    requestRender('flows');
    try {
      state.flows.detail = await api('GET', `/api/flows/${encodeURIComponent(id)}`);
    } catch (e) {
      state.flows.detail = { id, error: e.message, status: e.status };
      if (e.status === 404 && /알 수 없는 플로우/.test(e.message || '')) notePinMissing(id);   // 지정 증적이 가리키던 플로우가 사라진 경우
    }
    requestRender('flows');
  }

  function closeFlowDetail() {
    state.flows.selected = null;
    state.flows.detail = null;
    requestRender('flows');
  }

  async function loadFullBody() {
    const d = state.flows.detail;
    if (!d || !d.id) return;
    try {
      state.flows.detail = await api('GET', `/api/flows/${encodeURIComponent(d.id)}?body=full`);
      state.flows.detail._full = true;
    } catch (e) {
      appendLocalLog(`전체 본문 조회 실패: ${e.message}`, 'error');
    }
    requestRender('flows');
  }

  async function copyFlowJson() {
    const d = state.flows.detail;
    if (!d || !d.id) return;
    const text = JSON.stringify(d, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      appendLocalLog(`플로우 JSON 복사: ${d.id}`, 'ok');
    } catch (e) {
      appendLocalLog(`클립보드 사용 불가 → 스냅샷(JSON) 또는 GET /api/flows/${d.id} 이용`, 'warn');
    }
  }

  function kvNode(pairs) {
    const dl = el('dl', { class: 'kv' });
    for (const [k, v] of pairs) {
      if (v === null || v === undefined || v === '') continue;
      dl.append(el('dt', null, k), el('dd', null, typeof v === 'object' ? compactJson(v) : String(v)));
    }
    return dl;
  }

  function headersNode(headers) {
    const list = Array.isArray(headers) ? headers : [];
    if (!list.length) return el('p', { class: 'muted' }, '헤더 없음');
    return el('ul', { class: 'headers-list' }, ...list.map((h) => el('li', null, el('span', { class: 'hdr-name' }, `${h[0]}: `), String(h[1] ?? ''))));
  }

  function bodyNode(body, full) {
    if (!body || typeof body !== 'object' || !body.present) return el('p', { class: 'muted' }, '본문 없음');
    const meta = [`${body.content_type || '-'}`, body.size !== null && body.size !== undefined ? `${body.size} bytes` : null,
      body.encoding ? body.encoding : null, body.streamed ? '스트리밍' : null, body.truncated ? '잘림' : null].filter(Boolean).join(' · ');
    const text = full && typeof body.text === 'string' ? body.text : (body.preview || '');
    return el('div', null, el('div', { class: 'muted body-meta' }, meta + (body.file ? ` · ${body.file}` : '')),
      el('pre', { class: 'evidence' }, text || '(미리보기 없음)'));
  }

  // 플로우 상세 귀속 절의 근거별 줄 [라벨, 값]: attribution.socket_owner·wireguard·hook_match 가 있을 때만 (flows/attribution.py 근거 객체).
  // 값은 `<관찰 사실> → <판단>` 형식. 후킹 접속 조인은 소켓 소유자(다른 앱·미확인 UID)나 WireGuard(대상 앱 미포함) 근거와 어긋나면 근거만 남는다.
  function attributionEvidenceRows(attr) {
    const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);
    const a = obj(attr) || {};
    const rows = [];
    const owner = obj(a.socket_owner);
    if (owner) {
      const pkgs = Array.isArray(owner.packages) && owner.packages.length ? owner.packages.join(', ') : '패키지 미상';
      // reason: SDK 샌드박스 uid(소유 앱 uid 로 판정)·격리 프로세스 uid(판별 불가)의 사유 (flows/attribution.py socket_owner)
      rows.push([ATTRIBUTION_SOURCE_KO.uid, `uid ${owner.uid ?? '-'} (${pkgs}) · 로컬 ${owner.local || '-'} · 원격 ${owner.remote || '-'}`
        + `${owner.state ? ` · ${owner.state}` : ''}${owner.reason ? ` · ${owner.reason}` : ''} → ${SOCKET_OWNER_MATCH_KO[owner.match] || owner.match || '-'}`]);
    }
    const wg = obj(a.wireguard);
    if (wg) {
      const apps = Array.isArray(wg.apps) && wg.apps.length ? wg.apps.join(', ') : '-';
      // 대상 앱 단독 선언이어도 측정한 소켓 소유자가 다른 앱·미확인 UID 면 선언 상향 미적용 (WG_CONTRADICTED_LOG 와 같은 판단)
      const ownerOther = Boolean(owner && (owner.match === 'other' || owner.match === 'unknown'));
      const judgement = wg.match === 'app' && ownerOther ? '소켓 소유자와 불일치, 근거만 기록' : (WIREGUARD_MATCH_KO[wg.match] || wg.match || '-');
      rows.push([ATTRIBUTION_SOURCE_KO.wireguard, `피어 ${wg.peer || '-'} · 포함 앱 ${apps} → ${judgement}`]);
    }
    const hook = obj(a.hook_match);
    if (hook) {
      const delta = typeof hook.delta_ms === 'number' ? `${hook.delta_ms > 0 ? '+' : ''}${hook.delta_ms} ms` : '-';
      const contradicted = Boolean((owner && (owner.match === 'other' || owner.match === 'unknown')) || (wg && wg.match === 'other'));
      rows.push([ATTRIBUTION_SOURCE_KO.hook, `${hook.script || '-'} ${HOOK_JOIN_KIND_KO[hook.kind] || hook.kind || '-'} ${hook.target || '-'}`
        + ` (${hook.api || '-'}, 이벤트 ${hook.event || '-'}, 시각 차 ${delta}) → `
        + (contradicted ? '연결 단위 근거와 불일치, 근거만 기록' : '호스트·시각 일치 (연결 단위 증명 아님)')]);
    }
    return rows;
  }

  function renderFlowDetail() {
    const panel = $('#flow-detail');
    const d = state.flows.detail;
    $('#flows-split').classList.toggle('detail-open', Boolean(d));
    panel.hidden = !d;
    clear(panel);
    if (!d) return;
    const summary = state.flows.rows.find((r) => r.id === d.id) || {};
    panel.append(el('div', { class: 'flow-detail-head' },
      el('span', { class: 'flow-detail-title' }, d.loading ? `플로우 ${d.id} 조회 중` : flowLabel(summary.id ? summary : { ...d, ...(d.request || {}), status: d.response && d.response.status })),
      el('span', { class: 'toolbar-spacer' }),
      el('button', { type: 'button', class: 'btn btn-ghost btn-sm', dataset: { action: 'close' }, 'aria-label': '플로우 상세 닫기' }, '닫기')));
    if (d.loading) return;
    if (d.error) {
      const gone = d.status === 404 && /알 수 없는 플로우/.test(d.error || '');
      panel.append(el('p', { class: 'detail-msg', dataset: { kind: gone ? 'warn' : 'error' } },
        gone ? `플로우 ${d.id} 현재 저장소에 없음 (증적 삭제됨: 퇴출·재시작·초기화 → 증적 파일 flows/flows.jsonl 참조)` : `플로우 조회 실패: ${d.error}`));
      return;
    }
    const req = d.request || null;
    const res = d.response || null;
    const server = d.server || {};
    const client = d.client || {};
    const attr = d.attribution || {};
    panel.append(el('div', { class: 'detail-tags' },
      el('span', { class: 'tag' }, KIND_KO[d.kind] || d.kind || '-'),
      el('span', { class: 'tag' }, `귀속 ${ATTRIBUTION_KO[attr.level] || attr.level || '-'}`),
      el('span', { class: 'tag' }, HOST_CLASS_KO[d.host_class] || d.host_class || '미분류'),
      d.count > 1 ? el('span', { class: 'tag' }, `×${d.count}`) : null,
      ...flagNodes(d.tags, 8)));
    panel.append(el('h4', null, '요청'));
    if (req) {
      panel.append(kvNode([['메서드', req.method], ['URL', req.url || `${req.scheme || ''}://${req.host || ''}${req.path || ''}`],
        ['HTTP', req.http_version], ['질의', Array.isArray(req.query) && req.query.length ? req.query.map((q) => `${q[0]}=${q[1]}`).join('&') : null]]),
        headersNode(req.headers), bodyNode(req.body, d._full));
    } else {
      panel.append(el('p', { class: 'muted' }, d.kind === 'tcp' ? `TCP ${server.host || '-'}:${server.port || '-'} ${compactJson(d.extra || {})}` : 'HTTP 요청 없음 (TLS 이벤트)'));
    }
    panel.append(el('h4', null, '응답'));
    if (res) {
      panel.append(kvNode([['상태', `${res.status ?? '-'} ${res.reason || ''}`.trim()], ['HTTP', res.http_version]]), headersNode(res.headers), bodyNode(res.body, d._full));
    } else if (d.error && typeof d.error === 'object') {
      panel.append(el('p', { class: 'muted' }, `오류: ${d.error.msg || '-'}`));
    } else {
      panel.append(el('p', { class: 'muted' }, '응답 없음'));
    }
    if (d.websocket) {
      panel.append(el('h4', null, 'WebSocket'), kvNode([['메시지', d.websocket.messages], ['클라이언트 발신', d.websocket.from_client], ['종료 코드', d.websocket.close_code]]),
        ...(Array.isArray(d.websocket.samples) ? d.websocket.samples.slice(0, 10).map((s) => el('pre', { class: 'evidence' }, `${s.from_client ? '앱 → 서버' : '서버 → 앱'} (${s.size || 0} bytes) ${s.text || ''}`)) : []));
    }
    panel.append(el('h4', null, 'TLS'), kvNode([['클라이언트 TLS', client.tls === false ? '평문' : (client.tls_version || (client.tls ? 'TLS' : '-'))], ['SNI', client.sni], ['ALPN', client.alpn],
      ['암호군', client.cipher], ['서버 TLS', server.tls_version], ['서버 IP', server.ip ? `${server.ip}:${server.port || ''}` : null],
      ['인증서', server.cert_subject ? `${server.cert_subject} (${server.cert_issuer || '-'})` : null], ['지문', server.cert_fingerprint],
      ['오류', d.error && typeof d.error === 'object' ? d.error.msg : null]]));
    panel.append(el('h4', null, '귀속'), kvNode([['수준', `${ATTRIBUTION_KO[attr.level] || attr.level || '-'} (${attr.score ?? '-'})`],
      ['근거', Array.isArray(attr.methods) ? attr.methods.join(', ') : null], ...attributionEvidenceRows(attr), ['전면 앱', attr.foreground_app],
      ['호스트 분류', HOST_CLASS_KO[d.host_class] || d.host_class],
      ['1차 도메인 출처', d.first_party_source]]));
    const jwt = Array.isArray(d.jwt) ? d.jwt : [];
    panel.append(el('h4', null, '토큰(JWT)'), jwt.length ? el('div', null, ...jwt.map((t) => kvNode([['위치', t.where], ['alg', t.alg], ['typ', t.typ],
      ['만료', t.exp ? fmtDateTime(new Date(Number(t.exp) * 1000)) : '없음'], ['발급', t.iat ? fmtDateTime(new Date(Number(t.iat) * 1000)) : null],
      ['수명', t.age_hours !== null && t.age_hours !== undefined ? `${t.age_hours}시간` : null], ['aud', t.aud], ['kid', t.kid], ['서명', t.signed === false ? '없음' : null],
      ['클레임', t.claims_text]]))) : el('p', { class: 'muted' }, 'JWT 없음'));
    const hits = Array.isArray(d.sensitive_hits) ? d.sensitive_hits : [];
    const markers = Array.isArray(d.markers) ? d.markers : [];
    panel.append(el('h4', null, '민감 패턴'), hits.length || markers.length
      ? el('pre', { class: 'evidence' }, [...hits, ...markers.map((m) => `마커 ${m}`)].join('\n'))
      : el('p', { class: 'muted' }, '민감 패턴 없음'));
    const src = d.source || {};
    panel.append(el('h4', null, '세션·출처'), kvNode([['세션', d.session || '없음'], ['CA 신뢰', CA_TRUST_KO[d.ca_trust] || d.ca_trust],
      ['우회 스크립트', Array.isArray(d.bypass_active) && d.bypass_active.length ? d.bypass_active.join(', ') : '없음'],
      ['출처', `${src.tool || '-'} ${src.version || ''} (${src.kind || '-'})`.trim()], ['파일', src.file ? `${src.file}${src.index !== null && src.index !== undefined ? ` #${src.index}` : ''}` : null],
      ['리스너', src.listener], ['마스킹', d.mask_mode], ['시각', flowTs(d) ? fmtDateTime(flowTs(d)) : null], ['id', d.id]]));
    panel.append(el('div', { class: 'actions' },
      el('button', { type: 'button', class: 'btn btn-sm', dataset: { action: 'full' }, disabled: Boolean(d._full) || !((req && req.body && req.body.file) || (res && res.body && res.body.file)) }, '전체 본문(마스킹) 불러오기'),
      el('button', { type: 'button', class: 'btn btn-sm', dataset: { action: 'copy' } }, '플로우 JSON 복사'),
      pinButton('flow', d.id, flowLabel(summary.id ? summary : { ...d, ...(req || {}), status: res && res.status }))));
  }

  async function loadMoreFlows() {
    if (state.flows.loading) return;
    state.flows.loading = true;
    requestRender('flows');
    try {
      const res = await api('GET', `/api/flows?limit=${FLOWS_PAGE}&offset=${state.flows.rows.length}`);
      state.flows.paged = true;
      if (res && Array.isArray(res.flows)) addFlowRows(res.flows, { live: false });
      if (res && typeof res.total === 'number') state.flows.total = res.total;
    } catch (e) {
      appendLocalLog(`플로우 추가 조회 실패: ${e.message}`, 'error');
    } finally {
      state.flows.loading = false;
      requestRender('flows');
    }
  }

  async function toggleFlowHosts() {
    if (!state.flows.stats) return;                           // 트래픽 비활성: 요청하지 않는다
    state.flows.hostsOpen = !state.flows.hostsOpen;
    requestRender('flows');
    if (!state.flows.hostsOpen) return;
    try {
      const rows = await api('GET', '/api/flows/hosts');
      state.flows.hosts = Array.isArray(rows) ? rows : [];
    } catch (e) {
      appendLocalLog(`호스트 목록 조회 실패: ${e.message}`, 'error');
    }
    requestRender('flows');
  }

  async function loadFlowSessions() {
    try {
      const res = await api('GET', '/api/flows/sessions');
      state.flows.sessions = res && Array.isArray(res.sessions) ? res.sessions.filter((s) => s && s.id) : [];
      // 활성 세션은 세션 명령 직후 바로 반영한다 (WS flows 이벤트의 stats 는 다음 수신 때 온다)
      if (res && state.flows.stats && typeof state.flows.stats === 'object') state.flows.stats.active_session = res.active || null;
    } catch (e) {
      state.flows.sessions = [];
    }
    requestRender('top', 'flows');
  }

  async function startCaptureSession() {
    const fields = sessionFields('start');
    try {
      const sess = await api('POST', '/api/flows/session', { action: 'start', ...fields });
      appendLocalLog(`캡처 세션 시작: ${sess && sess.id ? sess.id : '-'} ${fields.name} (CA 신뢰 ${CA_TRUST_KO[fields.ca_trust] || fields.ca_trust}`
        + `${fields.tls_floor_lowered ? ', TLS 하한 하향' : ''}${fields.tweaks.length ? `, 변경 ${fields.tweaks.join(', ')}` : ''})`, 'ok');
      await loadFlowSessions();
    } catch (e) {
      appendLocalLog(`캡처 세션 시작 실패: ${e.message}`, 'error');
    }
  }

  async function updateCaptureSession() {
    const fields = sessionFields('update');
    try {
      const sess = await api('POST', '/api/flows/session', { action: 'update', ...fields });
      appendLocalLog(`캡처 세션 갱신: ${sess && sess.id ? sess.id : '-'} (CA 신뢰 ${CA_TRUST_KO[fields.ca_trust] || fields.ca_trust}`
        + `${fields.tls_floor_lowered ? ', TLS 하한 하향' : ''}${fields.tweaks.length ? `, 변경 ${fields.tweaks.join(', ')}` : ''}${fields.retag ? ', 플로우 CA 신뢰 재지정' : ''})`, 'ok');
      $('#fl-retag').checked = false;                           // 재지정은 갱신 한 번에만 적용
      await loadFlowSessions();
    } catch (e) {
      appendLocalLog(`캡처 세션 갱신 실패: ${e.message}`, 'error');
    }
  }

  async function stopCaptureSession() {
    try {
      const sess = await api('POST', '/api/flows/session', { action: 'stop' });
      appendLocalLog(`캡처 세션 종료: ${sess && sess.id ? sess.id : '-'} (플로우 ${sess && sess.flows !== undefined ? sess.flows : '-'}건) → flow.* 최종 평가`, 'ok');
      await loadFlowSessions();
    } catch (e) {
      appendLocalLog(`캡처 세션 종료 실패: ${e.message}`, 'error');
    }
  }

  // 스냅샷 수신 후 서버의 최근 후킹 이벤트·플로우 목록으로 패널을 채운다 (WS 는 이후 변화만 보낸다).
  // GET /api/hooks/events?limit=N (since 생략) 은 가장 최근 N건을 seq 오름차순으로, GET /api/flows 는 최근 순으로 돌려준다.
  async function seedServices() {
    if (state.hooks && !state.hookEvents.length) {
      try {
        const res = await api('GET', '/api/hooks/events?limit=200');
        if (res && Array.isArray(res.events)) applyHookEvents(res.events);
      } catch (e) {
        appendLocalLog(`후킹 이벤트 조회 실패: ${e.message}`, 'warn');
      }
    }
    if (state.flows.stats) {
      try {
        const res = await api('GET', `/api/flows?limit=${FLOWS_PAGE}`);
        if (res && Array.isArray(res.flows)) addFlowRows(res.flows);
        if (res && typeof res.total === 'number') state.flows.total = res.total;
      } catch (e) {
        appendLocalLog(`플로우 목록 조회 실패: ${e.message}`, 'warn');
      }
      requestRender('top', 'flows');
      await loadFlowSessions();
    }
  }

  // ------------------------------------------------------------------ 수동 지정 증적 (POST /api/items/{id}/pins)
  // 플로우에 연결된 항목: flow.* 결과의 근거 플로우(data.flow_ids)에 이 플로우가 든 항목
  function flowBoundItems(flowId) {
    const out = [];
    for (const id of state.order) {
      const it = state.items.get(id);
      const results = it && it.state && it.state.results ? it.state.results : {};
      for (const [name, r] of Object.entries(results)) {
        if (!name.startsWith('flow.') || !r || !r.data || !Array.isArray(r.data.flow_ids)) continue;
        if (r.data.flow_ids.map(String).includes(String(flowId)) && !out.includes(id)) out.push(id);
      }
    }
    return out;
  }

  // items: 증적 자신이 가리키는 항목 (후킹 이벤트의 items, 플로우를 근거로 쓴 flow.* 항목). 선택 순서: 고른 항목 → 증적의 첫 항목 → 첫 선택지
  function openPinDialog(kind, ref, label, items) {
    if (!PIN_KIND_KO[kind] || !ref) return;
    state.pin = { kind, ref, label: label || ref };
    const select = $('#pin-item');
    clear(select);
    for (const id of state.order) {
      const it = state.items.get(id);
      if (it) select.append(el('option', { value: id }, `${id} · ${excerpt(it.title, 48)}`));
    }
    const bound = (Array.isArray(items) ? items : []).map(String).filter((id) => state.items.has(id));
    if (state.selectedId && state.items.has(state.selectedId)) select.value = state.selectedId;
    else if (bound.length) select.value = bound[0];
    setText('#pin-items', bound.length ? `증적 연결 항목: ${bound.join(', ')}` : '증적 연결 항목 없음 (항목 직접 선택)');
    $('#pin-note').value = '';
    setText('#pin-msg', '');
    setText('#pin-target', `${PIN_KIND_KO[kind]} ${ref} — ${excerpt(state.pin.label, 140)}`);
    const dialog = $('#pin-dialog');
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
    select.focus();
  }

  function closePinDialog() {
    const dialog = $('#pin-dialog');
    if (typeof dialog.close === 'function' && dialog.open) dialog.close();
    else dialog.removeAttribute('open');
    state.pin = null;
  }

  async function pin(kind, ref, item, note, action = 'pin') {
    const payload = await api('POST', `/api/items/${encodeURIComponent(item)}/pins`, { action, kind, ref, note: note || null });
    if (payload && payload.id) applyItem(payload);
    const verb = action === 'unpin' ? '증적 해제' : '증적 지정';
    appendLocalLog(`${verb}: ${ref} → ${item}`, 'ok');
    if (state.selectedId === item) setDetailMsg(`${verb}: ${ref} → ${item}`, 'ok');
    return payload;
  }

  async function submitPin() {
    const target = state.pin;
    const item = $('#pin-item').value;
    if (!target || !item) {
      setText('#pin-msg', '항목 선택 필요');
      return;
    }
    $('#pin-submit').disabled = true;
    try {
      await pin(target.kind, target.ref, item, $('#pin-note').value.trim());
      closePinDialog();
    } catch (e) {
      setText('#pin-msg', `지정 실패: ${e.message}`);
    } finally {
      $('#pin-submit').disabled = false;
    }
  }

  // ------------------------------------------------------------------ 상세 패널: 후킹 관찰 · 트래픽 · 수동 지정 증적
  function hasSpecPrefix(it, prefix) {
    return (it.checks || []).some((c) => c && typeof c.name === 'string' && c.name.startsWith(prefix));
  }

  // 항목에 연결된 후킹 스크립트: hook.* 스펙의 scripts 인자, 결과 data.scripts, 서비스 카탈로그의 items 바인딩
  function boundHookScripts(it) {
    const names = new Set();
    for (const c of it.checks || []) {
      if (!c || typeof c.name !== 'string' || !c.name.startsWith('hook.')) continue;
      const params = c.params || {};
      for (const refs of [params.scripts, params.script]) {
        for (const ref of Array.isArray(refs) ? refs : (refs ? [refs] : [])) names.add(String(ref).split(':').pop());
      }
    }
    for (const [name, r] of Object.entries((it.state && it.state.results) || {})) {
      if (name.startsWith('hook.') && r && r.data && Array.isArray(r.data.scripts)) for (const s of r.data.scripts) names.add(String(s));
    }
    for (const s of hookScripts()) if (Array.isArray(s.items) && s.items.includes(it.id)) names.add(s.name);
    return names;
  }

  function itemHookEvents(it) {
    const scripts = boundHookScripts(it);
    const out = [];
    for (let i = state.hookEvents.length - 1; i >= 0 && out.length < OBSERVATION_LIMIT; i -= 1) {
      const ev = state.hookEvents[i];
      if (!ev || ev.kind === 'summary') continue;
      if (eventItems(ev).includes(it.id) || (scripts.size && scripts.has(String(ev.script)))) out.push(ev);
    }
    return out;
  }

  function renderHookObservations(it) {
    const root = $('#hook-observations');
    clear(root);
    if (!state.hooks && !hasSpecPrefix(it, 'hook.')) {
      root.append(el('p', { class: 'muted' }, EMPTY_HOOKS));
      return;
    }
    const events = itemHookEvents(it);
    if (events.length) {
      for (const ev of events) {
        root.append(el('div', { class: 'observation-line' },
          el('button', { type: 'button', class: 'observation-btn', dataset: { hookScript: ev.script || '', hookRef: hookEventRef(ev) }, title: '후킹 패널에서 보기' },
            hookEventLine(ev))));
      }
      return;
    }
    // 라이브 이벤트가 없으면 hook.* 결과의 증적 줄 (백트레이스 들여쓰기 줄 제외)
    const lines = [];
    for (const [name, r] of Object.entries((it.state && it.state.results) || {})) {
      if (!name.startsWith('hook.') || !r || !Array.isArray(r.evidence)) continue;
      const label = r.data && Array.isArray(r.data.scripts) && r.data.scripts.length ? r.data.scripts.join(', ') : name;
      for (const line of r.evidence) {
        if (String(line).startsWith('    ')) continue;
        lines.push(`[${label}] ${line}`);
        if (lines.length >= OBSERVATION_LIMIT) break;
      }
      if (lines.length >= OBSERVATION_LIMIT) break;
    }
    if (!lines.length) {
      root.append(el('p', { class: 'muted' }, hookEmptyText(state.hooks)));
      return;
    }
    for (const line of lines) root.append(el('div', { class: 'observation-line' }, line));
  }

  function renderFlowObservations(it) {
    const root = $('#flow-observations');
    clear(root);
    const results = Object.entries((it.state && it.state.results) || {}).filter(([name]) => name.startsWith('flow.'));
    if (!state.flows.stats && !results.length && !hasSpecPrefix(it, 'flow.')) {
      root.append(el('p', { class: 'muted' }, EMPTY_TRAFFIC));
      return;
    }
    let count = 0;
    for (const [name, r] of results) {
      if (!r || typeof r !== 'object') continue;
      const ids = r.data && Array.isArray(r.data.flow_ids) ? r.data.flow_ids.map(String) : [];
      root.append(el('div', { class: 'observation-line' },
        el('span', { class: 'muted' }, `[${name}] `), `${RESULT_KO[r.status] || r.status || '-'} · ${r.summary || ''} · 플로우 ${r.data && r.data.flows !== undefined ? r.data.flows : ids.length}건`
        + (r.data && r.data.session ? ` (세션 ${r.data.session})` : '')));
      for (const id of ids) {
        const row = state.flows.rows.find((x) => x.id === id);
        root.append(el('div', { class: 'observation-line' },
          el('button', { type: 'button', class: 'observation-btn', dataset: { flow: id }, title: '트래픽 패널에서 플로우 상세 열기' },
            row ? `${flowLabel(row)} (${id})` : id)));
        count += 1;
      }
    }
    if (!results.length) {
      root.append(el('p', { class: 'muted' }, state.flows.stats ? 'flow.* 결과 없음 → 캡처 세션에서 앱 기능 수행 후 확인' : EMPTY_TRAFFIC));
    } else if (!count) {
      root.append(el('p', { class: 'muted' }, '근거 플로우 id 없음 (요약만 기록)'));
    }
  }

  function renderPinned(it) {
    const root = $('#pinned-evidence');
    clear(root);
    const pins = it.state && Array.isArray(it.state.pinned) ? it.state.pinned.filter((p) => p && typeof p === 'object') : [];
    if (!pins.length) {
      root.append(el('p', { class: 'muted' }, '수동 지정 증적 없음 → 트래픽·후킹 패널의 증적 지정… 또는 xraygun flows pin / hooks pin'));
      return;
    }
    for (const p of pins) {
      const missing = pinPresence(p) === false;
      root.append(el('div', { class: missing ? 'pin-row pin-missing' : 'pin-row', dataset: { kind: p.kind || '', ref: p.ref || '', missing: missing ? 'true' : 'false' } },
        el('span', { class: 'pin-kind' }, PIN_KIND_KO[p.kind] || p.kind || '-'),
        el('span', { class: 'mono' }, p.ref || '-'),
        el('span', { class: 'pin-label-text' }, p.label || ''),
        el('span', { class: 'muted', title: p.ts || '' }, p.ts ? fmtShort(p.ts) : ''),
        missing ? el('span', { class: 'pin-missing-text', title: '퇴출·재시작·초기화로 현재 저장소에 없는 증적 (파일 flows/flows.jsonl 참조)' }, PIN_MISSING_TEXT) : null,
        el('button', { type: 'button', class: 'btn btn-ghost btn-sm pin-btn', dataset: { pinOpen: p.kind, pinRef: p.ref }, disabled: missing,
          title: missing ? '현재 저장소에 없는 증적' : '해당 패널에서 보기' }, '열기'),
        el('button', { type: 'button', class: 'btn btn-ghost btn-sm pin-btn', dataset: { pinUnpin: p.kind, pinRef: p.ref }, title: '지정 해제 (POST /api/items/{id}/pins unpin)' }, '해제'),
        p.note ? el('span', { class: 'pin-note-text' }, p.note) : null));
    }
    resolvePinnedFlows(pins);
  }

  // 수동 지정 플로우 증적의 존재 여부: 화면의 플로우 행 → 서버 조회 결과(state.pinPresence) → 서버 리포트 표시(present) 순. 모르면 null
  function pinPresence(p) {
    if (p.kind === 'flow' && p.ref) {
      if (state.flows.rows.some((r) => r.id === p.ref)) return true;
      const known = state.pinPresence.get(p.ref);
      if (known === true || known === false) return known;
    }
    return p.present === false ? false : null;
  }

  function notePinMissing(ref) {
    if (!ref || state.pinPresence.get(ref) === false) return;
    state.pinPresence.set(ref, false);
    requestRender('detail');
  }

  // 화면에 없는 지정 플로우는 GET /api/flows/{id} 로 한 번 확인한다 (404 '알 수 없는 플로우' → 증적 삭제됨 표시, 그 밖의 오류는 표시 생략)
  async function resolvePinnedFlows(pins) {
    for (const p of pins) {
      if (p.kind !== 'flow' || !p.ref || state.pinPresence.has(p.ref) || state.flows.rows.some((r) => r.id === p.ref)) continue;
      state.pinPresence.set(p.ref, null);                      // 조회 중 (같은 참조의 중복 요청 방지)
      try {
        await api('GET', `/api/flows/${encodeURIComponent(p.ref)}`);
        state.pinPresence.set(p.ref, true);
      } catch (e) {
        if (e.status === 404 && /알 수 없는 플로우/.test(e.message || '')) state.pinPresence.set(p.ref, false);
      }
      requestRender('detail');
    }
  }

  // '<세션>:<seq>' 참조의 이벤트를 서버 버퍼에서 조회 (현재 세션만: 다른 세션의 seq 는 현재 버퍼와 무관). 없으면 null.
  async function fetchHookEvent(ref) {
    const text = String(ref || '');
    const cut = text.lastIndexOf(':');
    const session = cut >= 0 ? text.slice(0, cut) : '';
    const seq = Number(cut >= 0 ? text.slice(cut + 1) : text);
    if (!Number.isInteger(seq) || seq <= 0) return null;
    const current = (state.hooks && state.hooks.session_id) || ''; // 첫 부착 전에는 빈 값: 복원한 버퍼의 seq 는 원본 세션과 다르다
    if (session && session !== current) return null;
    try {
      const res = await api('GET', `/api/hooks/events?since=${seq - 1}&limit=1`);
      const ev = res && Array.isArray(res.events) ? res.events.find((e) => Number(e.seq) === seq) : null;
      if (!ev) return null;
      // 링에 seq 순서대로 끼워 넣는다 (화면은 최신 순이므로 오래된 이벤트가 맨 위로 가지 않게)
      const at = state.hookEvents.findIndex((e) => Number(e.seq) > seq);
      if (at < 0) state.hookEvents.push(ev);
      else state.hookEvents.splice(at, 0, ev);
      return ev;
    } catch (e) {
      return null;
    }
  }

  async function openPinnedTarget(kind, ref) {
    if (kind === 'flow') {
      setPane('flows');
      selectFlow(ref);
      return;
    }
    if (kind !== 'hook') return;
    let ev = state.hookEvents.find((e) => hookEventRef(e) === ref);
    if (!ev) ev = await fetchHookEvent(ref);
    if (!ev) {
      const msg = `후킹 이벤트 ${ref} 현재 버퍼에 없음 (세션 종료 또는 버퍼 정리) → 증적 파일 hooks/<세션>/<스크립트>.jsonl 참조`;
      appendLocalLog(msg, 'warn');
      setDetailMsg(msg, 'warn');
      return;
    }
    state.hookFilter = ev.script || '';
    state.hookSelected = ref;
    setPane('hooks');
    window.requestAnimationFrame(() => {
      const row = $(`#hooks-events tr[data-ref="${CSS.escape(ref)}"]`);
      if (row) {
        row.classList.add('selected');
        row.scrollIntoView({ block: 'nearest' });
        row.focus({ preventScroll: true });
      }
    });
  }

  // 상단 바 칩: 후킹 상태(data-state) 와 트래픽 건수 (스냅샷 키가 null 이면 숨김)
  function renderServiceChips() {
    const hook = $('#hook-state');
    const h = state.hooks;
    hook.hidden = !h;
    if (h) {
      const scripts = hookScripts();
      hook.dataset.state = h.state || 'idle';
      setText('#hook-state-text', `후킹 ${hookStateLabel(h)}`);
      hook.title = `pid ${h.pid || '-'} · 스크립트 ${scripts.filter((s) => s.state === 'loaded').length} · 이벤트 ${hookEventTotal(h.counts)}`
        + (h.detail ? `\n${h.detail}` : '') + (h.diagnostic ? `\n${h.diagnostic}` : '');
      setText('#hook-state-desc', hook.title.replace(/\n/g, ' · '));
    }
    const traffic = $('#traffic-state');
    const t = state.flows.stats;
    traffic.hidden = !t;
    if (t) {
      traffic.dataset.state = t.warning ? 'warning' : (Number(t.flows) > 0 ? 'active' : 'idle');
      const text = $('#traffic-state-text');
      clear(text);
      const active = t.active_session && typeof t.active_session === 'object' ? t.active_session : null;
      text.append(`트래픽 ${Number(t.flows) || 0}건`);
      // 활성 캡처 세션 없음은 칩 본문에 표시: 보조 수치(chip-extra)와 달리 좁은 화면에서도 숨기지 않는다 (U2). stats 가 active_session 을
      // 싣고 있으면(세션 명령 직후 loadFlowSessions 가 즉시 갱신) 그 값으로, 아니면 서비스 경고(stats.warning)로 판단한다.
      const noSession = !active && (Boolean(t.warning) || Object.prototype.hasOwnProperty.call(t, 'active_session'));
      if (noSession) text.append(' · 세션 없음');
      text.append(el('span', { class: 'chip-extra' }, ` · TLS 실패 ${Number(t.tls_failed) || 0}`));
      traffic.title = [active ? `세션 ${active.id} (CA ${CA_TRUST_KO[active.ca_trust] || active.ca_trust || '미확인'})` : '활성 캡처 세션 없음',
        `호스트 ${t.hosts ?? '-'} · 평문 ${t.cleartext ?? 0} · 민감 ${t.sensitive ?? 0}`, t.warning ? String(t.warning) : null].filter(Boolean).join('\n');
      setText('#traffic-state-desc', traffic.title.replace(/\n/g, ' · '));
    }
  }

  // ------------------------------------------------------------------ 이벤트 처리
  function markItem(it) {
    it._rx = Date.now();
    return it;
  }

  function applyItem(it) {
    markItem(it);
    const prev = state.items.get(it.id);
    state.items.set(it.id, it);
    if (!prev) state.order.push(it.id);
    if (it.state && it.state.updated_at) noteServerTs(it.state.updated_at);
    const tr = rowNodes.get(it.id);
    const key = state.sort.key;
    // 이미 표시 중인 행이고 필터·정렬 위치가 그대로면 그 행만 제자리에서 갱신. 표 전체를 다시 만들면 포커스·선택 영역이 사라진다.
    if (prev && tr && tr.isConnected && matchesFilters(it) && sortValue(prev, key) === sortValue(it, key)) {
      dirtyRows.add(it.id);
      requestRender('rows', 'kpi', 'chart');
    } else {
      requestRender('table', 'kpi', 'chart');
    }
    if (it.id === state.selectedId) requestRender('detail');
  }

  function fillSelect(select, options, keep) {
    const current = keep ? select.value : '';
    while (select.options.length > 1) select.remove(1);
    for (const [value, label] of options) select.append(el('option', { value }, label));
    if (current && options.some(([v]) => v === current)) select.value = current;
  }

  function applySnapshot(snap) {
    state.pinPresence = new Map();   // 재접속·재동기화 후 증적 존재 여부는 다시 확인한다
    state.project = snap.project || '';
    state.target = snap.target || null;
    state.backend = snap.backend || '';
    state.checklist = snap.checklist || null;
    state.standards = snap.standards || {};
    state.device = snap.device && typeof snap.device === 'object' ? snap.device : null;
    state.environment = snap.environment && typeof snap.environment === 'object' ? snap.environment : null;
    state.artifact = snap.artifact && typeof snap.artifact === 'object' ? snap.artifact : null;
    state.engine = snap.engine && typeof snap.engine === 'object' ? snap.engine : null;
    applyHookStatus(snap.hooks && typeof snap.hooks === 'object' ? snap.hooks : null);
    state.flows.stats = snap.traffic && typeof snap.traffic === 'object' ? snap.traffic : null;
    if (state.flows.stats && state.flows.stats.flows !== undefined) state.flows.total = Number(state.flows.stats.flows) || 0;
    state.groups = (snap.checklist && snap.checklist.groups) || [];
    state.items = new Map((snap.items || []).map((it) => [it.id, markItem(it)]));
    state.order = (snap.items || []).map((it) => it.id);
    state.summary = snap.summary || null;
    // 서버 로그 버퍼로 교체하되 대시보드 자체 기록(local)은 유지
    state.logs = mergeLogs(snap.logs || [], state.logs.filter((l) => l.local)).slice(-MAX_LOGS);
    state.logBuffer = [];
    state.snapshots += 1;
    noteServerTs(snap.ts);
    if (state.selectedId && !state.items.has(state.selectedId)) state.selectedId = null;
    fillSelect($('#f-group'), state.groups.map((g) => [g.id, `${g.id} · ${shortGroupTitle(g.title)}`]), true);
    fillSelect($('#f-status'), STATUS_LIST.map((s) => [s, STATUS_KO[s]]), true);
    renderLogs();
    requestRender('top', 'kpi', 'chart', 'table', 'detail', 'hooks', 'flows');
    seedServices();
  }

  function handleEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    if (ev.type === 'snapshot') {
      applySnapshot(ev);
    } else if (ev.type === 'item' && ev.item) {
      if (ev.summary) {
        state.summary = ev.summary;
        if (ev.summary.device && typeof ev.summary.device === 'object') applyDevice(ev.summary.device, null);
      }
      if (ev.ts) noteServerTs(ev.ts); // 점검중 전환은 updated_at 을 바꾸지 않으므로 이벤트 시각으로 서버 시계를 맞춘다
      applyItem(ev.item);
    } else if (ev.type === 'log' && ev.log) {
      noteServerTs(ev.log.ts);
      pushLog(ev.log);
    } else if (ev.type === 'device' && ev.device) {
      // 기기 연결 상태 변화(첫 확인 포함) 또는 점검 환경 수집 완료
      if (ev.ts) noteServerTs(ev.ts);
      applyDevice(ev.device, ev.environment && typeof ev.environment === 'object' ? ev.environment : null);
    } else if (ev.type === 'hook' && ev.hook) {
      if (ev.ts) noteServerTs(ev.ts);
      applyHookStatus(ev.hook);
    } else if (ev.type === 'hook_events') {
      if (ev.ts) noteServerTs(ev.ts);
      applyHookEvents(ev.events);
    } else if (ev.type === 'flows') {
      if (ev.ts) noteServerTs(ev.ts);
      applyFlows(ev.added, ev.stats);
    }
  }

  function applyDevice(device, environment) {
    const prev = state.device || {};
    const changed = !state.device || prev.connected !== device.connected || prev.since !== device.since || prev.detail !== device.detail;
    state.device = device;
    if (environment) state.environment = environment;
    if (changed || environment) requestRender('top');
  }

  // ------------------------------------------------------------------ WebSocket
  function setConn(conn, delayMs) {
    state.conn = conn;
    state.reconnectAt = conn === 'reconnecting' ? Date.now() + delayMs : null;
    $('#conn').dataset.state = conn;
    $('#btn-reconnect').hidden = conn !== 'reconnecting' && conn !== 'disconnected';
    updateConnText();
  }

  function updateConnText() {
    let text = CONN_KO[state.conn] || state.conn;
    if (state.conn === 'reconnecting' && state.reconnectAt) {
      const s = Math.max(0, Math.ceil((state.reconnectAt - Date.now()) / 1000));
      text = `연결 끊김 · ${s}초 후 재접속`;
    }
    setText('#conn-text', text);
  }

  function connect() {
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    setConn('connecting');
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    try {
      ws = new WebSocket(`${proto}://${window.location.host}/ws`);
    } catch (e) {
      scheduleReconnect();
      return;
    }
    ws.addEventListener('open', () => {
      state.backoff = BACKOFF_BASE;
      setConn('connected');
      // 서버는 연결마다 첫 메시지로 전체 스냅샷을 보내므로 별도의 재동기화 요청은 같은 화면을 두 번 그리게 할 뿐이다.
      if (state.everConnected) appendLocalLog('서버에 재접속 → 첫 스냅샷으로 전체 상태 재동기화', 'info');
      state.everConnected = true;
    });
    ws.addEventListener('message', (e) => {
      let data = null;
      try { data = JSON.parse(e.data); } catch (err) { return; }
      handleEvent(data);
    });
    ws.addEventListener('close', () => {
      ws = null;
      if (state.conn === 'connected') appendLocalLog(`서버 연결 끊김 → ${state.backoff / 1000}초 후 자동 재접속`, 'warn');
      scheduleReconnect();
    });
    ws.addEventListener('error', () => { /* close 이벤트에서 재접속 처리 */ });
  }

  function scheduleReconnect() {
    if (reconnectTimer) return;
    const delay = state.backoff;
    setConn('reconnecting', delay);
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, delay);
    state.backoff = Math.min(state.backoff * 2, BACKOFF_MAX);
  }

  // 대기 없이 즉시 재접속 (연결 끊김 표시 옆 버튼)
  function reconnectNow() {
    if (reconnectTimer) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    state.backoff = BACKOFF_BASE;
    connect();
  }

  // ------------------------------------------------------------------ 테마
  function readSavedTheme() {
    try {
      const v = window.localStorage.getItem(THEME_KEY);
      return v === 'light' || v === 'dark' ? v : null;
    } catch (e) {
      return null;
    }
  }

  function saveTheme(theme) {
    try {
      if (theme) window.localStorage.setItem(THEME_KEY, theme);
      else window.localStorage.removeItem(THEME_KEY);
    } catch (e) { /* 저장 불가 환경(사생활 보호 모드 등)에서는 세션 내에서만 유지 */ }
  }

  function effectiveTheme() {
    const t = document.documentElement.dataset.theme;
    if (t === 'light' || t === 'dark') return t;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function applyTheme(theme) {
    if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
    else delete document.documentElement.dataset.theme;
    const dark = effectiveTheme() === 'dark';
    const btn = $('#theme-toggle');
    btn.textContent = dark ? '라이트 모드' : '다크 모드';
    btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
  }

  function toggleTheme() {
    const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    saveTheme(next);
  }

  // ------------------------------------------------------------------ 요약·로그 영역 접기
  function readPref(key) {
    try {
      const v = window.localStorage.getItem(key);
      return v === 'open' || v === 'closed' ? v : null;
    } catch (e) {
      return null;
    }
  }

  function savePref(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch (e) { /* 저장 불가 환경에서는 세션 내에서만 유지 */ }
  }

  function setPanel(name, open, persist) {
    state.panels[name] = open;
    if (persist) {
      state.panelPref[name] = open ? 'open' : 'closed';
      savePref(name === 'overview' ? OVERVIEW_KEY : LOG_KEY, state.panelPref[name]);
    }
    if (name === 'overview') {
      $('#main').classList.toggle('overview-collapsed', !open);
      $('#overview-strip').hidden = open;
      for (const b of $$('.overview-toggle')) b.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) requestRender('chart'); // 접힌 동안 폭 측정이 불가능했으므로 막대 라벨을 다시 계산
    } else {
      $('#workspace').classList.toggle('log-collapsed', !open);
      $('#log-pane').classList.toggle('collapsed', !open);
      const btn = $('#log-toggle');
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.textContent = open ? '접기' : '펼치기';
      btn.title = open ? '로그 영역 접기 (건수는 계속 표시)' : '로그 영역 펼치기';
      if (open) renderLogs(); // 접힌 동안 끝 고정 스크롤이 적용되지 않았으므로 다시 그림
    }
  }

  // 저장된 선택이 없으면 창 높이에 따라 요약 영역을 자동으로 접는다 (노트북 해상도에서 항목 표 행 확보)
  function applyPanelDefaults() {
    state.panelPref.overview = readPref(OVERVIEW_KEY);
    state.panelPref.log = readPref(LOG_KEY);
    setPanel('overview', state.panelPref.overview ? state.panelPref.overview === 'open' : window.innerHeight >= COMPACT_HEIGHT, false);
    setPanel('log', state.panelPref.log ? state.panelPref.log === 'open' : true, false);
  }

  // ------------------------------------------------------------------ 이벤트 바인딩
  function bindEvents() {
    $('#search').addEventListener('input', (e) => { state.filters.q = e.target.value; requestRender('table'); });
    for (const [id, key] of [['#f-group', 'group'], ['#f-status', 'status'], ['#f-method', 'method'], ['#f-severity', 'severity'], ['#f-platform', 'platform']]) {
      $(id).addEventListener('change', (e) => { state.filters[key] = e.target.value; requestRender('table'); });
    }
    $('#search-evidence').addEventListener('change', (e) => { state.filters.evidence = e.target.checked; requestRender('table'); });
    $('#btn-reset-filters').addEventListener('click', () => {
      state.filters = { q: '', group: '', status: '', method: '', severity: '', platform: '', evidence: false };
      $('#search').value = '';
      $('#search-evidence').checked = false;
      for (const id of ['#f-group', '#f-status', '#f-method', '#f-severity', '#f-platform']) $(id).value = '';
      requestRender('table');
    });
    $('#items-table thead').addEventListener('click', (e) => {
      const th = e.target.closest('th[data-sort]');
      if (!th) return;
      const key = th.dataset.sort;
      if (state.sort.key === key) state.sort.dir = -state.sort.dir;
      else state.sort = { key, dir: 1 };
      requestRender('table');
    });
    const tbody = $('#items-body');
    tbody.addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-id]');
      if (tr) selectItem(tr.dataset.id);
    });
    tbody.addEventListener('keydown', (e) => {
      const tr = e.target.closest('tr[data-id]');
      if (tr) rowKeyNav(e, tr, 'tr[data-id]', (row) => selectItem(row.dataset.id));
    });
    $('#group-chart').addEventListener('click', (e) => {
      const row = e.target.closest('.gbar-row');
      if (!row) return;
      const next = state.filters.group === row.dataset.group ? '' : row.dataset.group;
      state.filters.group = next;
      $('#f-group').value = next;
      requestRender('table');
    });
    $('#btn-close-detail').addEventListener('click', closeDetail);
    $('#checks').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-check]');
      if (b && state.selectedId) toggleCheck(state.selectedId, b.dataset.check);
    });
    for (const b of $$('.verdict')) {
      b.addEventListener('click', () => { if (state.selectedId) postVerdict(state.selectedId, b.dataset.status); });
    }
    $('#btn-rerun').addEventListener('click', () => { if (state.selectedId) rerun(state.selectedId); });
    $('#btn-note-save').addEventListener('click', () => { if (state.selectedId) saveNote(state.selectedId); });
    $('#note').addEventListener('input', () => { state.noteDirty = true; setText('#note-state', '저장되지 않은 변경'); });
    $('#btn-run-all').addEventListener('click', runAll);
    $('#log-level').addEventListener('change', (e) => { state.logLevel = e.target.value; renderLogs(); });
    $('#log-pause').addEventListener('click', () => setLogPaused(!state.logPaused));
    $('#log-clear').addEventListener('click', () => { state.logs = []; state.logBuffer = []; renderLogs(); });
    $('#log-body').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-item]');
      if (b && state.items.has(b.dataset.item)) selectItem(b.dataset.item, { focusRow: true });
    });
    $('#theme-toggle').addEventListener('click', toggleTheme);
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => applyTheme(document.documentElement.dataset.theme));
    for (const b of $$('.overview-toggle')) b.addEventListener('click', () => setPanel('overview', !state.panels.overview, true));
    $('#log-toggle').addEventListener('click', () => setPanel('log', !state.panels.log, true));
    $('#btn-reconnect').addEventListener('click', reconnectNow);
    // 하단 패널 탭·상단 바 서비스 칩
    $('#pane-tabs').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-pane]');
      if (b) setPane(b.dataset.pane);
    });
    $('#pane-tabs').addEventListener('keydown', (e) => {
      const tabs = $$('#pane-tabs .pane-tab');
      const index = tabs.indexOf(e.target.closest('button[data-pane]'));
      if (index < 0) return;
      let next = -1;
      if (e.key === 'ArrowRight') next = (index + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      if (next < 0) return;
      e.preventDefault();
      setPane(tabs[next].dataset.pane);
      tabs[next].focus();
    });
    $('#hook-state').addEventListener('click', () => setPane('hooks'));
    $('#traffic-state').addEventListener('click', () => setPane('flows'));
    // 후킹 패널
    $('#hk-attach').addEventListener('click', () => hookAction('/api/hooks/attach', { mode: null }, '후킹 세션 부착 요청'));
    $('#hk-detach').addEventListener('click', () => hookAction('/api/hooks/detach', undefined, '후킹 세션 분리 요청'));
    $('#hk-restart').addEventListener('click', () => {
      if (window.confirm(CONFIRM_RESTART)) hookAction('/api/hooks/restart', { mode: null }, '후킹 세션 재시작 요청 (관측 버퍼 초기화)');
    });
    $('#hk-probe').addEventListener('click', () => {
      if (window.confirm(CONFIRM_PROBE)) hookAction('/api/hooks/probe', undefined, '프로브 스크립트 실행 요청');
    });
    $('#hk-script').addEventListener('change', (e) => {
      const name = e.target.value;
      if (!name) return;
      e.target.value = '';
      if (!confirmScriptLoad(name)) {
        appendLocalLog(`스크립트 적용 취소: ${name}`, 'info');
        return;
      }
      hookAction(`/api/hooks/scripts/${encodeURIComponent(name)}/load`, { params: {} }, `스크립트 적용 요청: ${name}`, `스크립트 적용 실패 (${name})`);
    });
    $('#hk-unload').addEventListener('change', (e) => {
      const name = e.target.value;
      if (!name) return;
      e.target.value = '';
      hookAction(`/api/hooks/scripts/${encodeURIComponent(name)}/unload`, undefined, `스크립트 해제 요청: ${name}`, `스크립트 해제 실패 (${name})`);
    });
    $('#hk-pause').addEventListener('click', () => setHookPaused(!state.hookPaused));
    $('#hk-clear').addEventListener('click', () => { state.hookEvents = []; state.hookBuffer = []; requestRender('hooks', 'detail'); });
    $('#hooks-chips').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-script]');
      if (!b) return;
      state.hookFilter = state.hookFilter === b.dataset.script ? '' : b.dataset.script;
      requestRender('hooks');
    });
    $('#hooks-body').addEventListener('click', (e) => {
      const itemBtn = e.target.closest('button[data-item]');
      if (itemBtn && state.items.has(itemBtn.dataset.item)) {
        selectItem(itemBtn.dataset.item, { focusRow: true });
        return;
      }
      const pinBtn = e.target.closest('button[data-pin-kind]');
      if (pinBtn) {
        const row = pinBtn.closest('tr[data-ref]');
        const ev = row ? state.hookEvents.find((x) => hookEventRef(x) === row.dataset.ref) : null;
        openPinDialog(pinBtn.dataset.pinKind, pinBtn.dataset.pinRef, ev ? hookEventLine(ev) : pinBtn.dataset.pinRef, ev ? eventItems(ev) : []);
        return;
      }
      // 행 클릭: 고른 행 표시 (Tab 정지점·Enter 대상)
      const tr = e.target.closest('tr[data-ref]');
      if (tr && !e.target.closest('button')) {
        state.hookSelected = tr.dataset.ref;
        requestRender('hooks');
      }
    });
    $('#hooks-events').addEventListener('keydown', (e) => {
      const tr = e.target.closest('tr[data-ref]');
      if (tr) rowKeyNav(e, tr, 'tr[data-ref]', activateHookRow);
    });
    // 트래픽 패널
    $('#fl-host').addEventListener('input', (e) => { state.flows.filters.host = e.target.value; requestRender('flows'); });
    for (const [id, key] of [['#fl-kind', 'kind'], ['#fl-attr', 'attr'], ['#fl-session', 'session'], ['#fl-tag', 'tag']]) {
      $(id).addEventListener('change', (e) => { state.flows.filters[key] = e.target.value; requestRender('flows'); });
    }
    $('#fl-hosts').addEventListener('click', toggleFlowHosts);
    $('#fl-pause').addEventListener('click', () => setFlowsPaused(!state.flows.paused));
    $('#fl-more').addEventListener('click', loadMoreFlows);
    $('#fl-session-start').addEventListener('click', startCaptureSession);
    $('#fl-session-update').addEventListener('click', updateCaptureSession);
    $('#fl-session-stop').addEventListener('click', stopCaptureSession);
    const flowRows = $('#flows-rows');
    flowRows.addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-flow]');
      if (tr) selectFlow(tr.dataset.flow);
    });
    flowRows.addEventListener('keydown', (e) => {
      const tr = e.target.closest('tr[data-flow]');
      if (tr) rowKeyNav(e, tr, 'tr[data-flow]', (row) => selectFlow(row.dataset.flow));
    });
    $('#flow-detail').addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.action === 'close') closeFlowDetail();
      else if (b.dataset.action === 'full') loadFullBody();
      else if (b.dataset.action === 'copy') copyFlowJson();
      else if (b.dataset.pinKind) openPinDialog(b.dataset.pinKind, b.dataset.pinRef, flowLabel(state.flows.rows.find((r) => r.id === b.dataset.pinRef) || {}), flowBoundItems(b.dataset.pinRef));
    });
    // 증적 지정 대화상자
    $('#pin-cancel').addEventListener('click', closePinDialog);
    $('#pin-submit').addEventListener('click', submitPin);
    $('#pin-dialog').addEventListener('close', () => { state.pin = null; });
    $('#pin-note').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        submitPin();
      }
    });
    // 상세 패널: 후킹 관찰 → 후킹 패널, 트래픽 근거 → 플로우 상세, 수동 지정 증적 열기·해제
    $('#hook-observations').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-hook-ref]');
      if (b) openPinnedTarget('hook', b.dataset.hookRef);
    });
    $('#flow-observations').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-flow]');
      if (b) openPinnedTarget('flow', b.dataset.flow);
    });
    $('#pinned-evidence').addEventListener('click', (e) => {
      const open = e.target.closest('button[data-pin-open]');
      if (open) {
        openPinnedTarget(open.dataset.pinOpen, open.dataset.pinRef);
        return;
      }
      const unpin = e.target.closest('button[data-pin-unpin]');
      if (unpin && state.selectedId) {
        pin(unpin.dataset.pinUnpin, unpin.dataset.pinRef, state.selectedId, null, 'unpin')
          .catch((err) => setDetailMsg(`증적 해제 실패: ${err.message}`, 'error'));
      }
    });
    let resizeTimer = null;
    window.addEventListener('resize', () => {
      if (resizeTimer) window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        resizeTimer = null;
        if (state.panelPref.overview) return; // 사용자가 직접 고른 상태는 유지
        const open = window.innerHeight >= COMPACT_HEIGHT;
        if (open !== state.panels.overview) setPanel('overview', open, false);
      }, 150);
    });
    document.addEventListener('keydown', (e) => {
      // 열린 대화상자(증적 지정) 안의 키는 대화상자의 기본 동작에 맡긴다: Esc 는 dialog 의 cancel → close 로 대화상자만 닫고
      // 상세 패널은 그대로 둔다 (여기서 preventDefault·closeDetail 하면 기본 닫기가 막히고 두 번째 Esc 가 상세 패널까지 닫는다)
      if ($('#pin-dialog').open || (e.target && typeof e.target.closest === 'function' && e.target.closest('dialog[open]'))) return;
      const typing = e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT');
      if (e.key === 'Escape') {
        if (typing) {
          // 입력 중의 첫 Esc 는 입력만 벗어난다 (검색어·비고 유지). 표로 돌아온 뒤의 Esc 가 상세 패널을 닫는다.
          // preventDefault: type=search 의 기본 동작(검색어 삭제)은 필터는 남긴 채 입력만 비워 표와 어긋나게 만든다.
          e.preventDefault();
          e.target.blur();
          if (e.target.id === 'search') focusTableRow();
          return;
        }
        // 맨 위에 열린 패널부터 닫는다: 트래픽 패널의 플로우 상세 → 항목 상세. 플로우 상세를 닫으면 포커스는 그 플로우 행으로
        if (state.pane === 'flows' && state.flows.detail) {
          const flowId = state.flows.detail.id;
          closeFlowDetail();
          const row = $(`#flows-rows tr[data-flow="${CSS.escape(String(flowId))}"]`);
          if (row) row.focus({ preventScroll: true });
          return;
        }
        closeDetail();
      } else if (e.key === '/' && !typing) {
        e.preventDefault();
        $('#search').focus();
      }
    });
    window.setInterval(() => {
      renderServerTime();
      for (const node of $$('[data-countdown]')) {
        const it = state.items.get(node.dataset.countdown);
        if (it) node.textContent = countdownText(it);
      }
      if (state.conn === 'reconnecting') updateConnText();
    }, 1000);
  }

  // ------------------------------------------------------------------ 시작
  function init() {
    applyTheme(readSavedTheme());
    renderLegend();
    bindEvents();
    bindLogScroll();
    applyPanelDefaults();
    setPane(readPanePref() || 'log', false);
    connect();
    window.xraygun = { state, ws: () => ws, select: selectItem, connect, reconnect: reconnectNow, setPanel, toggleCheck,
      device: () => state.device, flows: () => state.flows, hooks: () => state.hooks, hookEvents: () => state.hookEvents,
      setPane, pin, version: '0.3' };
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
