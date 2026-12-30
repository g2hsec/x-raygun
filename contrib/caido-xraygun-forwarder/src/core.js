// xraygun Caido 전달 플러그인 핵심 모듈 (순수 JavaScript, 생성 자료 모듈 pycodecs.js 외 import 없음)
//
// Caido 백엔드 런타임(QuickJS)과 node 양쪽에서 동작하는 부분만 모은 모듈:
//   - xraygun/proxy_addon.py(mitmproxy 애드온)의 마스킹·본문 서술자·xraygun.flow/1 이벤트 규칙 이식 (같은 필드·같은 마스킹 모드)
//   - Python codecs 와 같은 charset 해석 (자료: pycodecs.js, contrib/tools/gen_pycodecs.py 생성)
//   - Caido SDK Request/Response 접근자 → 애드온 스냅숏 구조 (snapshotFromCaido)
//   - 배치 전송·재시도·연결 실패 보존 대기열 (Forwarder, 전송 함수는 주입)
// 이 파일은 Caido·node 전용 API(TextDecoder, Buffer, zlib, crypto 등)를 쓰지 않는다: UTF-8·base64·SHA-256·inflate 를 직접 구현.
// Python 표준 라이브러리(PSF License Version 2)와 puff(zlib License)를 고쳐 옮긴 부분이 있다. 고지: THIRD_PARTY_NOTICES.txt
import { PYCODECS } from "./pycodecs.js";

export const SCHEMA = "xraygun.flow/1";
export const FORWARDER_VERSION = "0.1.0";
export const USER_AGENT_PREFIX = "xraygun-caido-forwarder";
export const SOURCE_TOOL = "caido";
export const DEFAULT_URL = "http://127.0.0.1:8765/api/flows";
export const TOKEN_ENV = "XRAYGUN_INGEST_TOKEN";
export const MASK_MODES = ["off", "partial", "full"];

export const SERVER_MAX_EVENTS = 500;                  // 서버 배치당 이벤트 상한 (xraygun.server.INGEST_MAX_EVENTS)
export const SERVER_MAX_BODY = 8 * 1024 * 1024;        // 서버 본문 상한 (xraygun.server.INGEST_MAX_BODY)
export const POST_SOFT_LIMIT = 7 * 1024 * 1024;        // 서버 상한 이전에 배치를 나누는 기준 (압축 없이 전송)
export const ATTEMPTS = 3;                             // 배치당 전송 시도 횟수
export const BACKOFF_MS = [250, 500, 1000];            // 시도 사이 대기
export const RETRY_BACKOFF_MS = [1000, 2000, 5000, 10000, 30000];   // 수집 서버 연결 실패 후 보존 이벤트 재시도 간격
export const RETRY_MIN_GAP_MS = 2000;                  // 새 이벤트가 오면 마지막 시도 후 이 간격만 지나도 재시도
export const RETRY_STATUSES = [408, 425, 429, 500, 502, 503, 504];
export const POST_TIMEOUT_MS = 5000;
export const DRAIN_MS = 10000;
export const QUEUE_BYTES_CAP = 128 * 1024 * 1024;      // 대기열 이벤트 크기 합 상한
export const HOOK_SLICE_OVER = 4 * 1024 * 1024;        // 이보다 큰 본문은 해시 계산 후 앞부분만 보관
export const TEXT_SLACK = 4096;                        // 마스킹 창 여유 (상한 경계에 걸친 값도 가린 뒤 자른다)
export const RAW_HEAD_MAX = 64 * 1024;                 // 원시 메시지 머리(시작 줄·헤더) 해석 상한
export const RAW_SCAN_MAX_BODY = 4 * 1024 * 1024;      // 본문이 이보다 크면 getRaw() 대신 getHeaders() 사용 (복사 비용)
export const SETTINGS_REFRESH_MS = 5000;               // Caido 환경 변수 재조회 간격
export const JWT_LIMIT = 10;
export const LIMITS = {
  body_limit: [0, 4 * 1024 * 1024],
  batch_size: [1, SERVER_MAX_EVENTS],
  batch_ms: [10, 60000],
  queue: [100, 1000000],
};

// 설정 키 → Caido 환경 변수 이름 (mitmproxy 애드온 옵션 xraygun_* 와 같은 의미)
export const ENV_NAMES = {
  url: "XRAYGUN_URL",
  token: TOKEN_ENV,
  session: "XRAYGUN_SESSION",
  body_limit: "XRAYGUN_BODY_LIMIT",
  mask_headers: "XRAYGUN_MASK_HEADERS",
  mask_mode: "XRAYGUN_MASK_MODE",
  batch_size: "XRAYGUN_BATCH_SIZE",
  batch_ms: "XRAYGUN_BATCH_MS",
  queue: "XRAYGUN_QUEUE",
  listener: "XRAYGUN_LISTENER",
  in_scope_only: "XRAYGUN_IN_SCOPE_ONLY",
};

export const DEFAULTS = Object.freeze({
  url: DEFAULT_URL, token: "", session: "auto", body_limit: 262144, mask_headers: true, mask_mode: "off",
  batch_size: 20, batch_ms: 200, queue: 10000, listener: "", in_scope_only: false,
});

// ---------------------------------------------------------------------------- Python 호환 문자열 도우미

// Python str.isspace() 집합 (re 의 \s 와 같음): JS \s 와 달리 \x1c-\x1f·\x85 포함, ﻿ 제외
const WS = String.raw`\t\n\x0b\x0c\r\x1c-\x20\x85\xa0  -     　`;
const STRIP_RX = new RegExp(String.raw`^[${WS}]+|[${WS}]+$`, "g");
const LSTRIP_RX = new RegExp(String.raw`^[${WS}]+`);
const LONE_SURROGATE_RX = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

export function pyStrip(text) {
  return String(text).replace(STRIP_RX, "");
}

function pyLstrip(text) {
  return String(text).replace(LSTRIP_RX, "");
}

// 코드 포인트 길이 (Python len): 서로게이트 쌍은 1자
export function pyLen(text) {
  const s = String(text);
  let n = s.length;
  for (let i = 0; i < s.length - 1; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        n--;
        i++;
      }
    }
  }
  return n;
}

// 앞 n 코드 포인트 (Python text[:n])
export function pySlice(text, n) {
  const s = String(text);
  if (n <= 0) return "";
  if (s.length <= n) return s;
  let count = 0;
  let i = 0;
  while (i < s.length && count < n) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        i += 2;
        count++;
        continue;
      }
    }
    i++;
    count++;
  }
  return s.slice(0, i);
}

// 고립 서로게이트 → '?' (애드온 _safe: encode("utf-8", "replace"))
export function safe(text) {
  return String(text).replace(LONE_SURROGATE_RX, "?");
}

// Python 진릿값 (빈 목록·빈 객체도 거짓)
function pyTruthy(value) {
  if (value === null || value === undefined || value === false || value === 0 || value === "") return false;
  if (typeof value === "number" && Number.isNaN(value)) return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "object") return Object.keys(value).length > 0;
  return true;
}

// Python str(value) 근사 (JSON 값): None·True·False 표기, 정수는 정수 표기
function pyStr(value) {
  if (value === null || value === undefined) return "None";
  if (value === true) return "True";
  if (value === false) return "False";
  if (typeof value === "string") return value;
  if (typeof value === "number") return pyFloatOrIntRepr(value);
  if (Array.isArray(value)) return "[" + value.map(pyRepr).join(", ") + "]";
  return "{" + Object.keys(value).map((k) => pyRepr(k) + ": " + pyRepr(value[k])).join(", ") + "}";
}

function pyRepr(value) {
  if (typeof value === "string") return "'" + value.replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'";
  return pyStr(value);
}

function pyFloatOrIntRepr(value) {
  if (!Number.isFinite(value)) return Number.isNaN(value) ? "nan" : value > 0 ? "inf" : "-inf";
  return String(value);
}

// Python round(x, 2): 정확한 중간값은 짝수 쪽 (toFixed 는 큰 쪽)
export function pyRound2(x) {
  const y = x * 100;
  if (Number.isInteger(x * 8) && !Number.isInteger(y) && Number.isInteger(y * 2)) {
    const f = Math.floor(y);
    return (f % 2 === 0 ? f : f + 1) / 100;
  }
  return Number(x.toFixed(2));
}

function own(obj, key) {
  return obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

// ---------------------------------------------------------------------------- 바이트 도우미 (UTF-8·latin-1·base64)

// UTF-8 부호화: 고유 함수 경로(encodeURIComponent·unescape, QuickJS 에서 문자별 루프보다 빠름) → 고립 서로게이트가 있으면 직접 부호화(U+FFFD)
export function utf8Encode(text) {
  const s = String(text);
  if (typeof encodeURIComponent === "function" && typeof unescape === "function") {
    let binary = null;
    try {
      binary = unescape(encodeURIComponent(s));
    } catch (_e) {
      binary = null;                         // URIError: 고립 서로게이트
    }
    if (binary !== null) {
      const out = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
      return out;
    }
  }
  let size = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) size += 1;
    else if (c < 0x800) size += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      size += 4;
      i++;
    } else size += 3;
  }
  const out = new Uint8Array(size);
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c < 0x80) {
      out[n++] = c;
    } else if (c < 0x800) {
      out[n++] = 0xc0 | (c >> 6);
      out[n++] = 0x80 | (c & 63);
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      const cp = 0x10000 + ((c - 0xd800) << 10) + (s.charCodeAt(i + 1) - 0xdc00);
      out[n++] = 0xf0 | (cp >> 18);
      out[n++] = 0x80 | ((cp >> 12) & 63);
      out[n++] = 0x80 | ((cp >> 6) & 63);
      out[n++] = 0x80 | (cp & 63);
      i++;
    } else {
      if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd;       // 고립 서로게이트 → U+FFFD
      out[n++] = 0xe0 | (c >> 12);
      out[n++] = 0x80 | ((c >> 6) & 63);
      out[n++] = 0x80 | (c & 63);
    }
  }
  return out;
}

function codeUnitsToString(units, count) {
  let out = "";
  for (let i = 0; i < count; i += 8192) {
    out += String.fromCharCode.apply(null, units.subarray(i, Math.min(count, i + 8192)));
  }
  return out;
}

// UTF-8 해석 (WHATWG 알고리즘 = Python 의 최대 부분열 대체):
//   mode "replace" → 잘못된 부분열마다 U+FFFD 1자, "fatal" → 오류 시 null, "escape" → 잘못된 바이트마다 '?'
//   ("escape" 는 mitmproxy 헤더 해석 utf-8 surrogateescape + 애드온 _safe 의 결과와 같음)
export function utf8Decode(bytes, mode = "replace") {
  if (typeof decodeURIComponent === "function" && typeof escape === "function" && bytes.length) {
    try {
      return decodeURIComponent(escape(latin1Decode(bytes)));     // 올바른 UTF-8 만 통과 (그 밖에는 URIError → 아래 해석)
    } catch (_e) {
      // 잘못된 바이트 열: WHATWG 해석으로 대체 문자 처리
    }
  }
  const units = new Uint16Array(bytes.length * 2 + 2);
  let n = 0;
  let cp = 0;
  let needed = 0;
  let seen = 0;
  let lower = 0x80;
  let upper = 0xbf;
  const bad = (count) => {
    if (mode === "escape") {
      for (let k = 0; k < count; k++) units[n++] = 0x3f;
    } else units[n++] = 0xfffd;
  };
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (needed === 0) {
      if (b <= 0x7f) {
        units[n++] = b;
        continue;
      }
      if (b >= 0xc2 && b <= 0xdf) {
        needed = 1;
        cp = b & 0x1f;
      } else if (b >= 0xe0 && b <= 0xef) {
        if (b === 0xe0) lower = 0xa0;
        if (b === 0xed) upper = 0x9f;
        needed = 2;
        cp = b & 0xf;
      } else if (b >= 0xf0 && b <= 0xf4) {
        if (b === 0xf0) lower = 0x90;
        if (b === 0xf4) upper = 0x8f;
        needed = 3;
        cp = b & 0x7;
      } else {
        if (mode === "fatal") return null;
        bad(1);
      }
      continue;
    }
    if (b < lower || b > upper) {
      if (mode === "fatal") return null;
      bad(seen + 1);
      cp = needed = seen = 0;
      lower = 0x80;
      upper = 0xbf;
      i--;                                   // 이 바이트는 다시 해석
      continue;
    }
    lower = 0x80;
    upper = 0xbf;
    cp = (cp << 6) | (b & 0x3f);
    seen++;
    if (seen === needed) {
      if (cp > 0xffff) {
        const v = cp - 0x10000;
        units[n++] = 0xd800 + (v >> 10);
        units[n++] = 0xdc00 + (v & 0x3ff);
      } else units[n++] = cp;
      cp = needed = seen = 0;
    }
  }
  if (needed) {
    if (mode === "fatal") return null;
    bad(seen + 1);
  }
  return codeUnitsToString(units, n);
}

export function latin1Decode(bytes) {
  const units = new Uint16Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) units[i] = bytes[i];
  return codeUnitsToString(units, bytes.length);
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const B64_CODES = new Uint8Array(64);
for (let i = 0; i < 64; i++) B64_CODES[i] = B64.charCodeAt(i);

export function base64Encode(bytes) {
  const n = bytes.length;
  const out = new Uint8Array(Math.ceil(n / 3) * 4);
  let o = 0;
  let i = 0;
  for (; i + 2 < n; i += 3) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out[o++] = B64_CODES[v >> 18];
    out[o++] = B64_CODES[(v >> 12) & 63];
    out[o++] = B64_CODES[(v >> 6) & 63];
    out[o++] = B64_CODES[v & 63];
  }
  if (n - i === 1) {
    const v = bytes[i] << 16;
    out[o++] = B64_CODES[v >> 18];
    out[o++] = B64_CODES[(v >> 12) & 63];
    out[o++] = 61;
    out[o++] = 61;
  } else if (n - i === 2) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out[o++] = B64_CODES[v >> 18];
    out[o++] = B64_CODES[(v >> 12) & 63];
    out[o++] = B64_CODES[(v >> 6) & 63];
    out[o++] = 61;
  }
  return codeUnitsToString(out, o);
}

// base64url (JWT 구간): 길이 % 4 == 1 은 해석 불가(null), 남는 비트는 무시 (Python 비엄격 해석과 같음)
export function base64UrlDecode(segment) {
  const s = String(segment);
  if (s.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let bits = 0;
  let acc = 0;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let v;
    if (c >= 65 && c <= 90) v = c - 65;
    else if (c >= 97 && c <= 122) v = c - 71;
    else if (c >= 48 && c <= 57) v = c + 4;
    else if (c === 45 || c === 43) v = 62;
    else if (c === 95 || c === 47) v = 63;
    else return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  return out.subarray(0, n);
}

function concatBytes(chunks) {
  let size = 0;
  for (const c of chunks) size += c.length;
  const out = new Uint8Array(size);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function indexOfBytes(hay, needle, from, until) {
  const end = Math.min(hay.length, until) - needle.length;
  outer: for (let i = from; i <= end; i++) {
    for (let k = 0; k < needle.length; k++) if (hay[i + k] !== needle[k]) continue outer;
    return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------- SHA-256 (주입 함수가 없을 때의 대체 구현)

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
  0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
  0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
  0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256HexJs(bytes) {
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const total = bytes.length;
  const blocks = Math.floor((total + 9 + 63) / 64);
  const tail = new Uint8Array(blocks * 64 - Math.floor(total / 64) * 64);
  const full = Math.floor(total / 64);
  tail.set(bytes.subarray(full * 64));
  tail[total - full * 64] = 0x80;
  const bitsHi = Math.floor(total / 0x20000000);
  const bitsLo = (total * 8) >>> 0;
  const t = tail.length;
  tail[t - 8] = (bitsHi >>> 24) & 0xff;
  tail[t - 7] = (bitsHi >>> 16) & 0xff;
  tail[t - 6] = (bitsHi >>> 8) & 0xff;
  tail[t - 5] = bitsHi & 0xff;
  tail[t - 4] = (bitsLo >>> 24) & 0xff;
  tail[t - 3] = (bitsLo >>> 16) & 0xff;
  tail[t - 2] = (bitsLo >>> 8) & 0xff;
  tail[t - 1] = bitsLo & 0xff;
  for (let blk = 0; blk < blocks; blk++) {
    const src = blk < full ? bytes : tail;
    const base = blk < full ? blk * 64 : (blk - full) * 64;
    for (let i = 0; i < 16; i++) {
      const p = base + i * 4;
      w[i] = ((src[p] << 24) | (src[p + 1] << 16) | (src[p + 2] << 8) | src[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15];
      const b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (k + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      k = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + k) >>> 0;
  }
  let hex = "";
  for (let i = 0; i < 8; i++) hex += h[i].toString(16).padStart(8, "0");
  return hex;
}

let sha256Impl = sha256HexJs;

// 런타임 고유 SHA-256 (Caido 의 crypto 모듈·node 의 crypto) 주입. 함수가 아니면 대체 구현 유지
export function setSha256(fn) {
  sha256Impl = typeof fn === "function" ? fn : sha256HexJs;
}

export function sha256Hex(bytes) {
  return sha256Impl(bytes);
}

// ---------------------------------------------------------------------------- CRC-32·Adler-32·inflate (gzip·deflate, 출력 상한)

let CRC_TABLE = null;

export function crc32(bytes, start = 0, end = bytes.length) {
  if (CRC_TABLE === null) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = start; i < end; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function adler32(bytes) {
  let a = 1;
  let b = 0;
  for (let i = 0; i < bytes.length; ) {
    const stop = Math.min(bytes.length, i + 4096);
    for (; i < stop; i++) {
      a += bytes[i];
      b += a;
    }
    a %= 65521;
    b %= 65521;
  }
  return ((b * 65536) + a) >>> 0;
}

// 아래 해제기는 puff.c 2.3 을 JavaScript 로 옮기고 고친 것이다 (부분 출력, 중간에 끝난 입력 허용). 원본이 아니다.
// Copyright (C) 2002-2013 Mark Adler, zlib License
export class InflateError extends Error {}

const NEED_INPUT = { reason: "need-input" };
const OUTPUT_FULL = { reason: "output-full" };
const LENS = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTS = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
  12289, 16385, 24577];
const DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

// 정규 허프만 부호 (RFC 1951 3.2.2): 길이별 개수와 기호 순서. left < 0 = 초과 부호, left > 0 = 불완전 부호
function huffman(lengths, offset, n) {
  const count = new Int32Array(16);
  const symbol = new Int32Array(n);
  for (let s = 0; s < n; s++) count[lengths[offset + s]]++;
  if (count[0] === n) return { count, symbol, left: 0 };
  let left = 1;
  for (let len = 1; len < 16; len++) {
    left = left * 2 - count[len];
    if (left < 0) return { count, symbol, left };
  }
  const offs = new Int32Array(16);
  for (let len = 1; len < 15; len++) offs[len + 1] = offs[len] + count[len];
  for (let s = 0; s < n; s++) if (lengths[offset + s] !== 0) symbol[offs[lengths[offset + s]]++] = s;
  return { count, symbol, left };
}

let FIXED = null;

function fixedCodes() {
  if (FIXED === null) {
    const lengths = new Int32Array(288);
    for (let s = 0; s < 288; s++) lengths[s] = s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8;
    const dist = new Int32Array(30).fill(5);
    FIXED = { len: huffman(lengths, 0, 288), dist: huffman(dist, 0, 30) };
  }
  return FIXED;
}

// raw DEFLATE → {out, eof, pos}. 입력이 끝나면 eof=false, 출력이 cap 에 닿으면 eof=false·full=true, 잘못된 데이터는 InflateError
function inflateRaw(src, start, cap) {
  let pos = start;
  let bitbuf = 0;
  let bitcnt = 0;
  let out = new Uint8Array(Math.max(1, Math.min(cap, Math.max(1024, (src.length - start) * 4))));
  let outLen = 0;

  function bits(n) {
    while (bitcnt < n) {
      if (pos >= src.length) throw NEED_INPUT;
      bitbuf |= src[pos++] << bitcnt;
      bitcnt += 8;
    }
    const v = bitbuf & ((1 << n) - 1);
    bitbuf >>>= n;
    bitcnt -= n;
    return v;
  }

  function put(b) {
    if (outLen >= cap) throw OUTPUT_FULL;
    if (outLen === out.length) {
      const grown = new Uint8Array(Math.min(cap, out.length * 2));
      grown.set(out);
      out = grown;
    }
    out[outLen++] = b;
  }

  function decode(h) {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len < 16; len++) {
      code |= bits(1);
      const count = h.count[len];
      if (code - count < first) return h.symbol[index + (code - first)];
      index += count;
      first = (first + count) * 2;
      code *= 2;
    }
    throw new InflateError("invalid code");
  }

  function stored() {
    bitbuf = 0;
    bitcnt = 0;
    if (pos + 4 > src.length) throw NEED_INPUT;
    const len = src[pos] | (src[pos + 1] << 8);
    const nlen = src[pos + 2] | (src[pos + 3] << 8);
    if (len !== (~nlen & 0xffff)) throw new InflateError("invalid stored block lengths");
    pos += 4;
    for (let i = 0; i < len; i++) {
      if (pos >= src.length) throw NEED_INPUT;
      put(src[pos++]);
    }
  }

  function codes(lencode, distcode) {
    for (;;) {
      let symbol = decode(lencode);
      if (symbol < 256) {
        put(symbol);
        continue;
      }
      if (symbol === 256) return;
      symbol -= 257;
      if (symbol >= 29) throw new InflateError("invalid literal/length code");
      const len = LENS[symbol] + bits(LEXT[symbol]);
      const dsym = decode(distcode);
      if (dsym >= 30) throw new InflateError("invalid distance code");
      const dist = DISTS[dsym] + bits(DEXT[dsym]);
      if (dist > outLen) throw new InflateError("invalid distance too far back");
      for (let i = 0; i < len; i++) put(out[outLen - dist]);
    }
  }

  function dynamic() {
    const nlen = bits(5) + 257;
    const ndist = bits(5) + 1;
    const ncode = bits(4) + 4;
    if (nlen > 286 || ndist > 30) throw new InflateError("too many length or distance symbols");
    const lengths = new Int32Array(320);
    for (let i = 0; i < ncode; i++) lengths[ORDER[i]] = bits(3);
    const lencode = huffman(lengths, 0, 19);
    if (lencode.left !== 0) throw new InflateError("invalid code lengths set");
    const table = new Int32Array(320);
    let index = 0;
    while (index < nlen + ndist) {
      let symbol = decode(lencode);
      if (symbol < 16) {
        table[index++] = symbol;
        continue;
      }
      let len = 0;
      if (symbol === 16) {
        if (index === 0) throw new InflateError("invalid bit length repeat");
        len = table[index - 1];
        symbol = 3 + bits(2);
      } else if (symbol === 17) symbol = 3 + bits(3);
      else symbol = 11 + bits(7);
      if (index + symbol > nlen + ndist) throw new InflateError("invalid bit length repeat");
      while (symbol-- > 0) table[index++] = len;
    }
    if (table[256] === 0) throw new InflateError("invalid code -- missing end-of-block");
    const lc = huffman(table, 0, nlen);
    if (lc.left < 0 || (lc.left > 0 && nlen !== lc.count[0] + lc.count[1])) throw new InflateError("invalid literal/lengths set");
    const dc = huffman(table, nlen, ndist);
    if (dc.left < 0 || (dc.left > 0 && ndist !== dc.count[0] + dc.count[1])) throw new InflateError("invalid distances set");
    codes(lc, dc);
  }

  try {
    let last = 0;
    do {
      last = bits(1);
      const type = bits(2);
      if (type === 0) stored();
      else if (type === 1) {
        const f = fixedCodes();
        codes(f.len, f.dist);
      } else if (type === 2) dynamic();
      else throw new InflateError("invalid block type");
    } while (!last);
  } catch (e) {
    if (e === NEED_INPUT) return { out: out.subarray(0, outLen), eof: false, pos, full: false };
    if (e === OUTPUT_FULL) return { out: out.subarray(0, outLen), eof: false, pos, full: true };
    throw e;
  }
  return { out: out.subarray(0, outLen), eof: true, pos, full: false };
}

const EMPTY = new Uint8Array(0);

function readLe32(src, p) {
  return (src[p] | (src[p + 1] << 8) | (src[p + 2] << 16) | (src[p + 3] << 24)) >>> 0;
}

// gzip (RFC 1952, 첫 멤버만): zlib 의 wbits=16+15 와 같은 오류·완료 판정
function gunzip(src, cap) {
  if (src.length >= 1 && src[0] !== 0x1f) throw new InflateError("incorrect header check");
  if (src.length >= 2 && src[1] !== 0x8b) throw new InflateError("incorrect header check");
  if (src.length >= 3 && src[2] !== 8) throw new InflateError("unknown compression method");
  if (src.length >= 4 && (src[3] & 0xe0) !== 0) throw new InflateError("unknown header flags set");
  if (src.length < 10) return { out: EMPTY, eof: false };
  const flags = src[3];
  let pos = 10;
  if (flags & 4) {
    if (pos + 2 > src.length) return { out: EMPTY, eof: false };
    pos += 2 + (src[pos] | (src[pos + 1] << 8));
    if (pos > src.length) return { out: EMPTY, eof: false };
  }
  for (const flag of [8, 16]) {
    if (flags & flag) {
      while (pos < src.length && src[pos] !== 0) pos++;
      if (pos >= src.length) return { out: EMPTY, eof: false };
      pos++;
    }
  }
  if (flags & 2) {
    if (pos + 2 > src.length) return { out: EMPTY, eof: false };
    if ((crc32(src, 0, pos) & 0xffff) !== (src[pos] | (src[pos + 1] << 8))) throw new InflateError("header crc mismatch");
    pos += 2;
  }
  const r = inflateRaw(src, pos, cap);
  if (!r.eof) return { out: r.out, eof: false };
  if (r.pos + 8 > src.length) return { out: r.out, eof: false };
  if (readLe32(src, r.pos) !== crc32(r.out)) throw new InflateError("incorrect data check");
  if (readLe32(src, r.pos + 4) !== (r.out.length >>> 0)) throw new InflateError("incorrect length check");
  return { out: r.out, eof: true };
}

// zlib 래퍼 (RFC 1950): 창 크기 32 KiB 이하, 사전(FDICT) 미지원, Adler-32 확인
function unzlib(src, cap) {
  if (src.length < 2) return { out: EMPTY, eof: false };
  const cmf = src[0];
  const flg = src[1];
  if (((cmf << 8) + flg) % 31 !== 0) throw new InflateError("incorrect header check");
  if ((cmf & 0x0f) !== 8) throw new InflateError("unknown compression method");
  if ((cmf >> 4) + 8 > 15) throw new InflateError("invalid window size");
  if (flg & 0x20) throw new InflateError("need dictionary");
  const r = inflateRaw(src, 2, cap);
  if (!r.eof) return { out: r.out, eof: false };
  if (r.pos + 4 > src.length) return { out: r.out, eof: false };
  const want = ((src[r.pos] << 24) | (src[r.pos + 1] << 16) | (src[r.pos + 2] << 8) | src[r.pos + 3]) >>> 0;
  if (want !== adler32(r.out)) throw new InflateError("incorrect data check");
  return { out: r.out, eof: true };
}

// Content-Encoding 해제를 출력 cap 바이트 안에서만 수행 → {data, decoded, complete} (애드온 _inflate 와 같은 판정)
//   gzip·x-gzip → gzip, deflate → zlib 래퍼 후 raw. br·zstd·그 밖의 인코딩은 해제하지 않음 (decoded=false, 원문)
export function inflateBounded(data, encoding, cap) {
  const enc = pyStrip(String(encoding || "")).toLowerCase();
  const limit = Math.max(1, Math.floor(cap));
  if (!data.length || enc === "" || enc === "identity") return { data, decoded: true, complete: true };
  const finish = (out, eof) => {
    if (eof) return { data: out.length > limit ? out.subarray(0, limit) : out, decoded: true, complete: out.length <= limit };
    if (out.length >= limit) return { data: out.subarray(0, limit), decoded: true, complete: false };
    return { data, decoded: false, complete: true };
  };
  if (enc === "gzip" || enc === "x-gzip" || enc === "deflate") {
    const modes = enc === "deflate" ? [unzlib, (src, c) => {
      const r = inflateRaw(src, 0, c);
      return { out: r.out, eof: r.eof };
    }] : [gunzip];
    for (const mode of modes) {
      let r;
      try {
        r = mode(data, limit);
      } catch (e) {
        if (e instanceof InflateError) continue;
        throw e;
      }
      return finish(r.out, r.eof);
    }
    return { data, decoded: false, complete: true };
  }
  return { data, decoded: false, complete: true };
}

// ---------------------------------------------------------------------------- 본문 판정·해석

const BINARY_CT_PREFIXES = ["image/", "audio/", "video/", "font/", "model/"];
const BINARY_CT = new Set([
  "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-tar", "application/wasm",
  "application/x-protobuf", "application/protobuf", "application/grpc", "application/grpc+proto", "application/x-msgpack",
  "application/msgpack", "application/cbor", "application/vnd.android.package-archive",
]);
const TEXT_CT = new Set([
  "application/json", "application/xml", "application/javascript", "application/x-javascript", "application/ecmascript",
  "application/x-www-form-urlencoded", "application/graphql", "application/x-ndjson", "application/problem+json",
]);
const CHARSET_RX = new RegExp(String.raw`charset[${WS}]*=[${WS}]*["']?([A-Za-z0-9._:-]+)`, "iu");

function startsWith(data, prefix) {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[i] !== prefix[i]) return false;
  return true;
}

// mitmproxy strutils.is_mostly_bin 과 같은 휴리스틱 (앞 약 100바이트)
export function mostlyBinary(data) {
  if (!data.length) return false;
  let s = data;
  if (s.length > 100) {
    let cutAt = 100;
    for (let cut = 100; cut < Math.min(104, s.length); cut++) {
      if ((s[cut] >> 6) !== 0b10) {
        cutAt = cut;
        break;
      }
    }
    s = s.subarray(0, cutAt);
  }
  let low = 0;
  let high = 0;
  for (const b of s) {
    if (b < 9 || (b > 13 && b < 32)) low++;
    else if (b > 126) high++;
  }
  const asciiBytes = s.length - low - high;
  if (asciiBytes / s.length > 0.7) return false;
  if ((asciiBytes + high) / s.length > 0.95) {
    if (utf8Decode(s, "fatal") !== null) return false;
  }
  return true;
}

// Content-Type 우선 (is_mostly_bin 은 앞 100바이트만 보므로), 그다음 NUL 바이트, 텍스트 형식, 출력 가능 비율
export function isBinary(data, contentType) {
  const ct = String(contentType || "");
  const base = pyStrip(ct.split(";", 1)[0]).toLowerCase();
  if (BINARY_CT_PREFIXES.some((p) => base.startsWith(p)) || BINARY_CT.has(base)) return true;
  const head = data.subarray(0, 4096);
  if (head.indexOf(0) >= 0) {
    const utf16 = ct.toLowerCase().includes("utf-16") || startsWith(head, [0xff, 0xfe]) || startsWith(head, [0xfe, 0xff]);
    return !utf16;
  }
  if (base.startsWith("text/") || TEXT_CT.has(base) || base.endsWith("+json") || base.endsWith("+xml")) return false;
  return mostlyBinary(data);
}

// ---------------------------------------------------------------------------- charset 해석 (Python codecs 재현, 자료: pycodecs.js)
//
// 애드온 _decode_text 순서: Content-Type charset → codecs.lookup 과 같은 이름 해석 → Python 코덱과 같은 해석 규칙(오류 바이트 대체 포함).
// 이식한 코덱: UTF-8·UTF-8-SIG·UTF-16·UTF-32 계열, Python 의 1바이트 표 코덱 전부(latin-1·cp1252·iso8859-*·koi8-*·cp437·EBCDIC 등),
// euc_kr(KS X 1001:1998 부속서 3 조합 순서열 포함)·cp949(통합형 한글). 해석 예외 코덱(base64·idna 등)은 애드온처럼 UTF-8.
// 이식하지 않은 코덱(일본어·중국어 다중 바이트, ISO-2022, HZ, UTF-7, johab, unicode_escape 등): 본문이 그 코덱에서도 원문 그대로
// 해석되는 ASCII 바이트로만 이뤄졌으면 그대로, 아니면 null → 본문 서술자가 본문 창 전체를 자리표시자로 마스킹 (가려야 할 값의 원문 노출 방지)

const HANGUL_FIRST = 0xac00;
const HANGUL_COUNT = 11172;
const NO_CHAR = 0xffff;
let codecData = null;

// 생성 자료의 base64(UTF-16BE) → 코드 단위 배열
function packedUnits(text) {
  const raw = base64UrlDecode(String(text).replace(/=+$/, ""));
  const out = new Uint16Array(raw.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = (raw[2 * i] << 8) | raw[2 * i + 1];
  return out;
}

// 처음 해석할 때 한 번: 1바이트 표 256자, KS X 1001 94x94, 통합형 한글 확장(KS X 1001 에 없는 한글 음절 8822자, 코드 순서)
function codecTables() {
  if (codecData !== null) return codecData;
  const tables = PYCODECS.tables.map((t) => {
    const units = packedUnits(t.units);
    if (!t.ascii) return units;
    const full = new Uint16Array(256);
    for (let b = 0; b < 128; b++) full[b] = b;
    full.set(units, 128);
    return full;
  });
  const ksx = packedUnits(PYCODECS.ksx1001);
  const inKsx = new Uint8Array(HANGUL_COUNT);
  for (let i = 0; i < ksx.length; i++) {
    const u = ksx[i];
    if (u >= HANGUL_FIRST && u < HANGUL_FIRST + HANGUL_COUNT) inKsx[u - HANGUL_FIRST] = 1;
  }
  const uhc = [];
  for (let k = 0; k < HANGUL_COUNT; k++) if (!inKsx[k]) uhc.push(HANGUL_FIRST + k);
  codecData = { tables, ksx, uhc: Uint16Array.from(uhc), makeup: PYCODECS.makeup };
  return codecData;
}

// codecs.lookup 의 이름 정규화 (CPython _Py_normalize_encoding): ASCII 영숫자·'.' 만 소문자로 남기고, 그 밖의 연속 구간
// (비ASCII 문자 포함)은 '_' 하나, 앞뒤 구간은 제거
export function normalizeCodecName(label) {
  let out = "";
  let punct = false;
  for (const ch of String(label)) {
    const c = ch.length === 1 ? ch.charCodeAt(0) : -1;
    if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 46) {
      if (punct && out) out += "_";
      punct = false;
      out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : ch;
    } else punct = true;
  }
  return out;
}

// charset 이름 → 코덱 모듈 이름 (encodings.search_function 순서: 별칭, '.'→'_' 별칭, 정규화 이름 자체, '.' 포함 이름 제외), 없으면 null
export function lookupCharset(label) {
  const norm = normalizeCodecName(label);
  if (!norm) return null;
  const alias = own(PYCODECS.aliases, norm) || own(PYCODECS.aliases, norm.replace(/\./g, "_"));
  for (const mod of alias ? [alias, norm] : [norm]) {
    if (mod && !mod.includes(".") && own(PYCODECS.codecs, mod) !== undefined) return mod;
  }
  return null;
}

// 코덱 모듈 → [CodecInfo.name, 종류, 부가값] (시험·상태 확인용)
export function codecInfo(key) {
  const row = own(PYCODECS.codecs, key);
  return row === undefined ? null : row.slice();
}

// UTF-16 (Python codec 오류 처리): 고립 하위 서로게이트·짝 없는 상위 서로게이트 → U+FFFD(2바이트), 끝의 상위 서로게이트는
// 남은 바이트 전체와 함께 U+FFFD 1자, 홀수 끝 바이트 U+FFFD. little === null 이면 BOM 판정 (없으면 리틀 엔디언)
function utf16DecodePy(bytes, little) {
  let q = 0;
  if (little === null) {
    little = true;
    if (startsWith(bytes, [0xff, 0xfe])) q = 2;
    else if (startsWith(bytes, [0xfe, 0xff])) {
      q = 2;
      little = false;
    }
  }
  const e = bytes.length;
  const units = new Uint16Array(((e - q) >> 1) + 2);
  let n = 0;
  const unit = (k) => (little ? bytes[k] | (bytes[k + 1] << 8) : (bytes[k] << 8) | bytes[k + 1]);
  while (e - q >= 2) {
    const ch = unit(q);
    q += 2;
    if (ch < 0xd800 || ch > 0xdfff) {
      units[n++] = ch;
      continue;
    }
    if (ch >= 0xdc00) {
      units[n++] = 0xfffd;
      continue;
    }
    if (e - q < 2) {
      units[n++] = 0xfffd;
      return codeUnitsToString(units, n);
    }
    const ch2 = unit(q);
    if (ch2 < 0xdc00 || ch2 > 0xdfff) {
      units[n++] = 0xfffd;
      continue;
    }
    q += 2;
    units[n++] = ch;
    units[n++] = ch2;
  }
  if (q < e) units[n++] = 0xfffd;
  return codeUnitsToString(units, n);
}

// UTF-32 (Python codec): 서로게이트 범위·0x10FFFF 초과 → U+FFFD(4바이트), 끝의 1-3바이트 → U+FFFD 1자. little === null 이면 BOM 판정
function utf32DecodePy(bytes, little) {
  let q = 0;
  if (little === null) {
    little = true;
    if (startsWith(bytes, [0xff, 0xfe, 0, 0])) q = 4;
    else if (startsWith(bytes, [0, 0, 0xfe, 0xff])) {
      q = 4;
      little = false;
    }
  }
  const e = bytes.length;
  const units = new Uint16Array(((e - q) >> 1) + 2);
  let n = 0;
  while (e - q >= 4) {
    const cp = little
      ? (bytes[q] | (bytes[q + 1] << 8) | (bytes[q + 2] << 16)) + bytes[q + 3] * 0x1000000
      : bytes[q] * 0x1000000 + ((bytes[q + 1] << 16) | (bytes[q + 2] << 8) | bytes[q + 3]);
    q += 4;
    if ((cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) units[n++] = 0xfffd;
    else if (cp > 0xffff) {
      const v = cp - 0x10000;
      units[n++] = 0xd800 + (v >> 10);
      units[n++] = 0xdc00 + (v & 0x3ff);
    } else units[n++] = cp;
  }
  if (q < e) units[n++] = 0xfffd;
  return codeUnitsToString(units, n);
}

function tableDecode(bytes, table) {
  const units = new Uint16Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) units[i] = table[bytes[i]];
  return codeUnitsToString(units, bytes.length);
}

// 통합형 한글(cp949 확장) 칸 → 음절: 선행 0x81-0xC6, 후행 0x41-0x5A·0x61-0x7A·0x81-0xFE(선행 0xA1 이상은 0x81-0xA0), 칸 순서대로 음절 배치
function uhcLookup(uhc, lead, trail) {
  if (lead < 0x81 || lead > 0xc6) return NO_CHAR;
  let ti;
  if (trail >= 0x41 && trail <= 0x5a) ti = trail - 0x41;
  else if (trail >= 0x61 && trail <= 0x7a) ti = 26 + trail - 0x61;
  else if (trail >= 0x81 && trail <= (lead < 0xa1 ? 0xfe : 0xa0)) ti = 52 + trail - 0x81;
  else return NO_CHAR;
  const k = lead < 0xa1 ? (lead - 0x81) * 178 + ti : 32 * 178 + (lead - 0xa1) * 84 + ti;
  return k < uhc.length ? uhc[k] : NO_CHAR;
}

// euc_kr·cp949 (CPython _codecs_kr 와 같은 규칙): 잘못된 2바이트 쌍은 앞 바이트 하나만 U+FFFD, 불완전한 끝은 남은 바이트 전체에 U+FFFD 1자.
// euc_kr 은 A4 D4 로 시작하는 8바이트 조합 순서열(초·중·종 자모)을 음절 하나로 해석
function koreanDecode(bytes, euc) {
  const { ksx, uhc, makeup } = codecTables();
  const n = bytes.length;
  const units = new Uint16Array(n + 1);
  let o = 0;
  let i = 0;
  const jamo = (table, b) => (b >= 0xa1 && b <= 0xfe ? table[b - 0xa1] : -1);
  while (i < n) {
    const c = bytes[i];
    if (c < 0x80) {
      units[o++] = c;
      i++;
      continue;
    }
    if (n - i < 2) {
      units[o++] = 0xfffd;
      break;
    }
    const t = bytes[i + 1];
    if (euc && c === 0xa4 && t === 0xd4) {
      if (n - i < 8) {
        units[o++] = 0xfffd;
        break;
      }
      const cho = bytes[i + 2] === 0xa4 ? jamo(makeup.cho, bytes[i + 3]) : -1;
      const jung = bytes[i + 4] === 0xa4 ? jamo(makeup.jung, bytes[i + 5]) : -1;
      const jong = bytes[i + 6] === 0xa4 ? jamo(makeup.jong, bytes[i + 7]) : -1;
      if (cho < 0 || jung < 0 || jong < 0) {
        units[o++] = 0xfffd;
        i++;
        continue;
      }
      units[o++] = HANGUL_FIRST + cho * 588 + jung * 28 + jong;
      i += 8;
      continue;
    }
    let u = NO_CHAR;
    if (c >= 0xa1 && c <= 0xfe && t >= 0xa1 && t <= 0xfe) u = ksx[(c - 0xa1) * 94 + t - 0xa1];
    else if (!euc) u = uhcLookup(uhc, c, t);
    if (u === NO_CHAR) {
      units[o++] = 0xfffd;
      i++;
    } else {
      units[o++] = u;
      i += 2;
    }
  }
  return codeUnitsToString(units, o);
}

// 코덱 모듈 이름으로 해석 (bytes.decode(name, "replace") 와 같은 결과). 해석 예외(fallback)·미이식(unported) 코덱은 null
export function decodeCodec(key, bytes) {
  const row = own(PYCODECS.codecs, key);
  if (row === undefined) return null;
  switch (row[1]) {
    case "utf-8":
      return utf8Decode(bytes, "replace");
    case "utf-8-sig":
      return utf8Decode(startsWith(bytes, [0xef, 0xbb, 0xbf]) ? bytes.subarray(3) : bytes, "replace");
    case "utf-16":
      return utf16DecodePy(bytes, null);
    case "utf-16-le":
      return utf16DecodePy(bytes, true);
    case "utf-16-be":
      return utf16DecodePy(bytes, false);
    case "utf-32":
      return utf32DecodePy(bytes, null);
    case "utf-32-le":
      return utf32DecodePy(bytes, true);
    case "utf-32-be":
      return utf32DecodePy(bytes, false);
    case "table":
      return tableDecode(bytes, codecTables().tables[row[2]]);
    case "euc_kr":
      return koreanDecode(bytes, true);
    case "cp949":
      return koreanDecode(bytes, false);
    default:
      return null;
  }
}

// 미이식 코덱: 그 코덱에서도 원문 그대로 해석되는 ASCII 바이트만 있으면 원문, 아니면 null (special = 그대로 해석되지 않는 ASCII 16진 목록)
function asciiIdentity(data, special) {
  if (special === null || special === undefined) return null;
  const bad = new Uint8Array(128);
  for (let k = 0; k + 1 < special.length; k += 2) bad[parseInt(special.slice(k, k + 2), 16)] = 1;
  for (let i = 0; i < data.length; i++) if (data[i] >= 0x80 || bad[data[i]]) return null;
  return latin1Decode(data);
}

// Python re.IGNORECASE 는 ASCII 문자 i 에 U+0130·U+0131 도 맞춘다 (JS /iu 는 맞추지 않음): 같은 길이로 접어 위치를 그대로 쓴다
function pyFoldI(text) {
  return String(text).replace(/[\u0130\u0131]/g, "i");
}

// 전역 정규식 rx(대소문자 무시)를 접은 사본에서 찾고, 같은 위치의 원문 구간을 fn(원문 구간, 일치 객체) 결과로 바꾼다 (Python re.sub 와 같은 위치)
function replaceFolded(text, rx, fn) {
  const source = String(text);
  const folded = pyFoldI(source);
  const re = new RegExp(rx.source, rx.flags);
  let out = "";
  let last = 0;
  for (let m = re.exec(folded); m !== null; m = re.exec(folded)) {
    if (!m[0]) {
      re.lastIndex += 1;
      continue;
    }
    out += source.slice(last, m.index) + fn(source.slice(m.index, m.index + m[0].length), m);
    last = m.index + m[0].length;
  }
  return out + source.slice(last);
}

// 본문 창 해석 (애드온 _decode_text): charset(Content-Type) → BOM → UTF-8, 해석 불가 바이트는 대체 문자.
// 미이식 코덱이고 본문이 원문 그대로 해석되는 ASCII 가 아니면 null (호출자가 본문 전체 마스킹)
export function decodeText(data, contentType) {
  const ct = String(contentType || "");
  const m = CHARSET_RX.exec(pyFoldI(ct));
  let key = null;
  if (m) {
    const end = m.index + m[0].length;
    key = lookupCharset(ct.slice(end - m[1].length, end));
  }
  if (key === null) {
    if (startsWith(data, [0xef, 0xbb, 0xbf])) return safe(utf8Decode(data.subarray(3), "replace"));
    if (startsWith(data, [0xff, 0xfe]) || startsWith(data, [0xfe, 0xff])) return safe(utf16DecodePy(data, null));
    return safe(utf8Decode(data, "replace"));
  }
  const row = PYCODECS.codecs[key];
  if (row[1] === "fallback") return safe(utf8Decode(data, "replace"));
  if (row[1] === "unported") return asciiIdentity(data, row[2]);
  return safe(decodeCodec(key, data));
}

// UTF-8 바이트 limit 까지 자름 (잘린 다중 바이트 문자는 버림)
export function cutUtf8(text, limit) {
  const raw = utf8Encode(text);
  if (raw.length <= limit) return text;
  let end = Math.max(0, limit);
  while (end > 0 && (raw[end] & 0xc0) === 0x80) end--;
  return utf8Decode(raw.subarray(0, end), "replace");
}

// ---------------------------------------------------------------------------- 마스킹 규칙 (xraygun/proxy_addon.py 와 같은 키·정규식)

const MASKED_HEADERS = new Set([
  "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-access-token",
  "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "x-session-id", "x-session-token", "x-refresh-token",
]);
const AUTH_SCHEMES = new Set(["bearer", "basic", "digest", "token", "apikey", "negotiate", "ntlm", "hoba", "oauth", "mutual"]);
// Python re 의 $ 는 끝의 줄바꿈 1개 앞에서도 일치 → \n?$
const TOKEN_PARAM_RX = /^(?:token|access_token|id_token|refresh_token|session|sid|jsessionid|api_key|apikey|key|password|pwd|pass|otp|code|auth|secret)\n?$/iu;
const SENSITIVE_KEY_RX = /(?:password|passwd|pwd|pin|otp|secret|token|authorization|card|cvv|ssn|rrn|jumin|주민|계좌|비밀번호)/iu;
const JWT_SRC = String.raw`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?`;
const JWT_FULL = new RegExp(`^(?:${JWT_SRC})$`);
const PLACEHOLDER_FULL = /^<masked:\p{Nd}+>$/u;
const PARTIAL_JWT_FULL = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.<masked:\p{Nd}+>$/u;
const LONG_SEGMENT_RX = /^[A-Za-z0-9_-]{20,}\n?$/;
const URL_HEADERS = new Set(["referer", "location", "content-location", "link", "refresh", "origin"]);
// 토큰 키 자리의 공개 API 키 형식 (Google AIza…, Mapbox pk.…, Stripe pk_live_/pk_test_): 값은 다른 토큰과 같이 다루고 키 이름만 derived 로 전달
const PUBLIC_KEY_RX = /^(?:AIza[0-9A-Za-z_-]{35}|pk\.[A-Za-z0-9._-]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})\n?$/;
const URL_IN_TEXT_RX = new RegExp(String.raw`(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^${WS}<>"'${"`"}]+`, "giu");
const JSON_SCALAR_RX = new RegExp(
  String.raw`"(?<key>(?:[^"\\]|\\[^\n]){1,64})"(?<sep>[${WS}]*:[${WS}]*)(?<val>"(?:[^"\\]|\\[^\n])*"|-?\p{Nd}[\p{Nd}.eE+-]*|true|false|null)`,
  "gu");
const FORM_PAIR_RX = new RegExp(String.raw`(?<key>[^&=${WS}]{1,64})=(?<val>[^&${WS}]*)`, "gu");
const MULTIPART_RX = new RegExp(
  String.raw`(?<head>Content-Disposition:[^\r\n]*(?<![\p{L}\p{N}_])name="(?<key>[^"]{1,64})"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(?<val>[^\r\n]*)`,
  "giu");
const XML_ELEMENT_RX = new RegExp(
  String.raw`<(?<key>[A-Za-z_][\p{L}\p{N}_.:-]{0,63})(?<attrs>[${WS}][^<>]*)?>(?<val>[^<>]{1,4096})</\k<key>>`, "gu");
// 헤더 이름 휴리스틱: 단독으로 자격증명을 뜻하는 토큰과 함께 있어야 하는 토큰 조합
const NAME_STRONG = new Set([
  "password", "passwd", "passphrase", "pwd", "pw", "pass", "passcode", "pincode", "otp", "secret", "credential", "credentials", "cvv", "cvc",
  "ssn", "rrn", "jumin", "iban", "apikey", "privatekey", "secretkey", "authtoken", "accesstoken", "refreshtoken", "idtoken", "sessionid",
  "sessionkey", "sessiontoken", "cardno", "cardnumber", "accountno", "accountnumber", "userpw",
]);
const NAME_PAIRS = [
  ["token", new Set(["auth", "access", "refresh", "session", "bearer", "jwt", "oauth", "id", "login", "api", "secret"])],
  ["key", new Set(["api", "private", "secret", "aes", "enc", "encryption", "master", "hmac", "sign", "signing", "rsa"])],
  ["session", new Set(["id", "key", "token"])],
];
const PIN_UI = new Set(["map", "marker", "location", "icon", "color", "tab", "tabs", "widget", "board", "note", "notes", "pinned"]);
const NAME_KO_RX = /주민|계좌|비밀번호|패스워드|카드번호|인증토큰/;
const NAME_SPLIT_RX = /[^A-Za-z0-9가-힣]+|(?<=[A-Za-z])(?=\p{Nd})|(?<=\p{Nd})(?=[A-Za-z])/u;

export function masked(length) {
  return `<masked:${Math.max(0, Math.trunc(length))}>`;
}

function isPlaceholder(value) {
  return PLACEHOLDER_FULL.test(pyStrip(value));
}

function nameTokens(name) {
  let s = String(name).replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  s = s.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2");
  return new Set(s.toLowerCase().split(NAME_SPLIT_RX).filter((t) => t));
}

// 헤더 이름이 자격증명을 뜻하는지 (x-user-password, x-session-key, x-api-secret 등)
export function strongName(name) {
  const tokens = nameTokens(name);
  if (!tokens.size) return false;
  for (const t of tokens) if (NAME_STRONG.has(t)) return true;
  if (NAME_KO_RX.test(name)) return true;
  const list = [...tokens];
  if (tokens.has("pin") && !list.some((t) => PIN_UI.has(t))) return true;
  return NAME_PAIRS.some(([base, mates]) => tokens.has(base) && list.some((t) => mates.has(t)));
}

export function headerNeedsMask(name) {
  const low = pyStrip(name).toLowerCase();
  return MASKED_HEADERS.has(low) || strongName(low);
}

function sensitiveKey(key) {
  const folded = pyFoldI(key);
  return SENSITIVE_KEY_RX.test(folded) || TOKEN_PARAM_RX.test(folded);
}

// ---------------------------------------------------------------------------- JWT (파생 후 마스킹)

function b64urlJson(segment) {
  const raw = base64UrlDecode(segment);
  if (raw === null) return null;
  const text = utf8Decode(raw, "fatal");
  if (text === null) return null;
  let value;
  try {
    value = JSON.parse(text);
  } catch (_e) {
    return null;
  }
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null;
}

// JWT 형태 문자열 → [헤더, 클레임, 구간 목록]. 헤더·클레임이 JSON 객체가 아니면 null (JWT 아님 = 불투명 비밀값)
function jwtParts(token) {
  const segments = String(token).split(".");
  if (segments.length < 2) return null;
  const header = b64urlJson(segments[0]);
  const claims = b64urlJson(segments[1]);
  if (header === null || claims === null) return null;
  return [header, claims, segments];
}

function jsonNumber(value) {
  return typeof value === "number" ? value : null;
}

function jsonValue(value) {
  return value === undefined ? null : value;
}

// 원문에서 JWT 를 찾아 서명값 없이 파생 정보만 out 에 추가: {where, alg, typ, kid, exp, iat, nbf, aud, age_hours, signed}
export function deriveJwt(text, where, out, limit = JWT_LIMIT) {
  if (!text || !String(text).includes("eyJ")) return;
  const rx = new RegExp(JWT_SRC, "g");
  let m;
  while ((m = rx.exec(text)) !== null) {
    if (out.length >= limit) return;
    const parts = jwtParts(m[0]);
    if (parts === null) continue;
    const [header, claims, segments] = parts;
    const exp = jsonNumber(own(claims, "exp"));
    const iat = jsonNumber(own(claims, "iat"));
    const nbf = jsonNumber(own(claims, "nbf"));
    let aud = jsonValue(own(claims, "aud"));
    if (Array.isArray(aud)) aud = aud.map(pyStr).join(",");
    const alg = own(header, "alg");
    const algText = pyTruthy(alg) ? pyStr(alg) : "";
    out.push({
      where, alg: algText || null, typ: jsonValue(own(header, "typ")), kid: jsonValue(own(header, "kid")), exp, iat, nbf,
      aud: aud !== null ? pySlice(pyStr(aud), 120) : null,
      age_hours: exp !== null && iat !== null ? pyRound2((exp - iat) / 3600.0) : null,
      signed: segments.length > 2 && Boolean(segments[2]),
    });
  }
}

// JWT: full → <masked:N>, partial → 헤더.클레임.<masked:서명 길이> (서명 없는 토큰은 그대로). JWT 가 아니면 <masked:N>
export function maskJwt(token, mode) {
  if (isPlaceholder(token)) return token;
  const parts = jwtParts(token);
  if (parts === null || mode !== "partial") return masked(pyLen(token));
  const segments = parts[2];
  if (segments.length > 2 && segments[2]) return `${segments[0]}.${segments[1]}.${masked(pyLen(segments[2]))}`;
  return token;
}

// 자격증명 자리의 값: JWT 는 maskJwt 규칙, 그 밖에는 <masked:N> (자리표시자는 유지)
export function maskSecretValue(value, mode) {
  const stripped = pyStrip(value);
  if (!stripped || isPlaceholder(stripped) || PARTIAL_JWT_FULL.test(stripped)) return value;
  if (JWT_FULL.test(stripped)) return maskJwt(stripped, mode);
  return masked(pyLen(value));
}

export function maskJwtsInText(text, mode) {
  if (!text.includes("eyJ")) return text;
  return text.replace(new RegExp(JWT_SRC, "g"), (token, offset) => {
    const end = offset + token.length;
    if (text.slice(end, end + 8) === "<masked:") return token;      // 이미 partial 형태(서명 마스킹)로 가려진 토큰
    if (jwtParts(token) === null) return token;                    // JWT 가 아닌 eyJ 문자열은 키 규칙에 맡긴다
    return maskJwt(token, mode);
  });
}

// ---------------------------------------------------------------------------- URL 도우미 (Python urllib.parse, ipaddress 이식)
// Copyright (c) 2001-2024 Python Software Foundation; All Rights Reserved

const ASCII_RUN_RX = /[\x00-\x7f]+/g;
const HEX_PAIR_RX = /^[0-9A-Fa-f]{2}/;

function unquoteAscii(run) {
  const bits = run.split("%");
  if (bits.length === 1) return run;
  const bytes = [];
  const pushText = (t) => {
    for (let i = 0; i < t.length; i++) bytes.push(t.charCodeAt(i));
  };
  pushText(bits[0]);
  for (let i = 1; i < bits.length; i++) {
    const item = bits[i];
    if (HEX_PAIR_RX.test(item)) {
      bytes.push(parseInt(item.slice(0, 2), 16));
      pushText(item.slice(2));
    } else {
      bytes.push(0x25);
      pushText(item);
    }
  }
  return utf8Decode(Uint8Array.from(bytes), "replace");
}

// urllib.parse.unquote (encoding utf-8, errors replace): ASCII 구간의 %XX 만 바이트로 해석, 비 ASCII 문자는 그대로
export function unquote(text) {
  const s = String(text);
  if (!s.includes("%")) return s;
  return s.replace(ASCII_RUN_RX, (run) => unquoteAscii(run));
}

export function unquotePlus(text) {
  return unquote(String(text).replace(/\+/g, " "));
}

// urllib.parse.parse_qsl(qs, keep_blank_values=True)
export function parseQsl(qs) {
  const out = [];
  if (!qs) return out;
  for (const nameValue of String(qs).split("&")) {
    if (!nameValue) continue;
    const i = nameValue.indexOf("=");
    const name = i < 0 ? nameValue : nameValue.slice(0, i);
    const value = i < 0 ? "" : nameValue.slice(i + 1);
    out.push([unquotePlus(name), unquotePlus(value)]);
  }
  return out;
}

const SCHEME_CHARS_RX = /^[A-Za-z0-9+.-]+$/;
const USES_NETLOC = new Set(["", "ftp", "http", "gopher", "nntp", "telnet", "imap", "wais", "file", "mms", "https", "shttp", "snews",
  "prospero", "rtsp", "rtsps", "rtspu", "rsync", "svn", "svn+ssh", "sftp", "nfs", "git", "git+ssh", "ws", "wss", "itms-services"]);

class UrlValueError extends Error {}

// ipaddress.IPv4Address 문자열 판정: 10진 ASCII 숫자 4옥텟, 옥텟당 3자 이하, 앞자리 0 불허, 255 이하
function isIPv4(text) {
  if (!text || text.includes("/")) return false;
  const octets = text.split(".");
  if (octets.length !== 4) return false;
  for (const o of octets) {
    if (!/^[0-9]{1,3}$/.test(o)) return false;
    if (o !== "0" && o[0] === "0") return false;
    if (parseInt(o, 10) > 255) return false;
  }
  return true;
}

// ipaddress.IPv6Address 문자열 판정: 범위 id('%' 뒤, 비어 있거나 '%' 포함 불가), 45자 이하, 끝의 IPv4 표기, '::' 1회, 16진 1-4자 구간
function isIPv6(text) {
  if (!text || text.includes("/")) return false;
  let addr = text;
  const pct = text.indexOf("%");
  if (pct >= 0) {
    const scope = text.slice(pct + 1);
    if (!scope || scope.includes("%")) return false;
    addr = text.slice(0, pct);
  }
  if (!addr || pyLen(addr) > 45) return false;
  const parts = addr.split(":");
  if (parts.length < 3) return false;
  if (parts[parts.length - 1].includes(".")) {
    if (!isIPv4(parts.pop())) return false;
    parts.push("0", "0");
  }
  if (parts.length > 9) return false;
  let skip = -1;
  for (let i = 1; i < parts.length - 1; i++) {
    if (!parts[i]) {
      if (skip >= 0) return false;
      skip = i;
    }
  }
  let hi = parts.length;
  let lo = 0;
  if (skip >= 0) {
    hi = skip;
    lo = parts.length - skip - 1;
    if (!parts[0] && --hi) return false;
    if (!parts[parts.length - 1] && --lo) return false;
    if (8 - (hi + lo) < 1) return false;
  } else if (parts.length !== 8 || !parts[0] || !parts[7]) return false;
  const hextets = parts.slice(0, hi).concat(lo ? parts.slice(parts.length - lo) : []);
  return hextets.every((h) => /^[0-9A-Fa-f]{1,4}$/.test(h));
}

// urllib.parse._check_bracketed_host: IPvFuture(v<16진>.<문자>) 또는 IPv6 만 허용 (IPv4 는 괄호 안 불가)
function checkBracketedHost(hostname) {
  if (hostname.startsWith("v") || hostname.startsWith("V")) {
    if (!/^[vV][a-fA-F0-9]+\.[^\n]+$/.test(hostname)) throw new UrlValueError("IPvFuture address is invalid");
    return;
  }
  if (isIPv4(hostname)) throw new UrlValueError("An IPv4 address cannot be in brackets");
  if (!isIPv6(hostname)) throw new UrlValueError(`${hostname} does not appear to be an IPv4 or IPv6 address`);
}

// urllib.parse._check_bracketed_netloc: '[' 앞(사용자 정보 뒤) 문자 불허, ']' 뒤에는 ':포트' 만, 괄호 안 호스트 검사
function checkBracketedNetloc(netloc) {
  const hostAndPort = netloc.slice(netloc.lastIndexOf("@") + 1);
  const open = hostAndPort.indexOf("[");
  let hostname;
  if (open >= 0) {
    if (open > 0) throw new UrlValueError("Invalid IPv6 URL");
    const bracketed = hostAndPort.slice(open + 1);
    const close = bracketed.indexOf("]");
    hostname = close >= 0 ? bracketed.slice(0, close) : bracketed;
    const port = close >= 0 ? bracketed.slice(close + 1) : "";
    if (port && !port.startsWith(":")) throw new UrlValueError("Invalid IPv6 URL");
  } else {
    const colon = hostAndPort.indexOf(":");
    hostname = colon >= 0 ? hostAndPort.slice(0, colon) : hostAndPort;
  }
  checkBracketedHost(hostname);
}

function checkNetloc(netloc) {
  if (!netloc || /^[\x00-\x7f]*$/.test(netloc)) return;
  const n = netloc.replace(/[@:#?]/g, "");
  let normalized = n;
  try {
    normalized = n.normalize("NFKC");
  } catch (_e) {
    return;
  }
  if (n === normalized) return;
  for (const c of "/?#@:") if (normalized.includes(c)) throw new UrlValueError("netloc NFKC");
}

// urllib.parse.urlsplit (Python 3.13): [scheme, netloc, path, query, fragment], 괄호 짝·괄호 안 호스트(IPv6·IPvFuture) 오류는 UrlValueError
export function urlsplit(input) {
  let url = String(input).replace(/^[\x00-\x20]+/, "").replace(/[\t\r\n]/g, "");
  let scheme = "";
  let netloc = "";
  let query = "";
  let fragment = "";
  const i = url.indexOf(":");
  if (i > 0 && /^[A-Za-z]/.test(url[0]) && SCHEME_CHARS_RX.test(url.slice(0, i))) {
    scheme = url.slice(0, i).toLowerCase();
    url = url.slice(i + 1);
  }
  if (url.slice(0, 2) === "//") {
    let delim = url.length;
    for (const c of "/?#") {
      const w = url.indexOf(c, 2);
      if (w >= 0) delim = Math.min(delim, w);
    }
    netloc = url.slice(2, delim);
    url = url.slice(delim);
    const open = netloc.includes("[");
    const close = netloc.includes("]");
    if (open !== close) throw new UrlValueError("Invalid IPv6 URL");
    if (open && close) checkBracketedNetloc(netloc);
  }
  const hash = url.indexOf("#");
  if (hash >= 0) {
    fragment = url.slice(hash + 1);
    url = url.slice(0, hash);
  }
  const q = url.indexOf("?");
  if (q >= 0) {
    query = url.slice(q + 1);
    url = url.slice(0, q);
  }
  checkNetloc(netloc);
  return [scheme, netloc, url, query, fragment];
}

export function urlunsplit([scheme, netloc, path, query, fragment]) {
  let url = path;
  if (netloc) {
    if (url && url.slice(0, 1) !== "/") url = "/" + url;
    url = "//" + netloc + url;
  } else if (url.slice(0, 2) === "//") {
    url = "//" + url;
  } else if (scheme && USES_NETLOC.has(scheme) && (!url || url.slice(0, 1) === "/")) {
    url = "//" + url;
  }
  if (scheme) url = scheme + ":" + url;
  if (query) url += "?" + query;
  if (fragment) url += "#" + fragment;
  return url;
}

// ---------------------------------------------------------------------------- 헤더·URL·본문 마스킹
// 수준 off(기본값): maskHeaderPairs·maskPath·maskUrl·maskText 가 원문을 그대로 반환 (URL 의 토큰 쿼리 키는 full 과 같게 수집)

export function maskHeaderValue(name, value, mode) {
  const low = pyStrip(name).toLowerCase();
  if (low === "authorization" || low === "proxy-authorization") {
    const sp = value.indexOf(" ");
    if (sp >= 0) {
      const head = value.slice(0, sp);
      if (AUTH_SCHEMES.has(head.toLowerCase())) {
        const rest = pyStrip(value.slice(sp + 1));
        if (!rest || isPlaceholder(rest)) return value;
        return `${head} ${head.toLowerCase() !== "basic" ? maskSecretValue(rest, mode) : masked(pyLen(rest))}`;
      }
    }
    return maskSecretValue(value, mode);
  }
  if (low === "set-cookie") {
    const semi = value.indexOf(";");
    const first = semi >= 0 ? value.slice(0, semi) : value;
    const attrs = semi >= 0 ? value.slice(semi + 1) : "";
    const eq = first.indexOf("=");
    if (eq >= 0) {
      const key = first.slice(0, eq);
      const cookieValue = first.slice(eq + 1);
      return `${pyStrip(key)}=${maskSecretValue(pyStrip(cookieValue), mode)}${semi >= 0 ? ";" + attrs : ""}`;
    }
    return maskSecretValue(value, mode);
  }
  if (low === "cookie") {
    const parts = [];
    for (let piece of value.split(";")) {
      piece = pyStrip(piece);
      if (!piece) continue;
      const eq = piece.indexOf("=");
      if (eq >= 0) parts.push(`${pyStrip(piece.slice(0, eq))}=${maskSecretValue(pyStrip(piece.slice(eq + 1)), mode)}`);
      else parts.push(maskSecretValue(piece, mode));
    }
    return parts.join("; ");
  }
  return maskSecretValue(value, mode);
}

// 원문 쿼리 문자열의 토큰 키·JWT 값만 <masked:N> 으로 바꾼다 (나머지 쌍의 인코딩은 그대로)
export function maskQuery(query, mode, tokenParams) {
  if (!query) return query;
  const pieces = [];
  for (const pair of query.split("&")) {
    const eq = pair.indexOf("=");
    if (eq < 0) {
      pieces.push(pair);
      continue;
    }
    const keyRaw = pair.slice(0, eq);
    const key = unquotePlus(keyRaw);
    const value = unquotePlus(pair.slice(eq + 1));
    if (TOKEN_PARAM_RX.test(pyFoldI(key)) || (JWT_FULL.test(value) && jwtParts(value) !== null)) {
      if (!tokenParams.includes(key)) tokenParams.push(key);
      pieces.push(`${keyRaw}=${maskSecretValue(value, mode)}`);
    } else pieces.push(pair);
  }
  return pieces.join("&");
}

function maskPathSegments(path, mode) {
  return path.split("/").map((seg) => {
    const decoded = unquote(seg);
    if (JWT_FULL.test(decoded) && jwtParts(decoded) !== null) return maskJwt(decoded, mode);
    if (LONG_SEGMENT_RX.test(seg) && !isPlaceholder(seg)) return masked(pyLen(seg));
    return seg;
  }).join("/");
}

// 프래그먼트: key=value 모양(암시적 흐름 #access_token=…)이면 쿼리와 같은 규칙, 아니면 그대로
function maskFragment(fragment, mode, tokenParams) {
  return fragment.includes("=") ? maskQuery(fragment, mode, tokenParams) : fragment;
}

// 요청 경로(쿼리·프래그먼트 포함, origin-form 또는 상대 참조) 마스킹
export function maskPath(path, mode, tokenParams) {
  let text = String(path || "");
  let fragment = null;
  const hash = text.indexOf("#");
  if (hash >= 0) {
    fragment = text.slice(hash + 1);
    text = text.slice(0, hash);
  }
  const q = text.indexOf("?");
  const base = q >= 0 ? text.slice(0, q) : text;
  let out = maskPathSegments(base, mode);
  if (q >= 0) out += "?" + maskQuery(text.slice(q + 1), mode, tokenParams);
  if (fragment !== null) out += "#" + maskFragment(fragment, mode, tokenParams);
  return mode === "off" ? String(path || "") : out;
}

// 절대 URL 마스킹: userinfo, 경로 구간, 쿼리, 프래그먼트. 해석할 수 없는 URL 은 전체 <masked:N> (off 는 원문)
export function maskUrl(url, mode, tokenParams) {
  let parts;
  try {
    parts = urlsplit(String(url || ""));
  } catch (e) {
    if (e instanceof UrlValueError) return mode === "off" ? String(url || "") : masked(pyLen(String(url || "")));
    throw e;
  }
  let [scheme, netloc, path, query, fragment] = parts;
  const at = netloc.lastIndexOf("@");
  if (at >= 0) {
    const userinfo = netloc.slice(0, at);
    if (userinfo && !isPlaceholder(userinfo)) {
      netloc = `${masked(pyLen(userinfo))}@${netloc.slice(at + 1)}`;
      if (!tokenParams.includes("userinfo")) tokenParams.push("userinfo");
    }
  }
  path = maskPathSegments(path, mode);
  query = maskQuery(query, mode, tokenParams);
  fragment = maskFragment(fragment, mode, tokenParams);
  return mode === "off" ? String(url || "") : urlunsplit([scheme, netloc, path, query, fragment]);
}

// 헤더 값 안의 URL 마스킹: 절대 URL(scheme://…)마다 maskUrl, URL 헤더(Referer·Location 등)의 상대 참조는 maskPath
function maskHeaderUrls(name, value, mode, tokenParams) {
  if (value.includes("://")) {
    return replaceFolded(value, URL_IN_TEXT_RX, (orig) => maskUrl(orig, mode, tokenParams));
  }
  const stripped = pyStrip(value);
  if (URL_HEADERS.has(pyStrip(name).toLowerCase()) && stripped
      && (stripped.startsWith("/") || stripped.startsWith("?") || stripped.includes("?") || stripped.includes("#"))) {
    return maskPath(stripped, mode, tokenParams);
  }
  return value;
}

// [이름, 값] 목록 (순서·중복 유지). 자격증명 헤더는 maskHeaderValue, 그 밖의 헤더는 값 안의 JWT 와 URL 을 가린다.
// off 이거나 enabled=false(XRAYGUN_MASK_HEADERS=false)면 원문 사본 (저장 수준은 서버의 traffic.mask_mode)
export function maskHeaderPairs(headers, mode, enabled = true, tokenParams = null) {
  const params = tokenParams !== null ? tokenParams : [];
  return headers.map(([name, value]) => {
    if (!enabled || mode === "off") return [name, value];
    if (headerNeedsMask(name)) return [name, maskHeaderValue(name, value, mode)];
    return [name, maskHeaderUrls(name, maskJwtsInText(value, mode), mode, params)];
  });
}

function looksLikeForm(text, contentType) {
  if (String(contentType).toLowerCase().includes("x-www-form-urlencoded")) return true;
  const sample = pyStrip(pySlice(text, 512));
  return sample.includes("=") && !sample.includes("{") && !sample.includes("<") && !sample.includes(" ") && !sample.includes("\n");
}

// 본문 텍스트: JWT → 자격증명 키의 JSON·폼·multipart·XML 값 순서로 가린다 (off 는 원문, 개인정보 패턴·마커는 서버 몫)
export function maskText(text, mode, contentType = "") {
  if (!text || mode === "off") return text;
  text = maskJwtsInText(text, mode);
  const lowCt = String(contentType).toLowerCase();
  if (text.includes("{") || text.includes("[")) {
    text = text.replace(new RegExp(JSON_SCALAR_RX.source, JSON_SCALAR_RX.flags), (...args) => {
      const all = args[0];
      const g = args[args.length - 1];
      if (!sensitiveKey(g.key) || g.val === "null" || g.val === "true" || g.val === "false") return all;
      const inner = g.val.startsWith('"') ? g.val.slice(1, -1) : g.val;
      if (isPlaceholder(inner)) return all;
      return `"${g.key}"${g.sep}"${maskSecretValue(inner, mode)}"`;
    });
  }
  if (looksLikeForm(text, contentType)) {
    text = text.replace(new RegExp(FORM_PAIR_RX.source, FORM_PAIR_RX.flags), (...args) => {
      const all = args[0];
      const g = args[args.length - 1];
      const key = unquotePlus(g.key);
      if (sensitiveKey(key) && g.val && !isPlaceholder(g.val)) return `${g.key}=${maskSecretValue(unquotePlus(g.val), mode)}`;
      return all;
    });
  }
  if (lowCt.includes("multipart/") || pySlice(text, 4096).includes("Content-Disposition:")) {
    text = replaceFolded(text, MULTIPART_RX, (orig, m) => {
      const head = orig.slice(0, m.groups.head.length);
      const val = orig.slice(head.length);
      if (sensitiveKey(m.groups.key) && val && !isPlaceholder(val)) return head + maskSecretValue(val, mode);
      return orig;
    });
  }
  if (lowCt.includes("xml") || pySlice(pyLstrip(text), 1) === "<") {
    text = text.replace(new RegExp(XML_ELEMENT_RX.source, XML_ELEMENT_RX.flags), (...args) => {
      const all = args[0];
      const g = args[args.length - 1];
      const local = g.key.split(":").pop();
      if (sensitiveKey(local) && pyStrip(g.val) && !isPlaceholder(g.val)) {
        return `<${g.key}${g.attrs || ""}>${maskSecretValue(g.val, mode)}</${g.key}>`;
      }
      return all;
    });
  }
  return text;
}

// ---------------------------------------------------------------------------- 본문 참조·서술자

// 헤더 값 (mitmproxy Headers.get: 이름 대소문자 무시, 여러 값은 ", " 로 결합). 없으면 fallback
export function headerValue(headers, name, fallback = "") {
  const low = name.toLowerCase();
  const values = [];
  for (const [k, v] of headers) if (String(k).toLowerCase() === low) values.push(v);
  return values.length ? values.join(", ") : fallback;
}

// 본문 참조 (애드온 _capture_body): Content-Encoding 해제는 출력 상한(limit + TEXT_SLACK) 안에서만 수행.
// raw 가 null 이면 본문 없음. 해제 상한을 넘는 압축 본문은 앞부분 + truncated, sha256 은 전송 바이트 해시
export function captureBody(raw, headers, limit) {
  if (raw === null || raw === undefined) return null;
  const ctype = headerValue(headers, "content-type", "");
  const encoding = headerValue(headers, "content-encoding", "");
  const cap = Math.max(0, Math.trunc(limit)) + TEXT_SLACK;
  const r = inflateBounded(raw, encoding, cap);
  if (r.decoded && !r.complete) {
    return { content: r.data, decoded: true, ctype, size: null, truncated: true, sha256: sha256Hex(raw) };
  }
  const snap = { content: r.data, decoded: r.decoded, ctype, size: r.data.length, sha256: null };
  if (r.data.length > HOOK_SLICE_OVER) {
    snap.sha256 = sha256Hex(r.data);
    snap.content = r.data.slice(0, Math.max(0, Math.trunc(limit)) + TEXT_SLACK);
  }
  return snap;
}

// 본문 참조 → 전송용 본문 서술자 {present, size, decoded, sha256, content_type, truncated, encoding, text} (애드온 _body_descriptor)
export function bodyDescriptor(snap, limit, mode, where, jwtOut) {
  if (snap === null || snap === undefined) return { present: false, streamed: false, size: 0 };
  if (snap.streamed) return { present: false, streamed: true, size: null };
  const content = snap.content || EMPTY;
  const capped = Boolean(snap.truncated);
  const size = capped ? null : Math.trunc(snap.size !== null && snap.size !== undefined ? snap.size : content.length);
  if (size === 0 || (size === null && !content.length)) return { present: false, streamed: false, size: 0 };
  const ctype = String(snap.ctype || "");
  const desc = {
    present: true, size, decoded: snap.decoded === undefined ? true : Boolean(snap.decoded),
    sha256: snap.sha256 || sha256Hex(content), content_type: safe(ctype), truncated: capped || (size !== null && size > limit),
  };
  if (isBinary(content, ctype)) {
    desc.encoding = "base64";
    desc.text = base64Encode(content.subarray(0, limit));
    return desc;
  }
  const window = decodeText(content.subarray(0, limit + TEXT_SLACK), ctype);
  desc.encoding = "utf-8";
  if (window === null) {
    // 이식하지 않은 Python 코덱(일본어·중국어 다중 바이트 등): 애드온과 같은 해석을 보장할 수 없음 → 본문 창 전체를 자리표시자 하나로
    // (가린 바이트 수 = 상한 이내 본문 바이트, 자리표시자가 상한보다 길면 빈 문자열)
    const placeholder = masked(Math.min(content.length, Math.max(0, limit)));
    desc.text = placeholder.length <= limit ? placeholder : "";
    return desc;
  }
  deriveJwt(window, where, jwtOut);
  desc.text = cutUtf8(maskText(window, mode, ctype), limit);
  return desc;
}

// ---------------------------------------------------------------------------- 이벤트 (xraygun.flow/1)

// 스냅숏 → xraygun.flow/1 이벤트 (애드온 build_event 와 같은 필드·순서: 파생 정보 추출 후 마스킹, off 는 원문 유지와 같은 derived 블록)
//   settings: {mask_mode, body_limit, mask_headers, session}, source: {tool, version}
export function buildEvent(snap, settings, source) {
  const cfg = snap.cfg || {};
  const session = cfg.session !== undefined ? cfg.session : settings.session;
  const mode = cfg.mode !== undefined ? cfg.mode : settings.mask_mode;
  const limit = Math.trunc(cfg.limit !== undefined ? cfg.limit : settings.body_limit);
  const maskHeaders = Boolean(cfg.mask_headers !== undefined ? cfg.mask_headers : settings.mask_headers);
  const jwt = [];
  const tokenParams = [];
  const req = snap.request;
  for (const [name, value] of req.headers) {
    if (value.includes("eyJ")) {
      const low = name.toLowerCase();
      deriveJwt(value, low === "authorization" || low === "cookie" ? low : `header:${low}`, jwt);
    }
  }
  const path = maskPath(req.path || "/", mode, tokenParams);
  const url = maskUrl(req.url || "", mode, tokenParams);
  const prettyUrl = maskUrl(req.pretty_url || req.url || "", mode, tokenParams);
  const rawPath = req.path || "";
  const queryRaw = rawPath.includes("?") ? rawPath.slice(rawPath.indexOf("?") + 1) : "";
  const publicKeys = [];
  for (const [k, value] of parseQsl(queryRaw)) {
    if (value.includes("eyJ")) deriveJwt(value, "query", jwt);
    if (TOKEN_PARAM_RX.test(pyFoldI(k)) && PUBLIC_KEY_RX.test(pyStrip(value)) && !publicKeys.includes(k)) publicKeys.push(k);
  }
  const maskedQuery = path.includes("?") ? path.slice(path.indexOf("?") + 1) : "";
  const request = {
    method: req.method, scheme: req.scheme, host: req.host, pretty_host: req.pretty_host, host_header: req.host_header, port: req.port,
    path, url, pretty_url: prettyUrl, http_version: req.http_version, headers: maskHeaderPairs(req.headers, mode, maskHeaders),
    query: parseQsl(maskedQuery), timestamp_start: req.timestamp_start, timestamp_end: req.timestamp_end,
    body: bodyDescriptor(req.body, limit, mode, "request_body", jwt),
  };
  let response = null;
  const resp = snap.response;
  if (resp && typeof resp === "object") {
    for (const [name, value] of resp.headers) {
      if (value.includes("eyJ")) {
        const low = name.toLowerCase();
        deriveJwt(value, low === "set-cookie" ? low : `header:${low}`, jwt);
      }
    }
    response = {
      status_code: resp.status_code, reason: resp.reason, http_version: resp.http_version,
      headers: maskHeaderPairs(resp.headers, mode, maskHeaders), timestamp_start: resp.timestamp_start, timestamp_end: resp.timestamp_end,
      body: bodyDescriptor(resp.body, limit, mode, "response_body", jwt),
    };
  }
  const evt = {
    schema: SCHEMA, event: snap.event, session, source,
    flow_id: snap.flow_id, flow_type: snap.flow_type || "http", live: snap.live, is_replay: snap.is_replay, marked: snap.marked,
    comment: snap.comment, metadata: snap.metadata || {}, timestamp_created: snap.timestamp_created, client: snap.client,
    server: snap.server, request, response, error: snap.error === undefined ? null : snap.error,
    websocket: snap.websocket === undefined ? null : snap.websocket,
  };
  evt.derived = { mask_mode: mode, jwt, token_params: tokenParams };
  if (publicKeys.length) evt.derived.public_key_params = publicKeys;
  return evt;
}

// 배치 본문과 헤더: Content-Length 항상 포함 (서버는 청크 전송을 411 로 거부), 토큰이 있으면 Authorization: Bearer.
// QuickJS 에 압축 모듈이 없어 gzip 없이 전송 (서버 상한 8 MiB 이전에 POST_SOFT_LIMIT 로 분할)
export function encodeBatch(events, token = "", version = FORWARDER_VERSION) {
  const payload = utf8Encode(JSON.stringify({ schema: SCHEMA, events }));
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": `${USER_AGENT_PREFIX}/${version}`,
    "Content-Length": String(payload.length),
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  return { payload, headers };
}

// 전송 상한을 넘는 단일 이벤트: 본문 텍스트를 비우고 truncated 표시 (크기·해시는 유지)
export function stripBodies(evt) {
  const out = JSON.parse(JSON.stringify(evt));
  for (const side of ["request", "response"]) {
    const part = out[side];
    if (part && typeof part === "object" && part.body && typeof part.body === "object" && part.body.text) {
      part.body.text = "";
      part.body.truncated = true;
    }
  }
  return out;
}

// 보존 대기열 용량 계산용 이벤트 크기 근사 (본문 텍스트 길이 + 고정분)
export function eventBytes(evt) {
  let total = 512;
  for (const side of ["request", "response"]) {
    const part = evt[side];
    if (part && typeof part === "object" && part.body && typeof part.body === "object") total += String(part.body.text || "").length;
  }
  return total;
}

// ---------------------------------------------------------------------------- Caido Request/Response → 스냅숏
// 확인한 SDK 접근자만 사용 (@caido/quickjs-types 0.26.0 caido:utils): Request.getId/getHost/getPort/getTls/getMethod/getPath/getQuery/
// getHeaders/getBody/getRaw/getCreatedAt, Response.getId/getCode/getHeaders/getBody/getRaw/getRoundtripTime/getCreatedAt,
// Body.toRaw/length, RequestRaw·ResponseRaw.toBytes

const CRLFCRLF = [13, 10, 13, 10];
const LFLF = [10, 10];
const ASCII_WS_RX = /^[ \t\n\r\x0b\x0c]+|[ \t\n\r\x0b\x0c]+$/g;
const AUTHORITY_RX = /^(?<host>[^:]+|\[.+\])(?::(?<port>[0-9]+))?$/;
const HOST_LABEL_RX = /^[\p{L}\p{N}_-]{1,63}$/u;
const IPV6_RX = /^[0-9A-Fa-f:.]+(?:%[\p{L}\p{N}_.-]+)?$/u;

function call(obj, method, ...args) {
  if (obj !== null && obj !== undefined && typeof obj[method] === "function") return obj[method](...args);
  return undefined;
}

function tryCall(obj, method, fallback) {
  try {
    const v = call(obj, method);
    return v === undefined ? fallback : v;
  } catch (_e) {
    return fallback;
  }
}

function asciiStrip(text) {
  return String(text).replace(ASCII_WS_RX, "");
}

function epochSeconds(value) {
  if (value !== null && value !== undefined && typeof value.getTime === "function") {
    const ms = value.getTime();
    return Number.isFinite(ms) ? ms / 1000 : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) return value > 1e11 ? value / 1000 : value;
  return null;
}

function toBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (value !== null && value !== undefined && typeof value.length === "number") return Uint8Array.from(value);
  return null;
}

// 원시 HTTP/1 형식 메시지의 머리 → {startLine, headers: [[이름, 값]], pseudo: {":authority": …}} (본문 앞 빈 줄까지, RAW_HEAD_MAX 이내)
export function parseRawHead(raw) {
  const bytes = toBytes(raw);
  if (bytes === null || !bytes.length) return null;
  const scan = Math.min(bytes.length, RAW_HEAD_MAX + 4);
  let headLen = indexOfBytes(bytes, CRLFCRLF, 0, scan);
  if (headLen < 0) headLen = indexOfBytes(bytes, LFLF, 0, scan);
  if (headLen < 0) {
    if (bytes.length > RAW_HEAD_MAX) return null;
    headLen = bytes.length;
  }
  const lines = utf8Decode(bytes.subarray(0, headLen), "escape").split(/\r?\n/);
  const headers = [];
  const pseudo = {};
  for (const line of lines.slice(1)) {
    if (!line) continue;
    if ((line[0] === " " || line[0] === "\t") && headers.length) {
      headers[headers.length - 1][1] = asciiStrip(headers[headers.length - 1][1] + " " + asciiStrip(line));
      continue;
    }
    if (line[0] === ":") {
      const colon = line.indexOf(":", 1);
      if (colon > 1) pseudo[line.slice(0, colon).toLowerCase()] = asciiStrip(line.slice(colon + 1));
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers.push([asciiStrip(line.slice(0, colon)), asciiStrip(line.slice(colon + 1))]);
  }
  return { startLine: lines[0] || "", headers, pseudo };
}

// Transfer-Encoding: chunked 본문 해제 (형식이 끝까지 맞을 때만, 아니면 null → 원문 사용)
export function strictDechunk(body) {
  const chunks = [];
  let pos = 0;
  for (;;) {
    let lineEnd = -1;
    for (let i = pos; i < Math.min(body.length, pos + 1024); i++) {
      if (body[i] === 10) {
        lineEnd = i;
        break;
      }
    }
    if (lineEnd < 0) return null;
    let line = latin1Decode(body.subarray(pos, lineEnd)).replace(/\r$/, "");
    const semi = line.indexOf(";");
    if (semi >= 0) line = line.slice(0, semi);
    line = asciiStrip(line);
    if (!/^[0-9A-Fa-f]{1,8}$/.test(line)) return null;
    const size = parseInt(line, 16);
    pos = lineEnd + 1;
    if (size === 0) return concatBytes(chunks);
    if (pos + size > body.length) return null;
    chunks.push(body.subarray(pos, pos + size));
    pos += size;
    if (body[pos] === 13 && body[pos + 1] === 10) pos += 2;
    else if (body[pos] === 10) pos += 1;
    else return null;
  }
}

function headersFromRecord(record) {
  const out = [];
  if (record === null || typeof record !== "object") return out;
  for (const name of Object.keys(record)) {
    const values = Array.isArray(record[name]) ? record[name] : [record[name]];
    for (const v of values) out.push([safe(String(name)), safe(String(v))]);
  }
  return out;
}

function validHost(host) {
  if (!host || host.length > 255) return false;
  if (host.includes(":")) return IPV6_RX.test(host);
  const name = host.endsWith(".") ? host.slice(0, -1) : host;
  return name.split(".").every((label) => HOST_LABEL_RX.test(label));
}

// mitmproxy url.parse_authority(check=False): 형식이 맞지 않으면 [원문, null]
export function parseAuthority(authority) {
  const m = AUTHORITY_RX.exec(authority);
  if (!m) return [authority, null];
  let host = m.groups.host;
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (!validHost(host)) return [authority, null];
  if (m.groups.port === undefined) return [host, null];
  const port = parseInt(m.groups.port, 10);
  return port >= 0 && port <= 65535 ? [host, port] : [authority, null];
}

function defaultPort(scheme) {
  return scheme === "http" ? 80 : scheme === "https" ? 443 : null;
}

// IPv6 주소만 괄호로 감쌈. 형식이 어긋난 Host 값("호스트:99999", "계정@호스트:포트" 등)은 원문 그대로 (감싸면 서버가 해석하지 못하는 URL)
function hostport(scheme, host, port) {
  const shown = isIPv6(host) ? `[${host}]` : host;
  return defaultPort(scheme) === port ? shown : `${shown}:${port}`;
}

// 리스너 설정 "호스트:포트" → [호스트, 포트] (형식 오류는 null)
export function parseListener(text) {
  const value = asciiStrip(String(text || ""));
  if (!value) return null;
  const m = /^(?:\[(?<v6>[^\]]+)\]|(?<host>[^:\s]+)):(?<port>[0-9]{1,5})$/.exec(value);
  if (!m) return null;
  const port = parseInt(m.groups.port, 10);
  if (port < 1 || port > 65535) return null;
  return [m.groups.v6 || m.groups.host, port];
}

function messageParts(msg, limit) {
  const body = tryCall(msg, "getBody", null);
  const declared = body !== null && typeof body.length === "number" ? body.length : 0;
  let head = null;
  if (declared <= RAW_SCAN_MAX_BODY) {
    const raw = tryCall(msg, "getRaw", null);
    if (raw !== null) {
      let rawBytes = null;
      try {
        rawBytes = toBytes(call(raw, "toBytes"));
      } catch (_e) {
        rawBytes = null;
      }
      head = rawBytes !== null ? parseRawHead(rawBytes) : null;
    }
  }
  const headers = head !== null ? head.headers : headersFromRecord(tryCall(msg, "getHeaders", {}));
  let bytes = null;
  if (body !== null) {
    bytes = toBytes(tryCall(body, "toRaw", null));
    if (bytes === null) {
      const text = tryCall(body, "toText", null);
      bytes = typeof text === "string" ? utf8Encode(text) : null;
    }
  }
  if (bytes !== null && headerValue(headers, "transfer-encoding", "").toLowerCase().includes("chunked")) {
    const plain = strictDechunk(bytes);
    if (plain !== null) bytes = plain;
  }
  return { head, headers, body: bytes === null ? null : captureBody(bytes, headers, limit) };
}

// 애드온 _conn 과 같은 키 순서. 서버는 address 를 더하고, 클라이언트는 port(기기 소스 포트, Caido SDK 미노출 → null)를 더한다.
// proxy_mode·mode 는 mitmproxy 프록시 모드 전용이라 넣지 않음 (애드온의 프록시 모드 없는 Client 와 같은 키 집합)
function connection(isTls, address, sockname) {
  const conn = {
    id: null, peername: null, sockname, transport: "tcp", tls: isTls, tls_established: isTls, tls_version: null, cipher: null, sni: null,
    alpn: null, timestamp_start: null, timestamp_tls_setup: null, timestamp_end: null, error: null,
  };
  if (address !== null) conn.address = address;
  else conn.port = null;
  return conn;
}

// Caido Request/Response → 애드온 스냅숏 구조 (buildEvent 입력). opts: {flowId, bodyLimit, listener: [호스트, 포트] | null, cfg}
export function snapshotFromCaido(request, response, opts) {
  const limit = Math.max(0, Math.trunc(opts.bodyLimit));
  const isTls = Boolean(tryCall(request, "getTls", false));
  const scheme = isTls ? "https" : "http";
  const host = safe(String(tryCall(request, "getHost", "") || ""));
  const portValue = Number(tryCall(request, "getPort", NaN));
  const port = Number.isInteger(portValue) && portValue > 0 ? portValue : defaultPort(scheme);
  const req = messageParts(request, limit);
  const reqParts = req.head !== null ? req.head.startLine.split(" ") : [];
  const method = safe(String(tryCall(request, "getMethod", "") || reqParts[0] || "GET"));
  const query = String(tryCall(request, "getQuery", "") || "");
  const path = safe(String(tryCall(request, "getPath", "") || "/") + (query ? `?${query}` : ""));
  const hostHeader = headerValue(req.headers, "host", null) || (req.head !== null ? req.head.pseudo[":authority"] || null : null);
  const prettyHost = hostHeader ? parseAuthority(hostHeader)[0] : host;
  const url = `${scheme}://${hostport(scheme, host, port)}${path}`;
  let prettyUrl = url;
  if (hostHeader) {
    const [ph, pp] = parseAuthority(hostHeader);
    prettyUrl = `${scheme}://${hostport(scheme, ph, pp || defaultPort(scheme) || 443)}${path}`;
  }
  const reqTs = epochSeconds(tryCall(request, "getCreatedAt", null));
  const resp = messageParts(response, limit);
  const respParts = resp.head !== null ? resp.head.startLine.split(" ") : [];
  const codeValue = Number(tryCall(response, "getCode", NaN));
  const metadata = {};
  const reqId = tryCall(request, "getId", null);
  const respId = tryCall(response, "getId", null);
  const roundtrip = tryCall(response, "getRoundtripTime", null);
  if (reqId !== null) metadata.caido_request_id = pySlice(String(reqId), 200);
  if (respId !== null) metadata.caido_response_id = pySlice(String(respId), 200);
  if (typeof roundtrip === "number" && Number.isFinite(roundtrip)) metadata.caido_roundtrip_ms = String(roundtrip);
  const snap = {
    kind: "http", event: "response", flow_id: opts.flowId, flow_type: "http", live: true, is_replay: null, marked: "", comment: "",
    metadata, timestamp_created: reqTs,
    client: connection(isTls, null, opts.listener ? [opts.listener[0], opts.listener[1]] : null),
    server: connection(isTls, [host, port], null),
    request: {
      method, scheme, host, pretty_host: prettyHost, host_header: hostHeader, port, path, url, pretty_url: prettyUrl,
      http_version: reqParts.length > 2 ? reqParts.slice(2).join(" ") : null, headers: req.headers, timestamp_start: reqTs,
      timestamp_end: null, body: req.body,
    },
    response: {
      status_code: Number.isInteger(codeValue) ? codeValue : (respParts.length > 1 && Number.isInteger(Number(respParts[1])) ? Number(respParts[1]) : null),
      reason: respParts.length > 2 ? safe(respParts.slice(2).join(" ")) : "", http_version: respParts.length ? respParts[0] || null : null,
      headers: resp.headers, timestamp_start: null, timestamp_end: epochSeconds(tryCall(response, "getCreatedAt", null)), body: resp.body,
    },
    error: null, websocket: null,
  };
  if (opts.cfg) snap.cfg = opts.cfg;
  return snap;
}

// ---------------------------------------------------------------------------- 설정 (Caido 환경 변수 → 검증된 설정)

const BOOL_TRUE = new Set(["true", "1", "yes", "on"]);
const BOOL_FALSE = new Set(["false", "0", "no", "off"]);
const LOOPBACK_NAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost"]);

function urlHostPort(url) {
  let parts;
  try {
    parts = urlsplit(url);
  } catch (_e) {
    return null;
  }
  const netloc = parts[1];
  const hostport = netloc.slice(netloc.lastIndexOf("@") + 1);
  let host = hostport;
  let port = null;
  if (hostport.startsWith("[")) {
    const end = hostport.indexOf("]");
    host = end > 1 ? hostport.slice(1, end) : "";
    const rest = end > 0 ? hostport.slice(end + 1) : "";
    if (rest.startsWith(":") && /^[0-9]+$/.test(rest.slice(1))) port = parseInt(rest.slice(1), 10);
  } else {
    const colon = hostport.lastIndexOf(":");
    if (colon >= 0) {
      host = hostport.slice(0, colon);
      if (/^[0-9]+$/.test(hostport.slice(colon + 1))) port = parseInt(hostport.slice(colon + 1), 10);
    }
  }
  if (port === null) port = defaultPort(parts[0]);
  return { scheme: parts[0], host: host.toLowerCase(), port, path: parts[2] || "/" };
}

export function isLoopbackHost(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return false;
  if (LOOPBACK_NAMES.has(h)) return true;
  if (/^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/.test(h)) return h.split(".").every((p) => parseInt(p, 10) <= 255);
  return h === "::1" || /^(?:0{1,4}:){7}0{0,3}1$/.test(h) || /^(?:0{1,4}:){1,6}:0{0,3}1$/.test(h);
}

// 환경 변수 읽기 함수 get(name) → {settings, errors}. 오류가 있으면 호출자가 이전 설정을 유지한다 (토큰 값은 문구에 넣지 않음)
// 수집 토큰을 HTTP 머리 값(Authorization: Bearer …)으로 보낼 수 있는지: 제어 문자(U+0000-U+001F, U+007F)·Latin-1 밖 문자(U+0100 이상) 불허.
// 문제가 없으면 null, 있으면 "N자, M번째 문자 U+XXXX" (토큰 값은 싣지 않음)
export function tokenProblem(token) {
  const text = String(token);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c > 0xff) {
      return `${text.length}자, ${i + 1}번째 문자 U+${c.toString(16).toUpperCase().padStart(4, "0")}`;
    }
  }
  return null;
}

export function parseSettings(get) {
  const errors = [];
  const settings = { ...DEFAULTS };
  const read = (key) => {
    const raw = get(ENV_NAMES[key]);
    if (raw === undefined || raw === null) return null;
    const text = String(raw);
    return pyStrip(text) === "" ? null : text;
  };
  const fail = (key, raw, need) => errors.push(`${ENV_NAMES[key]} 값 ${JSON.stringify(pySlice(String(raw), 80))} → ${need}`);
  let raw = read("url");
  if (raw !== null) {
    const url = pyStrip(raw);
    const hp = urlHostPort(url);
    if (hp === null || (hp.scheme !== "http" && hp.scheme !== "https") || !hp.host) fail("url", raw, "http:// 또는 https:// 주소 필요");
    else settings.url = url;
  }
  raw = read("token");
  if (raw !== null) {
    const token = pyStrip(raw);
    const problem = tokenProblem(token);
    // 토큰 값은 기록하지 않음 (길이·위치·문자 번호만)
    if (problem !== null) errors.push(`${ENV_NAMES.token} 값 (${problem}) → 줄바꿈·제어 문자 없는 Latin-1 문자열 필요`);
    else settings.token = token;
  }
  raw = read("session");
  if (raw !== null) settings.session = pyStrip(raw);
  raw = read("mask_mode");
  if (raw !== null) {
    const value = pyStrip(raw).toLowerCase();
    if (!MASK_MODES.includes(value)) fail("mask_mode", raw, "off, partial 또는 full 필요");
    else settings.mask_mode = value;
  }
  for (const key of ["body_limit", "batch_size", "batch_ms", "queue"]) {
    raw = read(key);
    if (raw === null) continue;
    const text = pyStrip(raw);
    const [lo, hi] = LIMITS[key];
    const value = /^[0-9]{1,9}$/.test(text) ? parseInt(text, 10) : NaN;
    if (!(value >= lo && value <= hi)) fail(key, raw, `${lo} 이상 ${hi} 이하 정수 필요`);
    else settings[key] = value;
  }
  for (const key of ["mask_headers", "in_scope_only"]) {
    raw = read(key);
    if (raw === null) continue;
    const value = pyStrip(raw).toLowerCase();
    if (BOOL_TRUE.has(value)) settings[key] = true;
    else if (BOOL_FALSE.has(value)) settings[key] = false;
    else fail(key, raw, "true 또는 false 필요");
  }
  raw = read("listener");
  if (raw !== null) {
    if (parseListener(raw) === null) fail("listener", raw, "호스트:포트 형식 필요 (예: 127.0.0.1:8080)");
    else settings.listener = pyStrip(raw);
  }
  return { settings, errors };
}

// ---------------------------------------------------------------------------- 전송기 (배치·재시도·연결 실패 보존)

// 1, 10, 100, 1000 ... 번째에만 기록 (반복 로그 억제)
export function milestone(n) {
  return n > 0 && (n === 1 || (n % 10 === 0 && /^10*$/.test(String(n))));
}

function replyDetail(body) {
  const text = String(body || "");
  try {
    const value = JSON.parse(text);
    if (value !== null && typeof value === "object" && !Array.isArray(value) && value.detail !== undefined && value.detail !== null) {
      return pySlice(String(value.detail), 200);
    }
    return "";
  } catch (_e) {
    return pySlice(pyStrip(text), 200);
  }
}

const DEFAULT_TIMERS = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (handle) => clearTimeout(handle),
};

// 완성 이벤트 대기열과 전송 (애드온 XraygunForwarder 의 전송 규칙):
//   - 배치 XRAYGUN_BATCH_SIZE 건 또는 XRAYGUN_BATCH_MS 경과 시 전송, POST_SOFT_LIMIT 초과 배치는 절반 분할, 단일 이벤트는 본문 텍스트 생략
//   - 408·425·429·5xx 는 배치당 3회 시도(250→500ms 대기), 413·429 는 배치 절반 분할, 413 단일 이벤트는 본문 생략 후 1회 재전송
//   - 연결 실패(status null)는 실패로 세지 않고 대기열에 보존, 1→2→5→10→30초 간격 재시도 (새 이벤트가 오면 마지막 시도 2초 뒤),
//     재연결 시 순서대로 전송. 보존 상한(XRAYGUN_QUEUE 건·128 MiB) 초과분만 폐기
//   transport(url, headers, payload, timeoutMs) → Promise<{status: number|null, body?: string, error?: string}>
export class Forwarder {
  constructor(options = {}) {
    this.settings = { ...DEFAULTS, ...(options.settings || {}) };
    this.transport = options.transport;
    this.clock = options.clock || (() => Date.now());
    this.timers = options.timers || DEFAULT_TIMERS;
    this.log = options.log || (() => {});
    this.version = options.version || FORWARDER_VERSION;
    this.retryBackoffMs = options.retryBackoffMs || RETRY_BACKOFF_MS;
    this.backoffMs = options.backoffMs || BACKOFF_MS;
    this.timeoutMs = options.timeoutMs || POST_TIMEOUT_MS;
    this.retryMinGapMs = options.retryMinGapMs !== undefined ? options.retryMinGapMs : RETRY_MIN_GAP_MS;
    this.sent = 0;
    this.failed = 0;
    this.dropped = 0;
    this.rejected = 0;
    this.posts = 0;
    this.lastError = null;
    this._queue = [];
    this._queuedBytes = 0;
    this._batchLimit = this.settings.batch_size;
    this._okStreak = 0;
    this._outage = false;
    this._retryAt = 0;
    this._backoffIndex = 0;
    this._lastAttempt = -Infinity;
    this._newSince = null;
    this._outageDropped = 0;
    this._holdLogAt = 10;
    this._warnedRemote = false;
    this._timer = null;
    this._timerDue = null;
    this._pumping = null;
    this._deadline = null;
    this._closed = false;
    this.applySettings(this.settings);
  }

  get held() {
    return this._outage ? this._queue.length : 0;
  }

  stats() {
    return {
      sent: this.sent, failed: this.failed, dropped: this.dropped, rejected: this.rejected, posts: this.posts, queued: this._queue.length,
      held: this.held, outage: this._outage, batch_limit: this._batchLimit, last_error: this.lastError,
    };
  }

  // 설정 교체 (배치 상한 갱신, 주소가 바뀌면 보존 이벤트를 바로 재시도). 루프백 외 수집 주소는 1회 경고
  applySettings(settings) {
    const urlChanged = this.settings.url !== settings.url;
    this.settings = { ...DEFAULTS, ...settings };
    this._batchLimit = this.settings.batch_size;
    if (urlChanged) this._retryAt = 0;
    const hp = urlHostPort(this.settings.url);
    if (hp !== null && !isLoopbackHost(hp.host) && !this._warnedRemote) {
      this._warnedRemote = true;
      this.log("warn", `수집 주소가 루프백 외 호스트(${hp.host}) → 수집 토큰 필수(traffic.allow_remote_ingest), 운영자 호스트의 ssh -L 터널 권장 `
        + "(xraygun 서버 포트의 adb reverse 금지)");
    }
    this._schedule();
  }

  countDrop(reason) {
    this.dropped += 1;
    if (milestone(this.dropped)) this.log("warn", `${reason} (누적 폐기 ${this.dropped}건)`);
  }

  // 완성 이벤트를 대기열에 넣는다. 반환: 수락 여부 (상한 초과 시 폐기)
  submit(evt) {
    const bytes = eventBytes(evt);
    if (this._queue.length >= this.settings.queue || this._queuedBytes + bytes > QUEUE_BYTES_CAP) {
      if (this._outage) {
        this.dropped += 1;
        this._outageDropped += 1;
        if (this._outageDropped === 1 || milestone(this._outageDropped)) {
          this.log("warn", `수집 서버 미연결 중 보존 대기열 상한 초과 → 이벤트 폐기 (이번 중단 폐기 ${this._outageDropped}건, XRAYGUN_QUEUE 조정 또는 `
            + "Caido 기록의 JSON 내보내기를 xraygun flows import 로 가져오기)");
        }
      } else {
        this.countDrop("xraygun 전송 대기열 포화 → 이벤트 폐기 (XRAYGUN_QUEUE·XRAYGUN_BATCH_MS 조정 또는 수집 서버 확인)");
      }
      return false;
    }
    const now = this.clock();
    this._queue.push({ evt, bytes, at: now });
    this._queuedBytes += bytes;
    if (this._newSince === null) this._newSince = now;
    if (this._outage && this._queue.length >= this._holdLogAt) {
      this._holdLogAt *= 10;
      this.log("warn", `수집 서버 미연결 지속 → 대기열 보존 ${this._queue.length}건 (상한 ${this.settings.queue}건)`);
    }
    this._schedule();
    return true;
  }

  // 남은 이벤트를 timeoutMs 안에서 전송 (보존 중이어도 한 번 더 시도) → 전송하지 못한 이벤트 수. 이후 자동 전송 중지
  async stop(timeoutMs = DRAIN_MS) {
    this._closed = true;
    this._deadline = this.clock() + Math.max(0, timeoutMs);
    this._clearTimer();
    if (this._pumping) await this._pumping;
    if (this._queue.length && this.clock() <= this._deadline) await this._pump();
    return this._queue.length;
  }

  _clearTimer() {
    if (this._timer !== null) {
      this.timers.clear(this._timer);
      this._timer = null;
      this._timerDue = null;
    }
  }

  _due(now) {
    if (this._deadline !== null) return now;
    if (this._outage) {
      let due = this._retryAt;
      if (this._newSince !== null) {
        due = Math.min(due, Math.max(this._lastAttempt + this.retryMinGapMs, this._newSince + this.settings.batch_ms));
      }
      return due;
    }
    if (this._queue.length >= this._batchLimit) return now;
    return this._queue[0].at + this.settings.batch_ms;
  }

  _schedule() {
    if (this._closed || this._pumping || !this._queue.length) return;
    const now = this.clock();
    const due = this._due(now);
    if (this._timer !== null) {
      if (this._timerDue !== null && this._timerDue <= due) return;
      this._clearTimer();
    }
    this._timerDue = due;
    this._timer = this.timers.set(() => {
      this._timer = null;
      this._timerDue = null;
      this._pump();
    }, Math.max(0, due - now));
  }

  _pump() {
    if (this._pumping) return this._pumping;
    this._pumping = this._run().catch((e) => {
      this.log("error", `xraygun 전송 루프 오류: ${e && e.name}: ${e && e.message}`);
    }).then(() => {
      this._pumping = null;
      this._schedule();
    });
    return this._pumping;
  }

  async _run() {
    while (this._queue.length) {
      const now = this.clock();
      if (this._deadline !== null) {
        if (now > this._deadline) return;
      } else if (now < this._due(now)) {
        return;
      }
      const batch = this._queue.slice(0, this._batchLimit);
      this._newSince = null;
      const result = await this._postEvents(batch.map((x) => x.evt));
      const done = this._queue.splice(0, result.handled);
      for (const x of done) this._queuedBytes -= x.bytes;
      if (result.stop) {
        this._enterOutage();
        return;
      }
    }
  }

  _enterOutage() {
    const wait = this.retryBackoffMs[Math.min(this._backoffIndex, this.retryBackoffMs.length - 1)];
    this._backoffIndex += 1;
    this._retryAt = this.clock() + wait;
    if (!this._outage) {
      this._outage = true;
      this._okStreak = 0;
      this._holdLogAt = 10;
      this.log("warn", `수집 서버 연결 실패(${this.lastError}) → 대기열 보존 ${this._queue.length}건, 재연결 시 전송 (재시도 간격 ${wait / 1000}초부터 최대 `
        + `${Math.max(...this.retryBackoffMs) / 1000}초) · xraygun serve 실행·XRAYGUN_URL 확인`);
    }
  }

  async _postEvents(events) {
    if (!events.length) return { handled: 0, stop: false };
    const token = this.settings.token || "";
    let { payload, headers } = encodeBatch(events, token, this.version);
    if (payload.length > POST_SOFT_LIMIT) {
      if (events.length > 1) return this._split(events);
      this.log("warn", `단일 이벤트 전송 상한 초과 → 본문 텍스트 생략 후 전송 (flow ${events[0].flow_id})`);
      events = [stripBodies(events[0])];
      ({ payload, headers } = encodeBatch(events, token, this.version));
    }
    let { status, body } = await this._send(payload, headers);
    if (status !== null && status >= 200 && status < 300) {
      this._onSuccess(events.length, body);
      return { handled: events.length, stop: false };
    }
    if (status === null) return { handled: 0, stop: true };
    if ((status === 413 || status === 429) && events.length > 1) {
      const half = events.length >> 1;
      this._batchLimit = Math.max(1, Math.min(this._batchLimit, half));
      this._okStreak = 0;
      this.log("warn", `수집 상한 응답(${status}) → 배치 분할 (${events.length}건 → ${half}+${events.length - half}건)`);
      return this._split(events);
    }
    if (status === 413) {
      ({ payload, headers } = encodeBatch([stripBodies(events[0])], token, this.version));
      ({ status, body } = await this._send(payload, headers));
      if (status !== null && status >= 200 && status < 300) {
        this._onSuccess(1, body);
        return { handled: 1, stop: false };
      }
      if (status === null) return { handled: 0, stop: true };
    }
    this._onFailure(events.length, status, body);
    return { handled: events.length, stop: false };
  }

  async _split(events) {
    const half = events.length >> 1;
    const first = await this._postEvents(events.slice(0, half));
    if (first.stop) return first;
    const second = await this._postEvents(events.slice(half));
    return { handled: first.handled + second.handled, stop: second.stop };
  }

  _sleep(ms) {
    return new Promise((resolve) => this.timers.set(resolve, ms));
  }

  // 한 배치 POST (최대 ATTEMPTS 회, 연결 실패 보존 중에는 1회) → {status: 최종 상태 코드 또는 null(연결 실패), body}
  async _send(payload, headers) {
    let status = null;
    let body = "";
    const attempts = this._outage ? 1 : ATTEMPTS;
    for (let attempt = 0; attempt < attempts; attempt++) {
      const left = this._deadline === null ? null : this._deadline - this.clock();
      if (left !== null && left <= 0 && attempt > 0) break;
      const timeout = left === null ? this.timeoutMs : Math.max(500, Math.min(this.timeoutMs, left));
      this._lastAttempt = this.clock();
      let r;
      try {
        r = await this.transport(this.settings.url, headers, payload, timeout);
      } catch (e) {
        r = { status: null, error: `${e && e.name}: ${e && e.message}` };
      }
      if (r && typeof r.status === "number") {
        status = r.status;
        body = String(r.body || "");
        if (status >= 200 && status < 300) return { status, body };
        this.lastError = `HTTP ${status} ${replyDetail(body)}`.trim();
        if (!RETRY_STATUSES.includes(status)) return { status, body };
      } else {
        status = null;
        body = "";
        this.lastError = (r && r.error) || "연결 실패";
      }
      if (attempt + 1 < attempts) {
        let wait = this.backoffMs[Math.min(attempt, this.backoffMs.length - 1)];
        const remaining = this._deadline === null ? null : this._deadline - this.clock();
        if (remaining !== null) wait = Math.min(wait, Math.max(0, remaining));
        if (wait > 0) await this._sleep(wait);
      }
    }
    return { status, body };
  }

  _onSuccess(count, body) {
    let reply = {};
    try {
      reply = body ? JSON.parse(body) : {};
    } catch (_e) {
      reply = {};
    }
    const rejected = reply !== null && typeof reply === "object" && Array.isArray(reply.rejected) ? reply.rejected.length : 0;
    this.sent += count;
    this.rejected += rejected;
    this.posts += 1;
    if (this._outage) {
      this._outage = false;
      this._backoffIndex = 0;
      this._outageDropped = 0;
      this.log("info", `수집 서버 재연결 → 보존 이벤트 전송 재개 (남은 보존 ${Math.max(0, this._queue.length - count)}건)`);
    }
    if (rejected && milestone(this.rejected)) {
      this.log("warn", `서버 거부 이벤트 누적 ${this.rejected}건 (예: ${pySlice(JSON.stringify(reply.rejected[0]), 120)})`);
    }
    this._okStreak += 1;
    if (this._batchLimit < this.settings.batch_size && this._okStreak >= 20) {
      this._batchLimit = Math.min(this.settings.batch_size, this._batchLimit * 2);
      this._okStreak = 0;
    }
  }

  _onFailure(count, status, body) {
    this.failed += count;
    this._okStreak = 0;
    this._outage = false;                // 서버가 응답함: 연결 중단 상태 종료
    const detail = replyDetail(body);
    let reason;
    if (status === 401) reason = `수집 토큰 불일치(401) → Caido 환경 변수 또는 Caido 프로세스 환경 변수 ${TOKEN_ENV} 확인`;
    else if (status === 403) {
      reason = `수집 거부(403): ${detail || "루프백 외 피어"} → 운영자 호스트의 ssh -L 터널 또는 traffic.allow_remote_ingest 확인 (서버 포트 adb reverse 금지)`;
    } else if (status === 404) reason = "수집 경로 없음(404) → 트래픽 분석 비활성(traffic.enabled) 또는 XRAYGUN_URL 경로 확인";
    else if (status === 411) reason = "Content-Length 없는 요청(411) → Caido fetch 구현의 길이 헤더 전송 여부 확인";
    else reason = `HTTP ${status}${detail ? ": " + detail : ""}`;
    if (milestone(this.failed) || this.failed === count) this.log("warn", `xraygun 전송 실패 누적 ${this.failed}건: ${reason}`);
  }
}

// ---------------------------------------------------------------------------- Caido SDK 연결 (설정 재조회·흐름 id·범위 필터·자기 트래픽 제외)

function randomPrefix(random) {
  return Math.floor(random() * 0xffffffff).toString(16).padStart(8, "0");
}

// Caido SDK 콘솔 기록 함수 (level: info|warn|error)
export function sdkLogger(sdk) {
  const c = (sdk && sdk.console) || null;
  return (level, message) => {
    const text = `[xraygun] ${message}`;
    try {
      if (c === null) return;
      if (level === "error" && typeof c.error === "function") c.error(text);
      else if (level === "warn" && typeof c.warn === "function") c.warn(text);
      else c.log(text);
    } catch (_e) {
      // 기록 실패는 전송에 영향 없음
    }
  };
}

// Caido 백엔드 SDK 와 Forwarder 연결. options: {sdk, transport, timers?, clock?, log?, osEnv?(name), random?}
export class CaidoBridge {
  constructor(options) {
    this.sdk = options.sdk;
    this.log = options.log || sdkLogger(this.sdk);
    this.osEnv = options.osEnv || (() => undefined);
    this.clock = options.clock || (() => Date.now());
    this.random = options.random || Math.random;
    this.skippedScope = 0;
    this.skippedSelf = 0;
    this.buildErrors = 0;
    this.settings = { ...DEFAULTS };
    this.listener = null;
    this._settingsAt = -Infinity;
    this._settingsKey = null;
    this._lastErrors = "";
    this._prefix = randomPrefix(this.random);
    this._seq = 0;
    let pluginVersion = FORWARDER_VERSION;
    try {
      if (this.sdk.meta && typeof this.sdk.meta.version === "function") pluginVersion = String(this.sdk.meta.version() || FORWARDER_VERSION);
    } catch (_e) {
      pluginVersion = FORWARDER_VERSION;
    }
    let caidoVersion = null;
    try {
      caidoVersion = this.sdk.runtime && this.sdk.runtime.version ? String(this.sdk.runtime.version) : null;
    } catch (_e) {
      caidoVersion = null;
    }
    this.source = { tool: SOURCE_TOOL, version: caidoVersion };
    this.forwarder = new Forwarder({
      transport: options.transport, timers: options.timers, clock: this.clock, log: this.log, version: pluginVersion,
      retryBackoffMs: options.retryBackoffMs, backoffMs: options.backoffMs, timeoutMs: options.timeoutMs, retryMinGapMs: options.retryMinGapMs,
    });
    this.refreshSettings(true);
  }

  // Caido 환경 변수(전역·선택 환경) 우선, 없으면 Caido 프로세스 환경 변수
  readEnv(name) {
    let value;
    try {
      value = this.sdk.env && typeof this.sdk.env.getVar === "function" ? this.sdk.env.getVar(name) : undefined;
    } catch (_e) {
      value = undefined;
    }
    if (value === undefined || value === null || pyStrip(String(value)) === "") {
      try {
        value = this.osEnv(name);
      } catch (_e) {
        value = undefined;
      }
    }
    return value;
  }

  // SETTINGS_REFRESH_MS 마다 환경 변수 재조회 (값이 바뀐 경우에만 적용, 오류는 바뀐 경우에만 기록하고 이전 설정 유지)
  refreshSettings(force = false) {
    const now = this.clock();
    if (!force && now - this._settingsAt < SETTINGS_REFRESH_MS) return;
    this._settingsAt = now;
    const { settings, errors } = parseSettings((name) => this.readEnv(name));
    if (errors.length) {
      const key = errors.join("|");
      if (key !== this._lastErrors) {
        this._lastErrors = key;
        for (const e of errors) this.log("error", `설정 오류: ${e} → 이전 설정 유지`);
      }
      if (this._settingsKey !== null) return;
      this._settingsKey = "";
      this.forwarder.applySettings(this.settings);
      return;
    }
    this._lastErrors = "";
    const key = JSON.stringify(settings);
    if (key === this._settingsKey) return;
    const first = this._settingsKey === null || this._settingsKey === "";
    this._settingsKey = key;
    this.settings = settings;
    this.listener = parseListener(settings.listener);
    this.forwarder.applySettings(settings);
    this.log("info", `xraygun 전송 ${first ? "시작" : "설정 갱신"} → ${settings.url} (세션 ${settings.session}, 배치 ${settings.batch_size}건·`
      + `${settings.batch_ms}ms, 마스킹 ${settings.mask_mode}, 토큰 ${settings.token ? "설정" : "미설정"}${settings.in_scope_only ? ", 범위 안 요청만" : ""})`);
  }

  register() {
    const events = this.sdk.events;
    events.onInterceptResponse((sdk, request, response) => this.onResponse(request, response, sdk));
    if (typeof events.onProjectChange === "function") {
      events.onProjectChange(() => {
        this._prefix = randomPrefix(this.random);         // 프로젝트마다 Caido 요청 id 가 다시 시작 → 흐름 id 충돌 방지
      });
    }
    if (this.sdk.api && typeof this.sdk.api.register === "function") {
      try {
        this.sdk.api.register("status", () => this.status());
      } catch (_e) {
        // 프런트엔드 없는 패키지: 등록 실패는 무시
      }
    }
  }

  status() {
    return {
      ...this.forwarder.stats(), skipped_scope: this.skippedScope, skipped_self: this.skippedSelf, url: this.settings.url,
      session: this.settings.session, mask_mode: this.settings.mask_mode, token: this.settings.token ? "설정" : "미설정",
    };
  }

  // xraygun 전송 요청이 Caido 를 거친 경우(사용자 프록시 설정) 다시 전달하지 않는다 (순환 방지)
  isOwnTraffic(request) {
    const record = tryCall(request, "getHeaders", {}) || {};
    for (const name of Object.keys(record)) {
      if (name.toLowerCase() !== "user-agent") continue;
      const values = Array.isArray(record[name]) ? record[name] : [record[name]];
      if (values.some((v) => String(v).startsWith(`${USER_AGENT_PREFIX}/`))) return true;
    }
    const target = urlHostPort(this.settings.url);
    if (target === null) return false;
    const host = String(tryCall(request, "getHost", "") || "").toLowerCase();
    const port = Number(tryCall(request, "getPort", NaN));
    const path = String(tryCall(request, "getPath", "") || "");
    return host === target.host && port === target.port && path === target.path;
  }

  onResponse(request, response, sdk = this.sdk) {
    try {
      this.refreshSettings();
      if (response === null || response === undefined) return;
      if (this.isOwnTraffic(request)) {
        this.skippedSelf += 1;
        return;
      }
      if (this.settings.in_scope_only) {
        let inScope = true;
        try {
          inScope = Boolean(sdk.requests.inScope(request));
        } catch (_e) {
          inScope = true;
        }
        if (!inScope) {
          this.skippedScope += 1;
          return;
        }
      }
      const id = tryCall(request, "getId", null);
      this._seq += 1;
      const flowId = `caido-${this._prefix}-${id !== null && id !== undefined ? String(id) : `n${this._seq}`}`;
      const snap = snapshotFromCaido(request, response, { flowId, bodyLimit: this.settings.body_limit, listener: this.listener });
      this.forwarder.submit(buildEvent(snap, this.settings, this.source));
    } catch (e) {
      this.buildErrors += 1;
      this.forwarder.countDrop(`플로우 정규화 오류 → 이벤트 폐기: ${e && e.name}: ${e && e.message}`);
    }
  }
}
