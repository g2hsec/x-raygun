// xraygun Caido 백엔드 플러그인 진입점: Caido 가 init(sdk) 를 호출한다 (developer.caido.io backend events·fetch 안내의 형식)
//   - sdk.events.onInterceptResponse → 요청·응답 쌍마다 xraygun.flow/1 response 이벤트 (core.js)
//   - caido:http fetch 로 xraygun 수집 API(POST /api/flows) 에 배치 전송 (이 요청은 Caido 프록시를 거치지 않음)
//   - 설정: Caido 환경 변수(XRAYGUN_*), 없으면 Caido 프로세스 환경 변수 (5초마다 재조회)
import * as caidoHttp from "caido:http";
import { CaidoBridge, sdkLogger, setSha256 } from "./core.js";

let activeForwarderBridge = null;

// 실행 중인 연결 객체 (상태 확인·시험용, Caido 는 init 만 호출)
export function activeBridge() {
  return activeForwarderBridge;
}

function readProcessEnv(name) {
  try {
    const proc = globalThis.process;
    if (proc && proc.env && typeof proc.env[name] === "string") return proc.env[name];
  } catch (_e) {
    // 런타임에 process.env 가 없으면 Caido 환경 변수만 사용
  }
  return undefined;
}

// RequestOpts.body 형식(caido:http Blob)으로 감싼 전송 본문
function requestBody(payload, contentType) {
  const BlobType = typeof caidoHttp.Blob === "function" ? caidoHttp.Blob : typeof globalThis.Blob === "function" ? globalThis.Blob : null;
  const buffer = payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
  return BlobType !== null ? new BlobType([buffer], { type: contentType }) : payload;
}

// 런타임이 Content-Length 헤더 지정을 거부하면(금지 헤더 처리) 이후 요청은 헤더 없이 Blob 길이로 전송
let omitContentLength = false;

function lengthHeaderRejected(error) {
  return /content-length/i.test(`${(error && error.message) || error}`);
}

async function postOnce(url, headers, payload, timeoutMs) {
  let timer = null;
  const sendHeaders = { ...headers };
  if (omitContentLength) delete sendHeaders["Content-Length"];
  const options = { method: "POST", headers: sendHeaders, body: requestBody(payload, headers["Content-Type"]) };
  if (typeof AbortController === "function") {
    const controller = new AbortController();
    options.signal = controller.signal;
    timer = setTimeout(() => controller.abort(), timeoutMs);
  }
  try {
    const response = await caidoHttp.fetch(new caidoHttp.Request(url, options));
    const body = await response.text();
    return { status: response.status, body };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

// caido:http fetch 로 배치 POST → {status, body} 또는 연결 실패 {status: null, error}
export async function caidoTransport(url, headers, payload, timeoutMs, log = null) {
  try {
    return await postOnce(url, headers, payload, timeoutMs);
  } catch (e) {
    if (!omitContentLength && lengthHeaderRejected(e)) {
      omitContentLength = true;
      if (log) log("warn", "caido:http 가 Content-Length 헤더 지정을 거부 → 헤더 없이 본문 길이로 전송 (수집 서버 411 응답 시 Caido fetch 구현 확인)");
      try {
        return await postOnce(url, headers, payload, timeoutMs);
      } catch (e2) {
        return { status: null, error: `${(e2 && e2.name) || "Error"}: ${(e2 && e2.message) || e2}` };
      }
    }
    return { status: null, error: `${(e && e.name) || "Error"}: ${(e && e.message) || e}` };
  }
}

// Caido 의 crypto 모듈(createHash sha256)이 있으면 본문 해시에 사용, 없으면 core.js 의 내장 구현
async function useRuntimeHash(log) {
  try {
    const cryptoModule = await import("crypto");
    if (cryptoModule && typeof cryptoModule.createHash === "function") {
      setSha256((bytes) => cryptoModule.createHash("sha256").update(bytes).digest("hex"));
      return true;
    }
  } catch (_e) {
    // 모듈 없음: 내장 구현 유지
  }
  log("info", "crypto 모듈 미사용 → 내장 SHA-256 구현으로 본문 해시 계산");
  return false;
}

export function init(sdk) {
  const log = sdkLogger(sdk);
  const transport = (url, headers, payload, timeoutMs) => caidoTransport(url, headers, payload, timeoutMs, log);
  const bridge = new CaidoBridge({ sdk, transport, log, osEnv: readProcessEnv });
  bridge.register();
  activeForwarderBridge = bridge;
  useRuntimeHash(log).then((native) => {
    bridge.nativeHash = native;
  });
}
