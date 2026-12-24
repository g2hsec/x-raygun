// 시험용 caido:http 대체 모듈 (node): @caido/quickjs-types 0.26.0 의 caido:http 선언과 같은 표면만 제공
//   - Request(url, {method, headers, body: Blob, signal}) 의 body 는 Blob 만 허용 (RequestOpts.body 선언 형식)
//   - fetch(Request) 는 node http 로 실제 전송하고 호출 내용을 기록 (calls())
import http from "node:http";

const state = { calls: [], failFirst: 0, count: 0, rejectContentLength: false };

export function configure(options = {}) {
  state.failFirst = options.failFirst || 0;
  state.rejectContentLength = Boolean(options.rejectContentLength);
  state.calls = [];
  state.count = 0;
}

export function calls() {
  return state.calls;
}

function toBytes(part) {
  if (part instanceof ArrayBuffer) return new Uint8Array(part);
  if (typeof part === "string") return new Uint8Array(Buffer.from(part, "utf8"));
  if (part instanceof Blob) return part._bytes;
  throw new TypeError("Blob 구성 요소는 ArrayBuffer·string·Blob");
}

export class Blob {
  constructor(parts, options = {}) {
    const chunks = parts.map(toBytes);
    const size = chunks.reduce((n, c) => n + c.length, 0);
    this._bytes = new Uint8Array(size);
    let pos = 0;
    for (const c of chunks) {
      this._bytes.set(c, pos);
      pos += c.length;
    }
    this.type = options.type || "";
  }

  get size() {
    return this._bytes.length;
  }

  async arrayBuffer() {
    return this._bytes.slice().buffer;
  }

  async bytes() {
    return this._bytes.slice();
  }

  async text() {
    return Buffer.from(this._bytes).toString("utf8");
  }
}

export class Headers {
  constructor(init = {}) {
    this._map = new Map();
    const entries = Array.isArray(init) ? init : init instanceof Headers ? [...init.entries()] : Object.entries(init);
    for (const [k, v] of entries) this.append(k, v);
  }

  append(name, value) {
    const key = String(name).toLowerCase();
    this._map.set(key, this._map.has(key) ? `${this._map.get(key)}, ${value}` : String(value));
  }

  get(name) {
    const key = String(name).toLowerCase();
    return this._map.has(key) ? this._map.get(key) : null;
  }

  has(name) {
    return this._map.has(String(name).toLowerCase());
  }

  set(name, value) {
    this._map.set(String(name).toLowerCase(), String(value));
  }

  entries() {
    return this._map.entries();
  }

  [Symbol.iterator]() {
    return this._map.entries();
  }
}

export class Request {
  constructor(input, init = {}) {
    if (typeof input !== "string") throw new TypeError("대체 모듈: Request(url 문자열) 만 지원");
    this.url = input;
    this.method = String(init.method || "GET").toUpperCase();
    this.headers = new Headers(init.headers || {});
    this.body = init.body === undefined ? null : init.body;
    this.signal = init.signal || null;
    if (this.body !== null && !(this.body instanceof Blob)) throw new TypeError("대체 모듈: body 는 Blob (caido:http RequestOpts.body 형식)");
  }
}

export class Response {
  constructor(status, statusText, headers, bodyText) {
    this.status = status;
    this.statusText = statusText;
    this.headers = new Headers(headers);
    this.ok = status >= 200 && status < 300;
    this._text = bodyText;
  }

  async text() {
    return this._text;
  }

  async json() {
    return JSON.parse(this._text);
  }
}

export async function fetch(input, init) {
  const request = input instanceof Request ? input : new Request(input, init);
  const bytes = request.body ? request.body._bytes : new Uint8Array(0);
  state.calls.push({
    url: request.url, method: request.method, headers: Object.fromEntries(request.headers.entries()),
    body_type: request.body ? request.body.constructor.name : null, blob_type: request.body ? request.body.type : null, size: bytes.length,
    signal: request.signal !== null,
  });
  if (state.count++ < state.failFirst) throw new TypeError("fetch failed (대체 모듈 주입 연결 실패)");
  // 금지 헤더를 거부하는 런타임 흉내: Content-Length 지정 시 TypeError, 없으면 node 가 본문 길이로 헤더를 붙인다
  if (state.rejectContentLength && request.headers.has("content-length")) throw new TypeError("forbidden header name: Content-Length");
  const u = new URL(request.url);
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: request.method,
      headers: Object.fromEntries(request.headers.entries()), agent: false,
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve(new Response(res.statusCode, res.statusMessage, res.headers, Buffer.concat(chunks).toString("utf8"))));
    });
    req.on("error", (e) => reject(new TypeError(`fetch failed: ${e.code || e.message}`)));
    if (request.signal) request.signal.addEventListener("abort", () => req.destroy(new Error("aborted")));
    req.end(Buffer.from(bytes));
  });
}
