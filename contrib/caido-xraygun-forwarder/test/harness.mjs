// node 시험 구동기 (tests/test_contrib_caido.py 가 사용): 표준 입력의 JSON 명령 1개 → 표준 출력의 JSON 결과 1개
//   call     : 핵심 모듈 함수 호출 (바이트는 {"$bytes": base64})
//   snapshot : 가짜 Caido Request/Response → snapshotFromCaido·buildEvent 결과
//   deliver  : CaidoBridge + node HTTP 전송으로 실제 수집 서버(시험용 수신기 또는 xraygun serve)에 전송
//   entry    : src/index.js(또는 빌드 묶음)를 caido:http 대체 모듈로 적재해 init(sdk) 경로 전체 실행
import http from "node:http";
import { createHash } from "node:crypto";
import * as nodeModule from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const core = await import(pathToFileURL(path.join(HERE, "..", "src", "core.js")).href);

function b64ToBytes(text) {
  return new Uint8Array(Buffer.from(String(text), "base64"));
}

function bytesToB64(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}

function decodeArg(value) {
  if (Array.isArray(value)) return value.map(decodeArg);
  if (value !== null && typeof value === "object") {
    if (Object.keys(value).length === 1 && typeof value.$bytes === "string") return b64ToBytes(value.$bytes);
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = decodeArg(v);
    return out;
  }
  return value;
}

function encodeResult(value) {
  if (value instanceof Uint8Array) return { $bytes: bytesToB64(value) };
  if (Array.isArray(value)) return value.map(encodeResult);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = encodeResult(v);
    return out;
  }
  if (typeof value === "number" && !Number.isFinite(value)) return String(value);
  return value;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

// ---------------------------------------------------------------------------- 가짜 Caido 객체 (SDK 접근자 표면만)

function utf8(text) {
  return new Uint8Array(Buffer.from(String(text), "utf8"));
}

function bodyBytesOf(spec) {
  if (spec.body_b64 !== undefined && spec.body_b64 !== null) return b64ToBytes(spec.body_b64);
  if (spec.body !== undefined && spec.body !== null) return utf8(spec.body);
  return null;
}

function fakeBody(bytes) {
  return {
    toRaw: () => bytes,
    toText: () => Buffer.from(bytes).toString("utf8"),
    toJson: () => JSON.parse(Buffer.from(bytes).toString("utf8")),
    get length() {
      return bytes.length;
    },
  };
}

function headerRecord(pairs) {
  const record = {};
  for (const [k, v] of pairs) {
    const existing = Object.keys(record).find((name) => name.toLowerCase() === k.toLowerCase());
    if (existing !== undefined) record[existing].push(v);
    else record[k] = [v];
  }
  return record;
}

function rawMessage(startLine, pairs, body) {
  const head = utf8(`${startLine}\r\n${pairs.map(([k, v]) => `${k}: ${v}\r\n`).join("")}\r\n`);
  if (!body) return head;
  const out = new Uint8Array(head.length + body.length);
  out.set(head, 0);
  out.set(body, head.length);
  return out;
}

function fakeMessage(spec, startLine) {
  const body = bodyBytesOf(spec);
  const pairs = spec.headers || [];
  const raw = spec.raw_b64 !== undefined ? b64ToBytes(spec.raw_b64) : rawMessage(startLine, pairs, body);
  const msg = {
    getId: () => (spec.id !== undefined ? spec.id : "1"),
    getHeaders: () => headerRecord(pairs),
    getHeader: (name) => headerRecord(pairs)[Object.keys(headerRecord(pairs)).find((k) => k.toLowerCase() === String(name).toLowerCase())],
    getBody: () => (body === null ? undefined : fakeBody(body)),
    getCreatedAt: () => new Date(spec.created_at_ms !== undefined ? spec.created_at_ms : 1700000000000),
  };
  if (spec.raw !== false) msg.getRaw = () => ({ toBytes: () => raw, toText: () => Buffer.from(raw).toString("latin1") });
  return msg;
}

function fakeRequest(spec) {
  const query = spec.query || "";
  const target = (spec.path || "/") + (query ? `?${query}` : "");
  const msg = fakeMessage(spec, `${spec.method || "GET"} ${target} ${spec.http_version || "HTTP/1.1"}`);
  const scheme = spec.tls ? "https" : "http";
  return Object.assign(msg, {
    getHost: () => spec.host,
    getPort: () => (spec.port !== undefined ? spec.port : spec.tls ? 443 : 80),
    getTls: () => Boolean(spec.tls),
    getMethod: () => spec.method || "GET",
    getPath: () => spec.path || "/",
    getQuery: () => query,
    getUrl: () => `${scheme}://${spec.host}${target}`,
  });
}

function fakeResponse(spec) {
  const msg = fakeMessage(spec, `${spec.http_version || "HTTP/1.1"} ${spec.status !== undefined ? spec.status : 200} ${spec.reason !== undefined ? spec.reason : "OK"}`);
  return Object.assign(msg, {
    getCode: () => (spec.status !== undefined ? spec.status : 200),
    getRoundtripTime: () => (spec.roundtrip_ms !== undefined ? spec.roundtrip_ms : 12),
  });
}

// ---------------------------------------------------------------------------- node HTTP 전송 (Content-Length 는 전송기가 정한 값 그대로)

function nodeTransport(calls) {
  return (url, headers, payload, timeoutMs) => new Promise((resolve) => {
    const u = new URL(url);
    calls.push({ url, headers: { ...headers }, bytes: payload.length });
    const req = http.request({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: "POST", headers, timeout: timeoutMs, agent: false,
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (e) => resolve({ status: null, error: `${e.code || e.name}: ${e.message}` }));
    req.end(Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength));
  });
}

function fakeSdk(cmd, logs) {
  const env = cmd.env || {};
  const handlers = { response: [], project: [] };
  const sdk = {
    console: {
      log: (m) => logs.push(["info", String(m)]),
      warn: (m) => logs.push(["warn", String(m)]),
      error: (m) => logs.push(["error", String(m)]),
    },
    env: { getVar: (name) => (Object.prototype.hasOwnProperty.call(env, name) ? env[name] : undefined) },
    events: {
      onInterceptResponse: (cb) => handlers.response.push(cb),
      onProjectChange: (cb) => handlers.project.push(cb),
      onInterceptRequest: () => {},
    },
    requests: { inScope: (req) => !(cmd.out_of_scope || []).includes(req.getHost()) },
    meta: { version: () => cmd.plugin_version || core.FORWARDER_VERSION, id: () => "xraygun-forwarder" },
    runtime: { version: cmd.caido_version || "0.53.1" },
    api: { register: (name, fn) => { sdk._api[name] = fn; } },
    _api: {},
    _handlers: handlers,
  };
  return sdk;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function fire(sdk, flows) {
  for (const flow of flows) {
    if (flow.sleep_ms) await sleep(flow.sleep_ms);
    if (flow.project_change) {
      for (const cb of sdk._handlers.project) await cb(sdk, null);
      continue;
    }
    const req = fakeRequest(flow.request);
    const resp = fakeResponse(flow.response || {});
    for (const cb of sdk._handlers.response) await cb(sdk, req, resp);
  }
}

async function waitFor(pred, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (pred()) return true;
    await sleep(10);
  }
  return pred();
}

async function deliver(cmd) {
  const logs = [];
  const calls = [];
  core.setSha256((bytes) => createHash("sha256").update(bytes).digest("hex"));
  const sdk = fakeSdk(cmd, logs);
  let transport = nodeTransport(calls);
  const injected = cmd.fail_first || 0;
  if (injected) {
    let n = 0;
    const real = transport;
    transport = (...args) => (n++ < injected ? Promise.resolve({ status: null, error: "ECONNREFUSED: 주입된 연결 실패" }) : real(...args));
  }
  const bridge = new core.CaidoBridge({
    sdk, transport, osEnv: (name) => (cmd.os_env || {})[name], retryBackoffMs: cmd.retry_backoff_ms, backoffMs: cmd.backoff_ms,
    timeoutMs: cmd.timeout_ms, retryMinGapMs: cmd.retry_min_gap_ms,
  });
  bridge.register();
  const phases = cmd.phases || [{ flows: cmd.flows || [] }];
  const statusAfter = [];
  for (const phase of phases) {
    if (phase.env) Object.assign(cmd.env, phase.env);
    if (phase.os_env) cmd.os_env = { ...(cmd.os_env || {}), ...phase.os_env };
    if (phase.force_refresh) bridge.refreshSettings(true);
    await fire(sdk, phase.flows || []);
    if (phase.wait_sent !== undefined) await waitFor(() => bridge.forwarder.sent >= phase.wait_sent, phase.wait_ms || 10000);
    else if (phase.wait_held !== undefined) await waitFor(() => bridge.forwarder.held >= phase.wait_held, phase.wait_ms || 10000);
    else if (phase.wait_ms) await sleep(phase.wait_ms);
    statusAfter.push(bridge.status());
  }
  const pending = await bridge.forwarder.stop(cmd.drain_ms !== undefined ? cmd.drain_ms : 3000);
  return { status: bridge.status(), phases: statusAfter, pending, logs, calls, api: Object.keys(sdk._api) };
}

async function snapshot(cmd) {
  if (cmd.native_sha256) core.setSha256((bytes) => createHash("sha256").update(bytes).digest("hex"));
  else core.setSha256(null);
  const settings = { ...core.DEFAULTS, ...(cmd.settings || {}) };
  const out = [];
  for (const flow of cmd.flows) {
    const req = fakeRequest(flow.request);
    const resp = fakeResponse(flow.response || {});
    const snap = core.snapshotFromCaido(req, resp, {
      flowId: flow.flow_id || "caido-test-1", bodyLimit: settings.body_limit, listener: core.parseListener(settings.listener),
    });
    const evt = core.buildEvent(snap, settings, { tool: core.SOURCE_TOOL, version: cmd.caido_version || "0.53.1" });
    out.push({ snapshot: encodeResult(snap), event: evt });
  }
  return { results: out };
}

// caido:http → 대체 모듈: node 22.15 이상은 module.registerHooks(동기), 그 밖(node 20.6 이상)은 module.register(비동기 로더)
function installCaidoStub(stubUrl, forceAsync) {
  if (!forceAsync && typeof nodeModule.registerHooks === "function") {
    nodeModule.registerHooks({
      resolve(specifier, context, next) {
        if (specifier === "caido:http") return { url: stubUrl, shortCircuit: true };
        return next(specifier, context);
      },
    });
    return "registerHooks";
  }
  const loader = `export async function resolve(specifier, context, next) {
  if (specifier === "caido:http") return { url: ${JSON.stringify(stubUrl)}, shortCircuit: true };
  return next(specifier, context);
}`;
  nodeModule.register(`data:text/javascript,${encodeURIComponent(loader)}`);
  return "register";
}

async function entry(cmd) {
  const logs = [];
  const stub = pathToFileURL(path.join(HERE, "stubs", "caido-http.mjs")).href;
  const hookMode = installCaidoStub(stub, Boolean(cmd.async_hooks));
  const stubModule = await import(stub);
  stubModule.configure({ failFirst: cmd.fail_first || 0, rejectContentLength: Boolean(cmd.reject_content_length) });
  const entryFile = cmd.entry ? path.resolve(cmd.entry) : path.join(HERE, "..", "src", "index.js");
  const mod = await import(pathToFileURL(entryFile).href);
  const sdk = fakeSdk(cmd, logs);
  const result = mod.init(sdk);
  if (result && typeof result.then === "function") await result;
  const bridge = typeof mod.activeBridge === "function" ? mod.activeBridge() : null;
  await sleep(cmd.settle_ms || 50);
  await fire(sdk, cmd.flows || []);
  if (cmd.wait_sent !== undefined) await waitFor(() => bridge && bridge.forwarder.sent >= cmd.wait_sent, cmd.wait_ms || 10000);
  const pending = bridge ? await bridge.forwarder.stop(cmd.drain_ms !== undefined ? cmd.drain_ms : 3000) : null;
  return {
    status: bridge ? bridge.status() : null, pending, logs, fetch_calls: stubModule.calls(), api: Object.keys(sdk._api),
    native_hash: bridge ? Boolean(bridge.nativeHash) : false, exported: Object.keys(mod).sort(), hook_mode: hookMode,
  };
}

async function call(cmd) {
  if (cmd.native_sha256) core.setSha256((bytes) => createHash("sha256").update(bytes).digest("hex"));
  else core.setSha256(null);
  const results = [];
  for (const c of cmd.calls) {
    const fn = core[c.fn];
    if (typeof fn !== "function") throw new Error(`알 수 없는 함수: ${c.fn}`);
    try {
      const args = decodeArg(c.args || []);
      const value = fn(...args);
      results.push({ ok: true, value: encodeResult(c.out_arg !== undefined ? { value, out: args[c.out_arg] } : value) });
    } catch (e) {
      results.push({ ok: false, error: `${e && e.name}: ${e && e.message}` });
    }
  }
  return { results };
}

const COMMANDS = { call, snapshot, deliver, entry };
const cmd = await readStdin();
const handler = COMMANDS[cmd.cmd];
if (!handler) throw new Error(`알 수 없는 명령: ${cmd.cmd}`);
const result = await handler(cmd);
// 파이프 출력은 비동기: 기록 완료 후 종료 (전송기 타이머가 남아 있어도 끝냄)
process.stdout.write(JSON.stringify(result), () => process.exit(0));
