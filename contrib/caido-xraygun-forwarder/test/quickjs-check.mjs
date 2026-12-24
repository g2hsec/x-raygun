// QuickJS 엔진 호환 점검 (선택 도구, 시험 묶음 밖): quickjs-emscripten 의 WASM 엔진으로 빌드 묶음(backend/index.js)을 적재해
// init(sdk) → onInterceptResponse → caido:http(대체 모듈) 전송 경로를 실행하고, 같은 입력의 node 결과와 전송 본문을 비교한다.
//   npm install --prefix <DIR> quickjs-emscripten-core @jitl/quickjs-wasmfile-release-sync @jitl/quickjs-ng-wasmfile-release-sync
//   node build.mjs --out <OUT> && node test/quickjs-check.mjs <DIR>/node_modules <OUT>/plugin_package/backend/index.js
// 출력: 엔진별 {done, left, posts, same_as_node} JSON 한 줄 (Caido 런타임 자체의 점검은 아님)
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const [modulesDir, bundlePath] = process.argv.slice(2);
if (!modulesDir || !bundlePath) {
  process.stderr.write("사용법: node test/quickjs-check.mjs <node_modules 경로> <backend/index.js 경로>\n");
  process.exit(2);
}
const require = createRequire(path.join(path.resolve(modulesDir), "..", "package.json"));
const { newQuickJSWASMModuleFromVariant } = require("quickjs-emscripten-core");
const bundle = fs.readFileSync(bundlePath, "utf8");

const STUB_HTTP = `
export class Blob { constructor(parts, opts) { this.parts = parts; this.type = (opts && opts.type) || ""; let n = 0; for (const p of parts) n += p.byteLength; this.size = n; } }
export class Request { constructor(url, init) { this.url = url; this.method = init.method; this.headers = init.headers; this.body = init.body; this.signal = init.signal || null; } }
export async function fetch(req) {
  const bytes = new Uint8Array(req.body.parts[0]);
  let text = ""; for (const b of bytes) text += String.fromCharCode(b);
  globalThis.__posts.push({ url: req.url, method: req.method, headers: req.headers, size: req.body.size, blob: req.body instanceof Blob, latin1: text });
  return { status: 200, text: async () => '{"ok":true,"accepted":1,"rejected":[]}' };
}`;

const SCENARIO = `
import { init, activeBridge } from "backend.js";
globalThis.__posts = [];
globalThis.setTimeout = (fn, ms) => 1;
globalThis.clearTimeout = () => {};
const logs = [];
let handler = null;
const env = { XRAYGUN_URL: "http://127.0.0.1:8765/api/flows", XRAYGUN_INGEST_TOKEN: "qjs-token", XRAYGUN_MASK_MODE: "partial" };
const sdk = { console: { log: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) },
  env: { getVar: (n) => env[n] }, events: { onInterceptResponse: (cb) => { handler = cb; }, onProjectChange: () => {} },
  requests: { inScope: () => true }, meta: { version: () => "0.1.0" }, runtime: { version: "0.53.1" }, api: { register: () => {} } };
init(sdk);
const enc = (t) => { const out = []; const s = unescape(encodeURIComponent(t)); for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i)); return Uint8Array.from(out); };
function msg(head, pairs, body, extra) {
  const raw = enc(head + "\\r\\n" + pairs.map(([k, v]) => k + ": " + v + "\\r\\n").join("") + "\\r\\n");
  const full = new Uint8Array(raw.length + body.length); full.set(raw); full.set(body, raw.length);
  const rec = {}; for (const [k, v] of pairs) (rec[k] = rec[k] || []).push(v);
  return Object.assign({ getId: () => "7", getHeaders: () => rec, getBody: () => ({ toRaw: () => body, length: body.length }),
    getRaw: () => ({ toBytes: () => full }), getCreatedAt: () => new Date(1700000000000) }, extra);
}
const TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMzYwMH0.c2lnbmF0dXJlLXZhbHVlLTAxMjM0NTY3ODk";
const req = msg("POST /login?access_token=abc HTTP/1.1", [["Host", "api.example.test"], ["Authorization", "Bearer " + TOKEN], ["Content-Type", "application/json"]],
  enc('{"password":"pw","user":"alice","주민번호":"900101-1234567"}'),
  { getHost: () => "api.example.test", getPort: () => 443, getTls: () => true, getMethod: () => "POST", getPath: () => "/login", getQuery: () => "access_token=abc" });
const resp = msg("HTTP/1.1 200 OK", [["Content-Type", "application/json"], ["Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly"]],
  enc('{"token":"t-0123456789","id_token":"' + TOKEN + '"}'), { getCode: () => 200, getRoundtripTime: () => 3 });
handler(sdk, req, resp);
globalThis.__done = false;
activeBridge().forwarder.stop(1000).then((left) => { globalThis.__left = left; globalThis.__done = true; });
globalThis.__logs = logs;
`;

async function inQuickJs(variantPackage) {
  const QuickJS = await newQuickJSWASMModuleFromVariant(require(variantPackage).default);
  const rt = QuickJS.newRuntime();
  rt.setModuleLoader((m) => {
    if (m === "caido:http") return STUB_HTTP;
    if (m === "backend.js") return bundle;
    throw new Error(`module ${m}`);
  });
  const vm = rt.newContext();
  const r = vm.evalCode(SCENARIO, "scenario.mjs", { type: "module" });
  if (r.error) {
    const err = vm.dump(r.error);
    r.error.dispose();
    return { error: err };
  }
  r.value.dispose();
  for (let i = 0; i < 100; i++) rt.executePendingJobs();
  const get = (k) => {
    const h = vm.getProp(vm.global, k);
    const v = vm.dump(h);
    h.dispose();
    return v;
  };
  const out = { done: get("__done"), left: get("__left"), posts: get("__posts"), logs: get("__logs") };
  vm.dispose();
  rt.dispose();
  return out;
}

async function inNode() {
  const stubUrl = "data:text/javascript;base64," + Buffer.from(STUB_HTTP).toString("base64");
  const tmp = path.join(path.dirname(path.resolve(bundlePath)), ".quickjs-check-node.mjs");
  fs.writeFileSync(tmp, bundle.replace('from "caido:http"', `from "${stubUrl}"`));
  const scenario = SCENARIO.replace('from "backend.js"', `from "${pathToFileURL(tmp).href}"`)
    .replace("init(sdk);", "globalThis.crypto_disabled = true; init(sdk);");
  try {
    await import("data:text/javascript;base64," + Buffer.from(scenario).toString("base64"));
    for (let i = 0; i < 50 && !globalThis.__done; i++) await new Promise((r) => setImmediate(r));
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return { done: globalThis.__done, left: globalThis.__left, posts: globalThis.__posts };
}

const nodeResult = await inNode();
const results = {};
for (const [name, pkg] of [["quickjs", "@jitl/quickjs-wasmfile-release-sync"], ["quickjs-ng", "@jitl/quickjs-ng-wasmfile-release-sync"]]) {
  let r;
  try {
    r = await inQuickJs(pkg);
  } catch (e) {
    r = { error: String(e && e.message) };
  }
  const stable = (t) => t.replace(/"flow_id":"caido-[0-9a-f]{8}-/g, '"flow_id":"caido-X-');   // 흐름 id 접두는 무작위
  const sameAsNode = !r.error && r.posts.length === nodeResult.posts.length
    && r.posts.every((p, i) => stable(p.latin1) === stable(nodeResult.posts[i].latin1)
      && JSON.stringify(p.headers) === JSON.stringify(nodeResult.posts[i].headers));
  results[name] = { done: r.done, left: r.left, posts: r.posts ? r.posts.length : 0, same_as_node: sameAsNode, error: r.error || null,
    content_length_ok: r.posts ? r.posts.every((p) => Number(p.headers["Content-Length"]) === p.size && p.blob) : false };
}
process.stdout.write(JSON.stringify({ node_posts: nodeResult.posts.length, engines: results }) + "\n");
