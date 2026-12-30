// xraygun Caido 전달 플러그인 패키지 빌드 (node 20 이상, 외부 의존성 없음)
//   node build.mjs [--out DIR]
//   → DIR/plugin_package/{manifest.json, README.md, backend/index.js}, DIR/plugin_package.zip (기본 DIR = ./dist)
// 배치는 @caido-community/dev 0.1.7 의 빌드 결과와 같은 구조: 압축 파일 루트의 manifest.json, 백엔드 진입점 backend/index.js(ESM 단일 파일)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const ENTRYPOINT = "backend/index.js";

// pycodecs.js(생성 자료)·core.js 의 export 키워드를 떼고 index.js 의 "./core.js" import 자리에 넣어 단일 ESM 파일로 묶는다
// (caido:http 는 외부 모듈 유지, core.js 의 import 는 "./pycodecs.js" 하나만 허용)
export function bundleBackend(coreText, indexText, dataText, noticeText) {
  const dataImport = /^import \{ PYCODECS \} from "\.\/pycodecs\.js";\r?\n/m;
  if (!dataImport.test(coreText)) throw new Error("core.js: ./pycodecs.js import 문 없음");
  const dataBody = String(dataText).replace(/^export (?=const PYCODECS = )/m, "");
  if (/^(?:export|import)\b/m.test(dataBody)) throw new Error("pycodecs.js: 묶을 수 없는 export·import 문");
  const coreBody = coreText.replace(dataImport, "").replace(/^export (?=(?:async )?function |class |const |let )/gm, "");
  if (/^export\b/m.test(coreBody)) throw new Error("core.js: 묶을 수 없는 export 문");
  if (/^import\b/m.test(coreBody)) throw new Error("core.js: ./pycodecs.js 외 import 문 금지 (순수 모듈)");
  const notice = String(noticeText).replace(/\r\n/g, "\n").trim();
  if (!notice || notice.includes("*/")) throw new Error("THIRD_PARTY_NOTICES.txt: 주석으로 넣을 수 없는 내용");
  const coreImport = /^import \{[^}]*\} from "\.\/core\.js";\r?\n/m;
  if (!coreImport.test(indexText)) throw new Error("index.js: ./core.js import 문 없음");
  const body = indexText.replace(coreImport, "");
  const imports = body.match(/^import .*;\r?\n/gm) || [];
  const rest = body.replace(/^import .*;\r?\n/gm, "");
  return [
    "// xraygun Caido 전달 플러그인 백엔드 묶음 (build.mjs 생성 파일, 원본: src/pycodecs.js + src/core.js + src/index.js)\n",
    `/*\n${notice}\n*/\n`,
    imports.join(""),
    "\n",
    dataBody,
    "\n",
    coreBody,
    "\n",
    rest,
  ].join("");
}

let crcTable = null;

function crc32(bytes) {
  if (typeof zlib.crc32 === "function") return zlib.crc32(bytes) >>> 0;
  if (crcTable === null) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const b of bytes) crc = crcTable[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

// 무압축(STORE) ZIP, 고정 시각(1980-01-01 00:00) → 같은 입력이면 같은 바이트
export function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBytes = Buffer.from(name, "utf8");
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x21, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, nameBytes, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x21, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const centralSize = centrals.reduce((n, b) => n + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}

// manifest.json 검사 (@caido/plugin-manifest 0.3.0 JSON Schema 의 필수 항목·형식)
export function checkManifest(manifest) {
  const problems = [];
  for (const key of ["id", "version"]) if (typeof manifest[key] !== "string" || !manifest[key]) problems.push(`${key} 문자열 필요`);
  if (!Array.isArray(manifest.plugins) || !manifest.plugins.length) problems.push("plugins 배열 필요");
  for (const plugin of manifest.plugins || []) {
    if (plugin.kind !== "backend") problems.push(`지원하지 않는 plugin kind: ${plugin.kind}`);
    if (typeof plugin.id !== "string" || !plugin.id) problems.push("plugin id 필요");
    if (plugin.runtime !== "javascript") problems.push("backend runtime 은 javascript");
    if (plugin.entrypoint !== ENTRYPOINT) problems.push(`backend entrypoint 는 ${ENTRYPOINT}`);
  }
  return problems;
}

export function build(outDir) {
  const manifestText = fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8");
  const manifest = JSON.parse(manifestText);
  const problems = checkManifest(manifest);
  if (problems.length) throw new Error(`manifest.json 오류: ${problems.join(", ")}`);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const coreText = fs.readFileSync(path.join(ROOT, "src", "core.js"), "utf8");
  const version = /export const FORWARDER_VERSION = "([^"]+)";/.exec(coreText);
  if (!version || version[1] !== manifest.version || pkg.version !== manifest.version) {
    throw new Error("버전 불일치: manifest.json·package.json·src/core.js FORWARDER_VERSION 을 같은 값으로");
  }
  const bundle = bundleBackend(coreText, fs.readFileSync(path.join(ROOT, "src", "index.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "src", "pycodecs.js"), "utf8"), fs.readFileSync(path.join(ROOT, "THIRD_PARTY_NOTICES.txt"), "utf8"));
  const packageDir = path.join(outDir, "plugin_package");
  fs.rmSync(packageDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(packageDir, "backend"), { recursive: true });
  const files = [
    { name: "manifest.json", data: Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8") },
    { name: "README.md", data: fs.readFileSync(path.join(ROOT, "README.md")) },
    { name: ENTRYPOINT, data: Buffer.from(bundle, "utf8") },
  ];
  for (const f of files) fs.writeFileSync(path.join(packageDir, ...f.name.split("/")), f.data);
  const zipPath = path.join(outDir, "plugin_package.zip");
  fs.writeFileSync(zipPath, makeZip(files));
  return { packageDir, zipPath, files: files.map((f) => ({ name: f.name, bytes: f.data.length })) };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const at = args.indexOf("--out");
  const outDir = path.resolve(at >= 0 && args[at + 1] ? args[at + 1] : path.join(ROOT, "dist"));
  const result = build(outDir);
  for (const f of result.files) process.stdout.write(`포함: ${f.name} (${f.bytes} 바이트)\n`);
  process.stdout.write(`패키지: ${result.zipPath}\n`);
}
