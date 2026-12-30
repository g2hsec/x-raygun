// xraygun dump 가 앱 프로세스에 넣는 읽기 전용 스크립트 (Frida 17).
// 훅을 걸지 않고 메모리·파일·Keychain 을 읽기만 한다. 호스트(xraygun/dump/session.py)가 rpc 로 부른다.
// iOS 의 파일·Keychain 수집만 ObjC 브리지를 쓰며, 호스트가 그때만 앞에 붙인다.
"use strict";

const PAGE = Process.pageSize;
const DEX_HEADER = 0x70;
const DEX_HEADER_V41 = 0x78;
const DEX_ENDIAN = 0x12345678;
const DEX_MAGIC_PATTERN = "64 65 78 0a 30 ?? ?? 00";
const COMPACT_DEX_PATTERN = "63 64 65 78 30 30 31 00";    // Android 9–14 가 vdex 에 쓰는 압축 형식 (표준 DEX 가 아님)
const DEX_ENDIAN_PATTERN = "70 00 00 00 78 56 34 12";     // header_size + endian_tag (오프셋 0x24)
const DEX_STRING_IDS_PATTERN = "70 00 00 00";             // string_ids_off (오프셋 0x3c)
const SCAN_STEP = 256 * 1024;                             // 한 번에 훑는 크기. 일치 목록이 앱의 메모리에 쌓이므로 작게 나눈다
const DEX_TAIL_MAX = 64 * 1024 * 1024;                    // 읽을 수 없는 뒷부분이 이보다 크면 헤더의 크기 값을 믿지 않는다

function describe(range) {
  return {
    base: range.base.toString(), size: range.size, protection: range.protection,
    path: range.file ? range.file.path : null, offset: range.file ? range.file.offset : 0
  };
}

function rangesOf(protection) {
  return Process.enumerateRanges({ protection: protection, coalesce: false });
}

// 읽는 동안 앱이 해제한 페이지에서 앱이 멈추지 않게 readVolatile 을 쓴다 (실패는 예외로 돌아온다)
function readBytes(address, size) {
  const data = typeof address.readVolatile === "function" ? address.readVolatile(size) : address.readByteArray(size);
  if (data === null || data.byteLength !== size) throw new Error("일부만 읽힘");      // 앞부분만 읽히면 예외 없이 짧은 값이 온다
  return data;
}

// [address, address + size) 를 읽는다. 통째로 읽지 못하면 페이지 단위로 나누고 읽지 못한 페이지는 0 으로 채워 missing 에 남긴다.
function readWithGaps(address, size) {
  try {
    return [{ missing: [] }, readBytes(address, size)];
  } catch (e) { /* 아래에서 페이지 단위로 다시 읽는다 */ }
  const out = new Uint8Array(size);
  const missing = [];
  let offset = 0;
  while (offset < size) {
    const here = address.add(offset);
    const inPage = here.and(PAGE - 1).toUInt32();
    const length = Math.min(PAGE - inPage, size - offset);
    try {
      out.set(new Uint8Array(readBytes(here, length)), offset);
    } catch (e) {
      const last = missing[missing.length - 1];
      if (last && last[0] + last[1] === offset) last[1] += length;
      else missing.push([offset, length]);
    }
    offset += length;
  }
  return [{ missing: missing }, out.buffer];
}

// "30 82 ?? 3?" → 검색 조건. shifts 는 패턴이 자기 자신과 겹칠 수 있는 간격 (예: 30 82 ?? ?? 30 은 4)
function compile(pattern) {
  const bytes = pattern.split(" ").map(function (token) {
    const wild = [token[0] === "?", token[1] === "?"];
    return { value: parseInt(token.replace(/\?/g, "0"), 16), mask: (wild[0] ? 0 : 0xf0) | (wild[1] ? 0 : 0x0f) };
  });
  const shifts = [];
  for (let shift = 1; shift < bytes.length; shift++) {
    let fits = true;
    for (let i = shift; i < bytes.length && fits; i++) {
      fits = ((bytes[i].value ^ bytes[i - shift].value) & bytes[i].mask & bytes[i - shift].mask) === 0;
    }
    if (fits) shifts.push(shift);
  }
  return { pattern: pattern, length: bytes.length, bytes: bytes, shifts: shifts };
}

// scanSync 는 찾은 값의 끝에서 이어서 찾으므로, 찾은 값과 겹친 일치(end 이전에 끝나는 것)를 직접 확인한다
function overlapping(search, hit, end) {
  if (!search.shifts.length) return [];
  let data;
  try {
    data = new Uint8Array(readBytes(hit, Math.min(2 * search.length - 1, distance(hit, end))));
  } catch (e) {
    return [];
  }
  return search.shifts.filter(function (shift) {
    return shift + search.length <= data.length && search.bytes.every(function (b, i) { return (data[shift + i] & b.mask) === b.value; });
  }).map(function (shift) { return hit.add(shift); });
}

// ranges[index] 에서 시작하는 일치를 주소 순서로 한 번씩 알린다. SCAN_STEP 씩 나눈 창을 패턴 길이 - 1 만큼 겹치고, 바로 이어지는 구간들에 걸친 값도 찾는다.
// onMatch 가 false 를 돌려주면 멈춘다. 읽지 못한 창은 unread({주소: 크기})에 남긴다.
function scanRange(ranges, index, search, unread, onMatch) {
  const range = ranges[index];
  const length = search.length;
  const end = range.base.add(range.size);
  const beyond = Math.min(length - 1, distance(end, contiguousEnd(ranges, index)));
  const windows = [];
  for (let offset = 0; offset < range.size; offset += SCAN_STEP) {
    windows.push([range.base.add(offset), Math.min(SCAN_STEP + length - 1, range.size - offset)]);
  }
  const before = Math.min(length - 1, range.size);
  if (beyond > 0 && before + beyond >= length) windows.push([end.sub(before), before + beyond]);
  for (const w of windows) {
    const stop = w[0].add(w[1]);
    let hits;
    try {
      hits = Memory.scanSync(w[0], w[1], search.pattern);
    } catch (e) {
      if (stop.compare(end) <= 0) unread[w[0].toString()] = Math.min(SCAN_STEP, w[1]);
      continue;
    }
    for (let i = 0; i < hits.length; i++) {
      if (onMatch(hits[i].address) === false) return;
      for (const at of overlapping(search, hits[i].address, stop)) {
        if (i + 1 < hits.length && at.compare(hits[i + 1].address) >= 0) break;
        if (onMatch(at) === false) return;
      }
    }
  }
}

// {주소: 크기} → 이어지는 창을 합친 [[주소, 크기]]
function mergeUnread(unread) {
  const out = [];
  Object.keys(unread).map(function (k) { return ptr(k); }).sort(function (a, b) { return a.compare(b); }).forEach(function (at) {
    const last = out[out.length - 1];
    if (last && last[0].add(last[1]).equals(at)) last[1] += unread[at.toString()];
    else out.push([at, unread[at.toString()]]);
  });
  return out.map(function (r) { return [r[0].toString(), r[1]]; });
}

// ------------------------------------------------------------------ DEX

// map_list 의 {end: 끝 오프셋, highest: 가장 뒤에 있는 항목의 오프셋}. 항목 순서와 문자열 목록·map_list 자신의 위치가 헤더와 맞지 않으면 null (DEX 가 아닌 데이터).
function readMapList(base, mapOffset) {
  const count = base.add(mapOffset).readU32();
  if (count < 3 || count > 64) return null;
  let previous = -1;
  let self = false;
  for (let i = 0; i < count; i++) {
    const item = base.add(mapOffset + 4 + i * 12);
    const type = item.readU16();
    const size = item.add(4).readU32();
    const offset = item.add(8).readU32();
    if (offset <= previous || size < 1) return null;
    if (i === 0 && (type !== 0 || offset !== 0 || size !== 1)) return null;                                 // header_item
    if (i === 1 && (type !== 1 || offset !== DEX_HEADER || size !== base.add(0x38).readU32())) return null;   // string_id_item
    if (type === 0x1000) self = offset === mapOffset && size === 1;                                           // map_list 자신
    previous = offset;
  }
  return self ? { end: mapOffset + 4 + count * 12, highest: previous } : null;
}

// DEX 이면 주소와 크기, 아니면 null. limit 은 base 부터 이어지는 읽을 수 있는 크기, inRange 는 그중 같은 구간의 크기.
// 헤더의 크기와 map_list 를 함께 확인한다. 둘이 맞지 않으면 map_list 의 끝을 크기로 쓰고, map_list 도 없으면 unverified (일부만 남은 조각이거나 변조된 파일).
// readable 이 size 보다 작으면 뒷부분을 읽을 수 없는 DEX. estimated 는 끝을 알 수 없어 구간의 끝까지로 잡은 크기.
function dexAt(base, limit, inRange) {
  try {
    if (limit < DEX_HEADER) return null;
    const at = base.toString();
    const magic = base.readU32() === 0x0a786564;
    const declared = base.add(0x20).readU32();
    const headerSize = base.add(0x24).readU32();
    const endian = base.add(0x28).readU32() === DEX_ENDIAN;
    if (magic && endian && headerSize === DEX_HEADER_V41 && declared >= headerSize) {      // v041: 여러 DEX 가 한 컨테이너에 들어 있고 오프셋은 컨테이너의 시작 기준
      const container = base.add(0x70).readU32();
      const offset = base.add(0x74).readU32();
      if (container >= offset + declared) return { address: base.sub(offset).toString(), size: container, readable: Math.min(container, offset + limit), container: true };
      return { address: at, size: declared, readable: Math.min(declared, limit), unverified: true };
    }
    const mapOffset = base.add(0x34).readU32();
    const strings = base.add(0x3c).readU32() === DEX_HEADER;                              // string_ids_off
    const header = endian && headerSize === DEX_HEADER && declared >= DEX_HEADER && (magic || strings);
    if (!header && !strings) return null;
    let map = null;
    let cut = false;                                                                      // map_list 가 읽을 수 없는 곳에 있음
    if (mapOffset >= DEX_HEADER && mapOffset % 4 === 0) {
      if (mapOffset + 4 > limit) cut = true;
      else {
        try { map = readMapList(base, mapOffset); } catch (e) { cut = true; }
      }
    }
    if (map !== null && map.end <= limit) {
      const last = map.highest === mapOffset;                                             // map_list 가 마지막 항목이면 그 끝이 파일의 끝
      const fits = declared >= map.end && declared > map.highest && declared - limit <= (header ? DEX_TAIL_MAX : 0);
      if (fits) return { address: at, size: declared, readable: Math.min(declared, limit) };
      if (last) return { address: at, size: map.end, readable: map.end };
      const size = Math.min(limit, Math.max(inRange, map.highest + 4));
      return { address: at, size: size, readable: size, estimated: true };
    }
    if (!header) return null;
    const partial = cut && mapOffset < declared && declared > limit;
    return partial ? { address: at, size: declared, readable: limit } : { address: at, size: declared, readable: Math.min(declared, limit), unverified: true };
  } catch (e) {
    return null;
  }
}

function distance(from, to) {
  const size = to.sub(from);
  return size.compare(ptr("0xffffffff")) > 0 ? 0xffffffff : size.toUInt32();
}

function contiguousStart(ranges, index) {
  let start = ranges[index].base;
  for (let i = index - 1; i >= 0 && ranges[i].base.add(ranges[i].size).equals(start); i--) start = ranges[i].base;
  return start;
}

function contiguousEnd(ranges, index) {
  let end = ranges[index].base.add(ranges[index].size);
  for (let i = index + 1; i < ranges.length && ranges[i].base.equals(end); i++) end = end.add(ranges[i].size);
  return end;
}

function findDex(ranges, deep) {
  const found = {};
  const compact = [];
  const unread = {};
  const magic = compile(DEX_MAGIC_PATTERN), cdex = compile(COMPACT_DEX_PATTERN), tag = compile(DEX_ENDIAN_PATTERN), strings = compile(DEX_STRING_IDS_PATTERN);
  ranges.forEach(function (range, index) {
    const start = contiguousStart(ranges, index);          // 헤더의 앞부분이 바로 앞 구간에 있을 수 있다
    const end = contiguousEnd(ranges, index);
    const rangeEnd = range.base.add(range.size);
    const consider = function (base) {
      if (base.compare(start) < 0 || found[base.toString()]) return;
      const dex = dexAt(base, distance(base, end), distance(base, rangeEnd));
      if (dex === null || found[dex.address]) return;
      dex.path = range.file ? range.file.path : null;
      dex.protection = range.protection;
      found[dex.address] = dex;
    };
    const searches = [[magic, consider], [cdex, function (at) { compact.push(at.toString()); }]];
    if (deep) {
      searches.push([tag, function (at) { consider(at.sub(0x24)); }]);
      searches.push([strings, function (at) { consider(at.sub(0x3c)); }]);
    }
    searches.forEach(function (s) { scanRange(ranges, index, s[0], unread, s[1]); });
  });
  return { dex: Object.keys(found).map(function (k) { return found[k]; }), compact: compact, failed: mergeUnread(unread) };
}

// ------------------------------------------------------------------ iOS 파일·Keychain (ObjC 브리지 필요)

function text(value) {
  return value === null || value === undefined ? null : value.toString();
}

function iosRoots() {
  const roots = [];
  const home = ObjC.classes.NSProcessInfo.processInfo().environment().objectForKey_("HOME");
  roots.push(["container", text(home)]);
  try {
    const groups = ObjC.classes.LSBundleProxy.bundleProxyForCurrentProcess().groupContainerURLs();
    const keys = groups.allKeys();
    for (let i = 0; i < keys.count(); i++) roots.push(["group/" + text(keys.objectAtIndex_(i)), text(groups.objectForKey_(keys.objectAtIndex_(i)).path())]);
  } catch (e) { roots.push(["group", null, e.message]); }
  return roots;
}

function iosWalk(root) {
  const manager = ObjC.classes.NSFileManager.defaultManager();
  const walker = manager.enumeratorAtPath_(root);
  const out = [];
  if (walker === null) throw new Error("디렉터리 목록 조회 불가");
  let item;
  while ((item = walker.nextObject()) !== null) {
    const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
    try {
      const attributes = walker.fileAttributes();
      const full = root + "/" + text(item);
      const entry = { path: text(item), type: text(attributes.objectForKey_("NSFileType")),
                      size: Number(text(attributes.objectForKey_("NSFileSize")) || 0),
                      protection: text(attributes.objectForKey_("NSFileProtectionKey")) };
      if (entry.type === "NSFileTypeSymbolicLink") entry.target = text(manager.destinationOfSymbolicLinkAtPath_error_(full, NULL));
      // 열 수 없는 하위 디렉터리는 열거자가 오류 없이 건너뛴다
      if (entry.type === "NSFileTypeDirectory" && !manager.isReadableFileAtPath_(full)) entry.error = "디렉터리 읽기 권한 없음";
      out.push(entry);
    } catch (e) {
      out.push({ path: text(item), type: null, size: 0, protection: null, error: e.message });
    }
    pool.release();
  }
  return out;
}

const SEC_CLASSES = ["kSecClassGenericPassword", "kSecClassInternetPassword", "kSecClassCertificate", "kSecClassKey", "kSecClassIdentity"];

function sec(name) {
  return new ObjC.Object(Module.getGlobalExportByName(name).readPointer());
}

// 조회 결과의 복사본(비밀 값 포함)이 앱 메모리에 남지 않도록 결과와 임시 객체를 바로 해제한다
function secQuery(copyMatching, secClass, withData) {
  const pool = ObjC.classes.NSAutoreleasePool.alloc().init();
  const out = Memory.alloc(Process.pointerSize);
  out.writePointer(NULL);
  try {
    return secItems(copyMatching, secClass, withData, out);
  } finally {
    const result = out.readPointer();
    if (!result.isNull()) new NativeFunction(Module.getGlobalExportByName("CFRelease"), "void", ["pointer"])(result);
    pool.release();
  }
}

function secItems(copyMatching, secClass, withData, out) {
  const yes = ObjC.classes.NSNumber.numberWithBool_(1);
  const query = ObjC.classes.NSMutableDictionary.dictionary();
  query.setObject_forKey_(sec(secClass), sec("kSecClass"));
  query.setObject_forKey_(sec("kSecMatchLimitAll"), sec("kSecMatchLimit"));
  query.setObject_forKey_(sec("kSecAttrSynchronizableAny"), sec("kSecAttrSynchronizable"));
  query.setObject_forKey_(yes, sec("kSecReturnAttributes"));
  query.setObject_forKey_(yes, sec("kSecReturnPersistentRef"));
  if (withData) {
    query.setObject_forKey_(yes, sec("kSecReturnData"));
    query.setObject_forKey_(sec("kSecUseAuthenticationUISkip"), sec("kSecUseAuthenticationUI"));    // 인증 창을 띄우지 않고 해당 항목을 건너뜀
  }
  const status = copyMatching(query.handle, out);
  if (status !== 0) return { status: status, items: [] };
  const result = new ObjC.Object(out.readPointer());
  const items = [];
  for (let i = 0; i < result.count(); i++) {
    const entry = result.objectAtIndex_(i);
    const item = {};
    const keys = entry.allKeys();
    for (let k = 0; k < keys.count(); k++) {
      const key = keys.objectAtIndex_(k);
      const value = entry.objectForKey_(key);
      item[text(key)] = value.isKindOfClass_(ObjC.classes.NSData) ? { base64: text(value.base64EncodedStringWithOptions_(0)) } : text(value);
    }
    items.push(item);
  }
  return { status: status, items: items };
}

// /proc 파일의 내용. 앱이 정한 이름에 NUL 이나 UTF-8 이 아닌 바이트가 있으면 readAllText 는 실패한다
function procText(path) {
  return Array.from(new Uint8Array(File.readAllBytes(path)), function (b) { return String.fromCharCode(b); }).join("");
}

rpc.exports = {
  info: function () {
    const main = Process.mainModule;
    const linux = Process.platform === "linux";
    const uid = linux ? /^Uid:\s+(\d+)/m.exec(procText("/proc/self/status")) : null;
    return { pid: Process.id, arch: Process.arch, platform: Process.platform, pageSize: PAGE, frida: Frida.version,
             name: linux ? procText("/proc/self/cmdline").split("\0")[0] : null, uid: uid ? Number(uid[1]) : null,
             main: { name: main.name, base: main.base.toString(), size: main.size, path: main.path } };
  },
  maps: function () {
    return Process.platform === "linux" ? File.readAllBytes("/proc/self/maps") : "";
  },
  ranges: function (protection) {
    return rangesOf(protection).map(describe);
  },
  modules: function () {
    return Process.enumerateModules().map(function (m) { return { name: m.name, base: m.base.toString(), size: m.size, path: m.path }; });
  },
  read: function (address, size) {
    return readWithGaps(ptr(address), size);
  },
  // 검색어마다 구간별 일치 수(counts: [구간 시작, 건수])와 앞쪽 limit 건의 주소. cap 건을 찾으면 멈춘다(truncated). failed 는 읽지 못한 부분
  search: function (patterns, limit, cap) {
    const ranges = rangesOf("r--");
    const unread = {};
    let scanned = 0;
    ranges.forEach(function (range) { scanned += range.size; });
    const hits = patterns.map(function (pattern) {
      const wanted = compile(pattern);
      const addresses = [];
      const counts = [];
      let total = 0;
      for (let i = 0; i < ranges.length && total < cap; i++) {
        const before = total;
        scanRange(ranges, i, wanted, unread, function (at) {
          total += 1;
          if (addresses.length < limit) addresses.push(at.toString());
          return total < cap;
        });
        if (total > before) counts.push([ranges[i].base.toString(), total - before]);
      }
      return { addresses: addresses, counts: counts, truncated: total >= cap };
    });
    return { ranges: ranges.length, bytes: scanned, hits: hits, failed: mergeUnread(unread) };
  },
  dex: function (excluded, deep) {
    const ranges = rangesOf("r--").filter(function (range) {
      return !range.file || !excluded.some(function (prefix) { return range.file.path.indexOf(prefix) === 0; });
    });
    const result = findDex(ranges, deep);
    result.ranges = ranges.length;
    return result;
  },
  fileSize: function (path) {
    const file = new File(path, "rb");
    try {
      file.seek(0, File.SEEK_END);
      return file.tell();
    } finally {
      file.close();
    }
  },
  fileRead: function (path, offset, size) {
    const file = new File(path, "rb");
    try {
      file.seek(offset, File.SEEK_SET);
      return file.readBytes(size);
    } finally {
      file.close();
    }
  },
  iosRoots: iosRoots,
  iosWalk: iosWalk,
  keychain: function () {
    const copyMatching = new NativeFunction(Module.getGlobalExportByName("SecItemCopyMatching"), "int", ["pointer", "pointer"]);
    return SEC_CLASSES.map(function (name) {
      return { secClass: name, attributes: secQuery(copyMatching, name, false), values: secQuery(copyMatching, name, true) };
    });
  }
};
