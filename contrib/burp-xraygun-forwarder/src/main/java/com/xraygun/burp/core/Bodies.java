package com.xraygun.burp.core;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 전송 스레드의 본문 서술자 작성 (proxy_addon.py _body_descriptor · _is_binary · _mostly_binary · _decode_text 이식). */
public final class Bodies {
    private Bodies() {
    }

    private static final List<String> BINARY_CT_PREFIXES = List.of("image/", "audio/", "video/", "font/", "model/");
    private static final Set<String> BINARY_CT = Set.of("application/octet-stream", "application/pdf", "application/zip",
            "application/gzip", "application/x-tar", "application/wasm", "application/x-protobuf", "application/protobuf",
            "application/grpc", "application/grpc+proto", "application/x-msgpack", "application/msgpack", "application/cbor",
            "application/vnd.android.package-archive");
    private static final Set<String> TEXT_CT = Set.of("application/json", "application/xml", "application/javascript",
            "application/x-javascript", "application/ecmascript", "application/x-www-form-urlencoded", "application/graphql",
            "application/x-ndjson", "application/problem+json");

    /** _mostly_binary(data): mitmproxy is_mostly_bin 과 같은 앞 약 100바이트 휴리스틱. */
    static boolean mostlyBinary(byte[] data) {
        if (data.length == 0) {
            return false;
        }
        int len = data.length;
        if (len > 100) {
            int cut = -1;
            for (int i = 100; i < Math.min(104, len); i++) {
                if (((data[i] & 0xFF) >> 6) != 0b10) {
                    cut = i;
                    break;
                }
            }
            len = cut >= 0 ? cut : 100;
        }
        int low = 0;
        int high = 0;
        for (int i = 0; i < len; i++) {
            int b = data[i] & 0xFF;
            if (b < 9 || (b > 13 && b < 32)) {
                low++;
            }
            if (b > 126) {
                high++;
            }
        }
        int ascii = len - low - high;
        if ((double) ascii / len > 0.7) {
            return false;
        }
        if ((double) (ascii + high) / len > 0.95 && PyCodecs.utf8Strict(data, 0, len) != null) {
            return false;                              // s.decode() 성공 (Python 엄격 UTF-8)
        }
        return true;
    }

    private static boolean startsWith(byte[] data, int... prefix) {
        if (data.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if ((data[i] & 0xFF) != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    /** _is_binary(data, content_type): Content-Type 우선, NUL 바이트(UTF-16 제외), 텍스트 형식, 출력 가능 비율. */
    static boolean isBinary(byte[] data, String contentType) {
        String ct = contentType == null ? "" : contentType;
        String base = Py.lower(Py.strip(Py.partition(ct, ";")[0]));
        for (String prefix : BINARY_CT_PREFIXES) {
            if (base.startsWith(prefix)) {
                return true;
            }
        }
        if (BINARY_CT.contains(base)) {
            return true;
        }
        int headLen = Math.min(4096, data.length);
        for (int i = 0; i < headLen; i++) {
            if (data[i] == 0) {
                boolean utf16 = Py.lower(ct).contains("utf-16") || startsWith(data, 0xFF, 0xFE) || startsWith(data, 0xFE, 0xFF);
                return !utf16;
            }
        }
        if (base.startsWith("text/") || TEXT_CT.contains(base) || base.endsWith("+json") || base.endsWith("+xml")) {
            return false;
        }
        return mostlyBinary(data);
    }

    /**
     * _decode_text(data, content_type): charset(Content-Type) → BOM → UTF-8, 해석 불가 바이트는 대체 문자 (Python codecs 와 같은 결과, PyCodecs).
     * 이식하지 않은 Python 코덱이고 본문이 원문 그대로 해석되는 ASCII 가 아니면 null (호출자가 본문 창 전체를 마스킹).
     */
    static String decodeText(byte[] data, int len, String contentType) {
        return PyCodecs.decodeText(data, len, contentType);
    }

    /** _body_descriptor(snap, limit, mode, where, jwt_out): 전송용 본문 서술자. snap 이 null 이면 본문 없음. */
    public static Map<String, Object> descriptor(BodySnapshot snap, int limit, String mode, String where, List<Map<String, Object>> jwtOut) {
        Map<String, Object> desc = new LinkedHashMap<>();
        if (snap == null) {
            desc.put("present", false);
            desc.put("streamed", false);
            desc.put("size", 0L);
            return desc;
        }
        byte[] content = snap.content();
        boolean capped = snap.truncated();
        Long size = capped ? null : (snap.size() != null ? snap.size() : (long) content.length);
        if ((size != null && size == 0) || (size == null && content.length == 0)) {
            desc.put("present", false);
            desc.put("streamed", false);
            desc.put("size", 0L);
            return desc;
        }
        String ctype = snap.ctype();
        desc.put("present", true);
        desc.put("size", size);
        desc.put("decoded", snap.decoded());
        desc.put("sha256", snap.sha256() != null && !snap.sha256().isEmpty() ? snap.sha256() : BodyCapture.sha256(content));
        desc.put("content_type", Py.safe(ctype));
        desc.put("truncated", capped || (size != null && size > limit));
        if (isBinary(content, ctype)) {
            desc.put("encoding", "base64");
            int n = Math.min(Math.max(0, limit), content.length);
            desc.put("text", Base64.getEncoder().encodeToString(n == content.length ? content : java.util.Arrays.copyOf(content, n)));
            return desc;
        }
        int windowLen = (int) Math.min((long) Math.max(0, limit) + BodyCapture.TEXT_SLACK, content.length);
        String window = decodeText(content, windowLen, ctype);
        desc.put("encoding", "utf-8");
        if (window == null) {
            // 이식하지 않은 Python 코덱(일본어·중국어 다중 바이트 등): 애드온과 같은 해석을 보장할 수 없음 → 본문 창 전체를 자리표시자 하나로
            // (가린 바이트 수 = 상한 이내 본문 바이트, 자리표시자가 상한보다 길면 빈 문자열)
            String placeholder = Masking.masked(Math.min(content.length, Math.max(0, limit)));
            desc.put("text", placeholder.length() <= limit ? placeholder : "");
            return desc;
        }
        Masking.deriveJwt(window, where, jwtOut);
        desc.put("text", Py.cutUtf8(Masking.maskText(window, mode, ctype), limit));
        return desc;
    }
}
