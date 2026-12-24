package com.xraygun.burp.core;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

import org.brotli.dec.BrotliInputStream;

/**
 * 캡처 스레드의 본문 참조 작성 (proxy_addon.py _capture_body · _inflate 이식 + Burp 원문의 chunked 해제).
 *
 * <ul>
 *   <li>Transfer-Encoding: chunked 원문은 xraygun.flows.parsers._dechunk 와 같은 규칙으로 해제 (Burp 메시지는 chunk 틀을 유지)</li>
 *   <li>Content-Encoding gzip·x-gzip·deflate(zlib 래퍼 다음 raw)·br 은 출력 상한(본문 상한 + 4 KiB) 안에서만 해제 (압축 폭탄 차단),
 *       상한 도달 시 앞부분 + truncated, sha256 은 전송 바이트(chunked 해제 후) 해시. zstd·기타는 해제하지 않음(decoded=false)</li>
 *   <li>4 MiB 를 넘는 본문은 전체 해시 후 앞부분만 보관 (대기열 메모리 상한)</li>
 * </ul>
 * 전 과정이 조각 단위 스트림이라 큰 본문도 한 번에 복사하지 않는다.
 */
public final class BodyCapture {
    private BodyCapture() {
    }

    public static final int TEXT_SLACK = 4096;
    public static final int HOOK_SLICE_OVER = 4 * 1024 * 1024;
    private static final int CHUNK = 64 * 1024;

    /** _capture_body(msg, limit): raw 는 Burp 메시지 본문(헤더 뒤 바이트). */
    public static BodySnapshot capture(ByteSource raw, List<String[]> headers, int limit) {
        String ctype = Headers.getOrEmpty(headers, "content-type");
        String encoding = Py.lower(Py.strip(Headers.getOrEmpty(headers, "content-encoding")));
        boolean chunked = Py.lower(Headers.getOrEmpty(headers, "transfer-encoding")).contains("chunked");
        ByteSource body = chunked ? dechunked(raw) : raw;
        int cap = Math.max(0, limit) + TEXT_SLACK;
        int inflateCap = Math.max(1, cap);
        if (encoding.isEmpty() || encoding.equals("identity") || body.isEmpty()) {
            return identity(body, ctype, true, cap);
        }
        Inflated result = switch (encoding) {
            case "gzip", "x-gzip" -> gunzip(body, inflateCap);
            case "deflate" -> inflateDeflate(body, inflateCap);
            case "br" -> unbrotli(body, inflateCap);
            default -> null;
        };
        if (result == null) {
            return identity(body, ctype, false, cap);
        }
        if (result.eof()) {
            byte[] out = result.out();
            if (out.length > HOOK_SLICE_OVER) {
                return new BodySnapshot(slice(out, cap), true, ctype, (long) out.length, false, sha256(out));
            }
            return new BodySnapshot(out, true, ctype, (long) out.length, false, null);
        }
        if (result.out().length >= inflateCap) {
            return new BodySnapshot(slice(result.out(), inflateCap), true, ctype, null, true, result.wireSha256());
        }
        return identity(body, ctype, false, cap);
    }

    private static byte[] slice(byte[] data, int n) {
        if (data.length <= n) {
            return data;
        }
        byte[] out = new byte[n];
        System.arraycopy(data, 0, out, 0, n);
        return out;
    }

    /** 해제하지 않는 경로: 4 MiB 이하는 전체, 초과는 전체 해시 + 앞 cap 바이트. */
    private static BodySnapshot identity(ByteSource body, String ctype, boolean decoded, int cap) {
        MessageDigest digest = newDigest();
        int keep = Math.max(HOOK_SLICE_OVER, cap);
        ByteArrayOutputStream head = new ByteArrayOutputStream(Math.min(keep, CHUNK));
        long total = 0;
        byte[] buf = new byte[CHUNK];
        try (InputStream in = body.open()) {
            int n;
            while ((n = in.read(buf)) > 0) {
                digest.update(buf, 0, n);
                int room = keep - head.size();
                if (room > 0) {
                    head.write(buf, 0, Math.min(room, n));
                }
                total += n;
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        byte[] content = head.toByteArray();
        if (total > HOOK_SLICE_OVER) {
            return new BodySnapshot(slice(content, cap), decoded, ctype, total, false, HexFormat.of().formatHex(digest.digest()));
        }
        return new BodySnapshot(content, decoded, ctype, total, false, null);
    }

    // ------------------------------------------------------------------ Content-Encoding 해제

    /** 해제 결과: out ≤ 상한, eof = 스트림 끝(검증 포함) 도달, wireSha256 = 전송 바이트 전체 해시(상한 도달 시). */
    record Inflated(byte[] out, boolean eof, String wireSha256) {
    }

    private static final class FormatError extends Exception {
        private static final long serialVersionUID = 1L;

        FormatError(String message) {
            super(message);
        }
    }

    /** Inflater 입력 공급 상태 (호출마다 별도: 여러 Burp 프록시 스레드가 동시에 캡처). */
    private static final class Feed {
        final InputStream in;
        byte[] lastInput = new byte[0];

        Feed(InputStream in) {
            this.in = in;
        }
    }

    /** gzip 머리 바이트를 읽으며 CRC32 를 갱신 (FHCRC 검사용, zlib 의 gzip 모드와 같이 머리 CRC 불일치는 오류). */
    private static int headerByte(InputStream in, CRC32 headerCrc) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new EOFException();
        }
        headerCrc.update(b);
        return b;
    }

    private static Inflated gunzip(ByteSource body, int cap) {
        MessageDigest digest = newDigest();
        try (DigestInputStream raw = new DigestInputStream(body.open(), digest);
             PushbackInputStream in = new PushbackInputStream(raw, CHUNK)) {
            CRC32 headerCrc = new CRC32();
            int id1 = headerByte(in, headerCrc);
            int id2 = headerByte(in, headerCrc);
            int cm = headerByte(in, headerCrc);
            int flg = headerByte(in, headerCrc);
            if (id1 != 0x1f || id2 != 0x8b || cm != 8 || (flg & 0xE0) != 0) {
                return null;
            }
            for (int i = 0; i < 6; i++) {
                headerByte(in, headerCrc);
            }
            if ((flg & 0x04) != 0) {
                int xlen = headerByte(in, headerCrc) | (headerByte(in, headerCrc) << 8);
                for (int i = 0; i < xlen; i++) {
                    headerByte(in, headerCrc);
                }
            }
            for (int bit : new int[] {0x08, 0x10}) {
                if ((flg & bit) != 0) {
                    while (headerByte(in, headerCrc) != 0) {
                        // 0 으로 끝나는 FNAME·FCOMMENT 건너뜀
                    }
                }
            }
            if ((flg & 0x02) != 0) {
                long expected = headerCrc.getValue() & 0xFFFF;
                int lo = in.read();
                int hi = in.read();
                if (lo < 0 || hi < 0) {
                    throw new EOFException();
                }
                if (((hi << 8) | lo) != expected) {
                    return null;
                }
            }
            Inflater inflater = new Inflater(true);
            try {
                CRC32 crc = new CRC32();
                Feed feed = new Feed(in);
                byte[] out = inflateLoop(inflater, feed, cap, crc);
                if (!inflater.finished()) {
                    return truncatedOrIncomplete(out, cap, raw, digest);
                }
                int leftover = inflater.getRemaining();
                if (leftover > 0) {
                    in.unread(feed.lastInput, feed.lastInput.length - leftover, leftover);
                }
                byte[] trailer = new byte[8];
                if (readUpTo(in, trailer) < 8) {
                    return new Inflated(out, false, null);
                }
                long crcValue = (trailer[0] & 0xFFL) | (trailer[1] & 0xFFL) << 8 | (trailer[2] & 0xFFL) << 16 | (trailer[3] & 0xFFL) << 24;
                long isize = (trailer[4] & 0xFFL) | (trailer[5] & 0xFFL) << 8 | (trailer[6] & 0xFFL) << 16 | (trailer[7] & 0xFFL) << 24;
                if (crcValue != crc.getValue() || isize != (inflater.getBytesWritten() & 0xFFFFFFFFL)) {
                    return null;
                }
                return new Inflated(out, true, null);
            } finally {
                inflater.end();
            }
        } catch (EOFException | FormatError e) {
            return null;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Inflated inflateDeflate(ByteSource body, int cap) {
        for (boolean nowrap : new boolean[] {false, true}) {
            MessageDigest digest = newDigest();
            Inflater inflater = new Inflater(nowrap);
            try (DigestInputStream raw = new DigestInputStream(body.open(), digest)) {
                byte[] out = inflateLoop(inflater, new Feed(raw), cap, null);
                if (!inflater.finished()) {
                    return truncatedOrIncomplete(out, cap, raw, digest);
                }
                return new Inflated(out, true, null);
            } catch (FormatError e) {
                // zlib 래퍼 해석 실패 → raw deflate 재시도 (zlib.decompressobj(MAX_WBITS) 다음 -MAX_WBITS 와 같은 순서)
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } finally {
                inflater.end();
            }
        }
        return null;
    }

    private static Inflated unbrotli(ByteSource body, int cap) {
        MessageDigest digest = newDigest();
        try (DigestInputStream raw = new DigestInputStream(body.open(), digest);
             BrotliInputStream in = new BrotliInputStream(raw)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(cap, CHUNK));
            byte[] buf = new byte[CHUNK];
            boolean eof = false;
            while (out.size() < cap) {
                int n = in.read(buf, 0, Math.min(buf.length, cap - out.size()));
                if (n < 0) {
                    eof = true;
                    break;
                }
                out.write(buf, 0, n);
            }
            if (!eof && in.read() < 0) {
                eof = true;
            }
            byte[] bytes = out.toByteArray();
            if (eof) {
                return new Inflated(bytes, true, null);
            }
            drain(raw);
            return new Inflated(bytes, false, HexFormat.of().formatHex(digest.digest()));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** 스트림 끝 전에 멈춤: 상한 도달이면 남은 전송 바이트까지 해시(잘림), 아니면 입력 부족(손상·잘린 스트림 → 미해제). */
    private static Inflated truncatedOrIncomplete(byte[] out, int cap, InputStream raw, MessageDigest digest) throws IOException {
        if (out.length >= cap) {
            drain(raw);
            return new Inflated(out, false, HexFormat.of().formatHex(digest.digest()));
        }
        return new Inflated(out, false, null);
    }

    /** 출력 cap 바이트까지 해제 (끝 도달 또는 상한 도달 또는 입력 소진). 형식 오류·사전 필요는 FormatError. */
    private static byte[] inflateLoop(Inflater inflater, Feed feed, int cap, CRC32 crc) throws IOException, FormatError {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(cap, CHUNK));
        byte[] input = new byte[CHUNK];
        byte[] buf = new byte[CHUNK];
        while (out.size() < cap && !inflater.finished()) {
            if (inflater.needsInput()) {
                int n = feed.in.read(input);
                if (n < 0) {
                    break;
                }
                feed.lastInput = java.util.Arrays.copyOf(input, n);
                inflater.setInput(feed.lastInput);
            }
            if (inflater.needsDictionary()) {
                throw new FormatError("need dictionary");
            }
            int n;
            try {
                n = inflater.inflate(buf, 0, Math.min(buf.length, cap - out.size()));
            } catch (DataFormatException e) {
                throw new FormatError(String.valueOf(e.getMessage()));
            }
            if (n > 0) {
                out.write(buf, 0, n);
                if (crc != null) {
                    crc.update(buf, 0, n);
                }
            }
        }
        return out.toByteArray();
    }

    private static int readUpTo(InputStream in, byte[] buf) throws IOException {
        int got = 0;
        while (got < buf.length) {
            int n = in.read(buf, got, buf.length - got);
            if (n < 0) {
                break;
            }
            got += n;
        }
        return got;
    }

    private static void drain(InputStream in) throws IOException {
        byte[] buf = new byte[CHUNK];
        while (in.read(buf) >= 0) {
            // 해시 계산을 위해 끝까지 읽음
        }
    }

    // ------------------------------------------------------------------ chunked 해제

    /** xraygun.flows.parsers._dechunk 와 같은 규칙의 스트림 해제 원천. */
    static ByteSource dechunked(ByteSource raw) {
        return new ByteSource() {
            private long cachedLength = -1;

            @Override
            public long length() {
                if (cachedLength < 0) {
                    long total = 0;
                    byte[] buf = new byte[CHUNK];
                    try (InputStream in = open()) {
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            total += n;
                        }
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                    cachedLength = total;
                }
                return cachedLength;
            }

            @Override
            public boolean isEmpty() {
                try (InputStream in = open()) {
                    return in.read() < 0;
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }

            @Override
            public InputStream open() {
                return new DechunkInputStream(raw.open());
            }
        };
    }

    /**
     * _dechunk(body): 크기 줄(CRLF·LF, ';' 확장 무시) → 데이터 → CRLF/LF 건너뜀 반복, 크기 0 이면 종료, 크기 해석 실패·음수는 남은 바이트를
     * 그대로 붙이고 종료.
     */
    static final class DechunkInputStream extends InputStream {
        private final PushbackInputStream in;
        private long remaining;      // 현재 chunk 의 남은 데이터 바이트
        private boolean passthrough;  // 형식 오류 뒤 남은 바이트 원문 전달
        private boolean done;
        private byte[] pending = new byte[0];
        private int pendingPos;

        DechunkInputStream(InputStream raw) {
            this.in = new PushbackInputStream(raw, 2);
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            while (true) {
                if (pendingPos < pending.length) {
                    int n = Math.min(len, pending.length - pendingPos);
                    System.arraycopy(pending, pendingPos, b, off, n);
                    pendingPos += n;
                    return n;
                }
                if (done) {
                    return -1;
                }
                if (passthrough) {
                    return in.read(b, off, len);
                }
                if (remaining > 0) {
                    int n = in.read(b, off, (int) Math.min(len, remaining));
                    if (n < 0) {
                        done = true;
                        return -1;
                    }
                    remaining -= n;
                    if (remaining == 0) {
                        skipLineBreak();
                    }
                    return n;
                }
                readSizeLine();
            }
        }

        private void skipLineBreak() throws IOException {
            int c1 = in.read();
            if (c1 < 0) {
                return;
            }
            if (c1 == '\n') {
                return;
            }
            if (c1 == '\r') {
                int c2 = in.read();
                if (c2 == '\n') {
                    return;
                }
                if (c2 >= 0) {
                    in.unread(c2);
                }
            }
            in.unread(c1);
        }

        private void readSizeLine() throws IOException {
            ByteArrayOutputStream line = new ByteArrayOutputStream(16);
            while (true) {
                int c = in.read();
                if (c < 0) {
                    pending = line.toByteArray();
                    pendingPos = 0;
                    done = true;
                    return;
                }
                if (c == '\n') {
                    break;
                }
                line.write(c);
            }
            byte[] raw = line.toByteArray();
            int end = raw.length;
            while (end > 0 && raw[end - 1] == '\r') {
                end--;
            }
            String text = new String(raw, 0, end, StandardCharsets.ISO_8859_1);
            int semi = text.indexOf(';');
            if (semi >= 0) {
                text = text.substring(0, semi);
            }
            BigInteger size = parseHex(asciiStrip(text));
            if (size == null || size.signum() < 0) {
                byte[] withNewline = new byte[raw.length + 1];
                System.arraycopy(raw, 0, withNewline, 0, raw.length);
                withNewline[raw.length] = '\n';
                pending = withNewline;
                pendingPos = 0;
                passthrough = true;
                return;
            }
            if (size.signum() == 0) {
                done = true;
                return;
            }
            remaining = size.bitLength() < 63 ? size.longValue() : Long.MAX_VALUE;
        }

        private static String asciiStrip(String s) {
            int a = 0;
            int z = s.length();
            while (a < z && " \t\n\r\u000b\u000c".indexOf(s.charAt(a)) >= 0) {
                a++;
            }
            while (z > a && " \t\n\r\u000b\u000c".indexOf(s.charAt(z - 1)) >= 0) {
                z--;
            }
            return s.substring(a, z);
        }

        /** int(text, 16): 부호, 0x 접두, 숫자 사이 밑줄 1개 허용. 실패는 null. */
        static BigInteger parseHex(String text) {
            String s = text;
            boolean negative = false;
            if (s.startsWith("+") || s.startsWith("-")) {
                negative = s.startsWith("-");
                s = s.substring(1);
            }
            if (s.length() >= 2 && s.charAt(0) == '0' && (s.charAt(1) == 'x' || s.charAt(1) == 'X')) {
                s = s.substring(2);
                if (s.startsWith("_")) {
                    s = s.substring(1);
                }
            }
            if (s.isEmpty() || s.startsWith("_") || s.endsWith("_") || s.contains("__")) {
                return null;
            }
            StringBuilder digits = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '_') {
                    continue;
                }
                if (Character.digit(c, 16) < 0 || c > 0x7F) {
                    return null;
                }
                digits.append(c);
            }
            BigInteger value = new BigInteger(digits.toString(), 16);
            return negative ? value.negate() : value;
        }

        @Override
        public void close() throws IOException {
            in.close();
        }
    }

    // ------------------------------------------------------------------ 해시

    static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String sha256(byte[] data) {
        return HexFormat.of().formatHex(newDigest().digest(data));
    }
}
