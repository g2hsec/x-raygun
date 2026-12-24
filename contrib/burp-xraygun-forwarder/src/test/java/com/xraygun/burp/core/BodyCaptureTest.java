package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 본문 캡처: proxy_addon.py _capture_body·_inflate 와 같은 규칙 (압축 폭탄 상한, 손상 스트림, chunked 해제, 큰 본문 해시). */
class BodyCaptureTest {
    private static List<String[]> h(String... kv) {
        List<String[]> out = new ArrayList<>();
        for (int i = 0; i < kv.length; i += 2) {
            out.add(new String[] {kv[i], kv[i + 1]});
        }
        return out;
    }

    static byte[] gzip(byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(data);
        }
        return out.toByteArray();
    }

    static byte[] zlib(byte[] data, boolean nowrap) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (DeflaterOutputStream d = new DeflaterOutputStream(out, new Deflater(6, nowrap))) {
            d.write(data);
        }
        return out.toByteArray();
    }

    /** 32 MiB 의 0 을 gzip 으로 압축한 폭탄 (약 32 KiB). */
    static byte[] bomb() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            byte[] mib = new byte[1 << 20];
            for (int i = 0; i < 32; i++) {
                gz.write(mib);
            }
        }
        return out.toByteArray();
    }

    @Test
    void compressedBodiesAreInflatedOnlyUpToTheCap() throws IOException {
        byte[] bomb = bomb();
        BodySnapshot snap = BodyCapture.capture(ByteSource.of(bomb), h("Content-Encoding", "gzip", "Content-Type", "application/octet-stream"), 1024);
        assertEquals(1024 + BodyCapture.TEXT_SLACK, snap.content().length);
        assertTrue(snap.truncated());
        assertNull(snap.size());
        assertEquals(BodyCapture.sha256(bomb), snap.sha256());
        assertTrue(snap.decoded());
        BodySnapshot small = BodyCapture.capture(ByteSource.of(gzip("{\"a\":1}".getBytes())), h("Content-Encoding", "gzip"), 1024);
        assertArrayEquals("{\"a\":1}".getBytes(), small.content());
        assertEquals(7L, small.size());
        assertTrue(small.decoded());
        assertFalse(small.truncated());
    }

    @Test
    void deflateTriesZlibWrapperThenRaw() throws IOException {
        BodySnapshot raw = BodyCapture.capture(ByteSource.of(zlib("abc".getBytes(), true)), h("Content-Encoding", "deflate"), 100);
        assertArrayEquals("abc".getBytes(), raw.content());
        assertTrue(raw.decoded());
        BodySnapshot wrapped = BodyCapture.capture(ByteSource.of(zlib("x".repeat(5000).getBytes(), false)), h("Content-Encoding", "deflate"), 10);
        assertEquals(10 + BodyCapture.TEXT_SLACK, wrapped.content().length);
        assertTrue(wrapped.truncated());
    }

    @Test
    void unknownCorruptAndTruncatedStreamsAreKeptRaw() throws IOException {
        BodySnapshot unknown = BodyCapture.capture(ByteSource.of(new byte[] {0, 1}), h("Content-Encoding", "compress"), 10);
        assertFalse(unknown.decoded());
        assertArrayEquals(new byte[] {0, 1}, unknown.content());
        byte[] full = gzip("y".repeat(100).getBytes());
        byte[] cut = java.util.Arrays.copyOf(full, 15);
        BodySnapshot truncatedStream = BodyCapture.capture(ByteSource.of(cut), h("Content-Encoding", "gzip"), 1000);
        assertFalse(truncatedStream.decoded());
        assertArrayEquals(cut, truncatedStream.content());
        byte[] badCrc = full.clone();
        badCrc[badCrc.length - 8] ^= 0x55;
        BodySnapshot crc = BodyCapture.capture(ByteSource.of(badCrc), h("Content-Encoding", "gzip"), 1000);
        assertFalse(crc.decoded());
        byte[] notBrotli = "not brotli at all".getBytes();
        BodySnapshot br = BodyCapture.capture(ByteSource.of(notBrotli), h("Content-Encoding", "br"), 1000);
        assertFalse(br.decoded());
        BodySnapshot zstd = BodyCapture.capture(ByteSource.of(new byte[] {0x28, (byte) 0xb5, 0x2f, (byte) 0xfd}), h("Content-Encoding", "zstd"), 10);
        assertFalse(zstd.decoded());
        BodySnapshot emptyGzip = BodyCapture.capture(ByteSource.of(new byte[0]), h("Content-Encoding", "gzip"), 10);
        assertTrue(emptyGzip.decoded());
        assertEquals(0L, emptyGzip.size());
    }

    @Test
    void identityBodiesOverFourMibAreHashedAndSliced() {
        byte[] big = new byte[BodyCapture.HOOK_SLICE_OVER + 10];
        java.util.Arrays.fill(big, (byte) 'z');
        BodySnapshot snap = BodyCapture.capture(ByteSource.of(big), h(), 100);
        assertEquals(100 + BodyCapture.TEXT_SLACK, snap.content().length);
        assertEquals((long) big.length, snap.size());
        assertEquals(BodyCapture.sha256(big), snap.sha256());
        BodySnapshot plain = BodyCapture.capture(ByteSource.of("plain".getBytes()), h(), 1024);
        assertArrayEquals("plain".getBytes(), plain.content());
        assertEquals(5L, plain.size());
        assertTrue(plain.decoded());
        assertNull(plain.sha256());
    }

    @Test
    void gzipHeaderFieldsAndCrcAreHonoured() throws IOException {
        byte[] payload = "hello header".getBytes(StandardCharsets.UTF_8);
        byte[] deflated = zlib(payload, true);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        java.util.zip.CRC32 headerCrc = new java.util.zip.CRC32();
        byte[] head = {0x1f, (byte) 0x8b, 8, 0x1E, 0, 0, 0, 0, 0, 3};   // FHCRC|FEXTRA|FNAME|FCOMMENT
        byte[] extra = {2, 0, 'a', 'b'};
        byte[] name = "n.txt\0".getBytes(StandardCharsets.ISO_8859_1);
        byte[] comment = "c\0".getBytes(StandardCharsets.ISO_8859_1);
        for (byte[] part : new byte[][] {head, extra, name, comment}) {
            out.write(part);
            headerCrc.update(part);
        }
        int crc16 = (int) (headerCrc.getValue() & 0xFFFF);
        out.write(crc16 & 0xFF);
        out.write(crc16 >> 8);
        out.write(deflated);
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(payload);
        long c = crc.getValue();
        out.write(new byte[] {(byte) c, (byte) (c >> 8), (byte) (c >> 16), (byte) (c >> 24), (byte) payload.length, 0, 0, 0});
        byte[] gz = out.toByteArray();
        BodySnapshot ok = BodyCapture.capture(ByteSource.of(gz), h("Content-Encoding", "gzip"), 1000);
        assertTrue(ok.decoded());
        assertArrayEquals(payload, ok.content());
        byte[] badHeaderCrc = gz.clone();
        badHeaderCrc[head.length + extra.length + name.length + comment.length] ^= 1;
        assertFalse(BodyCapture.capture(ByteSource.of(badHeaderCrc), h("Content-Encoding", "gzip"), 1000).decoded());
    }

    private static byte[] dechunk(String raw) throws IOException {
        try (InputStream in = BodyCapture.dechunked(ByteSource.of(raw.getBytes(StandardCharsets.ISO_8859_1))).open()) {
            return in.readAllBytes();
        }
    }

    @Test
    void dechunkFollowsTheImporterRules() throws IOException {
        assertEquals("hello world", new String(dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), StandardCharsets.ISO_8859_1));
        assertEquals("abc", new String(dechunk("3;ext=1\nabc\n0\n\n"), StandardCharsets.ISO_8859_1));
        assertEquals("{\"a\":1}", new String(dechunk("{\"a\":1}"), StandardCharsets.ISO_8859_1));
        assertEquals("abczz\r\nxyz", new String(dechunk("3\r\nabc\r\nzz\r\nxyz"), StandardCharsets.ISO_8859_1));
        assertEquals("ab", new String(dechunk("0x2\r\nab\r\n0\r\n"), StandardCharsets.ISO_8859_1));
        assertEquals("partial", new String(dechunk("10\r\npartial"), StandardCharsets.ISO_8859_1));
        assertEquals("1_0", new String(dechunk("1_0"), StandardCharsets.ISO_8859_1));
        assertEquals(16, BodyCapture.DechunkInputStream.parseHex("1_0").intValue());
        assertNull(BodyCapture.DechunkInputStream.parseHex("1__0"));
        assertNull(BodyCapture.DechunkInputStream.parseHex("_1"));
        assertNull(BodyCapture.DechunkInputStream.parseHex(""));
        BodySnapshot snap = BodyCapture.capture(ByteSource.of("4\r\nabcd\r\n0\r\n\r\n".getBytes()), h("Transfer-Encoding", "chunked"), 100);
        assertArrayEquals("abcd".getBytes(), snap.content());
        assertEquals(4L, snap.size());
    }
}
