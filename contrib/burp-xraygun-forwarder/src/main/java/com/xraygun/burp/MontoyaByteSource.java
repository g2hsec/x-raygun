package com.xraygun.burp;

import burp.api.montoya.core.ByteArray;
import com.xraygun.burp.core.ByteSource;

import java.io.InputStream;

/** Burp ByteArray 원천: 1 MiB 이하는 한 번에, 큰 본문은 subArray 조각(256 KiB)으로 읽어 전체 복사를 피한다. */
final class MontoyaByteSource implements ByteSource {
    static final int WHOLE_COPY_MAX = 1024 * 1024;
    static final int PIECE = 256 * 1024;
    private final ByteArray array;
    private final int length;

    private MontoyaByteSource(ByteArray array) {
        this.array = array;
        this.length = array == null ? 0 : array.length();
    }

    static ByteSource of(ByteArray array) {
        if (array == null || array.length() == 0) {
            return ByteSource.of(new byte[0]);
        }
        if (array.length() <= WHOLE_COPY_MAX) {
            return ByteSource.of(array.getBytes());
        }
        return new MontoyaByteSource(array);
    }

    @Override
    public long length() {
        return length;
    }

    @Override
    public InputStream open() {
        return new InputStream() {
            private int pos;
            private byte[] piece = new byte[0];
            private int piecePos;

            private boolean fill() {
                if (piecePos < piece.length) {
                    return true;
                }
                if (pos >= length) {
                    return false;
                }
                int end = Math.min(length, pos + PIECE);
                piece = array.subArray(pos, end).getBytes();
                piecePos = 0;
                pos = end;
                return piece.length > 0;
            }

            @Override
            public int read() {
                if (!fill()) {
                    return -1;
                }
                return piece[piecePos++] & 0xFF;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (len == 0) {
                    return 0;
                }
                if (!fill()) {
                    return -1;
                }
                int n = Math.min(len, piece.length - piecePos);
                System.arraycopy(piece, piecePos, b, off, n);
                piecePos += n;
                return n;
            }
        };
    }
}
