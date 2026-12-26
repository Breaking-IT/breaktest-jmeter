/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.jmeter.protocol.http.sampler;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.apache.jorphan.util.JOrphanUtils;

/**
 * Per-connection state and per-user keep-alive pool for {@link DirectHttp11Client}.
 */
final class DirectHttp11Connection {

    private static final int INITIAL_WRITE_BUF = 4096;
    private static final int INITIAL_READ_BUF = 16384;

    final boolean https;
    final String host;
    final int port;
    final Socket socket;
    final InputStream in;
    final OutputStream out;
    final DirectTlsStream tlsStream;
    final String tlsProtocol;
    final long ttlDeadlineNanos;
    int currentSoTimeoutMs;
    long lastUsedNanos;
    long idleDeadlineNanos = Long.MAX_VALUE;

    byte[] writeBuf = new byte[INITIAL_WRITE_BUF];
    int writePos;
    byte[] readBuf = new byte[INITIAL_READ_BUF];
    int readPos;
    int readLimit;

    private byte[] lastContentTypeBytes;
    private String lastContentTypeString;
    private String cachedLocalEndpoint;
    private String cachedRemoteEndpoint;

    DirectHttp11Connection(boolean https, String host, int port, Socket socket,
            InputStream in, OutputStream out, DirectTlsStream tlsStream, String tlsProtocol,
            int currentSoTimeoutMs, long ttlDeadlineNanos) {
        this.https = https;
        this.host = host;
        this.port = port;
        this.socket = socket;
        this.in = in;
        this.out = out;
        this.tlsStream = tlsStream;
        this.tlsProtocol = tlsProtocol;
        this.currentSoTimeoutMs = currentSoTimeoutMs;
        this.ttlDeadlineNanos = ttlDeadlineNanos;
        this.lastUsedNanos = System.nanoTime();
    }

    boolean matches(boolean reqHttps, String reqHost, int reqPort) {
        return this.https == reqHttps && this.port == reqPort && this.host.equalsIgnoreCase(reqHost);
    }

    boolean isUsable(int validateAfterInactivityMs) {
        if (socket.isClosed() || socket.isInputShutdown() || socket.isOutputShutdown()) {
            return false;
        }
        long now = System.nanoTime();
        if (now >= ttlDeadlineNanos || now >= idleDeadlineNanos) {
            return false;
        }
        if (validateAfterInactivityMs >= 0
                && now - lastUsedNanos > TimeUnit.MILLISECONDS.toNanos(validateAfterInactivityMs)) {
            return isSocketAlive();
        }
        return true;
    }

    private boolean isSocketAlive() {
        if (readPos < readLimit) {
            // Unexpected buffered data on an idle socket: treat as dirty/stale.
            return false;
        }
        int savedTimeout = currentSoTimeoutMs;
        try {
            socket.setSoTimeout(1);
            // Any readable byte or EOF on an idle HTTP/1.1 connection means the server sent
            // unsolicited data (e.g. 408 Request Timeout) or closed the socket.
            in.read();
            return false;
        } catch (SocketTimeoutException expected) {
            return true;
        } catch (IOException e) {
            return false;
        } finally {
            try {
                socket.setSoTimeout(savedTimeout);
            } catch (IOException ignored) {
                // Closed or broken; caller will notice on next I/O.
            }
        }
    }

    void ensureSoTimeout(int timeoutMs) throws SocketException {
        if (timeoutMs != currentSoTimeoutMs) {
            socket.setSoTimeout(timeoutMs);
            currentSoTimeoutMs = timeoutMs;
        }
    }

    void updateIdleDeadline(int serverKeepAliveSec, int configuredIdleTimeoutMs) {
        long now = System.nanoTime();
        lastUsedNanos = now;
        if (serverKeepAliveSec > 0) {
            idleDeadlineNanos = now + TimeUnit.SECONDS.toNanos(serverKeepAliveSec);
        } else if (configuredIdleTimeoutMs > 0) {
            idleDeadlineNanos = now + TimeUnit.MILLISECONDS.toNanos(configuredIdleTimeoutMs);
        } else {
            idleDeadlineNanos = Long.MAX_VALUE;
        }
    }

    String internContentType(byte[] buf, int start, int len) {
        byte[] prev = lastContentTypeBytes;
        if (prev != null && prev.length == len
                && Arrays.equals(prev, 0, len, buf, start, start + len)) {
            return lastContentTypeString;
        }
        String value = new String(buf, start, len, StandardCharsets.ISO_8859_1);
        lastContentTypeBytes = Arrays.copyOfRange(buf, start, start + len);
        lastContentTypeString = value;
        return value;
    }

    String localEndpoint() {
        String ep = cachedLocalEndpoint;
        if (ep == null) {
            ep = HTTPHC5Impl.formatEndpoint(socket.getLocalSocketAddress());
            cachedLocalEndpoint = ep;
        }
        return ep;
    }

    String remoteEndpoint() {
        String ep = cachedRemoteEndpoint;
        if (ep == null) {
            ep = HTTPHC5Impl.formatEndpoint(socket.getRemoteSocketAddress());
            cachedRemoteEndpoint = ep;
        }
        return ep;
    }

    boolean ensureReadable() throws IOException {
        if (readPos >= readLimit) {
            readPos = 0;
            readLimit = Math.max(0, in.read(readBuf, 0, readBuf.length));
        }
        return readPos < readLimit;
    }

    int readByte() throws IOException {
        return ensureReadable() ? readBuf[readPos++] & 0xFF : -1;
    }

    private void ensureWriteCapacity(int extra) {
        int needed = writePos + extra;
        if (needed > writeBuf.length) {
            int next = Math.max(needed, writeBuf.length * 2);
            writeBuf = Arrays.copyOf(writeBuf, next);
        }
    }

    void appendByte(byte b) {
        ensureWriteCapacity(1);
        writeBuf[writePos++] = b;
    }

    void appendBytes(byte[] bytes) {
        ensureWriteCapacity(bytes.length);
        System.arraycopy(bytes, 0, writeBuf, writePos, bytes.length);
        writePos += bytes.length;
    }

    void appendCrlf() {
        ensureWriteCapacity(2);
        writeBuf[writePos++] = '\r';
        writeBuf[writePos++] = '\n';
    }

    void appendColonSpace() {
        ensureWriteCapacity(2);
        writeBuf[writePos++] = ':';
        writeBuf[writePos++] = ' ';
    }

    void appendAscii(String s) {
        int len = s.length();
        ensureWriteCapacity(len);
        byte[] buf = writeBuf;
        int pos = writePos;
        for (int i = 0; i < len; i++) {
            buf[pos++] = (byte) s.charAt(i);
        }
        writePos = pos;
    }

    void appendHeaderValue(String s) {
        int len = s.length();
        ensureWriteCapacity(len);
        byte[] buf = writeBuf;
        int pos = writePos;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '\r' || c == '\n' || (c < 0x20 && c != '\t') || c == 0x7F) {
                buf[pos++] = ' ';
            } else if (c > 0xFF) {
                buf[pos++] = '?';
            } else {
                buf[pos++] = (byte) c;
            }
        }
        writePos = pos;
    }

    void appendHeaderName(String s) {
        int len = s.length();
        ensureWriteCapacity(len);
        byte[] buf = writeBuf;
        int pos = writePos;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                buf[pos++] = '?';
            } else {
                buf[pos++] = (byte) c;
            }
        }
        writePos = pos;
    }

    void appendInt(int value) {
        if (value == 0) {
            appendByte((byte) '0');
            return;
        }
        int v = value;
        int digits = 0;
        int tmp = v;
        while (tmp > 0) {
            digits++;
            tmp /= 10;
        }
        ensureWriteCapacity(digits);
        int end = writePos + digits;
        for (int i = end - 1; i >= writePos; i--) {
            writeBuf[i] = (byte) ('0' + (v % 10));
            v /= 10;
        }
        writePos = end;
    }

    void closeQuietly() {
        JOrphanUtils.closeQuietly(socket);
        if (tlsStream != null) {
            tlsStream.close();
        }
    }

    static final class UserPool {
        private DirectHttp11Connection single;
        private Map<String, Deque<DirectHttp11Connection>> multi;

        private synchronized DirectHttp11Connection pollCandidate(boolean https, String host, int port) {
            DirectHttp11Connection s = single;
            if (s != null && s.matches(https, host, port)) {
                single = null;
                return s;
            }
            if (multi != null && !multi.isEmpty()) {
                Deque<DirectHttp11Connection> deque = multi.get(originKey(https, host, port));
                if (deque != null && !deque.isEmpty()) {
                    return deque.pollFirst();
                }
            }
            return null;
        }

        DirectHttp11Connection borrow(boolean https, String host, int port, int validateAfterInactivityMs) {
            while (true) {
                // Pop under monitor, then run potentially blocking validation/close outside monitor
                // so JDK 21 virtual threads never pin carrier threads during socket I/O.
                DirectHttp11Connection conn = pollCandidate(https, host, port);
                if (conn == null) {
                    return null;
                }
                if (conn.isUsable(validateAfterInactivityMs)) {
                    return conn;
                }
                conn.closeQuietly();
            }
        }

        void release(DirectHttp11Connection conn) {
            if (conn.readPos < conn.readLimit) {
                // Unexpected trailing bytes in buffer; close instead of pooling.
                conn.closeQuietly();
                return;
            }
            synchronized (this) {
                if (single == null && (multi == null || multi.isEmpty())) {
                    single = conn;
                    return;
                }
                if (multi == null) {
                    multi = new HashMap<>(4);
                }
                if (single != null) {
                    multi.computeIfAbsent(originKey(single.https, single.host, single.port),
                            ignored -> new ArrayDeque<>(4)).addFirst(single);
                    single = null;
                }
                multi.computeIfAbsent(originKey(conn.https, conn.host, conn.port),
                        ignored -> new ArrayDeque<>(4)).addFirst(conn);
            }
        }

        void closeAll() {
            DirectHttp11Connection detachedSingle;
            Map<String, Deque<DirectHttp11Connection>> detachedMulti;
            synchronized (this) {
                detachedSingle = single;
                single = null;
                detachedMulti = multi;
                multi = null;
            }
            if (detachedSingle != null) {
                detachedSingle.closeQuietly();
            }
            if (detachedMulti != null) {
                for (Deque<DirectHttp11Connection> deque : detachedMulti.values()) {
                    for (DirectHttp11Connection c : deque) {
                        c.closeQuietly();
                    }
                    deque.clear();
                }
                detachedMulti.clear();
            }
        }

        private static String originKey(boolean https, String host, int port) {
            return (https ? "https://" : "http://") + host.toLowerCase(Locale.ROOT) + ":" + port;
        }
    }
}
