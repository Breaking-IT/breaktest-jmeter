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

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

import org.apache.jmeter.protocol.http.sampler.hc.LazyLayeredConnectionSocketFactoryHC5;

/**
 * Virtual-thread-friendly TLS transport driving an {@link SSLEngine} (including Conscrypt
 * BoringSSL) directly over a plain JDK {@link Socket} using pooled direct {@link ByteBuffer}s.
 *
 * <p>Avoids {@code ConscryptEngineSocket}'s {@code synchronized (readLock)} around blocking socket
 * reads, which pins JDK 21-23 virtual-thread carrier threads and can starve parallel branches on
 * low-core hosts. Each active connection holds ~54 KB of direct buffers (reused across connections
 * up to {@code MAX_POOLED_BUFFERS} idle sets) plus a 16 KB heap scratch array for plain socket I/O.
 */
final class DirectTlsStream implements Closeable {

    private static final int DEFAULT_PACKET_BUF = 16921;
    private static final int DEFAULT_APP_BUF = 16384;
    private static final int DEFAULT_WRITE_DIRECT_BUF = 4096;
    private static final int MAX_POOLED_BUFFERS = 256;

    private static final ByteBuffer EMPTY_BUFFER = ByteBuffer.allocateDirect(0);
    private static final ConcurrentLinkedQueue<TlsBuffers> BUFFER_POOL = new ConcurrentLinkedQueue<>();
    private static final AtomicInteger POOLED_COUNT = new AtomicInteger();

    private static final class TlsBuffers {
        ByteBuffer netIn;
        ByteBuffer netOut;
        ByteBuffer appIn;
        final ByteBuffer appOut;
        byte[] ioScratch;

        TlsBuffers() {
            this.netIn = ByteBuffer.allocateDirect(DEFAULT_PACKET_BUF);
            this.netOut = ByteBuffer.allocateDirect(DEFAULT_PACKET_BUF);
            this.appIn = ByteBuffer.allocateDirect(DEFAULT_APP_BUF);
            this.appOut = ByteBuffer.allocateDirect(DEFAULT_WRITE_DIRECT_BUF);
            this.ioScratch = new byte[DEFAULT_PACKET_BUF];
        }

        boolean isPoolable() {
            return netIn.capacity() == DEFAULT_PACKET_BUF
                    && netOut.capacity() == DEFAULT_PACKET_BUF
                    && appIn.capacity() == DEFAULT_APP_BUF
                    && ioScratch.length == DEFAULT_PACKET_BUF;
        }

        void reset() {
            netIn.clear().flip();
            netOut.clear();
            appIn.clear().flip();
            appOut.clear();
        }
    }

    private static TlsBuffers acquireBuffers() {
        TlsBuffers pooled = BUFFER_POOL.poll();
        if (pooled != null) {
            POOLED_COUNT.decrementAndGet();
            pooled.reset();
            return pooled;
        }
        TlsBuffers fresh = new TlsBuffers();
        fresh.reset();
        return fresh;
    }

    private static void releaseBuffers(TlsBuffers buffers) {
        if (buffers == null || !buffers.isPoolable()) {
            return;
        }
        if (POOLED_COUNT.incrementAndGet() <= MAX_POOLED_BUFFERS) {
            BUFFER_POOL.offer(buffers);
        } else {
            POOLED_COUNT.decrementAndGet();
        }
    }

    private final SSLEngine engine;
    private final InputStream rawIn;
    private final OutputStream rawOut;
    private final InputStream appInStream;
    private final OutputStream appOutStream;
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile TlsBuffers buffers;
    private boolean eof;

    private DirectTlsStream(SSLEngine engine, Socket rawSocket) throws IOException {
        this.engine = engine;
        this.rawIn = rawSocket.getInputStream();
        this.rawOut = rawSocket.getOutputStream();
        this.buffers = acquireBuffers();
        int packetSize = engine.getSession().getPacketBufferSize();
        if (packetSize > buffers.netIn.capacity()) {
            buffers.netIn = ByteBuffer.allocateDirect(packetSize);
            buffers.netIn.flip();
            buffers.netOut = ByteBuffer.allocateDirect(packetSize);
            buffers.ioScratch = new byte[packetSize];
        }
        int appSize = engine.getSession().getApplicationBufferSize();
        if (appSize > buffers.appIn.capacity()) {
            buffers.appIn = ByteBuffer.allocateDirect(appSize);
            buffers.appIn.flip();
        }
        this.appInStream = new TlsInputStream();
        this.appOutStream = new TlsOutputStream();
    }

    static DirectTlsStream connect(SSLContext sslContext, Socket rawSocket, String host, int port)
            throws IOException {
        SSLEngine engine = sslContext.createSSLEngine(host, port);
        engine.setUseClientMode(true);
        String providerName = sslContext.getProvider().getName();
        if ("SunJSSE".equals(providerName) || "Conscrypt".equals(providerName)) {
            engine.setEnabledCipherSuites(
                    LazyLayeredConnectionSocketFactoryHC5.filteredCiphers(engine.getEnabledCipherSuites()));
        }
        SSLParameters params = engine.getSSLParameters();
        params.setEndpointIdentificationAlgorithm(null);
        if (isSniHostname(host)) {
            try {
                params.setServerNames(List.of(new SNIHostName(host)));
            } catch (IllegalArgumentException ignored) {
                // Skip SNI for non-standard hostnames (e.g. underscores or trailing dots) just like SSLSocket.
            }
        }
        engine.setSSLParameters(params);
        DirectTlsStream stream = new DirectTlsStream(engine, rawSocket);
        boolean success = false;
        try {
            stream.doHandshake();
            success = true;
            return stream;
        } finally {
            if (!success) {
                stream.close();
            }
        }
    }

    InputStream inputStream() {
        return appInStream;
    }

    OutputStream outputStream() {
        return appOutStream;
    }

    String tlsProtocol() {
        return engine.getSession().getProtocol();
    }

    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            try {
                engine.closeOutbound();
            } catch (RuntimeException ignored) {
                // Best-effort native TLS cleanup.
            }
            try {
                engine.closeInbound();
            } catch (SSLException | RuntimeException ignored) {
                // Peer may have closed without close_notify; still releases native SSL* immediately.
            }
            TlsBuffers b = buffers;
            buffers = null;
            releaseBuffers(b);
        }
    }

    private void doHandshake() throws IOException {
        engine.beginHandshake();
        HandshakeStatus status = engine.getHandshakeStatus();
        while (status != HandshakeStatus.FINISHED && status != HandshakeStatus.NOT_HANDSHAKING) {
            switch (status) {
                case NEED_TASK -> {
                    runDelegatedTasks();
                    status = engine.getHandshakeStatus();
                }
                case NEED_WRAP -> status = wrapHandshake();
                case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> status = unwrapHandshake();
                default -> throw new SSLException("Unexpected TLS handshake status: " + status);
            }
        }
    }

    private HandshakeStatus wrapHandshake() throws IOException {
        TlsBuffers b = buffers;
        b.netOut.clear();
        SSLEngineResult result = engine.wrap(EMPTY_BUFFER, b.netOut);
        if (result.getStatus() == Status.BUFFER_OVERFLOW) {
            b.netOut = ByteBuffer.allocateDirect(Math.max(b.netOut.capacity() * 2,
                    engine.getSession().getPacketBufferSize()));
            result = engine.wrap(EMPTY_BUFFER, b.netOut);
        }
        flushNetOut(b, true);
        if (result.getStatus() == Status.CLOSED) {
            throw new EOFException("TLS engine closed during handshake wrap");
        }
        return result.getHandshakeStatus();
    }

    private void flushNetOut(TlsBuffers b, boolean flushStream) throws IOException {
        int len = b.netOut.position();
        if (len <= 0) {
            return;
        }
        if (b.ioScratch.length < len) {
            b.ioScratch = new byte[len];
        }
        b.netOut.flip();
        b.netOut.get(b.ioScratch, 0, len);
        b.netOut.clear();
        rawOut.write(b.ioScratch, 0, len);
        if (flushStream) {
            rawOut.flush();
        }
    }

    private HandshakeStatus unwrapHandshake() throws IOException {
        TlsBuffers b = buffers;
        while (true) {
            if (!b.netIn.hasRemaining() && engine.getHandshakeStatus() != HandshakeStatus.NEED_UNWRAP_AGAIN) {
                if (!fillNetIn(b)) {
                    throw new EOFException("EOF during TLS handshake");
                }
            }
            b.appIn.compact();
            SSLEngineResult result = engine.unwrap(b.netIn, b.appIn);
            b.appIn.flip();
            switch (result.getStatus()) {
                case OK -> {
                    return result.getHandshakeStatus();
                }
                case BUFFER_UNDERFLOW -> {
                    if (!fillNetIn(b)) {
                        throw new EOFException("EOF during TLS handshake");
                    }
                }
                case BUFFER_OVERFLOW -> growAppInBuf(b);
                case CLOSED -> throw new EOFException("TLS peer closed connection during handshake");
            }
        }
    }

    private boolean fillNetIn(TlsBuffers b) throws IOException {
        int availableSpace = b.netIn.capacity() - b.netIn.remaining();
        if (availableSpace == 0) {
            ByteBuffer grown = ByteBuffer.allocateDirect(Math.max(b.netIn.capacity() * 2,
                    engine.getSession().getPacketBufferSize()));
            grown.put(b.netIn);
            grown.flip();
            b.netIn = grown;
            availableSpace = b.netIn.capacity() - b.netIn.remaining();
        }
        int want = Math.min(availableSpace, b.ioScratch.length);
        // Read into heap scratch BEFORE modifying netIn so a SocketTimeoutException (such as the
        // 1ms idle-liveness probe) leaves netIn untouched in read mode.
        int n = rawIn.read(b.ioScratch, 0, want);
        if (n == -1) {
            return false;
        }
        b.netIn.compact();
        b.netIn.put(b.ioScratch, 0, n);
        b.netIn.flip();
        return true;
    }

    private void growAppInBuf(TlsBuffers b) {
        int needed = Math.max(b.appIn.capacity() * 2, engine.getSession().getApplicationBufferSize());
        ByteBuffer grown = ByteBuffer.allocateDirect(needed);
        grown.put(b.appIn);
        grown.flip();
        b.appIn = grown;
    }

    private void runDelegatedTasks() {
        Runnable task = engine.getDelegatedTask();
        while (task != null) {
            task.run();
            task = engine.getDelegatedTask();
        }
    }

    private void finishPostHandshakeIfNeeded(HandshakeStatus hs) throws IOException {
        HandshakeStatus status = hs;
        while (status == HandshakeStatus.NEED_TASK || status == HandshakeStatus.NEED_WRAP) {
            if (status == HandshakeStatus.NEED_TASK) {
                runDelegatedTasks();
                status = engine.getHandshakeStatus();
            } else {
                status = wrapHandshake();
            }
        }
    }

    private int readAppData(byte[] dst, int off, int len) throws IOException {
        if (len == 0) {
            return 0;
        }
        TlsBuffers b = buffers;
        if (b == null) {
            return -1;
        }
        if (b.appIn.hasRemaining()) {
            int take = Math.min(len, b.appIn.remaining());
            b.appIn.get(dst, off, take);
            return take;
        }
        if (eof) {
            return -1;
        }
        while (true) {
            if (!b.netIn.hasRemaining()) {
                if (!fillNetIn(b)) {
                    eof = true;
                    return -1;
                }
            }
            b.appIn.compact();
            SSLEngineResult result = engine.unwrap(b.netIn, b.appIn);
            b.appIn.flip();
            if (result.getStatus() == Status.OK
                    && result.getHandshakeStatus() != HandshakeStatus.NOT_HANDSHAKING) {
                finishPostHandshakeIfNeeded(result.getHandshakeStatus());
            }
            switch (result.getStatus()) {
                case OK -> {
                    if (b.appIn.hasRemaining()) {
                        int take = Math.min(len, b.appIn.remaining());
                        b.appIn.get(dst, off, take);
                        return take;
                    }
                    // Consumed non-application TLS record (e.g. TLS 1.3 NewSessionTicket); keep reading.
                }
                case BUFFER_UNDERFLOW -> {
                    if (!fillNetIn(b)) {
                        eof = true;
                        return -1;
                    }
                }
                case BUFFER_OVERFLOW -> growAppInBuf(b);
                case CLOSED -> {
                    eof = true;
                    if (b.appIn.hasRemaining()) {
                        int take = Math.min(len, b.appIn.remaining());
                        b.appIn.get(dst, off, take);
                        return take;
                    }
                    return -1;
                }
            }
        }
    }

    private void writeAppData(byte[] src, int off, int len) throws IOException {
        if (len == 0) {
            return;
        }
        TlsBuffers b = buffers;
        if (b == null) {
            throw new SSLException("TLS stream is closed");
        }
        int pos = off;
        int remaining = len;
        while (remaining > 0) {
            int chunk = Math.min(remaining, b.appOut.capacity());
            b.appOut.clear();
            b.appOut.put(src, pos, chunk);
            b.appOut.flip();
            pos += chunk;
            remaining -= chunk;
            while (b.appOut.hasRemaining()) {
                b.netOut.clear();
                SSLEngineResult result = engine.wrap(b.appOut, b.netOut);
                if (result.getStatus() == Status.BUFFER_OVERFLOW) {
                    b.netOut = ByteBuffer.allocateDirect(Math.max(b.netOut.capacity() * 2,
                            engine.getSession().getPacketBufferSize()));
                    continue;
                }
                if (result.getStatus() == Status.CLOSED) {
                    throw new SSLException("TLS engine is closed");
                }
                flushNetOut(b, false);
                HandshakeStatus hs = result.getHandshakeStatus();
                if (hs == HandshakeStatus.NEED_TASK) {
                    runDelegatedTasks();
                } else if (hs == HandshakeStatus.NEED_UNWRAP || hs == HandshakeStatus.NEED_UNWRAP_AGAIN) {
                    unwrapHandshake();
                } else if (result.bytesConsumed() == 0 && result.bytesProduced() == 0) {
                    throw new SSLException("TLS engine made no progress during write: " + hs);
                }
            }
        }
    }

    private static boolean isSniHostname(String host) {
        if (host == null || host.isEmpty() || host.indexOf(':') >= 0) {
            return false;
        }
        // RFC 6066 §3 / Conscrypt AddressUtils: SNI requires a dotted DNS hostname (not "localhost"
        // or literal IPv4/IPv6 addresses).
        int dot = host.indexOf('.');
        if (dot <= 0 || dot == host.length() - 1) {
            return false;
        }
        boolean allDigitsOrDots = true;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if ((c < '0' || c > '9') && c != '.') {
                allDigitsOrDots = false;
                break;
            }
        }
        return !allDigitsOrDots;
    }

    private final class TlsInputStream extends InputStream {
        private final byte[] singleByte = new byte[1];

        @Override
        public int read() throws IOException {
            int n = readAppData(singleByte, 0, 1);
            return n == -1 ? -1 : singleByte[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return readAppData(b, off, len);
        }
    }

    private final class TlsOutputStream extends OutputStream {
        private final byte[] singleByte = new byte[1];

        @Override
        public void write(int b) throws IOException {
            singleByte[0] = (byte) b;
            writeAppData(singleByte, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            writeAppData(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            rawOut.flush();
        }
    }
}
