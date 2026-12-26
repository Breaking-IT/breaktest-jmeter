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

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.core5.util.VersionInfo;
import org.apache.jmeter.protocol.http.control.CookieManager;
import org.apache.jmeter.protocol.http.control.Header;
import org.apache.jmeter.protocol.http.control.HeaderManager;
import org.apache.jmeter.protocol.http.sampler.DirectHttp11Connection.UserPool;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerBase.ResponseProcessingMode;
import org.apache.jmeter.protocol.http.sampler.hc.LazyLayeredConnectionSocketFactoryHC5;
import org.apache.jmeter.protocol.http.util.HTTPArgument;
import org.apache.jmeter.protocol.http.util.HTTPConstants;
import org.apache.jmeter.samplers.ResponseDecoderRegistry;
import org.apache.jmeter.testelement.property.CollectionProperty;
import org.apache.jmeter.testelement.property.JMeterProperty;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterThread;
import org.apache.jmeter.util.JMeterUtils;
import org.apache.jmeter.util.JsseSSLManager;
import org.apache.jmeter.util.SSLManager;
import org.apache.jorphan.io.DirectAccessByteArrayOutputStream;
import org.apache.jorphan.util.JOrphanUtils;
import org.apache.jorphan.util.StringUtilities;

/**
 * Low-overhead blocking HTTP/1.1 client over direct {@link Socket}/{@link DirectTlsStream} streams
 * for virtual-thread execution. Keeps connections and TLS contexts strictly isolated per
 * {@link JMeterThread} virtual user, while bypassing Apache HttpClient 5's per-request pipeline
 * (header parsing, route/pool machinery, and intermediate buffer copies) on eligible direct
 * HTTP/1.1 requests.
 */
final class DirectHttp11Client {

    static final String ENABLED_PROP = "httpsampler.hc5.direct_http11"; //$NON-NLS-1$
    private static final boolean DEFAULT_ENABLED = JMeterUtils.getPropDefault(ENABLED_PROP, true);

    private static final int MAX_HEADER_BLOCK_BYTES = 1024 * 1024;
    private static final int MAX_PREALLOCATE_BYTES =
            JMeterUtils.getPropDefault("httpsampler.max_preallocate_size", 1024 * 1024); //$NON-NLS-1$

    private static final byte[] EMPTY_BYTES = new byte[0];
    private static final byte[] HTTP_1_1_SUFFIX = " HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HOST_PREFIX = "Host: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONN_KEEP_ALIVE = "Connection: keep-alive\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONN_CLOSE = "Connection: close\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COOKIE_PREFIX = "Cookie: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONTENT_LENGTH_PREFIX = "Content-Length: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONTENT_TYPE_FORM =
            ("Content-Type: " + HTTPConstants.APPLICATION_X_WWW_FORM_URLENCODED + "\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONTENT_TYPE_TEXT_PREFIX =
            "Content-Type: text/plain; charset=".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ACCEPT_SSE_LINE =
            "Accept: text/event-stream\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CACHE_CONTROL_NO_CACHE_LINE =
            "Cache-Control: no-cache\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] DEFAULT_USER_AGENT_LINE =
            ("User-Agent: " + VersionInfo.getSoftwareInfo(
                    "Apache-HttpClient", "org.apache.hc.client5", HttpClientBuilder.class) + "\r\n")
                    .getBytes(StandardCharsets.US_ASCII);

    private static final String[] STATUS_CODE_STRINGS = new String[600];
    static {
        for (int i = 100; i < STATUS_CODE_STRINGS.length; i++) {
            STATUS_CODE_STRINGS[i] = Integer.toString(i);
        }
    }

    private static final ConcurrentHashMap<JMeterThread, UserPool> POOLS_PER_USER = new ConcurrentHashMap<>();
    private static final ThreadLocal<UserPool> THREAD_LOCAL_POOL = ThreadLocal.withInitial(UserPool::new);

    private DirectHttp11Client() {
    }

    /**
     * Checks whether a request can be executed directly without falling back to Apache HttpClient 5.
     */
    static boolean isEligible(
            HTTPSamplerBase base,
            URL url,
            String method,
            boolean areFollowingRedirect) {
        if (!DEFAULT_ENABLED || base.isHttp10Protocol() || base.getAutoRedirects()) {
            return false;
        }
        String scheme = url.getProtocol();
        if (!HTTPConstants.PROTOCOL_HTTPS.equalsIgnoreCase(scheme)
                && !HTTPConstants.PROTOCOL_HTTP.equalsIgnoreCase(scheme)) {
            return false;
        }
        if (HTTPHCAbstractImpl.PROXY_DEFINED
                || !StringUtilities.isBlank(base.getProxyHost())
                || base.getProxyPortInt() > 0) {
            return false;
        }
        if (base.getAuthManager() != null || base.getCacheManager() != null || base.getDNSResolver() != null) {
            return false;
        }
        if (HTTPHCAbstractImpl.CPS_HTTP > 0 || JsseSSLManager.CPS > 0
                || LazyLayeredConnectionSocketFactoryHC5.hasCustomSocketSettings()
                || base.getClientCertificateConfig() != null
                || !StringUtilities.isBlank(base.getIpSource())
                || HTTPHCAbstractImpl.localAddress != null) {
            return false;
        }
        var context = JMeterContextService.getContext();
        // Choose HC5 before the first sequential request so parallel branches can reuse
        // its connection and share the same per-user route limit and lease timeout.
        JMeterThread owner = context.getThread();
        if (base.isConcurrentDwn() || context.isRecording() || context.isParallelWorker()
                || (owner != null && owner.hasConcurrentControllers())
                || base.getMaxConnectionsPerHost() > 0 || base.getConnectionAvailabilityTimeout() >= 0) {
            return false;
        }
        return isSupportedMethodAndBody(base, method, areFollowingRedirect);
    }

    private static boolean isSupportedMethodAndBody(HTTPSamplerBase base, String method, boolean areFollowingRedirect) {
        if (HTTPConstants.GET.equals(method)) {
            return areFollowingRedirect
                    || (!base.getSendParameterValuesAsPostBody()
                            && (base.hasEnabledArguments() || !base.getSendFileAsPostBody()));
        }
        if (HTTPConstants.HEAD.equals(method)
                || HTTPConstants.OPTIONS.equals(method)
                || HTTPConstants.TRACE.equals(method)) {
            return true;
        }
        if (HTTPConstants.DELETE.equals(method)) {
            return !base.hasRequestBody();
        }
        if (HTTPConstants.POST.equals(method)
                || HTTPConstants.PUT.equals(method)
                || HTTPConstants.PATCH.equals(method)) {
            if (!base.hasRequestBody()) {
                return true;
            }
            if (base.getUseMultipart() || (!base.hasEnabledArguments() && base.getSendFileAsPostBody())) {
                return false;
            }
            return base.getSendParameterValuesAsPostBody() && base.getHTTPFileCount() == 0;
        }
        return false;
    }

    static void closeCurrentUserConnections() {
        JMeterThread owner = JMeterContextService.getContext().getThread();
        if (owner == null) {
            THREAD_LOCAL_POOL.get().closeAll();
            return;
        }
        UserPool pool = POOLS_PER_USER.get(owner);
        if (pool != null) {
            pool.closeAll();
        }
    }

    static void closeThreadLocalConnections() {
        THREAD_LOCAL_POOL.get().closeAll();
    }

    /** Transfers this flow's direct HTTP/1.1 pool to its SSE reader, without transferring ownership. */
    static Runnable borrowUserPoolForSse() {
        UserPool pool = currentUserPool();
        // Engine-owned virtual users clean up their direct pool via JMeterThread cleanup hooks;
        // only standalone/non-thread SSE flows need SseSessions to close the pool on teardown.
        if (JMeterContextService.getContext().getThread() == null) {
            org.apache.jmeter.protocol.sse.SseSessions.current().registerTransportCleanup(
                    pool, pool::closeAll);
        }
        return () -> THREAD_LOCAL_POOL.set(pool);
    }

    static void clearBorrowedThreadLocalPool() {
        THREAD_LOCAL_POOL.remove();
    }

    static UserPool currentUserPool() {
        JMeterThread owner = JMeterContextService.getContext().getThread();
        if (owner == null) {
            return THREAD_LOCAL_POOL.get();
        }
        UserPool existing = POOLS_PER_USER.get(owner);
        if (existing != null) {
            return existing;
        }
        return POOLS_PER_USER.computeIfAbsent(owner, ignored -> {
            Runnable cleanup = () -> {
                UserPool pool = POOLS_PER_USER.remove(owner);
                if (pool != null) {
                    pool.closeAll();
                }
            };
            owner.registerThreadCleanup(DirectHttp11Client.class, cleanup);
            // A new virtual user must never reuse the previous user's sockets or TLS sessions.
            owner.registerUserCleanup(DirectHttp11Client.class, cleanup);
            return new UserPool();
        });
    }

    @SuppressWarnings("PMD.AvoidCatchingThrowable")
    static HTTPSampleResult sample(
            HTTPHC5Impl ownerImpl,
            HTTPSamplerBase base,
            URL url,
            String method,
            boolean areFollowingRedirect,
            int frameDepth,
            boolean disableDefaultUa,
            int idleTimeoutMs,
            int validateAfterInactivityMs,
            int timeToLiveMs,
            int retryCount,
            boolean requestSentRetryEnabled) {
        HTTPSampleResult res = ownerImpl.createSampleResult(url, method);
        boolean https = HTTPConstants.PROTOCOL_HTTPS.equalsIgnoreCase(url.getProtocol());
        String host = url.getHost();
        int port = url.getPort();
        int defaultPort = https ? HTTPConstants.DEFAULT_HTTPS_PORT : HTTPConstants.DEFAULT_HTTP_PORT;
        int effectivePort = port > 0 ? port : defaultPort;

        // Shared reset closes BOTH direct and HC5 classic pools, clears USER_TOKEN, and resets SSL.
        HTTPHC5Impl.resetCurrentUserStateIfNeeded(JMeterContextService.getContext().getVariables());

        String requestTarget;
        try {
            requestTarget = asciiRequestTarget(ownerImpl.toUri(url));
        } catch (URISyntaxException e) {
            res.sampleStart();
            res.sampleEnd();
            ownerImpl.errorResult(e, res);
            return res;
        }

        byte[] bodyBytes = null;
        String bodyString = null;
        Charset bodyCharset = null;
        if (canHaveDirectBody(method) && base.hasRequestBody()) {
            try {
                String contentEncoding = base.getContentEncoding();
                StringBuilder sb = new StringBuilder();
                for (JMeterProperty prop : base.getArguments().getEnabledArguments()) {
                    HTTPArgument arg = (HTTPArgument) prop.getObjectValue();
                    sb.append(arg.getEncodedValue(contentEncoding));
                }
                bodyString = sb.toString();
                bodyCharset = StringUtilities.isEmpty(contentEncoding)
                        ? StandardCharsets.ISO_8859_1 : Charset.forName(contentEncoding);
                bodyBytes = bodyString.getBytes(bodyCharset);
                res.setQueryString(bodyString);
            } catch (Exception e) {
                res.sampleStart();
                res.sampleEnd();
                ownerImpl.errorResult(e, res);
                return res;
            }
        }

        res.sampleStart();

        UserPool pool = currentUserPool();
        DirectHttp11Connection conn = null;
        boolean keepConnection = false;
        boolean deferredHeaders = ownerImpl.deferDiagnosticHeaders();
        byte[] capturedRequestHeaderLines = null;
        int capturedRequestHeaderCount = 0;
        int capturedRequestHeaderNormLen = 0;

        try {
            boolean sse = base instanceof HTTPSamplerProxy proxy && proxy.isSseEnabled();
            boolean useKeepAlive = base.getUseKeepAlive();
            int connectTimeoutMs = Math.max(0, base.getConnectTimeout());
            int responseTimeoutMs = Math.max(0, base.getResponseTimeout());
            CookieManager cookieManager = base.getCookieManager();
            HeaderManager headerManager = ownerImpl.getHeaderManager();
            String cookieHeader = cookieManager != null ? cookieManager.getCookieHeaderForURL(url) : null;

            boolean canRetryStale = !sse && retryCount > 0 && (requestSentRetryEnabled || isIdempotent(method));
            int maxAttempts = canRetryStale ? (1 + retryCount) : 1;
            ParsedResponse parsed = null;
            boolean userRequestedClose = false;

            for (int attempt = 0; attempt < maxAttempts; attempt++) {
                boolean reused = false;
                conn = pool.borrow(https, host, effectivePort, validateAfterInactivityMs);
                if (conn != null) {
                    reused = true;
                } else {
                    conn = openConnection(https, host, effectivePort, connectTimeoutMs, responseTimeoutMs,
                            timeToLiveMs, ownerImpl);
                    res.connectEnd();
                }

                ownerImpl.setActiveDirectSocket(conn.socket);
                if (reused) {
                    conn.ensureSoTimeout(responseTimeoutMs);
                }

                // Serialize headers into the reusable connection buffer.
                RequestWriteInfo writeInfo = writeRequest(
                        conn, requestTarget, method, host, port, defaultPort,
                        useKeepAlive, disableDefaultUa, sse, headerManager, cookieHeader,
                        bodyBytes, bodyCharset, base.hasRequestBody());
                userRequestedClose = writeInfo.userRequestedClose;

                if (attempt == 0) {
                    if (StringUtilities.isNotEmpty(cookieHeader)) {
                        res.setCookies(cookieHeader);
                    } else if (writeInfo.manualCookie != null) {
                        res.setCookies(writeInfo.manualCookie);
                    } else {
                        res.setCookies("");
                    }
                }
                capturedRequestHeaderLines = writeInfo.rawNonCookieHeaders;
                capturedRequestHeaderCount = writeInfo.nonCookieHeaderCount;
                capturedRequestHeaderNormLen = writeInfo.nonCookieHeaderNormLen;

                int bodyLength = bodyBytes == null ? 0 : bodyBytes.length;
                // Coalesce small writes without growing the pooled buffer to the size of an upload.
                boolean separateBody = bodyLength > conn.writeBuf.length - conn.writePos;
                if (!separateBody && bodyLength > 0) {
                    conn.appendBytes(bodyBytes);
                }
                try {
                    conn.out.write(conn.writeBuf, 0, conn.writePos);
                    if (separateBody) {
                        conn.out.write(bodyBytes);
                    }
                    conn.out.flush();
                } catch (IOException writeFailure) {
                    conn.closeQuietly();
                    conn = null;
                    if (reused && canRetryStale && attempt + 1 < maxAttempts && !ownerImpl.isDirectInterrupted()) {
                        continue;
                    }
                    throw writeFailure;
                }

                res.setSentBytes((long) conn.writePos + (separateBody ? bodyLength : 0));

                try {
                    parsed = readStatusAndHeaders(conn, cookieManager != null);
                    break;
                } catch (StaleConnectionException stale) {
                    conn.closeQuietly();
                    conn = null;
                    if (reused && canRetryStale && attempt + 1 < maxAttempts && !ownerImpl.isDirectInterrupted()) {
                        continue;
                    }
                    throw stale.cause;
                }
            }

            if (parsed == null) {
                throw new EOFException("Connection closed before HTTP status line");
            }

            // Capture request headers (deferred by default).
            if (deferredHeaders) {
                res.setDeferredRequestHeaders(new DeferredHttpHeaders(
                        capturedRequestHeaderLines, capturedRequestHeaderCount, capturedRequestHeaderNormLen));
            } else {
                res.setRequestHeaders(new DeferredHttpHeaders(
                        capturedRequestHeaderLines, capturedRequestHeaderCount, capturedRequestHeaderNormLen).text());
            }

            if (parsed.contentType != null) {
                res.setContentType(parsed.contentType);
                res.setEncodingAndType(parsed.contentType);
            }
            int statusCode = parsed.statusCode;
            String statusCodeStr = statusCode >= 100 && statusCode < STATUS_CODE_STRINGS.length
                    ? STATUS_CODE_STRINGS[statusCode] : Integer.toString(statusCode);
            res.setResponseCode(statusCodeStr);
            res.setProtocolVersion(parsed.protocolVersion);
            if (conn.tlsProtocol != null) {
                res.setTlsVersion(conn.tlsProtocol);
            }
            boolean successful = base.isSuccessCode(statusCode);
            if (HTTPHC5Impl.shouldRecordNetworkEndpoints(successful)) {
                res.setLocalEndpoint(conn.localEndpoint());
                res.setDestinationEndpoint(conn.remoteEndpoint());
            }

            if (sse) {
                captureResponseHeaders(res, parsed, deferredHeaders);
                saveCookies(cookieManager, parsed, res.getURL());
            }

            // Read response body according to ResponseProcessingMode (or delegate stream to SSE reader).
            long bodyRead;
            if (sse) {
                bodyRead = readSseResponseBody(ownerImpl, conn, res, method, statusCode, parsed);
            } else {
                ResponseProcessingMode mode = base.effectiveResponseProcessingMode();
                int maxStore = base.maxBytesToStorePerRequest();
                bodyRead = readResponseBody(conn, res, method, statusCode, parsed, mode, maxStore);
            }

            res.sampleEnd();

            res.setResponseMessage(parsed.reasonPhrase);
            res.setSuccessful(successful);
            captureResponseHeaders(res, parsed, deferredHeaders);

            if (res.isRedirect()) {
                if (parsed.location == null) {
                    res.setHeadersSize(0);
                    throw new IllegalArgumentException(
                            "Missing location header in redirect for " + requestTarget);
                }
                res.setRedirectLocation(parsed.location);
            }

            res.setBodySize(bodyRead);

            if (!sse) {
                saveCookies(cookieManager, parsed, res.getURL());
            }

            // Determine whether this connection can be returned to the user's pool.
            keepConnection = !sse && statusCode != 101 && useKeepAlive && !userRequestedClose
                    && parsed.serverKeepAlive && !parsed.closeDelimited;
            if (keepConnection) {
                conn.updateIdleDeadline(parsed.keepAliveTimeoutSeconds, idleTimeoutMs);
                pool.release(conn);
                conn = null; // Ownership returned to pool
            }

            // Follow redirects and download embedded resources if configured.
            res = base.resultProcessing(areFollowingRedirect, frameDepth, res);
            return res;
        } catch (IOException e) {
            if (res.getEndTime() == 0) {
                res.sampleEnd();
            }
            if (capturedRequestHeaderLines != null && res.getRequestHeaders().isEmpty()) {
                res.setRequestHeaders(new DeferredHttpHeaders(
                        capturedRequestHeaderLines, capturedRequestHeaderCount, capturedRequestHeaderNormLen).text());
            }
            if (conn != null && HTTPHC5Impl.shouldRecordNetworkEndpoints(false)) {
                res.setLocalEndpoint(conn.localEndpoint());
                res.setDestinationEndpoint(conn.remoteEndpoint());
            }
            IOException reported = ownerImpl.isDirectInterrupted()
                    ? new InterruptedIOException(e.getMessage()) : e;
            ownerImpl.errorResult(reported, res);
            return res;
        } catch (RuntimeException | GeneralSecurityException e) {
            if (res.getEndTime() == 0) {
                res.sampleEnd();
            }
            if (conn != null && HTTPHC5Impl.shouldRecordNetworkEndpoints(false)) {
                res.setLocalEndpoint(conn.localEndpoint());
                res.setDestinationEndpoint(conn.remoteEndpoint());
            }
            ownerImpl.errorResult(e, res);
            return res;
        } finally {
            ownerImpl.setActiveDirectSocket(null);
            if (conn != null && !keepConnection) {
                conn.closeQuietly();
            }
        }
    }

    private static boolean canHaveDirectBody(String method) {
        return HTTPConstants.POST.equals(method)
                || HTTPConstants.PUT.equals(method)
                || HTTPConstants.PATCH.equals(method);
    }

    private static boolean isIdempotent(String method) {
        return HTTPConstants.GET.equals(method)
                || HTTPConstants.HEAD.equals(method)
                || HTTPConstants.OPTIONS.equals(method)
                || HTTPConstants.TRACE.equals(method)
                || HTTPConstants.PUT.equals(method)
                || HTTPConstants.DELETE.equals(method);
    }

    private static DirectHttp11Connection openConnection(
            boolean https,
            String host,
            int port,
            int connectTimeoutMs,
            int responseTimeoutMs,
            int timeToLiveMs,
            HTTPHC5Impl ownerImpl) throws IOException, GeneralSecurityException {
        Socket raw = new Socket();
        raw.setTcpNoDelay(true);
        ownerImpl.setActiveDirectSocket(raw);
        boolean success = false;
        try {
            raw.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            if (responseTimeoutMs > 0) {
                raw.setSoTimeout(responseTimeoutMs);
            }
            InputStream in;
            OutputStream out;
            DirectTlsStream tls = null;
            String tlsProtocol = null;
            if (https) {
                SSLContext sslContext = ((JsseSSLManager) SSLManager.getInstance()).getEngineContext();
                // Drive SSLEngine directly over the plain JDK socket so blocking I/O never runs
                // inside ConscryptEngineSocket's synchronized readLock (prevents JDK 21 pinning).
                tls = DirectTlsStream.connect(sslContext, raw, host, port);
                in = tls.inputStream();
                out = tls.outputStream();
                tlsProtocol = tls.tlsProtocol();
            } else {
                in = raw.getInputStream();
                out = raw.getOutputStream();
            }
            long ttlDeadline = timeToLiveMs > 0
                    ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeToLiveMs) : Long.MAX_VALUE;
            DirectHttp11Connection dc = new DirectHttp11Connection(
                    https, host, port, raw, in, out, tls, tlsProtocol, responseTimeoutMs, ttlDeadline);
            success = true;
            return dc;
        } finally {
            if (!success) {
                JOrphanUtils.closeQuietly(raw);
            }
        }
    }

    static String asciiRequestTarget(URI uri) {
        String rawPath = uri.getRawPath();
        String rawQuery = uri.getRawQuery();
        if (isPureAsciiTarget(rawPath) && isPureAsciiTarget(rawQuery)) {
            if (rawPath == null || rawPath.isEmpty()) {
                return rawQuery == null ? "/" : "/?" + rawQuery;
            }
            return rawQuery == null ? rawPath : rawPath + "?" + rawQuery;
        }
        // Non-ASCII characters present: parse the percent-encoded ASCII URI cleanly.
        URI asciiUri = URI.create(uri.toASCIIString());
        String path = asciiUri.getRawPath();
        String query = asciiUri.getRawQuery();
        if (path == null || path.isEmpty()) {
            return query == null ? "/" : "/?" + query;
        }
        return query == null ? path : path + "?" + query;
    }

    private static boolean isPureAsciiTarget(String s) {
        if (s == null) {
            return true;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static final class RequestWriteInfo {
        final byte[] rawNonCookieHeaders;
        final int nonCookieHeaderCount;
        final int nonCookieHeaderNormLen;
        final String manualCookie;
        final boolean userRequestedClose;

        RequestWriteInfo(byte[] rawNonCookieHeaders, int nonCookieHeaderCount,
                int nonCookieHeaderNormLen, String manualCookie, boolean userRequestedClose) {
            this.rawNonCookieHeaders = rawNonCookieHeaders;
            this.nonCookieHeaderCount = nonCookieHeaderCount;
            this.nonCookieHeaderNormLen = nonCookieHeaderNormLen;
            this.manualCookie = manualCookie;
            this.userRequestedClose = userRequestedClose;
        }
    }

    private static RequestWriteInfo writeRequest(
            DirectHttp11Connection conn,
            String requestTarget,
            String method,
            String host,
            int port,
            int defaultPort,
            boolean useKeepAlive,
            boolean disableDefaultUa,
            boolean sse,
            HeaderManager headerManager,
            String cookieHeader,
            byte[] bodyBytes,
            Charset bodyCharset,
            boolean hasRequestBody) {
        conn.writePos = 0;

        // Request line: METHOD SP request-target SP HTTP/1.1 CRLF
        conn.appendAscii(method);
        conn.appendByte((byte) ' ');
        conn.appendAscii(requestTarget);
        conn.appendBytes(HTTP_1_1_SUFFIX);

        int headersStart = conn.writePos;
        int nonCookieCount = 0;
        boolean hasHostHeader = false;
        boolean hasUserAgentHeader = false;
        boolean hasContentTypeHeader = false;
        boolean hasAcceptHeader = false;
        boolean userRequestedClose = false;
        String manualCookie = null;

        // First scan HeaderManager (if present) for Host / User-Agent / Content-Type / Accept.
        CollectionProperty headerProps = headerManager != null ? headerManager.getHeaders() : null;
        if (headerProps != null && !headerProps.isEmpty()) {
            for (JMeterProperty prop : headerProps) {
                Header h = (Header) prop.getObjectValue();
                String name = h.getName();
                if (HTTPConstants.HEADER_HOST.equalsIgnoreCase(name)) {
                    hasHostHeader = true;
                } else if ("User-Agent".equalsIgnoreCase(name)) {
                    hasUserAgentHeader = true;
                } else if ("Accept".equalsIgnoreCase(name)) {
                    hasAcceptHeader = true;
                } else if (HTTPConstants.HEADER_CONTENT_TYPE.equalsIgnoreCase(name)) {
                    if (StringUtilities.isNotEmpty(h.getValue())) {
                        hasContentTypeHeader = true;
                    }
                }
            }
        }

        // Default Connection header (matching HTTPHC5Impl.setupRequest order).
        conn.appendBytes(useKeepAlive ? CONN_KEEP_ALIVE : CONN_CLOSE);
        nonCookieCount++;

        // Host header (auto-generated unless provided by HeaderManager).
        if (!hasHostHeader) {
            conn.appendBytes(HOST_PREFIX);
            conn.appendAscii(host);
            if (port != -1 && port != defaultPort) {
                conn.appendByte((byte) ':');
                conn.appendInt(port);
            }
            conn.appendCrlf();
            nonCookieCount++;
        }

        // User-Agent header (matching HC5 default unless disabled or overridden).
        if (!disableDefaultUa && !hasUserAgentHeader) {
            conn.appendBytes(DEFAULT_USER_AGENT_LINE);
            nonCookieCount++;
        }

        // Custom headers from HeaderManager (excluding Content-Length; deferring manual Cookie).
        if (headerProps != null && !headerProps.isEmpty()) {
            for (JMeterProperty prop : headerProps) {
                Header h = (Header) prop.getObjectValue();
                String name = h.getName();
                if (HTTPConstants.HEADER_CONTENT_LENGTH.equalsIgnoreCase(name)) {
                    continue;
                }
                if (sse && "Cache-Control".equalsIgnoreCase(name)) {
                    continue;
                }
                String value = h.getValue();
                if (HTTPConstants.HEADER_COOKIE.equalsIgnoreCase(name)) {
                    if (cookieHeader == null) {
                        manualCookie = manualCookie == null ? value : manualCookie + "; " + value;
                    }
                    continue;
                }
                if (HTTPConstants.HEADER_HOST.equalsIgnoreCase(name)) {
                    writeNormalizedHostHeader(conn, value, port, defaultPort);
                } else {
                    if (HTTPConstants.HEADER_CONNECTION.equalsIgnoreCase(name)
                            && containsCloseToken(value)) {
                        userRequestedClose = true;
                    }
                    conn.appendHeaderName(name);
                    conn.appendColonSpace();
                    conn.appendHeaderValue(value);
                    conn.appendCrlf();
                }
                nonCookieCount++;
            }
        }

        if (sse) {
            if (!hasAcceptHeader) {
                conn.appendBytes(ACCEPT_SSE_LINE);
                nonCookieCount++;
            }
            conn.appendBytes(CACHE_CONTROL_NO_CACHE_LINE);
            nonCookieCount++;
        }

        // Content-Type & Content-Length for entity-enclosing requests.
        if (bodyBytes != null) {
            if (!hasContentTypeHeader) {
                if (HTTPHC5Impl.ADD_CONTENT_TYPE_TO_POST_IF_MISSING) {
                    conn.appendBytes(CONTENT_TYPE_FORM);
                } else {
                    conn.appendBytes(CONTENT_TYPE_TEXT_PREFIX);
                    conn.appendAscii((bodyCharset != null ? bodyCharset : StandardCharsets.ISO_8859_1).name());
                    conn.appendCrlf();
                }
                nonCookieCount++;
            }
            conn.appendBytes(CONTENT_LENGTH_PREFIX);
            conn.appendInt(bodyBytes.length);
            conn.appendCrlf();
            nonCookieCount++;
        } else if (canHaveDirectBody(method) && !hasRequestBody) {
            conn.appendBytes(CONTENT_LENGTH_PREFIX);
            conn.appendByte((byte) '0');
            conn.appendCrlf();
            nonCookieCount++;
        }

        int nonCookieEnd = conn.writePos;
        int nonCookieWireLen = nonCookieEnd - headersStart;
        byte[] rawNonCookie = Arrays.copyOfRange(conn.writeBuf, headersStart, nonCookieEnd);
        int nonCookieNormLen = nonCookieWireLen - nonCookieCount;

        // Cookie header is written after nonCookieEnd so it is never captured in requestHeaders.
        String effectiveCookie = cookieHeader != null ? cookieHeader : manualCookie;
        if (effectiveCookie != null) {
            conn.appendBytes(COOKIE_PREFIX);
            conn.appendHeaderValue(effectiveCookie);
            conn.appendCrlf();
        }

        conn.appendCrlf();

        return new RequestWriteInfo(
                rawNonCookie, nonCookieCount, nonCookieNormLen, manualCookie, userRequestedClose);
    }

    private static boolean containsCloseToken(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        int len = value.length();
        int i = 0;
        while (i < len) {
            while (i < len && (value.charAt(i) == ' ' || value.charAt(i) == '\t' || value.charAt(i) == ',')) {
                i++;
            }
            int start = i;
            while (i < len && value.charAt(i) != ',' && value.charAt(i) != ' ' && value.charAt(i) != '\t') {
                i++;
            }
            if (i - start == 5 && value.regionMatches(true, start, "close", 0, 5)) {
                return true;
            }
        }
        return false;
    }

    private static void writeNormalizedHostHeader(DirectHttp11Connection conn, String value, int urlPort, int defaultPort) {
        int colon = value.lastIndexOf(':');
        String hostPart = value;
        int effectivePort = urlPort;
        if (colon > 0 && value.indexOf(']') < colon) {
            boolean allDigits = colon + 1 < value.length();
            for (int i = colon + 1; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c < '0' || c > '9') {
                    allDigits = false;
                    break;
                }
            }
            if (allDigits) {
                effectivePort = Integer.parseInt(value, colon + 1, value.length(), 10);
                hostPart = value.substring(0, colon);
            }
        }
        conn.appendBytes(HOST_PREFIX);
        conn.appendHeaderValue(hostPart);
        if (effectivePort != -1 && effectivePort != defaultPort) {
            conn.appendByte((byte) ':');
            conn.appendInt(effectivePort);
        }
        conn.appendCrlf();
    }

    private static final class StaleConnectionException extends Exception {
        private static final long serialVersionUID = 1L;
        final IOException cause;

        StaleConnectionException(IOException cause) {
            super(null, cause, false, false);
            this.cause = cause;
        }
    }

    private static final class ParsedResponse {
        String protocolVersion;
        int statusCode;
        String reasonPhrase;
        String contentType;
        String contentEncoding;
        String location;
        long contentLength = -1;
        boolean chunked;
        boolean serverKeepAlive;
        boolean closeDelimited;
        int keepAliveTimeoutSeconds = -1;
        List<String> setCookies;
        byte[] rawHeaderLines;
        int headerCount;
        int normalizedHeaderChars;
        int wireHeaderBytes;
    }

    private static ParsedResponse readStatusAndHeaders(DirectHttp11Connection conn, boolean captureSetCookie)
            throws IOException, StaleConnectionException {
        boolean firstRead = true;
        while (true) {
            // Compact any unread bytes (usually 0) to start of readBuf.
            if (conn.readPos > 0) {
                int remaining = conn.readLimit - conn.readPos;
                if (remaining > 0) {
                    System.arraycopy(conn.readBuf, conn.readPos, conn.readBuf, 0, remaining);
                }
                conn.readPos = 0;
                conn.readLimit = remaining;
            }

            // Fill until we have the full header block ending with CRLFCRLF (or LFLF).
            int headerBlockEnd = -1;
            int headerLinesEnd = -1;
            while (true) {
                int found = findHeaderTerminator(conn.readBuf, conn.readLimit);
                if (found >= 0) {
                    headerBlockEnd = found & 0x3FFFFFFF;
                    int terminatorLen = (found >>> 30) == 2 ? 2 : 4;
                    headerLinesEnd = headerBlockEnd - (terminatorLen / 2);
                    break;
                }
                if (conn.readLimit == conn.readBuf.length) {
                    if (conn.readBuf.length >= MAX_HEADER_BLOCK_BYTES) {
                        throw new IOException("HTTP response headers exceed " + MAX_HEADER_BLOCK_BYTES + " bytes");
                    }
                    conn.readBuf = Arrays.copyOf(conn.readBuf,
                            Math.min(MAX_HEADER_BLOCK_BYTES, conn.readBuf.length * 2));
                }
                int n;
                try {
                    n = conn.in.read(conn.readBuf, conn.readLimit, conn.readBuf.length - conn.readLimit);
                } catch (SocketException | SSLException se) {
                    if (firstRead && conn.readLimit == 0) {
                        throw new StaleConnectionException(se);
                    }
                    throw se;
                }
                if (n == -1) {
                    if (firstRead && conn.readLimit == 0) {
                        throw new StaleConnectionException(new EOFException("Unexpected end of stream"));
                    }
                    throw new EOFException("Unexpected end of stream while reading HTTP headers");
                }
                firstRead = false;
                conn.readLimit += n;
            }

            byte[] buf = conn.readBuf;
            int lineEnd = findLineEnd(buf, 0, headerLinesEnd);
            if (lineEnd < 0) {
                throw new IOException("Malformed HTTP status line");
            }
            int statusLineLen = stripCr(buf, 0, lineEnd);

            // Parse status line: HTTP/1.x SP DDD [SP reason]
            int sp1 = indexOfByte(buf, 0, statusLineLen, (byte) ' ');
            if (sp1 < 5 || sp1 + 4 > statusLineLen) {
                throw new IOException("Malformed HTTP status line: "
                        + new String(buf, 0, statusLineLen, StandardCharsets.ISO_8859_1));
            }
            String protocolVersion = parseProtocolVersion(buf, 0, sp1);
            int codeStart = sp1 + 1;
            while (codeStart < statusLineLen && buf[codeStart] == ' ') {
                codeStart++;
            }
            if (codeStart + 3 > statusLineLen) {
                throw new IOException("Malformed HTTP status code");
            }
            int statusCode = parseThreeDigitCode(buf, codeStart);
            if (statusCode < 100) {
                throw new IOException("Invalid HTTP status code");
            }

            // Skip 1xx interim responses (e.g. 100 Continue), but never skip 101 Switching Protocols.
            if (statusCode < 200 && statusCode != 101) {
                conn.readPos = headerBlockEnd;
                continue;
            }

            String reasonPhrase;
            int reasonStart = codeStart + 3;
            if (reasonStart < statusLineLen && buf[reasonStart] == ' ') {
                reasonStart++;
                reasonPhrase = parseReasonPhrase(buf, reasonStart, statusLineLen, statusCode);
            } else {
                reasonPhrase = "";
            }

            ParsedResponse parsed = new ParsedResponse();
            parsed.protocolVersion = protocolVersion;
            parsed.statusCode = statusCode;
            parsed.reasonPhrase = reasonPhrase;
            boolean isHttp10 = "HTTP/1.0".equals(protocolVersion);
            boolean sawClose = false;
            boolean sawKeepAlive = false;
            int headerCount = 0;
            int crCount = (lineEnd > 0 && buf[lineEnd - 1] == '\r') ? 1 : 0;

            int pos = lineEnd + 1;
            while (pos < headerLinesEnd) {
                int nextLf = findLineEnd(buf, pos, headerLinesEnd);
                if (nextLf < 0) {
                    nextLf = headerLinesEnd;
                }
                if (nextLf > pos && buf[nextLf - 1] == '\r') {
                    crCount++;
                }
                int cleanEnd = stripCr(buf, pos, nextLf);
                if (cleanEnd > pos) {
                    headerCount++;
                    int colon = indexOfByte(buf, pos, cleanEnd, (byte) ':');
                    if (colon > pos) {
                        int nameLen = colon - pos;
                        int valStart = colon + 1;
                        while (valStart < cleanEnd && (buf[valStart] == ' ' || buf[valStart] == '\t')) {
                            valStart++;
                        }
                        int valEnd = cleanEnd;
                        while (valEnd > valStart && (buf[valEnd - 1] == ' ' || buf[valEnd - 1] == '\t')) {
                            valEnd--;
                        }
                        int valLen = valEnd - valStart;

                        switch (nameLen) {
                            case 8 -> {
                                if (asciiEqIgnoreCase(buf, pos, "location", 8)) {
                                    parsed.location = new String(buf, valStart, valLen, StandardCharsets.ISO_8859_1);
                                }
                            }
                            case 10 -> {
                                if (asciiEqIgnoreCase(buf, pos, "connection", 10)) {
                                    if (containsTokenIgnoreCase(buf, valStart, valEnd, "close")) {
                                        sawClose = true;
                                    }
                                    if (containsTokenIgnoreCase(buf, valStart, valEnd, "keep-alive")) {
                                        sawKeepAlive = true;
                                    }
                                } else if (asciiEqIgnoreCase(buf, pos, "keep-alive", 10)) {
                                    int timeoutSec = parseKeepAliveTimeout(buf, valStart, valEnd);
                                    if (timeoutSec > 0) {
                                        parsed.keepAliveTimeoutSeconds = timeoutSec;
                                    }
                                } else if (captureSetCookie && asciiEqIgnoreCase(buf, pos, "set-cookie", 10)) {
                                    if (parsed.setCookies == null) {
                                        parsed.setCookies = new ArrayList<>(2);
                                    }
                                    parsed.setCookies.add(
                                            new String(buf, valStart, valLen, StandardCharsets.ISO_8859_1));
                                }
                            }
                            case 12 -> {
                                if (asciiEqIgnoreCase(buf, pos, "content-type", 12)) {
                                    parsed.contentType = conn.internContentType(buf, valStart, valLen);
                                }
                            }
                            case 14 -> {
                                if (asciiEqIgnoreCase(buf, pos, "content-length", 14)) {
                                    long cl = parseNonNegativeLong(buf, valStart, valEnd);
                                    if (cl < 0) {
                                        throw new IOException("Invalid Content-Length header");
                                    }
                                    if (parsed.contentLength >= 0 && parsed.contentLength != cl) {
                                        throw new IOException("Conflicting Content-Length headers");
                                    }
                                    parsed.contentLength = cl;
                                }
                            }
                            case 16 -> {
                                if (asciiEqIgnoreCase(buf, pos, "content-encoding", 16)) {
                                    parsed.contentEncoding = internContentEncoding(buf, valStart, valLen);
                                }
                            }
                            case 17 -> {
                                if (asciiEqIgnoreCase(buf, pos, "transfer-encoding", 17)) {
                                    if (containsTokenIgnoreCase(buf, valStart, valEnd, "chunked")) {
                                        parsed.chunked = true;
                                    }
                                }
                            }
                            default -> {
                                // Ignore other headers during fast parse; still captured in rawHeaderLines.
                            }
                        }
                    }
                }
                pos = nextLf + 1;
            }

            // Copy raw header block (status line + header lines, without the trailing blank line).
            parsed.rawHeaderLines = Arrays.copyOf(buf, headerLinesEnd);
            parsed.headerCount = headerCount;
            parsed.normalizedHeaderChars = headerLinesEnd - crCount;
            parsed.wireHeaderBytes = parsed.normalizedHeaderChars + headerCount + 3;
            parsed.serverKeepAlive = isHttp10 ? (sawKeepAlive && !sawClose) : !sawClose;
            if (parsed.chunked && parsed.contentLength >= 0) {
                // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length; close afterward.
                parsed.contentLength = -1;
                parsed.serverKeepAlive = false;
            }

            conn.readPos = headerBlockEnd;
            return parsed;
        }
    }

    private static void captureResponseHeaders(HTTPSampleResult res, ParsedResponse parsed, boolean deferred) {
        if (deferred) {
            res.setDeferredResponseHeaders(new DeferredHttpHeaders(
                    parsed.rawHeaderLines, parsed.headerCount, parsed.normalizedHeaderChars));
            res.setHeadersSize(parsed.wireHeaderBytes);
        } else {
            String hdrText = new DeferredHttpHeaders(
                    parsed.rawHeaderLines, parsed.headerCount, parsed.normalizedHeaderChars).text();
            res.setResponseHeaders(hdrText);
            res.setHeadersSize(parsed.wireHeaderBytes);
        }
    }

    private static void saveCookies(CookieManager cookieManager, ParsedResponse parsed, URL url) {
        if (cookieManager != null && parsed.setCookies != null) {
            for (int i = 0; i < parsed.setCookies.size(); i++) {
                cookieManager.addCookieFromHeader(parsed.setCookies.get(i), url);
            }
        }
    }

    private static long readSseResponseBody(
            HTTPHC5Impl ownerImpl,
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            String method,
            int statusCode,
            ParsedResponse parsed) throws IOException {
        if (HTTPConstants.HEAD.equals(method) || statusCode == 101 || statusCode == 204 || statusCode == 304) {
            res.latencyEnd();
            res.setResponseData(EMPTY_BYTES);
            return 0;
        }
        InputStream stream;
        if (parsed.chunked) {
            stream = new ChunkedConnInputStream(conn);
        } else if (parsed.contentLength >= 0) {
            stream = new BoundedConnInputStream(conn, parsed.contentLength);
        } else {
            parsed.closeDelimited = true;
            stream = new EofConnInputStream(conn);
        }
        try (InputStream bodyStream = stream) {
            org.apache.jorphan.io.CountingInputStream counter =
                    new org.apache.jorphan.io.CountingInputStream(bodyStream);
            ownerImpl.readResponse(res, counter, parsed.contentLength, parsed.contentEncoding);
            return counter.getBytesRead();
        }
    }

    private static long readResponseBody(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            String method,
            int statusCode,
            ParsedResponse parsed,
            ResponseProcessingMode mode,
            int maxBytesToStore) throws IOException {
        // HEAD, 204 No Content, 304 Not Modified never carry a message body.
        if (HTTPConstants.HEAD.equals(method) || statusCode == 101 || statusCode == 204 || statusCode == 304) {
            res.latencyEnd();
            res.setResponseData(EMPTY_BYTES);
            return 0;
        }

        boolean discardBody = mode == ResponseProcessingMode.FETCH_AND_DISCARD
                || (mode == ResponseProcessingMode.STORE_ON_ERROR && statusCode < 400);
        boolean md5Mode = mode == ResponseProcessingMode.CHECKSUM_ENCODED_MD5
                || mode == ResponseProcessingMode.CHECKSUM_DECODED_MD5;

        if (parsed.chunked) {
            return readChunkedBody(conn, res, parsed.contentEncoding, mode, discardBody, md5Mode, maxBytesToStore);
        }

        if (parsed.contentLength >= 0) {
            long cl = parsed.contentLength;
            if (cl == 0) {
                res.latencyEnd();
                res.setResponseData(EMPTY_BYTES);
                return 0;
            }
            if (md5Mode) {
                return readContentLengthMd5(conn, res, cl, parsed.contentEncoding, mode);
            }
            if (discardBody) {
                return discardContentLength(conn, res, cl, parsed.contentEncoding);
            }
            return storeContentLength(conn, res, cl, parsed.contentEncoding, maxBytesToStore);
        }

        // Neither Transfer-Encoding: chunked nor Content-Length: read until EOF.
        parsed.closeDelimited = true;
        if (md5Mode) {
            return readUntilEofMd5(conn, res, parsed.contentEncoding, mode);
        }
        return readUntilEof(conn, res, parsed.contentEncoding, discardBody, maxBytesToStore);
    }

    private static long discardContentLength(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            long contentLength,
            String contentEncoding) throws IOException {
        long remaining = contentLength;
        boolean first = true;
        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            res.latencyEnd();
            first = false;
            int take = (int) Math.min(remaining, buffered);
            conn.readPos += take;
            remaining -= take;
        }
        while (remaining > 0) {
            if (conn.readPos == conn.readLimit) {
                conn.readPos = 0;
                conn.readLimit = 0;
            }
            int toRead = (int) Math.min(remaining, conn.readBuf.length);
            int n = conn.in.read(conn.readBuf, 0, toRead);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            if (first) {
                res.latencyEnd();
                first = false;
            }
            remaining -= n;
        }
        if (conn.readPos == conn.readLimit) {
            conn.readPos = 0;
            conn.readLimit = 0;
        }
        res.setResponseData(EMPTY_BYTES, contentEncoding);
        return contentLength;
    }

    private static long storeContentLength(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            long contentLength,
            String contentEncoding,
            int maxBytesToStore) throws IOException {
        long storeLimit = maxBytesToStore > 0 ? Math.min(contentLength, maxBytesToStore) : contentLength;
        boolean first = true;

        if (storeLimit <= MAX_PREALLOCATE_BYTES) {
            int targetLen = (int) storeLimit;
            byte[] body = new byte[targetLen];
            int offset = 0;

            int buffered = conn.readLimit - conn.readPos;
            if (buffered > 0) {
                res.latencyEnd();
                first = false;
                int take = Math.min(targetLen, buffered);
                System.arraycopy(conn.readBuf, conn.readPos, body, 0, take);
                conn.readPos += take;
                offset += take;
            }

            // Read directly into the final body[] without intermediate buffering copies.
            while (offset < targetLen) {
                int n = conn.in.read(body, offset, targetLen - offset);
                if (n == -1) {
                    throw new EOFException("Premature EOF after " + offset + " of " + contentLength + " bytes");
                }
                if (first) {
                    res.latencyEnd();
                    first = false;
                }
                offset += n;
            }

            long tail = contentLength - targetLen;
            if (tail > 0) {
                drainExact(conn, tail);
            }
            if (conn.readPos == conn.readLimit) {
                conn.readPos = 0;
                conn.readLimit = 0;
            }
            res.setResponseData(body, contentEncoding);
            return contentLength;
        }

        // Large body: growable buffer to avoid huge upfront preallocation.
        DirectAccessByteArrayOutputStream out = new DirectAccessByteArrayOutputStream(
                Math.min((int) Math.min(storeLimit, MAX_PREALLOCATE_BYTES), 65536));
        long remaining = contentLength;
        long stored = 0;
        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            res.latencyEnd();
            first = false;
            int take = (int) Math.min(remaining, buffered);
            int toWrite = (int) Math.min(take, storeLimit - stored);
            if (toWrite > 0) {
                out.write(conn.readBuf, conn.readPos, toWrite);
                stored += toWrite;
            }
            conn.readPos += take;
            remaining -= take;
        }
        while (remaining > 0) {
            int toRead = (int) Math.min(remaining, conn.readBuf.length);
            int n = conn.in.read(conn.readBuf, 0, toRead);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            if (first) {
                res.latencyEnd();
                first = false;
            }
            if (stored < storeLimit) {
                int toWrite = (int) Math.min(n, storeLimit - stored);
                out.write(conn.readBuf, 0, toWrite);
                stored += toWrite;
            }
            remaining -= n;
        }
        if (conn.readPos == conn.readLimit) {
            conn.readPos = 0;
            conn.readLimit = 0;
        }
        res.setResponseData(out.toByteArray(), contentEncoding);
        return contentLength;
    }

    private static void drainExact(DirectHttp11Connection conn, long remaining) throws IOException {
        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            int take = (int) Math.min(remaining, buffered);
            conn.readPos += take;
            remaining -= take;
        }
        while (remaining > 0) {
            int toRead = (int) Math.min(remaining, conn.readBuf.length);
            int n = conn.in.read(conn.readBuf, 0, toRead);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            remaining -= n;
        }
    }

    private static long readContentLengthMd5(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            long contentLength,
            String contentEncoding,
            ResponseProcessingMode mode) throws IOException {
        InputStream raw = new BoundedConnInputStream(conn, contentLength);
        return digestStream(raw, res, contentEncoding, mode);
    }

    private static long readChunkedBody(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            String contentEncoding,
            ResponseProcessingMode mode,
            boolean discardBody,
            boolean md5Mode,
            int maxBytesToStore) throws IOException {
        if (md5Mode) {
            ChunkedConnInputStream chunkedIn = new ChunkedConnInputStream(conn);
            digestStream(chunkedIn, res, contentEncoding, mode);
            return chunkedIn.rawPayloadBytes;
        }

        boolean first = true;
        long totalPayload = 0;
        DirectAccessByteArrayOutputStream out = null;
        byte[] singleChunk = null;
        long stored = 0;
        long storeLimit = maxBytesToStore > 0 ? maxBytesToStore : Long.MAX_VALUE;

        while (true) {
            int chunkSize = readChunkSizeLine(conn);
            if (chunkSize == 0) {
                consumeTrailers(conn);
                break;
            }
            if (first) {
                // A chunk size line can arrive well before the first payload byte.
                if (!conn.ensureReadable()) {
                    throw new EOFException("Premature EOF before chunk payload");
                }
                res.latencyEnd();
                first = false;
            }
            totalPayload += chunkSize;

            if (discardBody || stored >= storeLimit) {
                drainExact(conn, chunkSize);
            } else {
                int toStore = (int) Math.min(chunkSize, storeLimit - stored);
                if (out == null && singleChunk == null && toStore == chunkSize && toStore <= MAX_PREALLOCATE_BYTES) {
                    // Optimistic fast path: single-chunk responses avoid ByteArrayOutputStream copy.
                    singleChunk = new byte[toStore];
                    readExact(conn, singleChunk, 0, toStore);
                    stored += toStore;
                } else {
                    if (out == null) {
                        int initial = singleChunk != null
                                ? Math.min(MAX_PREALLOCATE_BYTES, singleChunk.length + toStore)
                                : Math.min(MAX_PREALLOCATE_BYTES, Math.max(toStore, 4096));
                        out = new DirectAccessByteArrayOutputStream(initial);
                        if (singleChunk != null) {
                            out.write(singleChunk, 0, singleChunk.length);
                            singleChunk = null;
                        }
                    }
                    copyExactToStream(conn, out, toStore);
                    stored += toStore;
                    int skip = chunkSize - toStore;
                    if (skip > 0) {
                        drainExact(conn, skip);
                    }
                }
            }
            consumeCrlf(conn);
        }

        if (first) {
            res.latencyEnd();
        }
        if (conn.readPos == conn.readLimit) {
            conn.readPos = 0;
            conn.readLimit = 0;
        }

        if (discardBody || totalPayload == 0) {
            res.setResponseData(EMPTY_BYTES, contentEncoding);
        } else if (out != null) {
            res.setResponseData(out.toByteArray(), contentEncoding);
        } else if (singleChunk != null) {
            res.setResponseData(singleChunk, contentEncoding);
        } else {
            res.setResponseData(EMPTY_BYTES, contentEncoding);
        }
        return totalPayload;
    }

    private static long readUntilEof(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            String contentEncoding,
            boolean discardBody,
            int maxBytesToStore) throws IOException {
        boolean first = true;
        long total = 0;
        long stored = 0;
        long storeLimit = maxBytesToStore > 0 ? maxBytesToStore : Long.MAX_VALUE;
        DirectAccessByteArrayOutputStream out = discardBody ? null : new DirectAccessByteArrayOutputStream(8192);

        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            res.latencyEnd();
            first = false;
            if (out != null && stored < storeLimit) {
                int toWrite = (int) Math.min(buffered, storeLimit - stored);
                out.write(conn.readBuf, conn.readPos, toWrite);
                stored += toWrite;
            }
            total += buffered;
            conn.readPos = 0;
            conn.readLimit = 0;
        }
        while (true) {
            int n = conn.in.read(conn.readBuf, 0, conn.readBuf.length);
            if (n == -1) {
                break;
            }
            if (first) {
                res.latencyEnd();
                first = false;
            }
            if (out != null && stored < storeLimit) {
                int toWrite = (int) Math.min(n, storeLimit - stored);
                out.write(conn.readBuf, 0, toWrite);
                stored += toWrite;
            }
            total += n;
        }
        if (first) {
            res.latencyEnd();
        }
        res.setResponseData(out == null ? EMPTY_BYTES : out.toByteArray(), contentEncoding);
        return total;
    }

    private static long readUntilEofMd5(
            DirectHttp11Connection conn,
            HTTPSampleResult res,
            String contentEncoding,
            ResponseProcessingMode mode) throws IOException {
        EofConnInputStream raw = new EofConnInputStream(conn);
        digestStream(raw, res, contentEncoding, mode);
        return raw.bytesRead;
    }

    private static long digestStream(
            InputStream rawStream,
            HTTPSampleResult res,
            String contentEncoding,
            ResponseProcessingMode mode) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("MD5"); //$NON-NLS-1$
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 digest algorithm not supported", e);
        }
        InputStream stream = mode == ResponseProcessingMode.CHECKSUM_DECODED_MD5
                ? ResponseDecoderRegistry.decodeStream(contentEncoding, rawStream)
                : rawStream;
        byte[] buf = new byte[8192];
        boolean first = true;
        long total = 0;
        try (InputStream in = stream) {
            int n;
            while ((n = in.read(buf)) != -1) {
                if (n == 0) {
                    continue;
                }
                if (first) {
                    res.latencyEnd();
                    first = false;
                }
                md.update(buf, 0, n);
                total += n;
            }
        }
        if (first) {
            res.latencyEnd();
            res.setResponseData(EMPTY_BYTES);
            return 0;
        }
        res.setResponseData(JOrphanUtils.baToHexBytes(md.digest()),
                mode == ResponseProcessingMode.CHECKSUM_DECODED_MD5 ? null : contentEncoding);
        return rawStream instanceof BoundedConnInputStream b ? b.bytesRead : total;
    }

    private static void readExact(DirectHttp11Connection conn, byte[] dst, int dstOff, int len) throws IOException {
        int remaining = len;
        int pos = dstOff;
        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            int take = Math.min(remaining, buffered);
            System.arraycopy(conn.readBuf, conn.readPos, dst, pos, take);
            conn.readPos += take;
            pos += take;
            remaining -= take;
        }
        while (remaining > 0) {
            int n = conn.in.read(dst, pos, remaining);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            pos += n;
            remaining -= n;
        }
    }

    private static void copyExactToStream(DirectHttp11Connection conn, DirectAccessByteArrayOutputStream out, int len)
            throws IOException {
        int remaining = len;
        int buffered = conn.readLimit - conn.readPos;
        if (buffered > 0) {
            int take = Math.min(remaining, buffered);
            out.write(conn.readBuf, conn.readPos, take);
            conn.readPos += take;
            remaining -= take;
        }
        while (remaining > 0) {
            int toRead = Math.min(remaining, conn.readBuf.length);
            int n = conn.in.read(conn.readBuf, 0, toRead);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            out.write(conn.readBuf, 0, n);
            remaining -= n;
        }
    }

    private static int readChunkSizeLine(DirectHttp11Connection conn) throws IOException {
        int value = 0;
        boolean sawDigit = false;
        boolean inExtension = false;
        while (true) {
            int b = conn.readByte();
            if (b == -1) {
                throw new EOFException("Premature EOF reading chunk size");
            }
            if (b == '\n') {
                if (!sawDigit) {
                    throw new IOException("Empty chunk size line");
                }
                return value;
            }
            if (b == '\r') {
                int next = conn.readByte();
                if (next != '\n') {
                    throw new IOException("Expected LF after CR in chunk size line");
                }
                if (!sawDigit) {
                    throw new IOException("Empty chunk size line");
                }
                return value;
            }
            if (b == ';' || b == ' ' || b == '\t') {
                inExtension = true;
                continue;
            }
            if (!inExtension) {
                int digit = hexDigit(b);
                if (digit < 0) {
                    throw new IOException("Invalid hex character in chunk size: " + (char) b);
                }
                if (value > (Integer.MAX_VALUE - digit) >>> 4) {
                    throw new IOException("Chunk size overflow");
                }
                value = (value << 4) | digit;
                sawDigit = true;
            }
        }
    }

    private static void consumeCrlf(DirectHttp11Connection conn) throws IOException {
        int b = conn.readByte();
        if (b == '\r') {
            b = conn.readByte();
        }
        if (b != '\n') {
            throw new IOException("Expected CRLF after chunk payload");
        }
    }

    private static void consumeTrailers(DirectHttp11Connection conn) throws IOException {
        while (true) {
            int b = conn.readByte();
            if (b == -1) {
                throw new EOFException("Premature EOF in chunked trailers");
            }
            if (b == '\n') {
                return;
            }
            if (b == '\r') {
                if (conn.readByte() != '\n') {
                    throw new IOException("Expected LF after CR in chunked trailers");
                }
                return;
            }
            // Skip trailer line to LF.
            while (b != '\n') {
                b = conn.readByte();
                if (b == -1) {
                    throw new EOFException("Premature EOF in chunked trailers");
                }
            }
        }
    }

    private static int hexDigit(int b) {
        if (b >= '0' && b <= '9') {
            return b - '0';
        }
        if (b >= 'a' && b <= 'f') {
            return 10 + (b - 'a');
        }
        if (b >= 'A' && b <= 'F') {
            return 10 + (b - 'A');
        }
        return -1;
    }

    // ---- Low-level ASCII / HTTP parsing helpers (zero-allocation on hot paths) ----

    private static int findHeaderTerminator(byte[] buf, int limit) {
        for (int i = 0; i < limit; i++) {
            if (buf[i] == '\n') {
                if (i >= 3 && buf[i - 1] == '\r' && buf[i - 2] == '\n' && buf[i - 3] == '\r') {
                    return (i + 1) | (1 << 30);
                }
                if (i >= 1 && buf[i - 1] == '\n') {
                    return (i + 1) | (2 << 30);
                }
            }
        }
        return -1;
    }

    private static int findLineEnd(byte[] buf, int from, int limit) {
        for (int i = from; i < limit; i++) {
            if (buf[i] == '\n') {
                return i;
            }
        }
        return -1;
    }

    private static int stripCr(byte[] buf, int start, int lfPos) {
        return lfPos > start && buf[lfPos - 1] == '\r' ? lfPos - 1 : lfPos;
    }

    private static int indexOfByte(byte[] buf, int from, int to, byte target) {
        for (int i = from; i < to; i++) {
            if (buf[i] == target) {
                return i;
            }
        }
        return -1;
    }

    private static String parseProtocolVersion(byte[] buf, int start, int end) {
        int len = end - start;
        if (len == 8
                && buf[start] == 'H' && buf[start + 1] == 'T' && buf[start + 2] == 'T' && buf[start + 3] == 'P'
                && buf[start + 4] == '/' && buf[start + 5] == '1' && buf[start + 6] == '.') {
            if (buf[start + 7] == '1') {
                return "HTTP/1.1";
            }
            if (buf[start + 7] == '0') {
                return "HTTP/1.0";
            }
        }
        return new String(buf, start, len, StandardCharsets.ISO_8859_1);
    }

    private static int parseThreeDigitCode(byte[] buf, int start) {
        int d0 = buf[start] - '0';
        int d1 = buf[start + 1] - '0';
        int d2 = buf[start + 2] - '0';
        if ((d0 | d1 | d2) < 0 || d0 > 9 || d1 > 9 || d2 > 9) {
            return -1;
        }
        return d0 * 100 + d1 * 10 + d2;
    }

    private static String parseReasonPhrase(byte[] buf, int start, int end, int statusCode) {
        int len = end - start;
        if (len == 2 && statusCode == 200 && buf[start] == 'O' && buf[start + 1] == 'K') {
            return "OK";
        }
        if (len == 0) {
            return "";
        }
        return new String(buf, start, len, StandardCharsets.ISO_8859_1);
    }

    private static String internContentEncoding(byte[] buf, int start, int len) {
        if (len == 4 && asciiEqIgnoreCase(buf, start, "gzip", 4)) {
            return "gzip";
        }
        if (len == 7 && asciiEqIgnoreCase(buf, start, "deflate", 7)) {
            return "deflate";
        }
        if (len == 2 && asciiEqIgnoreCase(buf, start, "br", 2)) {
            return "br";
        }
        if (len == 4 && asciiEqIgnoreCase(buf, start, "zstd", 4)) {
            return "zstd";
        }
        if (len == 8 && asciiEqIgnoreCase(buf, start, "identity", 8)) {
            return "identity";
        }
        return new String(buf, start, len, StandardCharsets.ISO_8859_1);
    }

    private static boolean asciiEqIgnoreCase(byte[] buf, int offset, String lowerAscii, int len) {
        for (int i = 0; i < len; i++) {
            int b = buf[offset + i] & 0xFF;
            if (b >= 'A' && b <= 'Z') {
                b += 32;
            }
            if (b != lowerAscii.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static boolean containsTokenIgnoreCase(byte[] buf, int start, int end, String lowerToken) {
        int tokLen = lowerToken.length();
        int i = start;
        while (i < end) {
            while (i < end && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == ',')) {
                i++;
            }
            int tokStart = i;
            while (i < end && buf[i] != ',' && buf[i] != ' ' && buf[i] != '\t') {
                i++;
            }
            if (i - tokStart == tokLen && asciiEqIgnoreCase(buf, tokStart, lowerToken, tokLen)) {
                return true;
            }
        }
        return false;
    }

    private static int parseKeepAliveTimeout(byte[] buf, int start, int end) {
        int i = start;
        while (i < end) {
            while (i < end && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == ',')) {
                i++;
            }
            if (i + 8 <= end && asciiEqIgnoreCase(buf, i, "timeout=", 8)) {
                int numStart = i + 8;
                int numEnd = numStart;
                while (numEnd < end && buf[numEnd] >= '0' && buf[numEnd] <= '9') {
                    numEnd++;
                }
                if (numEnd > numStart) {
                    long parsed = parseNonNegativeLong(buf, numStart, numEnd);
                    return parsed > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) parsed;
                }
            }
            while (i < end && buf[i] != ',') {
                i++;
            }
        }
        return -1;
    }

    private static long parseNonNegativeLong(byte[] buf, int start, int end) {
        if (start >= end) {
            return -1;
        }
        long val = 0;
        for (int i = start; i < end; i++) {
            int d = buf[i] - '0';
            if (d < 0 || d > 9) {
                return -1;
            }
            if (val > (Long.MAX_VALUE - d) / 10) {
                return -1;
            }
            val = val * 10 + d;
        }
        return val;
    }

    private static final class BoundedConnInputStream extends InputStream {
        private final DirectHttp11Connection conn;
        private long remaining;
        long bytesRead;

        BoundedConnInputStream(DirectHttp11Connection conn, long length) {
            this.conn = conn;
            this.remaining = length;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n == -1 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int want = (int) Math.min(len, remaining);
            int buffered = conn.readLimit - conn.readPos;
            if (buffered > 0) {
                int take = Math.min(want, buffered);
                System.arraycopy(conn.readBuf, conn.readPos, b, off, take);
                conn.readPos += take;
                remaining -= take;
                bytesRead += take;
                return take;
            }
            int n = conn.in.read(b, off, want);
            if (n == -1) {
                throw new EOFException("Premature EOF with " + remaining + " bytes remaining");
            }
            remaining -= n;
            bytesRead += n;
            return n;
        }

        @Override
        public void close() throws IOException {
            if (remaining > 0) {
                drainExact(conn, remaining);
                bytesRead += remaining;
                remaining = 0;
            }
            if (conn.readPos == conn.readLimit) {
                conn.readPos = 0;
                conn.readLimit = 0;
            }
        }
    }

    private static final class ChunkedConnInputStream extends InputStream {
        private final DirectHttp11Connection conn;
        private int chunkRemaining;
        private boolean eof;
        long rawPayloadBytes;

        ChunkedConnInputStream(DirectHttp11Connection conn) {
            this.conn = conn;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n == -1 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (eof) {
                return -1;
            }
            while (chunkRemaining == 0) {
                int next = readChunkSizeLine(conn);
                if (next == 0) {
                    consumeTrailers(conn);
                    eof = true;
                    return -1;
                }
                chunkRemaining = next;
            }
            int want = Math.min(len, chunkRemaining);
            int n;
            int buffered = conn.readLimit - conn.readPos;
            if (buffered > 0) {
                n = Math.min(want, buffered);
                System.arraycopy(conn.readBuf, conn.readPos, b, off, n);
                conn.readPos += n;
            } else {
                n = conn.in.read(b, off, want);
                if (n == -1) {
                    throw new EOFException("Premature EOF inside chunk");
                }
            }
            chunkRemaining -= n;
            rawPayloadBytes += n;
            if (chunkRemaining == 0) {
                consumeCrlf(conn);
            }
            return n;
        }

        @Override
        public void close() throws IOException {
            if (!eof) {
                byte[] skip = new byte[4096];
                int ignoredRead = read(skip, 0, skip.length);
                while (ignoredRead != -1) {
                    ignoredRead = read(skip, 0, skip.length);
                }
            }
            if (conn.readPos == conn.readLimit) {
                conn.readPos = 0;
                conn.readLimit = 0;
            }
        }
    }

    private static final class EofConnInputStream extends InputStream {
        private final DirectHttp11Connection conn;
        long bytesRead;

        EofConnInputStream(DirectHttp11Connection conn) {
            this.conn = conn;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n == -1 ? -1 : one[0] & 0xFF;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int buffered = conn.readLimit - conn.readPos;
            if (buffered > 0) {
                int take = Math.min(len, buffered);
                System.arraycopy(conn.readBuf, conn.readPos, b, off, take);
                conn.readPos += take;
                bytesRead += take;
                return take;
            }
            int n = conn.in.read(b, off, len);
            if (n > 0) {
                bytesRead += n;
            }
            return n;
        }
    }
}
