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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;

import org.apache.jmeter.control.LoopController;
import org.apache.jmeter.protocol.http.control.AuthManager;
import org.apache.jmeter.protocol.http.control.CacheManager;
import org.apache.jmeter.protocol.http.control.CookieManager;
import org.apache.jmeter.protocol.http.control.Header;
import org.apache.jmeter.protocol.http.control.HeaderManager;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerBase.ResponseProcessingMode;
import org.apache.jmeter.protocol.http.util.HTTPConstants;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterThread;
import org.apache.jmeter.threads.JMeterVariables;
import org.apache.jmeter.threads.ListenerNotifier;
import org.apache.jmeter.threads.ThreadGroup;
import org.apache.jmeter.util.JMeterUtils;
import org.apache.jorphan.collections.ListedHashTree;
import org.apache.jorphan.util.JOrphanUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import com.sun.net.httpserver.HttpServer;

/**
 * Unit tests for {@link DirectHttp11Client} covering keep-alive reuse, per-user isolation,
 * framing modes, body processing modes, cookies/headers, stale socket retry, and HC5 fallbacks.
 */
@Execution(ExecutionMode.SAME_THREAD)
class DirectHttp11ClientTest {

    @BeforeAll
    static void setupProperties() throws Exception {
        if (JMeterUtils.getJMeterProperties() == null) {
            Path properties = Files.createTempFile("jmeter", ".properties");
            JMeterUtils.loadJMeterProperties(properties.toString());
            Files.deleteIfExists(properties);
        }
    }

    @AfterEach
    void tearDown() {
        DirectHttp11Client.closeCurrentUserConnections();
        DirectHttp11Client.closeThreadLocalConnections();
        JMeterContextService.getContext().clear();
    }

    private static JMeterThread newVirtualUser() {
        LoopController loop = new LoopController();
        loop.setLoops(0);
        loop.setContinueForever(false);
        ListedHashTree tree = new ListedHashTree();
        tree.add(loop);
        ThreadGroup group = new ThreadGroup();
        JMeterThread user = new JMeterThread(tree, group, new ListenerNotifier());
        user.setThreadGroup(group);
        JMeterContextService.getContext().setThread(user);
        JMeterContextService.getContext().setVariables(new JMeterVariables());
        return user;
    }

    private static HTTPSamplerProxy http11Sampler(int port, String path) {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy(HTTPSamplerFactory.IMPL_HTTP_CLIENT5);
        sampler.setHttpProtocol(HTTPSamplerBase.HTTP_PROTOCOL_HTTP_1_1);
        sampler.setProtocol(HTTPConstants.PROTOCOL_HTTP);
        sampler.setDomain("127.0.0.1");
        sampler.setPort(port);
        sampler.setPath(path);
        sampler.setMethod(HTTPConstants.GET);
        sampler.setUseKeepAlive(true);
        return sampler;
    }

    private static byte[] gzip(String text) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    private static String md5Hex(byte[] bytes) throws Exception {
        return new String(JOrphanUtils.baToHexBytes(
                MessageDigest.getInstance("MD5").digest(bytes)), StandardCharsets.US_ASCII);
    }

    @Test
    void keepAliveReusesConnectionWithinUserAndIsolatesAcrossUsers() throws Exception {
        List<Integer> remotePorts = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ping", exchange -> {
            remotePorts.add(exchange.getRemoteAddress().getPort());
            byte[] body = "pong".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            HTTPSamplerProxy user1 = http11Sampler(server.getAddress().getPort(), "/ping");
            HTTPSampleResult r1 = (HTTPSampleResult) user1.sample();
            HTTPSampleResult r2 = (HTTPSampleResult) user1.sample();
            assertTrue(r1.isSuccessful());
            assertTrue(r2.isSuccessful());
            assertEquals("pong", r1.getResponseDataAsString());
            assertEquals("HTTP/1.1", r1.getProtocolVersion());
            assertEquals(remotePorts.get(0), remotePorts.get(1),
                    "Same virtual user should reuse its keep-alive socket");

            newVirtualUser();
            HTTPSamplerProxy user2 = http11Sampler(server.getAddress().getPort(), "/ping");
            HTTPSampleResult r3 = (HTTPSampleResult) user2.sample();
            assertTrue(r3.isSuccessful());
            assertNotEquals(remotePorts.get(0), remotePorts.get(2),
                    "Distinct virtual users must never share sockets");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void responseProcessingModesWorkOverGzipContentLengthAndChunked() throws Exception {
        String plain = "hello direct http11 world ".repeat(200);
        byte[] gz = gzip(plain);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/cl", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "text/plain; charset=UTF-8");
            exchange.getResponseHeaders().add("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, gz.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(gz);
            }
        });
        server.createContext("/chunked", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "text/plain; charset=UTF-8");
            exchange.getResponseHeaders().add("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                int mid = gz.length / 2;
                os.write(gz, 0, mid);
                os.flush();
                os.write(gz, mid, gz.length - mid);
            }
        });
        server.createContext("/err", exchange -> {
            byte[] body = "server-failure".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(500, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            int port = server.getAddress().getPort();

            // STORE_COMPRESSED (Content-Length + Chunked)
            for (String path : List.of("/cl", "/chunked")) {
                HTTPSamplerProxy s = http11Sampler(port, path);
                s.setResponseProcessingMode(ResponseProcessingMode.STORE_COMPRESSED);
                HTTPSampleResult res = (HTTPSampleResult) s.sample();
                assertTrue(res.isSuccessful());
                assertEquals(gz.length, res.getBodySizeAsLong());
                assertEquals(plain, res.getResponseDataAsString());
            }

            // FETCH_AND_DISCARD (Content-Length + Chunked)
            for (String path : List.of("/cl", "/chunked")) {
                HTTPSamplerProxy s = http11Sampler(port, path);
                s.setResponseProcessingMode(ResponseProcessingMode.FETCH_AND_DISCARD);
                HTTPSampleResult res = (HTTPSampleResult) s.sample();
                assertTrue(res.isSuccessful());
                assertEquals(gz.length, res.getBodySizeAsLong());
                assertEquals(0, res.getResponseData().length);
            }

            // STORE_ON_ERROR: 200 discarded, 500 stored
            HTTPSamplerProxy ok = http11Sampler(port, "/cl");
            ok.setResponseProcessingMode(ResponseProcessingMode.STORE_ON_ERROR);
            HTTPSampleResult okRes = (HTTPSampleResult) ok.sample();
            assertEquals(0, okRes.getResponseData().length);

            HTTPSamplerProxy err = http11Sampler(port, "/err");
            err.setResponseProcessingMode(ResponseProcessingMode.STORE_ON_ERROR);
            HTTPSampleResult errRes = (HTTPSampleResult) err.sample();
            assertFalse(errRes.isSuccessful());
            assertEquals("server-failure", errRes.getResponseDataAsString());

            // CHECKSUM_ENCODED_MD5 and CHECKSUM_DECODED_MD5
            HTTPSamplerProxy encMd5 = http11Sampler(port, "/cl");
            encMd5.setResponseProcessingMode(ResponseProcessingMode.CHECKSUM_ENCODED_MD5);
            HTTPSampleResult encRes = (HTTPSampleResult) encMd5.sample();
            assertEquals(md5Hex(gz), new String(encRes.getResponseData(), StandardCharsets.US_ASCII));

            HTTPSamplerProxy decMd5 = http11Sampler(port, "/chunked");
            decMd5.setResponseProcessingMode(ResponseProcessingMode.CHECKSUM_DECODED_MD5);
            HTTPSampleResult decRes = (HTTPSampleResult) decMd5.sample();
            assertEquals(md5Hex(plain.getBytes(StandardCharsets.UTF_8)),
                    new String(decRes.getResponseData(), StandardCharsets.US_ASCII));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void headersCookiesAndDeferredHeadersMatchHttpClientSemantics() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/login", exchange -> {
            exchange.getResponseHeaders().add("Set-Cookie", "sid=abc123; Path=/");
            byte[] body = "logged-in".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.createContext("/me", exchange -> {
            String reply = exchange.getRequestHeaders().getFirst("X-Custom")
                    + "|" + exchange.getRequestHeaders().getFirst("Cookie");
            byte[] body = reply.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            CookieManager cookies = new CookieManager();
            cookies.testStarted();
            HeaderManager headers = new HeaderManager();
            headers.add(new Header("X-Custom", "val42"));

            HTTPSamplerProxy login = http11Sampler(server.getAddress().getPort(), "/login");
            login.setCookieManager(cookies);
            HTTPSampleResult loginRes = (HTTPSampleResult) login.sample();
            assertTrue(loginRes.isSuccessful());
            assertTrue(loginRes.getResponseHeaders().toLowerCase(java.util.Locale.ROOT)
                    .contains("set-cookie: sid=abc123"), loginRes::getResponseHeaders);

            HTTPSamplerProxy me = http11Sampler(server.getAddress().getPort(), "/me");
            me.setCookieManager(cookies);
            me.setHeaderManager(headers);
            HTTPSampleResult meRes = (HTTPSampleResult) me.sample();
            assertTrue(meRes.isSuccessful());
            assertEquals("val42|sid=abc123", meRes.getResponseDataAsString());
            assertEquals("sid=abc123", meRes.getCookies());
            assertFalse(meRes.getRequestHeaders().contains("Cookie:"),
                    "Cookie header must be excluded from requestHeaders");
            assertTrue(meRes.getRequestHeaders().contains("X-Custom: val42"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void retriesStaleKeepAliveConnectionOnceOnIdempotentRequest() throws Exception {
        AtomicInteger connections = new AtomicInteger();
        ExecutorService exec = Executors.newCachedThreadPool();
        try (ServerSocket server = new ServerSocket(0, 16, java.net.InetAddress.getLoopbackAddress())) {
            exec.submit(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        int id = connections.incrementAndGet();
                        exec.submit(() -> handleRaw(s, id));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });

            newVirtualUser();
            HTTPSamplerProxy sampler = http11Sampler(server.getLocalPort(), "/stale");
            HTTPSampleResult first = (HTTPSampleResult) sampler.sample();
            assertTrue(first.isSuccessful(), first::getResponseMessage);
            assertEquals("conn-1", first.getResponseDataAsString());

            // Give the server a moment to close socket #1 after claiming keep-alive.
            Thread.sleep(50);

            HTTPSampleResult second = (HTTPSampleResult) sampler.sample();
            assertTrue(second.isSuccessful(), second::getResponseMessage);
            assertEquals("conn-2", second.getResponseDataAsString());
            assertEquals(2, connections.get());
        } finally {
            exec.shutdownNow();
        }
    }

    private static void handleRaw(Socket socket, int id) {
        try (Socket s = socket; InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream()) {
            byte[] buf = new byte[1024];
            int n = in.read(buf);
            if (n <= 0) {
                return;
            }
            String body = "conn-" + id;
            String resp = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: text/plain\r\n"
                    + "Content-Length: " + body.length() + "\r\n"
                    + "Connection: keep-alive\r\n\r\n"
                    + body;
            out.write(resp.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            // Intentionally close immediately after promising keep-alive to simulate server idle close.
        } catch (IOException ignored) {
            // Test server cleanup.
        }
    }

    @Test
    void fallsBackToHttpClient5ForUnsupportedFeatures() throws Exception {
        HTTPSamplerProxy base = http11Sampler(80, "/path");
        var url = java.net.URI.create("http://127.0.0.1/path").toURL();
        assertTrue(DirectHttp11Client.isEligible(base, url, HTTPConstants.GET, false, 0));

        HTTPSamplerProxy withProxy = http11Sampler(80, "/path");
        withProxy.setProxyHost("proxy.example");
        withProxy.setProxyPortInt("8080");
        assertFalse(DirectHttp11Client.isEligible(withProxy, url, HTTPConstants.GET, false, 0));

        HTTPSamplerProxy withAuth = http11Sampler(80, "/path");
        withAuth.setAuthManager(new AuthManager());
        assertFalse(DirectHttp11Client.isEligible(withAuth, url, HTTPConstants.GET, false, 0));

        HTTPSamplerProxy withCache = http11Sampler(80, "/path");
        withCache.setCacheManager(new CacheManager());
        assertFalse(DirectHttp11Client.isEligible(withCache, url, HTTPConstants.GET, false, 0));

        HTTPSamplerProxy withAutoRedirect = http11Sampler(80, "/path");
        withAutoRedirect.setAutoRedirects(true);
        assertFalse(DirectHttp11Client.isEligible(withAutoRedirect, url, HTTPConstants.GET, false, 0));
    }
}
