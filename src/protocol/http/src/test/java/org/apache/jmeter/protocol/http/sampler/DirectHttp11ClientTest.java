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
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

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
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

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
    void largePostDoesNotGrowPooledWriteBuffer() throws Exception {
        String payload = "x".repeat(1024 * 1024);
        List<Integer> ports = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                ports.add(exchange.getRemoteAddress().getPort());
                String expected = "POST".equals(exchange.getRequestMethod()) ? payload : "";
                String received = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(expected.equals(received) ? 204 : 400, -1);
            }
        });
        server.start();
        try {
            newVirtualUser();
            int port = server.getAddress().getPort();
            HTTPSamplerProxy post = http11Sampler(port, "/");
            post.setMethod(HTTPConstants.POST);
            post.setPostBodyRaw(true);
            post.addNonEncodedArgument("", payload, "");
            HTTPSampleResult result = (HTTPSampleResult) post.sample();
            assertEquals("204", result.getResponseCode());
            assertTrue(result.getSentBytes() > payload.length());
            assertEquals("204", http11Sampler(port, "/").sample().getResponseCode());
            assertEquals(ports.get(0), ports.get(1));
            DirectHttp11Connection conn = DirectHttp11Client.currentUserPool().borrow(false, "127.0.0.1", port, -1);
            try {
                assertTrue(conn.writeBuf.length < payload.length(), "Upload retained by pooled connection");
            } finally {
                conn.closeQuietly();
            }
        } finally {
            server.stop(0);
        }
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
    void staleKeepAliveRespectsRetryCountSetting() throws Exception {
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

            // Default retryCount == 0: stale keep-alive failure is reported (matching HC5).
            newVirtualUser();
            HTTPSamplerProxy sampler = http11Sampler(server.getLocalPort(), "/stale");
            HTTPSampleResult first = (HTTPSampleResult) sampler.sample();
            assertTrue(first.isSuccessful(), first::getResponseMessage);
            assertEquals("conn-1", first.getResponseDataAsString());

            Thread.sleep(50);

            HTTPSampleResult secondNoRetry = (HTTPSampleResult) sampler.sample();
            assertFalse(secondNoRetry.isSuccessful(),
                    "With retryCount=0, a closed idle keep-alive connection must report an error like HC5");

            // With retryCount == 1: stale keep-alive is retried once and succeeds.
            newVirtualUser();
            HTTPSamplerProxy retrySampler = http11Sampler(server.getLocalPort(), "/stale");
            HTTPHC5Impl hc5 = new HTTPHC5Impl(retrySampler);
            var url = java.net.URI.create("http://127.0.0.1:" + server.getLocalPort() + "/stale").toURL();
            HTTPSampleResult r1 = DirectHttp11Client.sample(
                    hc5, retrySampler, url, HTTPConstants.GET, false, 0, false, 0, 4900, -1, 1, false);
            assertTrue(r1.isSuccessful(), r1::getResponseMessage);

            Thread.sleep(50);

            HTTPSampleResult r2 = DirectHttp11Client.sample(
                    hc5, retrySampler, url, HTTPConstants.GET, false, 0, false, 0, 4900, -1, 1, false);
            assertTrue(r2.isSuccessful(), r2::getResponseMessage);
            assertNotEquals(r1.getResponseDataAsString(), r2.getResponseDataAsString());
        } finally {
            exec.shutdownNow();
        }
    }

    @Test
    void newVisitorResetClosesBothDirectAndClassicPoolsAndClearsUserToken() throws Exception {
        List<Integer> directPorts = new CopyOnWriteArrayList<>();
        List<Integer> classicPorts = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/direct", exchange -> {
            directPorts.add(exchange.getRemoteAddress().getPort());
            byte[] body = "d".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.createContext("/classic", exchange -> {
            classicPorts.add(exchange.getRemoteAddress().getPort());
            byte[] body = "c".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            JMeterVariables vars = JMeterContextService.getContext().getVariables();
            assertFalse(vars.isSameUserOnNextIteration());
            vars.putObject("__jmeter.U_T__", "old-user-token");

            int port = server.getAddress().getPort();
            HTTPSamplerProxy direct = http11Sampler(port, "/direct");
            HTTPSamplerProxy classic = http11Sampler(port, "/classic");
            classic.setAuthManager(new AuthManager()); // Forces HC5 classic path

            // Iteration 1: both direct and classic open keep-alive sockets.
            assertTrue(direct.sample().isSuccessful());
            assertTrue(classic.sample().isSuccessful());

            // Simulate new-visitor iteration restart: direct sampler runs FIRST and triggers reset.
            direct.testIterationStart(null);
            assertTrue(direct.sample().isSuccessful());
            assertTrue(classic.sample().isSuccessful());

            assertNotEquals(directPorts.get(0), directPorts.get(1),
                    "Direct pool must close on new-visitor iteration reset");
            assertNotEquals(classicPorts.get(0), classicPorts.get(1),
                    "HC5 classic pool must ALSO close when direct sampler runs first after iteration reset");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void sanitizesControlAndNonLatin1HeadersAndEncodesNonAsciiPath() throws Exception {
        List<String> receivedPaths = new CopyOnWriteArrayList<>();
        List<String> receivedCustomHeaders = new CopyOnWriteArrayList<>();
        List<String> receivedInjectedHeaders = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            receivedPaths.add(exchange.getRequestURI().getRawPath());
            receivedCustomHeaders.add(exchange.getRequestHeaders().getFirst("X-Test"));
            receivedInjectedHeaders.add(exchange.getRequestHeaders().getFirst("X-Injected"));
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            HTTPSamplerProxy sampler = http11Sampler(server.getAddress().getPort(), "/caf\u00e9");
            HeaderManager headers = new HeaderManager();
            headers.add(new Header("X-Test", "hello\r\nX-Injected: evil\u4e2d"));
            sampler.setHeaderManager(headers);

            HTTPSampleResult res = (HTTPSampleResult) sampler.sample();
            assertTrue(res.isSuccessful(), res::getResponseMessage);
            assertEquals("/caf%C3%A9", receivedPaths.get(0), "Non-ASCII path must be percent-encoded");
            assertEquals("/?q=%C3%A9/x",
                    DirectHttp11Client.asciiRequestTarget(java.net.URI.create("https://h?q=\u00e9/x")),
                    "Empty path with non-ASCII query containing '/' must preserve '/' in query");
            assertEquals(null, receivedInjectedHeaders.get(0), "CRLF in header value must not inject headers");
            assertTrue(receivedCustomHeaders.get(0).endsWith("?"),
                    "Non-Latin-1 char should be replaced with '?', got: " + receivedCustomHeaders.get(0));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void chunkLatencyWaitsForPayloadAfterSizeLine() throws Exception {
        try (var executor = Executors.newSingleThreadExecutor();
                ServerSocket server = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            var response = executor.submit(() -> {
                try (Socket socket = server.accept()) {
                    socket.getInputStream().read(new byte[1024]);
                    OutputStream out = socket.getOutputStream();
                    out.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    Thread.sleep(250);
                    out.write("OK\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                }
                return null;
            });
            newVirtualUser();
            HTTPSamplerProxy sampler = http11Sampler(server.getLocalPort(), "/chunk");
            sampler.setResponseTimeout("3000");
            HTTPSampleResult result = (HTTPSampleResult) sampler.sample();
            response.get();
            assertEquals("OK", result.getResponseDataAsString());
            assertTrue(result.getLatency() >= 200, "Latency was " + result.getLatency());
        }
    }

    @Test
    void rejectsConflictingContentLengthAndDoesNotHangOn101() throws Exception {
        ExecutorService exec = Executors.newCachedThreadPool();
        AtomicInteger reqCount = new AtomicInteger();
        try (ServerSocket server = new ServerSocket(0, 16, java.net.InetAddress.getLoopbackAddress())) {
            exec.submit(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        int n = reqCount.incrementAndGet();
                        exec.submit(() -> {
                            try (Socket sock = s;
                                    InputStream in = sock.getInputStream();
                                    OutputStream out = sock.getOutputStream()) {
                                in.read(new byte[1024]);
                                String resp = n == 1
                                        ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nok"
                                        : "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                                out.write(resp.getBytes(StandardCharsets.US_ASCII));
                                out.flush();
                                if (n == 2) {
                                    // Keep the upgraded socket open until the client closes it; client must not hang.
                                    in.read();
                                }
                            } catch (IOException ignored) {
                                // Cleanup
                            }
                        });
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });

            newVirtualUser();
            HTTPSamplerProxy conflicting = http11Sampler(server.getLocalPort(), "/conflict");
            HTTPSampleResult r1 = (HTTPSampleResult) conflicting.sample();
            assertFalse(r1.isSuccessful(), "Conflicting Content-Length headers must fail");

            HTTPSamplerProxy upgrade = http11Sampler(server.getLocalPort(), "/upgrade");
            upgrade.setResponseTimeout("2000");
            HTTPSampleResult r2 = (HTTPSampleResult) upgrade.sample();
            assertEquals("101", r2.getResponseCode(), "101 Switching Protocols must not be skipped as interim 1xx");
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
    void httpsKeepAliveReusesSocketAfterIdleValidationProbe(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("server.p12");
        Process keytool = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-keyalg", "RSA", "-storetype", "PKCS12",
                "-keystore", store.toString(), "-storepass", "password", "-keypass", "password",
                "-dname", "CN=localhost", "-validity", "2")
                .redirectErrorStream(true).start();
        assertEquals(0, keytool.waitFor(), new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, "password".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "password".toCharArray());
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(kmf.getKeyManagers(), null, null);

        List<Integer> remotePorts = new CopyOnWriteArrayList<>();
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(tls));
        server.createContext("/tls-idle", exchange -> {
            remotePorts.add(exchange.getRemoteAddress().getPort());
            byte[] body = "tls-ok".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            newVirtualUser();
            HTTPSamplerProxy sampler = http11Sampler(server.getAddress().getPort(), "/tls-idle");
            sampler.setProtocol(HTTPConstants.PROTOCOL_HTTPS);
            HTTPHC5Impl hc5 = new HTTPHC5Impl(sampler);
            var url = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/tls-idle").toURL();

            // First request opens a TLS connection and returns it to the pool.
            HTTPSampleResult first = DirectHttp11Client.sample(
                    hc5, sampler, url, HTTPConstants.GET, false, 0, false, 0, 20, -1, 0, false);
            assertTrue(first.isSuccessful(), first::getResponseMessage);
            assertEquals("tls-ok", first.getResponseDataAsString());

            // Sleep past validateAfterInactivityMs=20 so borrow() runs the 1ms SocketTimeoutException probe.
            Thread.sleep(50);

            // Second request must reuse the exact same TLS socket cleanly (netIn must stay in read mode).
            HTTPSampleResult second = DirectHttp11Client.sample(
                    hc5, sampler, url, HTTPConstants.GET, false, 0, false, 0, 20, -1, 0, false);
            assertTrue(second.isSuccessful(), second::getResponseMessage);
            assertEquals("tls-ok", second.getResponseDataAsString());
            assertEquals(remotePorts.get(0), remotePorts.get(1),
                    "Idle HTTPS keep-alive connection must remain reusable after liveness validation");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void fallsBackToHttpClient5ForUnsupportedFeatures() throws Exception {
        HTTPSamplerProxy base = http11Sampler(80, "/path");
        var url = java.net.URI.create("http://127.0.0.1/path").toURL();
        assertTrue(DirectHttp11Client.isEligible(base, url, HTTPConstants.GET, false));

        HTTPSamplerProxy withProxy = http11Sampler(80, "/path");
        withProxy.setProxyHost("proxy.example");
        withProxy.setProxyPortInt("8080");
        assertFalse(DirectHttp11Client.isEligible(withProxy, url, HTTPConstants.GET, false));

        HTTPSamplerProxy withAuth = http11Sampler(80, "/path");
        withAuth.setAuthManager(new AuthManager());
        assertFalse(DirectHttp11Client.isEligible(withAuth, url, HTTPConstants.GET, false));

        HTTPSamplerProxy withCache = http11Sampler(80, "/path");
        withCache.setCacheManager(new CacheManager());
        assertFalse(DirectHttp11Client.isEligible(withCache, url, HTTPConstants.GET, false));

        HTTPSamplerProxy withAutoRedirect = http11Sampler(80, "/path");
        withAutoRedirect.setAutoRedirects(true);
        assertFalse(DirectHttp11Client.isEligible(withAutoRedirect, url, HTTPConstants.GET, false));
    }
}
