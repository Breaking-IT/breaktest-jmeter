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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.ByteBuffer;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.reactor.DefaultConnectingIOReactor;
import org.apache.hc.core5.reactor.IOEventHandler;
import org.apache.hc.core5.reactor.IOReactorConfig;
import org.apache.hc.core5.reactor.IOSession;
import org.apache.hc.core5.util.Timeout;
import org.junit.jupiter.api.Test;

class H2SessionTrackerTest {
    @Test
    void shutdownClosesSocketEvenWhenCancelledBeforeChannelAssignment() throws Exception {
        var tracker = new H2SessionTracker();
        var disconnected = new CountDownLatch(1);
        var creating = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var address = InetAddress.getLoopbackAddress();
        try (var server = new ServerSocket(0, 1, address);
                var reactor = new DefaultConnectingIOReactor((session, attachment) -> new SilentHandler(disconnected),
                        IOReactorConfig.custom().setIoThreadCount(1).build(), null, session -> {
                            // HttpCore has opened TCP but has not assigned the channel to its request yet.
                            creating.countDown();
                            try {
                                resume.await(5, TimeUnit.SECONDS);
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                            }
                            return session;
                        }, null, tracker, null)) {
            server.setSoTimeout(3000);
            reactor.start();
            var pending = reactor.connect(new HttpHost("localhost", server.getLocalPort()),
                    new InetSocketAddress(address, server.getLocalPort()), null, Timeout.ofSeconds(10), null, null);
            try (var peer = server.accept()) {
                assertTrue(peer.isConnected());
                assertTrue(creating.await(3, TimeUnit.SECONDS));
                assertTrue(pending.cancel(true));
                tracker.shutdown();
                resume.countDown();
                assertTrue(disconnected.await(3, TimeUnit.SECONDS), "Cancelled session remained open");
            } finally {
                resume.countDown();
            }
        }
    }

    private record SilentHandler(CountDownLatch closed) implements IOEventHandler {
        @Override public void connected(IOSession session) { }
        @Override public void inputReady(IOSession session, ByteBuffer src) { }
        @Override public void outputReady(IOSession session) { }
        @Override public void timeout(IOSession session, Timeout timeout) { }
        @Override public void exception(IOSession session, Exception cause) { }
        @Override public void disconnected(IOSession session) { closed.countDown(); }
    }
}
