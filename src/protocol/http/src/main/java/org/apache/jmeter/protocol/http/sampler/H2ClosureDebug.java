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

import java.nio.channels.SelectionKey;

import org.apache.hc.client5.http.nio.AsyncConnectionEndpoint;
import org.apache.hc.core5.http.ConnectionClosedException;
import org.apache.hc.core5.reactor.IOSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Diagnostic logging helpers for HTTP/2 connection closure debugging. */
final class H2ClosureDebug {
    private static final Logger log = LoggerFactory.getLogger(HTTPHC5H2Impl.class);

    private H2ClosureDebug() {
    }

    static void log(boolean enabled, String message, Object... args) {
        if (enabled) {
            log.info("[H2 closure debug] " + message, args);
        }
    }

    static void warn(boolean enabled, String message, Object... args) {
        if (enabled) {
            log.warn("[H2 closure debug] " + message, args);
        }
    }

    static String formatSession(IOSession session) {
        if (session == null) {
            return "<null-session>";
        }
        try {
            return "sessionId=" + session.getId()
                    + " status=" + session.getStatus()
                    + " local=" + HTTPHC5Impl.formatEndpoint(session.getLocalAddress())
                    + " remote=" + HTTPHC5Impl.formatEndpoint(session.getRemoteAddress())
                    + " eventMask=" + formatEventMask(session.getEventMask())
                    + " timeout=" + session.getSocketTimeout()
                    + " lastRead=" + session.getLastReadTime()
                    + " lastWrite=" + session.getLastWriteTime()
                    + " hasCommands=" + session.hasCommands();
        } catch (RuntimeException e) {
            return "sessionId=" + session.getId() + " <format-error " + e.getClass().getName() + ": "
                    + e.getMessage() + '>';
        }
    }

    private static String formatEventMask(int eventMask) {
        if (eventMask == 0) {
            return "0";
        }
        StringBuilder buffer = new StringBuilder();
        appendEventMask(buffer, eventMask, SelectionKey.OP_CONNECT, "CONNECT");
        appendEventMask(buffer, eventMask, SelectionKey.OP_ACCEPT, "ACCEPT");
        appendEventMask(buffer, eventMask, SelectionKey.OP_READ, "READ");
        appendEventMask(buffer, eventMask, SelectionKey.OP_WRITE, "WRITE");
        int knownMask = SelectionKey.OP_CONNECT | SelectionKey.OP_ACCEPT | SelectionKey.OP_READ | SelectionKey.OP_WRITE;
        int unknownMask = eventMask & ~knownMask;
        if (unknownMask != 0) {
            if (buffer.length() > 0) {
                buffer.append('|');
            }
            buffer.append("0x").append(Integer.toHexString(unknownMask));
        }
        return buffer.toString();
    }

    private static void appendEventMask(StringBuilder buffer, int eventMask, int value, String name) {
        if ((eventMask & value) == 0) {
            return;
        }
        if (buffer.length() > 0) {
            buffer.append('|');
        }
        buffer.append(name);
    }

    /** Formats the endpoint only when a debug message is actually logged. */
    static Object endpointIdentity(AsyncConnectionEndpoint endpoint) {
        return new Object() {
            @Override
            public String toString() {
                return formatEndpointIdentity(endpoint);
            }
        };
    }

    private static String formatEndpointIdentity(AsyncConnectionEndpoint endpoint) {
        if (endpoint == null) {
            return "<null-endpoint>";
        }
        try {
            return endpoint.getClass().getSimpleName()
                    + '@' + Integer.toHexString(System.identityHashCode(endpoint))
                    + " connected=" + endpoint.isConnected()
                    + " info=" + endpoint.getInfo();
        } catch (RuntimeException e) {
            return endpoint.getClass().getSimpleName()
                    + '@' + Integer.toHexString(System.identityHashCode(endpoint))
                    + " <format-error " + e.getClass().getName() + ": " + e.getMessage() + '>';
        }
    }

    static String exceptionSummary(Exception ex) {
        if (ex == null) {
            return "<null-exception>";
        }
        return ex.getClass().getName()
                + ": " + ex.getMessage()
                + " connectionClosed=" + (ex instanceof ConnectionClosedException);
    }

    static final class SessionListener extends H2SessionTracker {
        private final String authority;
        private final boolean enabled;

        SessionListener(String authority, boolean enabled) {
            this.authority = authority;
            this.enabled = enabled;
        }

        @Override
        public void connected(IOSession session) {
            super.connected(session);
            log(enabled, "session connected authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }

        @Override
        public void startTls(IOSession session) {
            log(enabled, "session startTls authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }

        @Override
        public void inputReady(IOSession session) {
            log(enabled, "session inputReady authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }

        @Override
        public void outputReady(IOSession session) {
            log(enabled, "session outputReady authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }

        @Override
        public void timeout(IOSession session) {
            warn(enabled, "session timeout authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }

        @Override
        public void exception(IOSession session, Exception ex) {
            warn(enabled, "session exception authority={} thread={} {} exception={}",
                    authority, Thread.currentThread().getName(), formatSession(session), exceptionSummary(ex));
        }

        @Override
        public void disconnected(IOSession session) {
            warn(enabled, "session disconnected authority={} thread={} {}",
                    authority, Thread.currentThread().getName(), formatSession(session));
        }
    }
}
