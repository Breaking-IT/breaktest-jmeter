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

package org.apache.jmeter.protocol.http.sampler

import io.mockk.every
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import org.apache.hc.client5.http.EndpointInfo
import org.apache.hc.client5.http.HttpRoute
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManager
import org.apache.hc.client5.http.nio.AsyncClientConnectionOperator
import org.apache.hc.client5.http.nio.AsyncConnectionEndpoint
import org.apache.hc.client5.http.nio.ManagedAsyncClientConnection
import org.apache.hc.core5.concurrent.BasicFuture
import org.apache.hc.core5.concurrent.FutureCallback
import org.apache.hc.core5.http.HttpHost
import org.apache.hc.core5.http.HttpVersion
import org.apache.hc.core5.pool.PoolConcurrencyPolicy
import org.apache.hc.core5.pool.PoolReusePolicy
import org.apache.hc.core5.util.TimeValue
import org.apache.hc.core5.util.Timeout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class HTTPHC5H2LeaseTest {
    @Test
    fun reactorCanReleaseFirstStreamDuringSharedLeaseCallback() {
        val route = HttpRoute(HttpHost("https", "localhost", 443))
        val timeout = Timeout.ofSeconds(5)
        val keepAlive = TimeValue.ofSeconds(30)
        val endpoint = mockk<AsyncConnectionEndpoint>()
        every { endpoint.isConnected } returns true
        every { endpoint.info } returns EndpointInfo(HttpVersion.HTTP_2_0, null)
        val pool = mockk<PoolingAsyncClientConnectionManager>(relaxed = true)
        every { pool.lease("first", route, null, timeout, any()) } answers {
            BasicFuture(lastArg<FutureCallback<AsyncConnectionEndpoint>>()).apply { completed(endpoint) }
        }
        val manager = HTTPHC5H2Impl.H2RouteReuseConnectionManager(pool, "localhost")
        val first = slot<AsyncConnectionEndpoint>()
        val initial = mockk<FutureCallback<AsyncConnectionEndpoint>>()
        every { initial.completed(capture(first)) } returns Unit
        manager.lease("first", route, null, timeout, initial)

        val callback = mockk<FutureCallback<AsyncConnectionEndpoint>>()
        every { callback.completed(any()) } answers {
            // Simulate enqueue waiting for a reactor that is finishing the first response.
            CompletableFuture.runAsync { manager.release(first.captured, null, keepAlive) }.get(5, TimeUnit.SECONDS)
            Unit
        }
        val shared = manager.lease("second", route, null, timeout, callback).get()
        verify(exactly = 1) { callback.completed(shared) }
        verify(exactly = 0) { pool.release(any(), any(), any()) }
        manager.release(shared, null, keepAlive)
        verify(exactly = 1) { pool.release(endpoint, null, keepAlive) }
    }

    @Test
    fun releaseKeepsSocketTimeoutOfRequestThatLeasedMeanwhile() {
        val pool = PooledHttp2Connection()
        val previous = pool.lease()
        val leased = CountDownLatch(1)
        // The next request takes the connection before the release disables its timeout.
        pool.beforePassivate = { leased.await(5, TimeUnit.SECONDS) }
        val release = CompletableFuture.runAsync { pool.release(previous) }
        pool.passivating.await(5, TimeUnit.SECONDS)
        val next = pool.lease()
        leased.countDown()
        release.get(5, TimeUnit.SECONDS)
        assertEquals(SOCKET_TIMEOUT, pool.socketTimeout, "timeout while the next request is leased")

        pool.release(next)
        assertEquals(Timeout.ZERO_MILLISECONDS, pool.socketTimeout, "an idle connection must not time out")
    }

    @Test
    fun leaseRestoresSocketTimeoutDisabledBeforeItWasRegistered() {
        val pool = PooledHttp2Connection()
        val previous = pool.lease()
        val activated = CountDownLatch(1)
        // The whole release fits between the pool activating the connection and the lease completing.
        pool.beforePassivate = { activated.await(5, TimeUnit.SECONDS) }
        val release = CompletableFuture.runAsync { pool.release(previous) }
        pool.passivating.await(5, TimeUnit.SECONDS)
        pool.afterActivate = {
            activated.countDown()
            release.get(5, TimeUnit.SECONDS)
        }
        pool.lease()
        assertEquals(SOCKET_TIMEOUT, pool.socketTimeout, "timeout while the next request is leased")
    }

    /** The real connection pool around one HTTP/2 connection that has served its first request. */
    private class PooledHttp2Connection {
        @Volatile
        var socketTimeout: Timeout = SOCKET_TIMEOUT

        /** Runs once, on the next passivation, before the timeout is disabled. */
        @Volatile
        var beforePassivate: (() -> Unit)? = null

        /** Runs once, on the next activation, after the timeout is restored. */
        @Volatile
        var afterActivate: (() -> Unit)? = null

        val passivating = CountDownLatch(1)

        private val route = HttpRoute(HttpHost("https", "localhost", 443))
        private val manager: HTTPHC5H2Impl.H2RouteReuseConnectionManager

        init {
            val connection = mockk<ManagedAsyncClientConnection>(relaxed = true)
            every { connection.isOpen } returns true
            every { connection.protocolVersion } returns HttpVersion.HTTP_2_0
            every { connection.tlsDetails } returns null
            every { connection.activate() } answers {
                socketTimeout = SOCKET_TIMEOUT
                afterActivate.also { afterActivate = null }?.invoke()
            }
            every { connection.passivate() } answers {
                beforePassivate.also { beforePassivate = null }?.let {
                    passivating.countDown()
                    it()
                }
                socketTimeout = Timeout.ZERO_MILLISECONDS
            }
            val operator = mockk<AsyncClientConnectionOperator>()
            every { operator.connect(any(), any(), any(), any(), any(), any(), any(), any(), any()) } answers {
                BasicFuture(lastArg<FutureCallback<ManagedAsyncClientConnection>>()).apply { completed(connection) }
            }
            manager = HTTPHC5H2Impl.H2RouteReuseConnectionManager(
                PoolingAsyncClientConnectionManager(
                    operator,
                    PoolConcurrencyPolicy.STRICT,
                    PoolReusePolicy.LIFO,
                    TimeValue.NEG_ONE_MILLISECOND,
                    true
                ),
                "localhost"
            )
            // The pool only shares a connection from its second lease on.
            val first = lease()
            manager.connect(first, mockk(), SOCKET_TIMEOUT, null, null, null).get(5, TimeUnit.SECONDS)
            release(first)
        }

        fun lease(): AsyncConnectionEndpoint {
            val leased = CompletableFuture<AsyncConnectionEndpoint>()
            val callback = mockk<FutureCallback<AsyncConnectionEndpoint>>()
            every { callback.completed(any()) } answers { leased.complete(firstArg()) }
            every { callback.failed(any()) } answers { leased.completeExceptionally(firstArg()) }
            manager.lease("id", route, null, Timeout.ofSeconds(5), callback)
            return leased.get(5, TimeUnit.SECONDS)
        }

        fun release(endpoint: AsyncConnectionEndpoint) =
            manager.release(endpoint, null, TimeValue.ofSeconds(30))
    }

    private companion object {
        val SOCKET_TIMEOUT: Timeout = Timeout.ofSeconds(3)
    }
}
