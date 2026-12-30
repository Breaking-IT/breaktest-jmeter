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
import org.apache.hc.client5.http.nio.AsyncConnectionEndpoint
import org.apache.hc.core5.concurrent.BasicFuture
import org.apache.hc.core5.concurrent.FutureCallback
import org.apache.hc.core5.http.HttpHost
import org.apache.hc.core5.http.HttpVersion
import org.apache.hc.core5.util.TimeValue
import org.apache.hc.core5.util.Timeout
import org.junit.jupiter.api.Test
import java.util.concurrent.CompletableFuture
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
}
