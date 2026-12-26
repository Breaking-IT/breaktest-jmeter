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

package org.apache.jmeter.samplers.decoders

import org.apache.jmeter.samplers.ResponseDecoder
import org.apiguardian.api.API
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ArrayBlockingQueue
import java.util.zip.DataFormatException
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

/**
 * Decoder for deflate compressed response data.
 * Attempts decompression with ZLIB wrapper first, falls back to raw DEFLATE if that fails.
 *
 * @since 6.0.0
 */
@API(status = API.Status.INTERNAL, since = "6.0.0")
public class DeflateDecoder : ResponseDecoder {
    private val poolCapacity = maxOf(16, Runtime.getRuntime().availableProcessors() * 2)
    private val zlibPool = ArrayBlockingQueue<Inflater>(poolCapacity)
    private val rawPool = ArrayBlockingQueue<Inflater>(poolCapacity)

    override val encodings: List<String>
        get() = listOf("deflate")

    override fun decode(compressed: ByteArray): ByteArray {
        val zlibResult = tryInflateDirect(compressed, nowrap = false)
        if (zlibResult != null) {
            return zlibResult
        }
        val rawResult = tryInflateDirect(compressed, nowrap = true)
        if (rawResult != null) {
            return rawResult
        }
        // Fallback preserves exact JDK InflaterInputStream error types and messages on invalid inputs.
        return try {
            decompressWithInflater(compressed, nowrap = false)
        } catch (e: IOException) {
            decompressWithInflater(compressed, nowrap = true)
        }
    }

    override fun decodeStream(input: InputStream): InputStream {
        // For streaming, use ZLIB wrapper (nowrap=false) which is the most common case.
        // The fallback to raw DEFLATE is only available in the byte array version
        // since we cannot retry with a stream without buffering it first.
        return InflaterInputStream(input)
    }

    private fun tryInflateDirect(compressed: ByteArray, nowrap: Boolean): ByteArray? {
        if (compressed.isEmpty()) {
            return null
        }
        val pool = if (nowrap) rawPool else zlibPool
        val inflater = pool.poll() ?: Inflater(nowrap)
        var reusable = true
        try {
            inflater.setInput(compressed, 0, compressed.size)
            val initialSize = minOf(1024 * 1024, maxOf(256, compressed.size * 3))
            var out = ByteArray(initialSize)
            var outLen = 0
            while (!inflater.finished()) {
                if (outLen == out.size) {
                    val newSize = out.size + (out.size ushr 1)
                    if (newSize <= out.size) {
                        return null
                    }
                    out = out.copyOf(newSize)
                }
                val n = inflater.inflate(out, outLen, out.size - outLen)
                if (n > 0) {
                    outLen += n
                } else if (inflater.needsInput() || inflater.needsDictionary()) {
                    return null
                }
            }
            return if (outLen == out.size) out else out.copyOf(outLen)
        } catch (_: DataFormatException) {
            return null
        } catch (t: Throwable) {
            reusable = false
            throw t
        } finally {
            if (reusable) {
                inflater.reset()
                if (!pool.offer(inflater)) {
                    inflater.end()
                }
            } else {
                inflater.end()
            }
        }
    }

    /**
     * Decompresses data using Inflater with specified nowrap setting.
     *
     * @param compressed the compressed data
     * @param nowrap if true, uses raw DEFLATE (no ZLIB wrapper)
     * @return decompressed data
     * @throws IOException if decompression fails
     */
    private fun decompressWithInflater(compressed: ByteArray, nowrap: Boolean): ByteArray {
        val inflater = Inflater(nowrap)
        try {
            return InflaterInputStream(ByteArrayInputStream(compressed), inflater).use {
                it.readAllBytes()
            }
        } finally {
            // InflaterInputStream only ends inflaters that it creates itself.
            inflater.end()
        }
    }
}
