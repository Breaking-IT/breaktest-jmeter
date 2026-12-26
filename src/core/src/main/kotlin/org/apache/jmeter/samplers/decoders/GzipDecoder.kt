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
import org.apache.jorphan.io.DirectAccessByteArrayOutputStream
import org.apiguardian.api.API
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.util.concurrent.ArrayBlockingQueue
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater

// Limit speculative allocation from an unverified trailer; decoded output can grow beyond this.
private const val MAX_INITIAL_SIZE = 1024L * 1024
private const val GZIP_HEADER_LEN = 10
private const val GZIP_TRAILER_LEN = 8
private const val GZIP_MIN_LEN = GZIP_HEADER_LEN + GZIP_TRAILER_LEN

/**
 * Decoder for gzip compressed response data.
 * Handles both "gzip" and "x-gzip" content encodings.
 *
 * @since 6.0.0
 */
@API(status = API.Status.INTERNAL, since = "6.0.0")
public class GzipDecoder : ResponseDecoder {
    private val inflaterPool = ArrayBlockingQueue<Inflater>(
        maxOf(32, Runtime.getRuntime().availableProcessors() * 4)
    )

    override val encodings: List<String>
        get() = listOf("gzip", "x-gzip")

    override fun decode(compressed: ByteArray): ByteArray {
        val direct = tryDecodeSingleMember(compressed)
        if (direct != null) {
            return direct
        }
        return decodeViaStream(compressed)
    }

    override fun decodeStream(input: InputStream): InputStream {
        return GZIPInputStream(input)
    }

    /**
     * Fast path for standard single-member gzip (no optional header flags, no trailing bytes):
     * reuses a pooled raw Inflater and inflates directly into the output array without
     * ByteArrayInputStream, GZIPInputStream's 512-byte buffer, or InputStream.transferTo's 16 KB buffer.
     * Any non-standard or invalid input returns null so {@link #decodeViaStream} handles it with
     * exact JDK GZIPInputStream semantics and exception messages.
     */
    private fun tryDecodeSingleMember(compressed: ByteArray): ByteArray? {
        if (compressed.size < GZIP_MIN_LEN) {
            return null
        }
        // RFC 1952 fixed 10-byte header: ID1=0x1f, ID2=0x8b, CM=8 (DEFLATE), FLG=0 (no extra fields).
        if (compressed[0] != 0x1f.toByte() || compressed[1] != 0x8b.toByte() ||
            compressed[2] != 8.toByte() || compressed[3] != 0.toByte()
        ) {
            return null
        }
        val expectedCrc = readUInt32LE(compressed, compressed.size - 8)
        val expectedIsize = readUInt32LE(compressed, compressed.size - 4)
        val initialSize = if (expectedIsize in 1L..MAX_INITIAL_SIZE) expectedIsize.toInt() else 256

        val inflater = inflaterPool.poll() ?: Inflater(true)
        var reusable = true
        try {
            inflater.setInput(compressed, GZIP_HEADER_LEN, compressed.size - GZIP_MIN_LEN)
            var out = ByteArray(initialSize)
            var outLen = 0
            val crc = CRC32()
            while (!inflater.finished()) {
                if (outLen == out.size) {
                    val newSize = if (out.size < 4096) out.size * 2 else out.size + (out.size ushr 1)
                    if (newSize <= out.size) {
                        return null
                    }
                    out = out.copyOf(newSize)
                }
                val n = inflater.inflate(out, outLen, out.size - outLen)
                if (n > 0) {
                    crc.update(out, outLen, n)
                    outLen += n
                } else if (inflater.needsInput() || inflater.needsDictionary()) {
                    return null
                }
            }
            if (inflater.remaining != 0) {
                // Concatenated members or trailing bytes: defer to GZIPInputStream for exact parity.
                return null
            }
            if (crc.value != expectedCrc || (outLen.toLong() and 0xffffffffL) != expectedIsize) {
                return null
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
                if (!inflaterPool.offer(inflater)) {
                    inflater.end()
                }
            } else {
                inflater.end()
            }
        }
    }

    private fun decodeViaStream(compressed: ByteArray): ByteArray {
        // ISIZE is only a hint: concatenated members and trailing bytes can make
        // it differ from the decoded length. Bound allocation, then read to EOF
        // as usual so GZIPInputStream still validates each decoded member's CRC/ISIZE.
        val hint = if (compressed.size >= GZIP_MIN_LEN) readUInt32LE(compressed, compressed.size - 4) else 0L
        val initialSize = if (hint in 1L..MAX_INITIAL_SIZE) hint.toInt() else 32
        val out = DirectAccessByteArrayOutputStream(initialSize)
        decodeStream(ByteArrayInputStream(compressed)).use {
            it.transferTo(out)
        }
        return out.toByteArray()
    }

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long =
        (buf[offset].toLong() and 0xff) or
            ((buf[offset + 1].toLong() and 0xff) shl 8) or
            ((buf[offset + 2].toLong() and 0xff) shl 16) or
            ((buf[offset + 3].toLong() and 0xff) shl 24)
}
