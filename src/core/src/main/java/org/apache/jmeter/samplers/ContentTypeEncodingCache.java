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

package org.apache.jmeter.samplers;

import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caches parsed charset and binary/text classification for Content-Type header values,
 * avoiding repeated {@code toLowerCase()} allocations and prefix scans on every HTTP sample.
 */
final class ContentTypeEncodingCache {
    private static final int MAX_ENTRIES = 256;
    private static final String CHARSET_PREFIX = "charset="; // $NON-NLS-1$
    private static final ConcurrentHashMap<String, Parsed> CACHE = new ConcurrentHashMap<>(32);

    record Parsed(String charset, boolean binary) {
    }

    private ContentTypeEncodingCache() {
    }

    static Parsed parse(String ct, String[] nonBinaryTypes, String[] binaryTypes) {
        Parsed cached = CACHE.get(ct);
        if (cached != null) {
            return cached;
        }
        Parsed computed = compute(ct, nonBinaryTypes, binaryTypes);
        if (CACHE.size() < MAX_ENTRIES) {
            CACHE.putIfAbsent(ct, computed);
        }
        return computed;
    }

    static boolean isBinaryType(String ct, String[] nonBinaryTypes, String[] binaryTypes) {
        return parse(ct, nonBinaryTypes, binaryTypes).binary();
    }

    private static Parsed compute(String ct, String[] nonBinaryTypes, String[] binaryTypes) {
        String lower = ct.toLowerCase(Locale.ENGLISH);
        String charSet = null;
        int cset = lower.indexOf(CHARSET_PREFIX);
        if (cset >= 0) {
            charSet = ct.substring(cset + CHARSET_PREFIX.length());
            // handle: ContentType: text/plain; charset=ISO-8859-1; format=flowed
            int semiColon = charSet.indexOf(';');
            if (semiColon >= 0) {
                charSet = charSet.substring(0, semiColon);
            }
            // Remove quotes, allowing for a missing closing quote
            if (charSet.startsWith("\"") || charSet.startsWith("'")) { // $NON-NLS-1$
                String quote = charSet.substring(0, 1);
                charSet = charSet.substring(1);
                if (charSet.endsWith(quote)) {
                    charSet = charSet.substring(0, charSet.length() - 1);
                }
            }
        }
        boolean binary = false;
        boolean matchedNonBinary = false;
        for (String entry : nonBinaryTypes) {
            if (lower.startsWith(entry)) {
                matchedNonBinary = true;
                break;
            }
        }
        if (!matchedNonBinary) {
            for (String binaryType : binaryTypes) {
                if (lower.startsWith(binaryType)) {
                    binary = true;
                    break;
                }
            }
        }
        return new Parsed(charSet, binary);
    }
}
