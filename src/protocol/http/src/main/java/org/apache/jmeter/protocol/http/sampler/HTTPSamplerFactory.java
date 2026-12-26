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

import java.net.URL;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;

import org.apache.jmeter.protocol.http.util.HTTPConstants;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterThread;
import org.apache.jmeter.util.JMeterUtils;
import org.apache.jorphan.util.StringUtilities;

/**
 * Factory to return the appropriate HTTPSampler for use with classes that need
 * an HTTPSampler; also creates the implementations for use with HTTPSamplerProxy.
 *
 */
public final class HTTPSamplerFactory {

    // Legacy sampler names accepted when loading old test plans and properties.
    static final String LEGACY_HTTP_SAMPLER_JAVA = "HTTPSampler"; //$NON-NLS-1$
    static final String LEGACY_HTTP_SAMPLER_APACHE = "HTTPSampler2"; //$NON-NLS-1$

    //+ JMX implementation attribute values (also displayed in GUI) - do not change
    public static final String IMPL_HTTP_CLIENT5 = "HttpClient5";  // $NON-NLS-1$

    static final String LEGACY_IMPL_JAVA = "Java"; // $NON-NLS-1$
    private static final String LEGACY_IMPL_HTTP_CLIENT3_1 = "HttpClient3.1"; // $NON-NLS-1$
    private static final String LEGACY_IMPL_HTTP_CLIENT4 = "HttpClient4";  // $NON-NLS-1$
    //- JMX

    public static final String DEFAULT_CLASSNAME =
        JMeterUtils.getPropDefault("jmeter.httpsampler", ""); //$NON-NLS-1$ //$NON-NLS-2$

    private HTTPSamplerFactory() {
        // Not intended to be instantiated
    }

    /**
     * Create a new instance of the default sampler
     *
     * @return instance of default sampler
     */
    public static HTTPSamplerBase newInstance() {
        return newInstance(DEFAULT_CLASSNAME);
    }

    /**
     * Create a new instance of the required sampler type.
     * Legacy sampler names are accepted when loading old test plans, however all
     * HTTP requests now use the HttpClient 5 implementation.
     *
     * @param alias legacy sampler name or IMPL_HTTP_CLIENT5
     * @return the appropriate sampler
     */
    public static HTTPSamplerBase newInstance(String alias) {
        if (StringUtilities.isBlank(alias)) {
            return new HTTPSamplerProxy();
        }
        if (isKnownImplementation(alias)) {
            return new HTTPSamplerProxy(IMPL_HTTP_CLIENT5);
        }
        throw new IllegalArgumentException("Unknown sampler type: '" + alias+"'");
    }

    public static String[] getImplementations(){
        return new String[]{IMPL_HTTP_CLIENT5};
    }

    /** Compatibility preference used only when the script has no saved upgrade choice. */
    private static final boolean PREFER_HTTP3_FOR_DEFAULT =
            JMeterUtils.getPropDefault("httpsampler.http3.prefer_for_default", true); //$NON-NLS-1$

    /**
     * JMeter property, default true: cleartext ({@code http://}) requests whose HTTP version is
     * left to negotiation use the HTTP/1.1 implementation instead of the negotiating one. See
     * {@link #usesHttp11ForCleartext(String, HTTPSamplerBase, URL)}.
     */
    static final String CLEARTEXT_HTTP11_IMPL = "httpsampler.cleartext.http11_impl"; //$NON-NLS-1$

    /**
     * JMeter property, default true: once TLS negotiation (ALPN) with a host has settled on
     * HTTP/1.1 without advertising an {@code Alt-Svc} upgrade, virtual users that first reach
     * that host afterwards use the blocking HTTP/1.1 implementation ({@link HTTPHC5Impl}) for
     * requests that leave the HTTP version to negotiation.
     *
     * <p>Each virtual user decides once at its first request to each origin so an already
     * connected user never opens a second connection, and {@link HTTPHC5Impl} keeps its
     * connections per {@link JMeterThread} so parallel branches of one user share connections
     * while new users never reuse a previous user's connections or TLS sessions.
     */
    static final String TLS_HTTP11_IMPL = "httpsampler.tls.http11_impl_after_alpn"; //$NON-NLS-1$

    private static final boolean DEFAULT_TLS_HTTP11_IMPL =
            JMeterUtils.getPropDefault(TLS_HTTP11_IMPL, true);
    private static volatile Boolean tlsHttp11ImplOverride;

    private static final int MAX_TRACKED_TLS_ORIGINS = 4096;
    private static final long TLS_PROBE_WAIT_MS =
            JMeterUtils.getPropDefault("httpsampler.tls.alpn_probe_wait_ms", 1000L);

    private static final ConcurrentMap<JMeterThread, UserOriginChoices> USER_HTTP11_ORIGINS =
            new ConcurrentHashMap<>();

    /**
     * Maps {@code host[:port]} to {@link Boolean#TRUE} when TLS ALPN settled on HTTP/1.1 without
     * an {@code Alt-Svc} header, or {@link Boolean#FALSE} when HTTP/2 or {@code Alt-Svc} was seen
     * (preventing repeated header inspection on subsequent requests to that origin).
     */
    private static final ConcurrentMap<String, Boolean> TLS_HTTP11_ORIGINS = new ConcurrentHashMap<>();
    private static final ConcurrentMap<String, CompletableFuture<Boolean>> IN_FLIGHT_TLS_PROBES =
            new ConcurrentHashMap<>();
    private static volatile long tlsOriginsTestStart = Long.MIN_VALUE;

    private static final class UserOriginChoices {
        private volatile String firstAuthority;
        private volatile boolean firstChoice;
        private volatile ConcurrentHashMap<String, Boolean> extra;

        boolean getOrDecide(String authority, ConcurrentMap<String, Boolean> knownOrigins) {
            String first = firstAuthority;
            if (authority.equals(first)) {
                return firstChoice;
            }
            if (first == null) {
                synchronized (this) {
                    if (firstAuthority == null) {
                        boolean choice = Boolean.TRUE.equals(knownOrigins.get(authority));
                        firstChoice = choice;
                        firstAuthority = authority;
                        return choice;
                    }
                    if (authority.equals(firstAuthority)) {
                        return firstChoice;
                    }
                }
            }
            ConcurrentHashMap<String, Boolean> map = extra;
            if (map == null) {
                synchronized (this) {
                    map = extra;
                    if (map == null) {
                        map = new ConcurrentHashMap<>(4);
                        extra = map;
                    }
                }
            }
            Boolean existing = map.get(authority);
            if (existing != null) {
                return existing;
            }
            return map.computeIfAbsent(authority, host -> Boolean.TRUE.equals(knownOrigins.get(host)));
        }
    }

    private static ConcurrentMap<String, Boolean> tlsHttp11Origins() {
        long testStart = JMeterContextService.getTestStartTime();
        if (testStart != tlsOriginsTestStart) {
            synchronized (TLS_HTTP11_ORIGINS) {
                if (testStart != tlsOriginsTestStart) {
                    // A server may have gained HTTP/2 or HTTP/3 since the previous run.
                    TLS_HTTP11_ORIGINS.clear();
                    IN_FLIGHT_TLS_PROBES.clear();
                    tlsOriginsTestStart = testStart;
                }
            }
        }
        return TLS_HTTP11_ORIGINS;
    }

    /**
     * Whether a request to {@code url} should use {@link HTTPHC5Impl} although the sampler
     * leaves the HTTP version to negotiation. HttpClient5 negotiates HTTP/2 only through TLS
     * ALPN, so a negotiated cleartext request always speaks HTTP/1.1. The classic HTTP/1.1
     * client sends it with far fewer thread hand-offs than the async negotiating client, which
     * runs an I/O reactor per virtual user.
     *
     * @param impl the configured implementation name
     * @param base the sampler
     * @param url  the URL about to be sampled; redirects and embedded resources may differ
     *             from the sampler's own protocol
     * @return true when the HTTP/1.1 implementation should send this request
     */
    public static boolean usesHttp11ForCleartext(String impl, HTTPSamplerBase base, URL url) {
        if (!HTTPConstants.PROTOCOL_HTTP.equalsIgnoreCase(url.getProtocol())) {
            return false;
        }
        return usesHttp11ForCleartext(impl, base, url, JMeterUtils.getPropDefault(CLEARTEXT_HTTP11_IMPL, true));
    }

    // package-private so tests can exercise the opt-out path. The HTTP/3 upgrade preference does
    // not matter here: HTTP/3 is only reached from an https origin's Alt-Svc advertisement.
    static boolean usesHttp11ForCleartext(String impl, HTTPSamplerBase base, URL url, boolean enabled) {
        if (!enabled || !HTTPConstants.PROTOCOL_HTTP.equalsIgnoreCase(url.getProtocol())) {
            return false;
        }
        return isNegotiatedHttpClient5(impl, base);
    }

    private static boolean isNegotiatedHttpClient5(String impl, HTTPSamplerBase base) {
        String protocol = base.getHttpProtocol();
        return (StringUtilities.isBlank(protocol) || HTTPSamplerBase.HTTP_PROTOCOL_NEGOTIATE.equals(protocol))
                && (StringUtilities.isBlank(impl) || isKnownImplementation(impl));
    }

    private static boolean isTlsHttp11Enabled() {
        Boolean override = tlsHttp11ImplOverride;
        return override != null ? override : DEFAULT_TLS_HTTP11_IMPL;
    }

    // VisibleForTesting
    static void setTlsHttp11ImplOverride(Boolean enabled) {
        tlsHttp11ImplOverride = enabled;
    }

    private static boolean negotiatesOverTls(String impl, HTTPSamplerBase base, URL url) {
        return isTlsHttp11Enabled()
                && HTTPConstants.PROTOCOL_HTTPS.equalsIgnoreCase(url.getProtocol())
                && isNegotiatedHttpClient5(impl, base);
    }

    /**
     * Whether the HTTP/1.1 implementation should send a request to {@code url} although the
     * sampler leaves the HTTP version to negotiation: always for cleartext (see
     * {@link #usesHttp11ForCleartext(String, HTTPSamplerBase, URL)}), and for TLS once the host
     * is known to speak only HTTP/1.1.
     *
     * @param impl the configured implementation name
     * @param base the sampler
     * @param url  the URL about to be sampled
     * @return true when the HTTP/1.1 implementation should send this request
     */
    public static boolean usesHttp11Impl(String impl, HTTPSamplerBase base, URL url) {
        if (HTTPConstants.PROTOCOL_HTTP.equalsIgnoreCase(url.getProtocol())) {
            return usesHttp11ForCleartext(impl, base, url, JMeterUtils.getPropDefault(CLEARTEXT_HTTP11_IMPL, true));
        }
        return negotiatesOverTls(impl, base, url) && userStartedOnHttp11(url.getAuthority(), base);
    }

    /**
     * Decides once per virtual user and host, at the user's first request to it. A user that
     * already negotiated a connection keeps using it, so the choice never costs a user a second
     * connection; users that first reach the host after it is known to speak only HTTP/1.1
     * start on the HTTP/1.1 implementation.
     *
     * <p>If another virtual user is currently running the very first TLS negotiation for this
     * origin, wait briefly (before {@code sampleStart()}) so ramp-up users do not split across
     * both the async reactor and the direct HTTP/1.1 client.
     */
    private static boolean userStartedOnHttp11(String authority, HTTPSamplerBase base) {
        if (authority == null) {
            return false;
        }
        ConcurrentMap<String, Boolean> knownOrigins = tlsHttp11Origins();
        if (!knownOrigins.containsKey(authority)) {
            awaitInFlightProbe(authority, base);
        }
        JMeterThread user = JMeterContextService.getContext().getThread();
        if (user == null) {
            return Boolean.TRUE.equals(knownOrigins.get(authority));
        }
        UserOriginChoices choices = USER_HTTP11_ORIGINS.get(user);
        if (choices == null) {
            choices = USER_HTTP11_ORIGINS.computeIfAbsent(user, ignored -> {
                Runnable cleanup = () -> USER_HTTP11_ORIGINS.remove(user);
                user.registerThreadCleanup(HTTPSamplerFactory.class, cleanup);
                // A new user identity starts without connections, so it decides again.
                user.registerUserCleanup(HTTPSamplerFactory.class, cleanup);
                return new UserOriginChoices();
            });
        }
        return choices.getOrDecide(authority, knownOrigins);
    }

    private static void awaitInFlightProbe(String authority, HTTPSamplerBase base) {
        if (TLS_PROBE_WAIT_MS <= 0) {
            return;
        }
        CompletableFuture<Boolean> probe = IN_FLIGHT_TLS_PROBES.get(authority);
        if (probe == null || probe.isDone()) {
            return;
        }
        long waitMs = TLS_PROBE_WAIT_MS;
        int connectTimeout = base.getConnectTimeout();
        if (connectTimeout > 0 && connectTimeout < waitMs) {
            waitMs = connectTimeout;
        }
        try {
            probe.get(waitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // Probe timed out or failed; proceed immediately on the negotiating client.
        }
    }

    /**
     * Marks the current request as the in-flight ALPN discovery probe for {@code url} if this
     * origin has not been classified yet. Caller must pass the returned token to
     * {@link #finishNegotiationProbe(URL, CompletableFuture, String, HTTPSamplerBase, HTTPSampleResult)}
     * in a {@code finally} block.
     */
    static CompletableFuture<Boolean> beginNegotiationProbe(String impl, HTTPSamplerBase base, URL url) {
        if (!negotiatesOverTls(impl, base, url)) {
            return null;
        }
        String authority = url.getAuthority();
        if (authority == null || tlsHttp11Origins().containsKey(authority)) {
            return null;
        }
        CompletableFuture<Boolean> created = new CompletableFuture<>();
        CompletableFuture<Boolean> existing = IN_FLIGHT_TLS_PROBES.putIfAbsent(authority, created);
        return existing == null ? created : null;
    }

    static void finishNegotiationProbe(
            URL url,
            CompletableFuture<Boolean> probe,
            String impl,
            HTTPSamplerBase base,
            HTTPSampleResult result) {
        try {
            if (result != null) {
                recordNegotiatedProtocol(impl, base, url, result);
            }
        } finally {
            if (probe != null) {
                String authority = url.getAuthority();
                if (authority != null) {
                    IN_FLIGHT_TLS_PROBES.remove(authority, probe);
                    probe.complete(Boolean.TRUE.equals(tlsHttp11Origins().get(authority)));
                } else {
                    probe.complete(Boolean.FALSE);
                }
            }
        }
    }

    /**
     * Records what a negotiated TLS request to {@code url} ended up speaking, reading response
     * headers only once per origin (when the protocol is HTTP/1.x and the origin is not yet known).
     */
    static void recordNegotiatedProtocol(String impl, HTTPSamplerBase base, URL url, HTTPSampleResult result) {
        String protocolVersion = result.getProtocolVersion();
        if (protocolVersion == null || protocolVersion.isEmpty() || !negotiatesOverTls(impl, base, url)) {
            return;
        }
        String authority = url.getAuthority();
        if (authority == null) {
            return;
        }
        ConcurrentMap<String, Boolean> knownOrigins = tlsHttp11Origins();
        if (knownOrigins.containsKey(authority) || knownOrigins.size() >= MAX_TRACKED_TLS_ORIGINS) {
            return;
        }
        if (protocolVersion.startsWith("HTTP/1.")) { //$NON-NLS-1$
            recordNegotiatedProtocol(impl, base, url, protocolVersion, result.getResponseHeaders());
        } else {
            knownOrigins.putIfAbsent(authority, Boolean.FALSE);
        }
    }

    /**
     * Remembers what a negotiated TLS request to {@code url} ended up speaking, so that later
     * virtual users reaching an HTTP/1.1-only host can skip the async negotiating client.
     */
    static void recordNegotiatedProtocol(String impl, HTTPSamplerBase base, URL url, String protocolVersion,
            String responseHeaders) {
        if (protocolVersion == null || protocolVersion.isEmpty() || !negotiatesOverTls(impl, base, url)) {
            return;
        }
        String authority = url.getAuthority();
        if (authority == null) {
            return;
        }
        ConcurrentMap<String, Boolean> knownOrigins = tlsHttp11Origins();
        if (knownOrigins.size() >= MAX_TRACKED_TLS_ORIGINS && !knownOrigins.containsKey(authority)) {
            return;
        }
        if (protocolVersion.startsWith("HTTP/1.") //$NON-NLS-1$
                && (responseHeaders == null
                        || !responseHeaders.toLowerCase(Locale.ROOT).contains("alt-svc:"))) { //$NON-NLS-1$
            knownOrigins.putIfAbsent(authority, Boolean.TRUE);
        } else {
            knownOrigins.putIfAbsent(authority, Boolean.FALSE);
        }
    }

    // VisibleForTesting
    static void forgetNegotiatedProtocols() {
        TLS_HTTP11_ORIGINS.clear();
        IN_FLIGHT_TLS_PROBES.clear();
        USER_HTTP11_ORIGINS.clear();
    }

    public static HTTPAbstractImpl getImplementation(String impl, HTTPSamplerBase base){
        return getImplementation(impl, base, Http3RuntimeSupport.isHttp3Supported(), PREFER_HTTP3_FOR_DEFAULT);
    }

    // package-private so tests can exercise both the supported and unsupported runtime paths
    static HTTPAbstractImpl getImplementation(String impl, HTTPSamplerBase base, boolean http3Supported) {
        return getImplementation(impl, base, http3Supported, PREFER_HTTP3_FOR_DEFAULT);
    }

    // package-private so tests can exercise the prefer-HTTP/3-for-default paths
    static HTTPAbstractImpl getImplementation(String impl, HTTPSamplerBase base,
            boolean http3Supported, boolean preferHttp3ForDefault) {
        if (HTTPSamplerBase.PROTOCOL_FILE.equals(base.getProtocol())) {
            return new HTTPFileImpl(base);
        }
        if (!StringUtilities.isBlank(impl) && !isKnownImplementation(impl)) {
            throw new IllegalArgumentException("Unknown implementation type: '"+impl+"'");
        }
        if (base instanceof HTTPSamplerProxy proxy && proxy.isSseEnabled()) {
            if (base.isHttp3Protocol()) {
                throw new IllegalArgumentException("SSE supports HTTP/1.1 and HTTP/2; select either or the default protocol");
            }
            return base.isHttp11Protocol() || base.isHttp10Protocol() ? new HTTPHC5Impl(base) : new HTTPHC5H2Impl(base);
        }
        if (base.isHttp3Protocol()) {
            if (http3Supported) {
                return new HTTPJavaHttp3Impl(base);
            }
            // The upgrade checkbox may come from unrelated Defaults; it cannot mark a strict profile.
            Http3RuntimeSupport.warnHttp3FallbackOnce();
            return new HTTPHC5H2Impl(base);
        }
        boolean upgrade = base.getPropertyAsBoolean(HTTPSamplerBase.HTTP3_UPGRADE, preferHttp3ForDefault);
        // The scheme may come from a full URL path or a variable and the impl is cached, so the
        // implementation checks each request's scheme; plain HTTP stays on HC5.
        if (upgrade && http3Supported
                && StringUtilities.isBlank(base.getHttpProtocol())
                && supportedByJavaHttp3Client(base)) {
            // Browser-like: first request per origin over TCP, upgrade to HTTP/3 on Alt-Svc
            return new HTTPJavaHttp3Impl(base, HTTPJavaHttp3Impl.Http3Discovery.ALT_SVC_UPGRADE);
        }
        if (!base.isHttp11Protocol() && !base.isHttp10Protocol()) {
            return new HTTPHC5H2Impl(base);
        }
        return new HTTPHC5Impl(base);
    }

    /**
     * Whether a default-protocol sampler can be routed to the JDK HTTP/3 client without
     * losing configured behavior: multipart uploads and proxies are HttpClient5-only.
     */
    private static boolean supportedByJavaHttp3Client(HTTPSamplerBase base) {
        if (base.getUseMultipart()) {
            return false;
        }
        boolean dynamicProxy = StringUtilities.isNotBlank(base.getProxyHost()) && base.getProxyPortInt() > 0;
        return !dynamicProxy && !HTTPHCAbstractImpl.PROXY_DEFINED;
    }

    public static String normalizeImplementation(String impl) {
        return StringUtilities.isBlank(impl) ? "" : IMPL_HTTP_CLIENT5;
    }

    private static boolean isKnownImplementation(String impl) {
        return IMPL_HTTP_CLIENT5.equals(impl)
                || LEGACY_IMPL_HTTP_CLIENT4.equals(impl)
                || LEGACY_HTTP_SAMPLER_APACHE.equals(impl)
                || LEGACY_IMPL_HTTP_CLIENT3_1.equals(impl)
                || LEGACY_HTTP_SAMPLER_JAVA.equals(impl)
                || LEGACY_IMPL_JAVA.equals(impl);
    }

}
