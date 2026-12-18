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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

import org.apache.hc.core5.http2.HttpVersionPolicy;
import org.apache.jmeter.config.ConfigTestElement;
import org.apache.jmeter.junit.JMeterTestCase;
import org.apache.jmeter.save.SaveService;
import org.apache.jorphan.collections.HashTree;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class JMeterHttpVersionTest extends JMeterTestCase {
    @TempDir
    Path tempDir;

    private HashTree load(String version, String nativeProtocol) throws Exception {
        Path file = tempDir.resolve("apache.jmx");
        Files.writeString(file, """
                <jmeterTestPlan version="1.2" properties="5.0">
                  <hashTree>
                    <TestPlan guiclass="TestPlanGui" testclass="TestPlan" testname="Plan"/>
                    <hashTree>
                      <ConfigTestElement guiclass="HttpDefaultsGui" testclass="ConfigTestElement" testname="Defaults">
                        <stringProp name="HTTPSampler.httpVersion">HTTP/2</stringProp>
                      </ConfigTestElement>
                      <hashTree/>
                      <HTTPSamplerProxy guiclass="HttpTestSampleGui" testclass="HTTPSamplerProxy" testname="Request">
                        <stringProp name="HTTPSampler.httpVersion">%s</stringProp>
                        <stringProp name="HTTPSampler.http_protocol">%s</stringProp>
                      </HTTPSamplerProxy>
                      <hashTree/>
                    </hashTree>
                  </hashTree>
                </jmeterTestPlan>
                """.formatted(version, nativeProtocol));
        return SaveService.loadTree(file.toFile());
    }

    private static HTTPSamplerProxy withDefaults(HashTree tree) {
        Object[] children = tree.getTree(tree.getArray()[0]).getArray();
        HTTPSamplerProxy sampler = (HTTPSamplerProxy) children[1];
        sampler.addTestElement((ConfigTestElement) children[0]);
        return sampler;
    }

    @ParameterizedTest
    @CsvSource({"HTTP/1.1, '', HTTP/1.1", "HTTP/2 Strict, '', HTTP/2", "HTTP/2, HTTP/3, HTTP/3"})
    void samplerOverridesDefaultsAndNativeChoiceWins(String version, String nativeProtocol, String expected)
            throws Exception {
        HTTPSamplerProxy sampler = withDefaults(load(version, nativeProtocol));
        assertEquals(expected, sampler.getHttpProtocol());
        assertNull(sampler.getPropertyOrNull("HTTPSampler.httpVersion"));
        if (sampler.isHttp2Protocol()) {
            assertEquals(HttpVersionPolicy.FORCE_HTTP_2, new HTTPHC5H2Impl(sampler).versionPolicy());
        }
    }

    @Test
    void unknownVersionIsPreservedForFutureReaders() throws Exception {
        HashTree tree = load("future", "");
        Object[] children = tree.getTree(tree.getArray()[0]).getArray();
        HTTPSamplerProxy sampler = (HTTPSamplerProxy) children[1];
        assertEquals("future", sampler.getPropertyAsString("HTTPSampler.httpVersion"));
        assertEquals(HTTPSamplerBase.HTTP_PROTOCOL_DEFAULT, sampler.getHttpProtocol());
    }

    @Test
    void inheritedNegotiationSurvivesArchiveRoundTripWithoutHttp3Upgrade() throws Exception {
        HashTree tree = load("", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        SaveService.saveTree(tree, out);
        Path file = tempDir.resolve("breaktest.jmx");
        Files.write(file, out.toByteArray());
        HTTPSamplerProxy sampler = withDefaults(SaveService.loadTree(file.toFile()));
        assertEquals(HTTPSamplerBase.HTTP_PROTOCOL_NEGOTIATE, sampler.getHttpProtocol());
        HTTPHC5H2Impl impl = assertInstanceOf(HTTPHC5H2Impl.class,
                HTTPSamplerFactory.getImplementation("", sampler, true, true));
        assertEquals(HttpVersionPolicy.NEGOTIATE, impl.versionPolicy());
    }
}
