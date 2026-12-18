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

import org.apache.jmeter.config.ConfigTestElement;
import org.apache.jmeter.save.LoadedTreePostProcessor;
import org.apache.jmeter.testelement.TestElement;
import org.apache.jorphan.collections.HashTree;

import com.google.auto.service.AutoService;

/** Translate JMeter 6 version choices before scoped defaults are merged into samplers. */
@AutoService(LoadedTreePostProcessor.class)
public class JMeterHttpVersionPostProcessor implements LoadedTreePostProcessor {
    private static final String HTTP_VERSION = "HTTPSampler.httpVersion"; // $NON-NLS-1$

    @Override
    public void process(HashTree tree) {
        for (Object key : tree.list()) {
            if (key instanceof HTTPSamplerBase sampler) {
                migrate(sampler);
            } else if (key instanceof ConfigTestElement defaults) {
                migrate(defaults);
            }
            HashTree children = tree.getTree(key);
            if (children != null && !children.isEmpty()) {
                process(children);
            }
        }
    }

    private static void migrate(TestElement element) {
        if (element.getPropertyOrNull(HTTP_VERSION) == null) {
            return;
        }
        String protocol = switch (element.getPropertyAsString(HTTP_VERSION)) {
            case "HTTP/1.1" -> HTTPSamplerBase.HTTP_PROTOCOL_HTTP_1_1;
            case "HTTP/2" -> HTTPSamplerBase.HTTP_PROTOCOL_NEGOTIATE;
            case "HTTP/2 Strict" -> HTTPSamplerBase.HTTP_PROTOCOL_HTTP_2;
            default -> null;
        };
        if (protocol == null) {
            return; // Preserve unrecognized settings and expressions for round trips.
        }
        if (element.getPropertyAsString(HTTPSamplerBase.HTTP_PROTOCOL).isBlank()) {
            element.setProperty(HTTPSamplerBase.HTTP_PROTOCOL, protocol);
        }
        element.removeProperty(HTTP_VERSION);
    }
}
