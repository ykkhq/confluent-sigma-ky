/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package io.confluent.sigmarules.parsers;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Every Sigma rule shipped in this repository must still parse. This guards the stricter parser
 * (unknown modifiers and malformed conditions are rejected) against breaking bundled rules.
 */
class BundledRulesParseTest {
    private static final List<Path> RULE_DIRS = List.of(
        Path.of("config/rules"),
        Path.of("src/main/resources"),
        Path.of("src/test/resources"),
        Path.of("test/benchmarks/rules"),
        Path.of("../demo/config/rules"));

    @Test
    void allBundledRulesParse() throws Exception {
        SigmaRuleParser parser = new SigmaRuleParser();
        List<String> failures = new ArrayList<>();
        int parsed = 0;

        for (Path dir : RULE_DIRS) {
            if (!Files.isDirectory(dir)) {
                continue;
            }
            List<Path> files;
            try (Stream<Path> walk = Files.walk(dir)) {
                files = walk.filter(p -> p.toString().endsWith(".yml") || p.toString().endsWith(".yaml"))
                    .collect(Collectors.toList());
            }
            for (Path file : files) {
                String text = Files.readString(file);
                if (!text.contains("\ndetection:")) {
                    continue; // not a Sigma rule (field mappings and so on)
                }
                try {
                    parser.parseRule(text);
                    parsed++;
                } catch (Exception e) {
                    failures.add(file + ": " + e.getMessage());
                }
            }
        }

        assertTrue(failures.isEmpty(), "Rules that no longer parse:\n" + String.join("\n", failures));
        assertTrue(parsed > 100, "expected to find the bundled rules, parsed only " + parsed);
    }
}
