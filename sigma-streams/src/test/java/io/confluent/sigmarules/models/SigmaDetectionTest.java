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

package io.confluent.sigmarules.models;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.confluent.sigmarules.exceptions.InvalidSigmaRuleException;
import io.confluent.sigmarules.exceptions.SigmaRuleParserException;
import io.confluent.sigmarules.parsers.SigmaRuleParser;
import java.io.IOException;
import org.junit.jupiter.api.Test;

class SigmaDetectionTest {

    @Test
    void testExactMatch() {
        SigmaDetection detection = new SigmaDetection();
        detection.addValue("foo");
        assertTrue(detection.matches("foo", null));
        assertFalse(detection.matches("zork", null));
    }

    @Test
    void testTrailingStarNoOperator()
        throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo: 'ab*'\n"
            + "  condition: test";

        SigmaRuleParser ruleParser = new SigmaRuleParser();
        SigmaRule sigmaRule = ruleParser.parseRule(testRule);

        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("abcXXXXX", null));
        assertFalse(detection.matches("fooabfoo", null));
        assertFalse(detection.matches("YYYYY", null));
    }

    @Test
    void testRegex() throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: 'ab.*'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);

        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("abbb", null));
        assertFalse(detection.matches("a", null));
        assertTrue(detection.matches("ab", null));
        assertTrue(detection.matches("abc", null));

        String testRule2 = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: 'ab.*c'\n"
            + "  condition: test";

        SigmaRule sigmaRule2 = ruleParser.parseRule(testRule2);

        SigmaDetections detections2 = sigmaRule2.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection2 = detections2.getDetections().get(0);
        assertFalse(detection2.matches("abbb", null));
        assertTrue(detection2.matches("abbbc", null));
        assertFalse(detection2.matches("ac", null));
        assertTrue(detection2.matches("abbbcL", null));
    }

    @Test
    void testRegexBrackets() throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: 'a[xy]c'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);

        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("ayc", null));
        assertTrue(detection.matches("axc", null));
        assertFalse(detection.matches("abc", null));
    }

    @Test
    void testRegexCurlyBraces()
        throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: 'a{2}b'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);

        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("aab", null));
        assertFalse(detection.matches("ab", null));
    }

    @Test
    void testRegexSpecial() throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: 'a.b'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);
        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("aXb", null));
        assertFalse(detection.matches("ab", null));

        String testRule2 = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|re: '^a.b$'\n"
            + "  condition: test";

        SigmaRule sigmaRule2 = ruleParser.parseRule(testRule2);
        SigmaDetections detections2 = sigmaRule2.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection2 = detections2.getDetections().get(0);
        assertTrue(detection2.matches("aXb", null));
        assertFalse(detection2.matches("ab", null));
    }

    @Test
    void testStartsWith() throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|startswith: 'a'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);
        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("aXb", null));
        assertTrue(detection.matches("a", null));
        assertFalse(detection.matches("bx", null));
    }

    @Test
    void testEndsWith() throws InvalidSigmaRuleException, IOException, SigmaRuleParserException {
        SigmaRuleParser ruleParser = new SigmaRuleParser();

        String testRule = "title: Simple Http\n"
            + "detection:\n"
            + "  test:\n"
            + "   - foo|endswith: 'b'\n"
            + "  condition: test";

        SigmaRule sigmaRule = ruleParser.parseRule(testRule);
        SigmaDetections detections = sigmaRule.getDetectionsManager().getDetectionsByName("test");
        SigmaDetection detection = detections.getDetections().get(0);
        assertTrue(detection.matches("ab", null));
        assertTrue(detection.matches("b", null));
        assertFalse(detection.matches("aa", null));
    }

 }