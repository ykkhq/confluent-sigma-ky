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

package io.confluent.sigmarules.rules;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.jayway.jsonpath.Configuration;
import io.confluent.sigmarules.exceptions.InvalidSigmaRuleException;
import io.confluent.sigmarules.models.SigmaCondition;
import io.confluent.sigmarules.models.SigmaRule;
import io.confluent.sigmarules.parsers.SigmaRuleParser;
import io.confluent.sigmarules.streams.SigmaStream;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Regression tests for matching bugs in the parser and in SigmaRuleCheck. Each test names the
 * Sigma behaviour it checks.
 */
class SigmaRuleCheckRegressionTest {
    private final SigmaRuleParser parser = new SigmaRuleParser();
    private final SigmaRuleCheck check = new SigmaRuleCheck();
    private final Configuration jsonPathConf = SigmaStream.createJsonPathConfig();
    private final ObjectMapper objectMapper = new ObjectMapper();

    private static String ruleYaml(String detection) {
        return "title: regression\n"
            + "logsource:\n"
            + "  product: test\n"
            + "detection:\n"
            + detection;
    }

    private SigmaRule rule(String detection) throws Exception {
        return parser.parseRule(ruleYaml(detection));
    }

    private boolean matches(SigmaRule rule, String json) throws Exception {
        return check.isValid(rule, objectMapper.readTree(json), jsonPathConf);
    }

    @Test
    void lowercaseOrMatchesEitherSelection() throws Exception {
        SigmaRule rule = rule(
            "  a:\n"
            + "    x: '1'\n"
            + "  b:\n"
            + "    y: '2'\n"
            + "  condition: a or b\n");

        assertTrue(matches(rule, "{\"x\":\"1\",\"y\":\"0\"}"));
        assertTrue(matches(rule, "{\"x\":\"0\",\"y\":\"2\"}"));
        assertFalse(matches(rule, "{\"x\":\"0\",\"y\":\"0\"}"));
    }

    @Test
    void lowercaseAndRequiresBothSelections() throws Exception {
        SigmaRule rule = rule(
            "  a:\n"
            + "    x: '1'\n"
            + "  b:\n"
            + "    y: '2'\n"
            + "  condition: a and b\n");

        assertTrue(matches(rule, "{\"x\":\"1\",\"y\":\"2\"}"));
        assertFalse(matches(rule, "{\"x\":\"1\",\"y\":\"0\"}"));
    }

    @Test
    void notConditionExcludesFilter() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    Image|endswith: 'cmd.exe'\n"
            + "  filter:\n"
            + "    User: 'SYSTEM'\n"
            + "  condition: selection and not filter\n");

        assertTrue(matches(rule, "{\"Image\":\"c:/windows/cmd.exe\",\"User\":\"alice\"}"));
        assertFalse(matches(rule, "{\"Image\":\"c:/windows/cmd.exe\",\"User\":\"SYSTEM\"}"));
        // a missing filter field means the filter did not match, so "not filter" is true
        assertTrue(matches(rule, "{\"Image\":\"c:/windows/cmd.exe\"}"));
        assertFalse(matches(rule, "{\"Image\":\"c:/windows/notepad.exe\",\"User\":\"alice\"}"));
    }

    @Test
    void leadingNotCondition() throws Exception {
        SigmaRule rule = rule(
            "  filter:\n"
            + "    User: 'SYSTEM'\n"
            + "  condition: not filter\n");

        assertTrue(matches(rule, "{\"User\":\"alice\"}"));
        assertFalse(matches(rule, "{\"User\":\"SYSTEM\"}"));
    }

    @Test
    void allFieldsInSelectionMustMatch() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    x: '1'\n"
            + "    y: '2'\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"x\":\"1\",\"y\":\"2\"}"));
        assertFalse(matches(rule, "{\"x\":\"0\",\"y\":\"2\"}"));
        assertFalse(matches(rule, "{\"x\":\"1\",\"y\":\"0\"}"));
    }

    @Test
    void listOfMapsIsOrOfAnds() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    - x: '1'\n"
            + "      z: '3'\n"
            + "    - y: '2'\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"x\":\"1\",\"z\":\"3\"}"));
        assertTrue(matches(rule, "{\"y\":\"2\"}"));
        assertFalse(matches(rule, "{\"x\":\"1\"}"));
        assertFalse(matches(rule, "{\"q\":\"9\"}"));
    }

    @Test
    void matchingIsCaseInsensitiveExceptRegex() throws Exception {
        SigmaRule plain = rule(
            "  selection:\n"
            + "    user: 'Admin'\n"
            + "    cmd|contains: 'PowerShell'\n"
            + "  condition: selection\n");
        assertTrue(matches(plain, "{\"user\":\"admin\",\"cmd\":\"c:/powershell.exe -enc\"}"));

        SigmaRule regex = rule(
            "  selection:\n"
            + "    cmd|re: 'ABC'\n"
            + "  condition: selection\n");
        assertFalse(matches(regex, "{\"cmd\":\"abc\"}"));
        assertTrue(matches(regex, "{\"cmd\":\"xABCx\"}"));
    }

    @Test
    void regexMetacharactersInPlainValuesAreLiteral() throws Exception {
        SigmaRule path = rule(
            "  selection:\n"
            + "    path: 'C:\\Program Files (x86)\\app*'\n"
            + "  condition: selection\n");
        assertTrue(matches(path, "{\"path\":\"C:\\\\Program Files (x86)\\\\app.exe\"}"));

        SigmaRule plus = rule(
            "  selection:\n"
            + "    v: 'a+b'\n"
            + "  condition: selection\n");
        assertTrue(matches(plus, "{\"v\":\"a+b\"}"));
        assertFalse(matches(plus, "{\"v\":\"aab\"}"));

        SigmaRule bracket = rule(
            "  selection:\n"
            + "    v|contains: 'a[b'\n"
            + "  condition: selection\n");
        assertTrue(matches(bracket, "{\"v\":\"xa[by\"}"));
    }

    @Test
    void escapedWildcardsAreLiteral() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    v: 'what\\?'\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"v\":\"what?\"}"));
        assertFalse(matches(rule, "{\"v\":\"whatx\"}"));
    }

    @Test
    void doubleBackslashBeforeWildcardIsOneLiteralBackslash() throws Exception {
        // as in zeek_corelight_remote_creation_of_temp_file_in_system32_folder.yml
        SigmaRule rule = rule(
            "  selection:\n"
            + "    name|contains: 'SYSTEM32\\\\*.tmp'\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"name\":\"Windows\\\\SYSTEM32\\\\abc.tmp\"}"));
        assertFalse(matches(rule, "{\"name\":\"Windows\\\\SYSTEM32abc.tmp\"}"));
    }

    @Test
    void keywordListMatchesAnyValueInRecord() throws Exception {
        SigmaRule rule = rule(
            "  keywords:\n"
            + "    - 'mimikatz'\n"
            + "    - 'sekurlsa'\n"
            + "  condition: keywords\n");

        assertTrue(matches(rule, "{\"cmd\":\"run Mimikatz.exe\",\"n\":1}"));
        assertTrue(matches(rule, "{\"proc\":{\"cmd\":\"sekurlsa::logonpasswords\"}}"));
        assertFalse(matches(rule, "{\"cmd\":\"notepad.exe\"}"));
    }

    @Test
    void nullValueMatchesMissingOrEmptyField() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    x: '1'\n"
            + "    y: null\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"x\":\"1\"}"));
        assertTrue(matches(rule, "{\"x\":\"1\",\"y\":\"\"}"));
        assertTrue(matches(rule, "{\"x\":\"1\",\"y\":null}"));
        assertFalse(matches(rule, "{\"x\":\"1\",\"y\":\"v\"}"));
    }

    @Test
    void unknownModifierIsRejected() {
        assertThrows(InvalidSigmaRuleException.class, () -> rule(
            "  selection:\n"
            + "    ip|cidr: '10.0.0.0/8'\n"
            + "  condition: selection\n"));
    }

    @Test
    void nonNumericValueWithNumericModifierDoesNotThrow() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    n|greater_than: '5'\n"
            + "  condition: selection\n");

        assertFalse(matches(rule, "{\"n\":\"abc\"}"));
        assertTrue(matches(rule, "{\"n\":\"6\"}"));
    }

    @Test
    void regexWithLookbehindDoesNotThrow() throws Exception {
        SigmaRule rule = rule(
            "  selection:\n"
            + "    msg|re: '(?<=user=)(?<name>\\w+)'\n"
            + "  condition: selection\n");

        assertTrue(matches(rule, "{\"msg\":\"login user=bob ok\"}"));
    }

    @Test
    void conditionParserDoesNotLeakStateBetweenRules() throws Exception {
        try {
            rule("  a:\n"
                + "    x: '1'\n"
                + "  condition: a and not\n");
        } catch (InvalidSigmaRuleException e) {
            // rejecting the malformed rule is fine too
        }

        SigmaRule next = parser.parseRule(ruleYaml(
            "  b:\n"
            + "    y: '2'\n"
            + "  condition: b\n"));
        List<SigmaCondition> conditions = next.getConditionsManager().getConditions();
        assertEquals(1, conditions.size());
        assertEquals("b", conditions.get(0).getConditionName());
        assertFalse(conditions.get(0).getNotCondition());
        assertTrue(matches(next, "{\"y\":\"2\"}"));
    }
}
