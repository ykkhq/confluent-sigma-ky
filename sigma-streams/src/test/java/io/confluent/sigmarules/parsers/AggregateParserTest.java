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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.confluent.sigmarules.exceptions.InvalidSigmaRuleException;
import io.confluent.sigmarules.models.AggregateValues;
import io.confluent.sigmarules.models.SigmaRule;
import org.junit.jupiter.api.Test;

class AggregateParserTest {

    @Test
    void parseCondition() throws Exception {
        AggregateParser parser = new AggregateParser();
        AggregateValues results = parser.parseCondition("count() > 15");
        assertTrue(results.getOperation() != null);
        assertEquals(">", results.getOperation());
        assertEquals("15", results.getOperationValue());
    }

    @Test
    void twoCharacterOperatorsAreParsed() throws Exception {
        AggregateParser parser = new AggregateParser();

        AggregateValues gte = parser.parseCondition("count() >= 5");
        assertEquals(">=", gte.getOperation());
        assertEquals("5", gte.getOperationValue());

        AggregateValues lte = parser.parseCondition("count() <= 5");
        assertEquals("<=", lte.getOperation());
        assertEquals("5", lte.getOperationValue());

        AggregateValues eq = parser.parseCondition("count() = 5");
        assertEquals("==", eq.getOperation());
        assertEquals("5", eq.getOperationValue());
    }

    @Test
    void distinctValueAndGroupByAreParsed() throws Exception {
        AggregateValues values = new AggregateParser().parseCondition("count(dst) by src > 3");
        assertEquals("dst", values.getDistinctValue());
        assertEquals("src", values.getGroupBy());
        assertEquals(">", values.getOperation());
        assertEquals("3", values.getOperationValue());
    }

    @Test
    void pipeWithoutSpaceIsParsed() throws Exception {
        SigmaRule rule = new SigmaRuleParser().parseRule("title: agg\n"
            + "logsource:\n"
            + "  product: test\n"
            + "detection:\n"
            + "  selection:\n"
            + "    x: '1'\n"
            + "  timeframe: 1m\n"
            + "  condition: selection |count() > 5\n");

        AggregateValues values = rule.getConditionsManager().getAggregateCondition().getAggregateValues();
        assertEquals(">", values.getOperation());
        assertEquals("5", values.getOperationValue());
        assertEquals("selection", rule.getConditionsManager().getConditions().get(0).getConditionName());
    }

    @Test
    void malformedAggregateIsRejected() {
        assertThrows(InvalidSigmaRuleException.class,
            () -> new AggregateParser().parseCondition("count() is big"));
    }
}
