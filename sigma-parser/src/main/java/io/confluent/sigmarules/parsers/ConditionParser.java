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

import io.confluent.sigmarules.exceptions.InvalidSigmaRuleException;
import io.confluent.sigmarules.models.ConditionsManager;
import io.confluent.sigmarules.models.SigmaCondition;
import java.util.List;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Parses a Sigma condition such as {@code selection and not filter | count() > 5}.
 *
 * <p>Conditions are kept as a flat chain: each {@link SigmaCondition} may have a paired condition
 * and an operator (always upper case, AND or OR). Parentheses are not supported yet and are
 * ignored. Parse state is local to each call, so one parser can be shared across threads.
 */
public class ConditionParser {
    final static Logger logger = LogManager.getLogger(ConditionParser.class);

    static final String NOT = "NOT";
    static final String AND = "AND";
    static final String OR = "OR";
    static final String AGG_SEP = "|";

    private final AggregateParser aggregateParser = new AggregateParser();

    public ConditionsManager parseCondition(ParsedSigmaRule sigmaRule) throws InvalidSigmaRuleException {
        ConditionsManager conditionsManager = new ConditionsManager();

        if (sigmaRule.getDetection().containsKey("condition")) {
            String condition = sigmaRule.getDetection().get("condition").toString();
            List<SigmaCondition> conditions = conditionsManager.getConditions();

            String detectionPart = StringUtils.substringBefore(condition, AGG_SEP);
            parseDetectionPart(conditions, detectionPart, condition);

            if (condition.contains(AGG_SEP)) {
                String aggString = StringUtils.substringAfter(condition, AGG_SEP).trim();
                SigmaCondition aggregateCondition = new SigmaCondition(aggString);
                aggregateCondition.setAggregateCondition(true);
                aggregateCondition.setAggregateValues(aggregateParser.parseCondition(aggString));
                conditions.add(aggregateCondition);
            }
        }

        return conditionsManager;
    }

    private void parseDetectionPart(List<SigmaCondition> conditions, String detectionPart,
        String fullCondition) throws InvalidSigmaRuleException {
        SigmaCondition currentCondition = null;
        boolean inConditionStatement = false;
        boolean notCondition = false;

        // parentheses are not supported yet; treat them as separators
        String[] tokens = StringUtils.split(StringUtils.replaceChars(detectionPart, "()", "  "));
        for (String token : tokens) {
            switch (token.toUpperCase()) {
                case AND:
                case OR:
                    if (currentCondition == null || inConditionStatement) {
                        throw new InvalidSigmaRuleException("Unexpected '" + token +
                            "' in condition: " + fullCondition);
                    }
                    currentCondition.setOperator(token.toUpperCase());
                    inConditionStatement = true;
                    break;
                case NOT:
                    notCondition = true;
                    break;
                default:
                    SigmaCondition newCondition = new SigmaCondition(token);
                    newCondition.setNotCondition(notCondition);
                    notCondition = false;

                    if (currentCondition != null && inConditionStatement) {
                        // second half of "a and b": chain it to the previous condition
                        currentCondition.setPairedCondition(newCondition);
                        inConditionStatement = false;
                    } else {
                        conditions.add(newCondition);
                    }
                    currentCondition = newCondition;
            }
        }

        if (inConditionStatement || notCondition) {
            throw new InvalidSigmaRuleException("Condition ends with an operator: " + fullCondition);
        }
    }
}
