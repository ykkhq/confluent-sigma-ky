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
import io.confluent.sigmarules.models.AggregateValues;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AggregateParser {
    static final public String COUNT = "count";
    static final public String MIN = "min";
    static final public String MAX = "max";
    static final public String AVG = "avg";
    static final public String SUM = "sum";
    static final public String EQUALS = "==";
    static final public String LESS_THAN = "<";
    static final public String LESS_THAN_EQUAL = "<=";
    static final public String GREATER_THAN = ">";
    static final public String GREATER_THAN_EQUAL = ">=";
    static final public String GROUPBY_SEP = "by ";

    // count(distinctValue) by groupBy > 4
    // distinctValue may be empty and "by groupBy" is optional.
    // Two-character operators are listed first so ">=" is not read as ">".
    private static final Pattern AGGREGATE = Pattern.compile(
        "^(count|min|max|avg|sum)\\s*\\(\\s*([^)]*?)\\s*\\)\\s*"
            + "(?:by\\s+(\\S+?)\\s*)?"
            + "(==|<=|>=|=|<|>)\\s*(\\d+)\\s*$",
        Pattern.CASE_INSENSITIVE);

    public AggregateValues parseCondition(String condition) throws InvalidSigmaRuleException {
        Matcher m = AGGREGATE.matcher(condition.trim());
        if (!m.matches()) {
            throw new InvalidSigmaRuleException("Unsupported aggregate condition: " + condition);
        }

        AggregateValues values = new AggregateValues();
        values.setDistinctValue(m.group(2));
        values.setGroupBy(m.group(3));
        values.setOperation("=".equals(m.group(4)) ? EQUALS : m.group(4));
        values.setOperationValue(m.group(5));

        return values;
    }
}
