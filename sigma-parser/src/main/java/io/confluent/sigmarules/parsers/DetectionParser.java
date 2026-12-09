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
import io.confluent.sigmarules.exceptions.SigmaRuleParserException;
import io.confluent.sigmarules.fieldmapping.FieldMapper;
import io.confluent.sigmarules.models.DetectionsManager;
import io.confluent.sigmarules.models.ModifierType;
import io.confluent.sigmarules.models.SigmaDetection;
import io.confluent.sigmarules.models.SigmaDetections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class DetectionParser {
    final static Logger logger = LogManager.getLogger(DetectionParser.class);

    static final String SEPERATOR = "|";

    private FieldMapper fieldMapper = null;

    public DetectionParser() {}

    public DetectionParser(FieldMapper fieldMapper) {
        this.fieldMapper = fieldMapper;
    }

    public DetectionsManager parseDetections(ParsedSigmaRule sigmaRule)
        throws InvalidSigmaRuleException, SigmaRuleParserException {
        DetectionsManager detectionsManager = new DetectionsManager();

        // loop through list of detections - search identifier are the keys
        // the values can be either lists or maps (key / value pairs)
        // See https://github.com/SigmaHQ/sigma/wiki/Specification#detection
        for (Map.Entry<String, Object> entry : sigmaRule.getDetection().entrySet()) {
            String detectionName = entry.getKey();
            Object searchIdentifiers = entry.getValue();

            if (detectionName.equals("condition") || detectionName.equals("timeframe") ||
                detectionName.equals("fields")) {
                // handle separately
            } else {
                detectionsManager.addDetections(detectionName, parseDetection(searchIdentifiers));
            }
        }

        if (sigmaRule.getDetection().containsKey("timeframe")) {
            detectionsManager.convertWindowTime(sigmaRule.getDetection().get("timeframe").toString());
        }

        return detectionsManager;
    }

    private SigmaDetections parseDetection(Object searchIdentifiers)
        throws InvalidSigmaRuleException, SigmaRuleParserException {
        SigmaDetections parsedDetections = new SigmaDetections();

        if (searchIdentifiers instanceof Map) {
            // a map: every field must match
            parseMap(parsedDetections, (Map<String, Object>) searchIdentifiers, 0);
        } else if (searchIdentifiers instanceof List) {
            // a list of maps (any map may match) or a list of keywords
            parseSearchList(parsedDetections, (List<Object>) searchIdentifiers);
        } else {
            String type = searchIdentifiers == null ? "null" : searchIdentifiers.getClass().toString();
            logger.error("unknown type: " + type + " value: " + searchIdentifiers);
            throw new SigmaRuleParserException("Unknown type: " + type +
                " value: " + searchIdentifiers);
        }
        return parsedDetections;
    }

    /**
     * Parses a search identifier whose value is a list. Each map in the list becomes its own group,
     * and groups are ORed. Plain values are keywords, matched against the whole record.
     */
    private void parseSearchList(SigmaDetections parsedDetections, List<Object> items)
        throws InvalidSigmaRuleException {
        SigmaDetection keywords = null;

        for (int i = 0; i < items.size(); i++) {
            Object item = items.get(i);
            if (item instanceof Map) {
                parseMap(parsedDetections, (Map<String, Object>) item, i);
            } else if (item != null) {
                if (keywords == null) {
                    keywords = new SigmaDetection();
                    keywords.setKeyword(true);
                    // its own group, so it is ORed with any maps in the same list
                    keywords.setGroup(items.size());
                }
                keywords.addValue(".*" + sigmaWildcardToRegex(item.toString()) + ".*");
            }
        }

        if (keywords != null) {
            parsedDetections.addDetection(keywords);
        }
    }

    private void parseMap(SigmaDetections parsedDetections, Map<String, Object> searchIdMap, int group)
        throws InvalidSigmaRuleException {

        for (Map.Entry<String, Object> searchId : searchIdMap.entrySet()) {
            Object value = searchId.getValue();
            if (value instanceof List) {
                parseFieldList(parsedDetections, searchId.getKey(), (List<Object>) value, group);
            } else if (value instanceof Map) {
                parseMap(parsedDetections, (Map<String, Object>) value, group);
            } else { // key is the detection name
                SigmaDetection detectionModel = new SigmaDetection();
                detectionModel.setGroup(group);
                parseName(detectionModel, searchId.getKey());
                parseValue(detectionModel, value);

                parsedDetections.addDetection(detectionModel);
            }
        }
    }

    /** Parses a field with a list of values, for example {@code Image|endswith: [a, b]}. */
    private void parseFieldList(SigmaDetections parsedDetections, String name, List<Object> values,
        int group) throws InvalidSigmaRuleException {

        SigmaDetection detectionModel = new SigmaDetection();
        detectionModel.setGroup(group);
        parseName(detectionModel, name);

        for (Object v : values) {
            if (v instanceof Map) {
                parseMap(parsedDetections, (Map<String, Object>) v, group);
            } else {
                parseValue(detectionModel, v);
            }
        }

        if (!detectionModel.getValues().isEmpty() || detectionModel.isMatchNull()) {
            parsedDetections.addDetection(detectionModel);
        }
    }

    private void parseName(SigmaDetection detectionModel, String name) throws InvalidSigmaRuleException {
        String parsedName = StringUtils.substringBefore(name, SEPERATOR);

        detectionModel.setSigmaName(parsedName);
        detectionModel.setName(parsedName);

        // override name with mapped name
        if (fieldMapper != null) {
            // TODO: mapped fields can be an array - only taking first value for now
            List<String> mappedField = fieldMapper.getSigmaFields().getSigmaField(parsedName);
            if (mappedField != null && !mappedField.isEmpty()) {
                logger.debug("mappedField: " + mappedField.get(0));
                detectionModel.setName(mappedField.get(0));
            }
        }

        // handles the case where the modifier is piped with the name (ex. field|endswith)
        // modifiers can be chained together; the first element is the field name itself
        String[] parts = StringUtils.splitPreserveAllTokens(name, SEPERATOR);
        for (int i = 1; i < parts.length; i++) {
            ModifierType modifier = ModifierType.getEnum(parts[i]);
            if (modifier == null) {
                throw new InvalidSigmaRuleException("Unsupported modifier '" + parts[i] +
                    "' in '" + name + "'");
            }

            if (modifier == ModifierType.ALL) {
                detectionModel.setMatchAll(true);
            } else if (!detectionModel.getModifiers().isEmpty()) {
                throw new InvalidSigmaRuleException("Only one of contains, startswith, endswith, " +
                    "re, greater_than or less_than can be used in '" + name + "'");
            } else {
                detectionModel.addModifier(modifier);
            }
        }
    }

    private void parseValue(SigmaDetection detectionModel, Object value) throws InvalidSigmaRuleException {
        if (value == null) {
            // Sigma uses null for "the field is missing or empty"
            detectionModel.setMatchNull(true);
            return;
        }

        ModifierType modifier = detectionModel.getModifiers().isEmpty() ? null :
            detectionModel.getModifiers().get(0);
        detectionModel.addValue(buildStringWithModifier(value.toString(), modifier));
    }

    private String buildStringWithModifier(String value, ModifierType modifier) throws InvalidSigmaRuleException {
        if (modifier != null) {
            switch (modifier) {
                case STARTS_WITH:
                case BEGINS_WITH:
                    return sigmaWildcardToRegex(value) + ".*";
                case CONTAINS:
                    return ".*" + sigmaWildcardToRegex(value) + ".*";
                case ENDS_WITH:
                    return ".*" + sigmaWildcardToRegex(value);
                case REGEX:
                    if (!validRegex(value))
                        throw new InvalidSigmaRuleException("Regular expression operator specified " +
                                "but pattern did not compile for value = " + value);
                    return value;
                case GREATER_THAN:
                case LESS_THAN:
                    try {
                        Long.parseLong(value.trim());
                    } catch (NumberFormatException e) {
                        throw new InvalidSigmaRuleException("Numeric modifier needs a whole number, " +
                            "got: " + value);
                    }
                    return value.trim();
                default:
                    break;
            }
        }

        return sigmaWildcardToRegex(value);
    }

    private boolean validRegex(String regex) {
        try {
            Pattern.compile(regex);
            return true;
        } catch (PatternSyntaxException e) {
            return false;
        }
    }

    /**
     * Converts a Sigma value into a Java regex. {@code *} and {@code ?} are wildcards, and
     * {@code \*}, {@code \?} and {@code \\} stand for the literal characters. Every other
     * character, including a single backslash, is literal.
     * @param value sigma pattern value
     * @return java regex pattern
     */
    static String sigmaWildcardToRegex(String value) {
        StringBuilder out = new StringBuilder();
        StringBuilder literal = new StringBuilder();
        for (int i = 0; i < value.length(); ++i) {
            final char c = value.charAt(i);
            if (c == '\\' && i + 1 < value.length() && "*?\\".indexOf(value.charAt(i + 1)) >= 0) {
                literal.append(value.charAt(++i));
            } else if (c == '*' || c == '?') {
                appendLiteral(out, literal);
                out.append(c == '*' ? ".*" : ".");
            } else {
                literal.append(c);
            }
        }
        appendLiteral(out, literal);
        return out.toString();
    }

    private static void appendLiteral(StringBuilder out, StringBuilder literal) {
        if (literal.length() > 0) {
            out.append(Pattern.quote(literal.toString()));
            literal.setLength(0);
        }
    }
}
