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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * One field test inside a Sigma selection, for example {@code Image|endswith: '\cmd.exe'}.
 *
 * <p>The parser stores each value as a Java regex (Sigma wildcards already converted), except for
 * the numeric modifiers, which keep the plain number. Matching is case-insensitive unless the
 * {@code re} modifier is used, as the Sigma specification requires.
 *
 * <p>A detection is shared by every stream thread, so it keeps no per-record state. Named regex
 * groups are written to the {@code captures} map the caller passes in.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class SigmaDetection {
    final static Logger logger = LogManager.getLogger(SigmaDetection.class);

    // finds "(?<name>" but not the lookbehinds "(?<=" and "(?<!"
    private static final Pattern NAMED_GROUP = Pattern.compile("\\(\\?<([a-zA-Z][a-zA-Z0-9]*)>");
    private static final int WILDCARD_FLAGS =
        Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL;

    private String name = ""; // TODO: This could be a list in the mapped file
    private String sigmaName = "";
    private List<ModifierType> modifiers = new ArrayList<>(); //contains, beginswith, endswith
    private List<String> detectionValues = new ArrayList<>();
    private Boolean matchAll = false;
    // Detections with the same group come from the same map and are ANDed. Different groups come
    // from different maps in a list and are ORed.
    private int group = 0;
    // A fieldless keyword search, matched against every value in the record.
    private boolean keyword = false;
    // The rule gave null as a value: a missing, null or empty field matches.
    private boolean matchNull = false;

    // compiled from detectionValues on first use; not serialized
    private transient volatile List<Pattern> patterns;

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public List<String> getValues() {
        return detectionValues;
    }

    public void addValue(String value) {
        this.detectionValues.add(value);
        this.patterns = null;
    }

    /**
     * Checks one record value against this detection's values.
     * @param recordValue the value from the record
     * @param captures receives named groups from a {@code re} match; may be null
     * @return true if any value matches, or every value when the {@code all} modifier is set
     */
    public boolean matches(String recordValue, Map<String, String> captures) {
        if (recordValue == null || detectionValues.isEmpty()) {
            return false;
        }

        List<Pattern> compiled = patterns();
        int matchCount = 0;
        for (int i = 0; i < detectionValues.size(); i++) {
            if (logger.isDebugEnabled())
                logger.debug("checking record value: " + recordValue + " against detectionValue: "
                    + detectionValues.get(i));

            if (matchValue(recordValue, detectionValues.get(i), compiled.get(i), captures)) {
                if (!matchAll) {
                    return true;
                }
                matchCount++;
            }
        }

        return matchAll && matchCount == detectionValues.size();
    }

    private boolean matchValue(String recordValue, String detectionValue, Pattern pattern,
        Map<String, String> captures) {
        ModifierType type = getMatchModifier();
        if (type == ModifierType.GREATER_THAN || type == ModifierType.LESS_THAN) {
            try {
                long record = Long.parseLong(recordValue.trim());
                long expected = Long.parseLong(detectionValue);
                return type == ModifierType.GREATER_THAN ? record > expected : record < expected;
            } catch (NumberFormatException e) {
                // a non-numeric record value cannot satisfy a numeric comparison
                return false;
            }
        }

        Matcher m = pattern.matcher(recordValue);
        if (type == ModifierType.REGEX) {
            if (!m.find()) {
                return false;
            }
            addCaptures(detectionValue, m, captures);
            return true;
        }

        return m.matches();
    }

    private static void addCaptures(String regex, Matcher m, Map<String, String> captures) {
        if (captures == null) {
            return;
        }
        Matcher names = NAMED_GROUP.matcher(regex);
        while (names.find()) {
            String groupName = names.group(1);
            String value = m.group(groupName);
            if (value != null) {
                captures.put(groupName, value);
            }
        }
    }

    private List<Pattern> patterns() {
        List<Pattern> compiled = patterns;
        if (compiled == null || compiled.size() != detectionValues.size()) {
            ModifierType type = getMatchModifier();
            compiled = new ArrayList<>(detectionValues.size());
            for (String value : detectionValues) {
                if (type == ModifierType.GREATER_THAN || type == ModifierType.LESS_THAN) {
                    compiled.add(null);
                } else if (type == ModifierType.REGEX) {
                    compiled.add(Pattern.compile(value));
                } else {
                    compiled.add(Pattern.compile(value, WILDCARD_FLAGS));
                }
            }
            patterns = compiled;
        }
        return compiled;
    }

    /** The modifier that decides how values match, or null for a plain (wildcard) match. */
    private ModifierType getMatchModifier() {
        return modifiers.isEmpty() ? null : modifiers.get(0);
    }

    @Override
    public String toString() {
        return "DetectionModel [name=" + name + ", values=" + detectionValues + "]";
    }

    public List<ModifierType> getModifiers() {
        return modifiers;
    }

    public void addModifier (ModifierType modifier) {
        if (modifier != null) {
            this.modifiers.add(modifier);
            this.patterns = null;
        }
    }

    public String getSigmaName() {
        return sigmaName;
    }

    public void setSigmaName(String sigmaNameArg) {
        this.sigmaName = sigmaNameArg;
    }

    public Boolean getMatchAll() {
        return matchAll;
    }

    public void setMatchAll(Boolean matchAll) {
        this.matchAll = matchAll;
    }

    public int getGroup() {
        return group;
    }

    public void setGroup(int group) {
        this.group = group;
    }

    public boolean isKeyword() {
        return keyword;
    }

    public void setKeyword(boolean keyword) {
        this.keyword = keyword;
    }

    public boolean isMatchNull() {
        return matchNull;
    }

    public void setMatchNull(boolean matchNull) {
        this.matchNull = matchNull;
    }
}
