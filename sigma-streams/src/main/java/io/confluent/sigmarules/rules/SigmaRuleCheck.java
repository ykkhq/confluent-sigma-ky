/*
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
 *
 */
package io.confluent.sigmarules.rules;

import com.fasterxml.jackson.databind.JsonNode;
import com.jayway.jsonpath.Configuration;
import com.jayway.jsonpath.JsonPath;
import io.confluent.sigmarules.models.DetectionsManager;
import io.confluent.sigmarules.models.SigmaCondition;
import io.confluent.sigmarules.models.SigmaDetection;
import io.confluent.sigmarules.models.SigmaDetections;
import io.confluent.sigmarules.models.SigmaRule;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Evaluates a parsed Sigma rule against one record.
 *
 * <p>Within a selection, detections from the same map (group) must all match, and any one group
 * matching is enough. A {@code not} applies to the whole selection.
 */
public class SigmaRuleCheck {
  final static Logger logger = LogManager.getLogger(SigmaRuleCheck.class);

  public Boolean isValid(SigmaRule rule, JsonNode data, Configuration jsonPathConf) {
    return isValid(rule, data, jsonPathConf, null);
  }

  /**
   * @param captures receives named groups from {@code re} matches in this record; may be null.
   *                 Only meaningful when this returns true.
   */
  public boolean isValid(SigmaRule rule, JsonNode data, Configuration jsonPathConf,
      Map<String, String> captures) {
    if (rule != null)
      return checkConditions(rule, data, jsonPathConf, captures);

    logger.error("Invalid Rule");
    return false;
  }

  private boolean checkConditions(SigmaRule rule, JsonNode sourceData, Configuration jsonPathConf,
      Map<String, String> captures) {
    for (SigmaCondition c : rule.getConditionsManager().getConditions()) {
      if (!c.getAggregateCondition() &&
          checkCondition(c, rule.getDetectionsManager(), sourceData, jsonPathConf, captures)) {
        logger.debug("source data: " + sourceData.toString());
        return true;
      }
    }

    return false;
  }

  private boolean checkCondition(SigmaCondition condition, DetectionsManager detections,
      JsonNode sourceData, Configuration jsonPathConf, Map<String, String> captures) {
    boolean myResult = checkSelection(condition, detections, sourceData, jsonPathConf, captures);

    SigmaCondition paired = condition.getPairedCondition();
    if (paired == null) {
      return myResult;
    }

    if ("OR".equalsIgnoreCase(condition.getOperator())) {
      return myResult || checkCondition(paired, detections, sourceData, jsonPathConf, captures);
    }
    return myResult && checkCondition(paired, detections, sourceData, jsonPathConf, captures);
  }

  private boolean checkSelection(SigmaCondition condition, DetectionsManager detections,
      JsonNode sourceData, Configuration jsonPathConf, Map<String, String> captures) {
    SigmaDetections myDetections = detections.getDetectionsByName(condition.getConditionName());
    if (myDetections == null) {
      logger.info("No detections for condition: " + condition.getConditionName());
      return false;
    }

    boolean negated = Boolean.TRUE.equals(condition.getNotCondition());
    // a negated selection's captures describe what did not happen, so they are not kept
    boolean matched = anyGroupMatches(myDetections, sourceData, jsonPathConf,
        negated ? null : captures);
    return negated != matched;
  }

  private boolean anyGroupMatches(SigmaDetections detections, JsonNode sourceData,
      Configuration jsonPathConf, Map<String, String> captures) {
    Map<Integer, List<SigmaDetection>> groups = new LinkedHashMap<>();
    for (SigmaDetection d : detections.getDetections()) {
      groups.computeIfAbsent(d.getGroup(), g -> new ArrayList<>()).add(d);
    }

    for (List<SigmaDetection> group : groups.values()) {
      if (allMatch(group, sourceData, jsonPathConf, captures)) {
        return true;
      }
    }
    return false;
  }

  private boolean allMatch(List<SigmaDetection> group, JsonNode sourceData,
      Configuration jsonPathConf, Map<String, String> captures) {
    for (SigmaDetection d : group) {
      if (!detectionMatches(d, sourceData, jsonPathConf, captures)) {
        return false;
      }
    }
    return true;
  }

  private boolean detectionMatches(SigmaDetection d, JsonNode sourceData,
      Configuration jsonPathConf, Map<String, String> captures) {
    if (d.isKeyword()) {
      return anyValueMatches(sourceData, d, captures);
    }

    JsonNode value = lookup(d.getName(), sourceData, jsonPathConf);
    if (value == null || value.isNull() || value.isMissingNode()) {
      return d.isMatchNull();
    }
    if (d.isMatchNull() && value.isValueNode() && value.asText().isEmpty()) {
      return true;
    }

    if (value.isArray()) {
      // every element of an array field must match
      boolean any = false;
      for (JsonNode element : value) {
        if (!d.matches(element.asText(), captures)) {
          return false;
        }
        any = true;
      }
      return any;
    }

    return d.matches(value.asText(), captures);
  }

  private static JsonNode lookup(String name, JsonNode sourceData, Configuration jsonPathConf) {
    if (name == null || name.isEmpty()) {
      return null;
    }
    if (name.charAt(0) == '$') {
      return JsonPath.using(jsonPathConf).parse(sourceData.toString()).read(name, JsonNode.class);
    }
    return sourceData.get(name);
  }

  /** For keyword searches: does any scalar value anywhere in the record match? */
  private static boolean anyValueMatches(JsonNode node, SigmaDetection d,
      Map<String, String> captures) {
    if (node == null || node.isNull()) {
      return false;
    }
    if (node.isValueNode()) {
      return d.matches(node.asText(), captures);
    }
    for (JsonNode child : node) {
      if (anyValueMatches(child, d, captures)) {
        return true;
      }
    }
    return false;
  }
}
