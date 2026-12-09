# Changelog

## [Unreleased]: branch `fix/sigma-matching-bugs`

This release fixes rule matching so it follows the Sigma specification. It also fixes
several crashes in the parser and stream threads, makes `count(field)` aggregations count
distinct values, and makes shared state thread-safe.

### ⚠️ Behaviour changes to know before upgrading

- **Rules can now match differently.** Matching follows the Sigma specification (see Fixed):
  string matching ignores case, `not` works, and every field in a selection must match.
  Expect different detection results than the previous version.
- **Rules with unsupported modifiers are rejected.** A rule that uses a modifier the engine
  doesn't support, such as `cidr`, now fails to load. Previously the modifier was dropped
  silently and the value was matched as a plain string. A rule that combines more than one
  match modifier, such as `contains` and `startswith` on the same field, is also rejected.
- **The aggregate state key changed.** The key is now `ruleTitle` plus the `by` field value.
  Aggregate counts that are in flight when you upgrade start again from zero.
- **The exceptions are now checked `Exception`s.** `InvalidSigmaRuleException` and
  `SigmaRuleParserException` extend `Exception` instead of `Throwable`. Code that catches
  `Exception` now catches them too.
- **The UI returns `400 Bad Request` for an invalid rule.** `POST addSigmaRule` returns 400
  with the parse error. Previously it returned `200 OK` and did not save the rule.

### Fixed

#### Conditions
- Conditions that use lowercase `or` were evaluated as AND. Operators are now matched
  without regard to case.
- A `not` condition could never be true, so `selection and not filter` never fired.
  Negation is now applied once for each selection, and a field that is missing from the
  record counts as "not matched".
- The condition parser kept its state in static fields and instance fields, which leaked
  between rules and between threads. Parse state is now local to each call. A condition that
  ends in a dangling operator, such as `sel and`, is now rejected.
- `sel |count() > 5`, where no space follows `|`, threw `ArrayIndexOutOfBoundsException`.
  Conditions are now split on `|` and trimmed.
- `>=` and `<=` were parsed as `>` and `<`, so `Long.parseLong("=5")` threw an exception
  in the stream thread. The aggregate expression is now parsed with one strict pattern
  that also accepts `=` as a synonym for `==`.

#### Detections
- Only the last field in a selection decided the result. All fields in a selection must
  now match (AND).
- A list of maps was merged into a single AND group. Each map is now its own group, and the
  selection matches when any one group matches (OR).
- Matching was case-sensitive. Plain values and wildcard values now ignore case, as the
  Sigma specification requires. Only the `re` modifier stays case-sensitive.
- Regex metacharacters in plain values (`(`, `)`, `+`, `[` and so on) were not escaped.
  This gave wrong matches, or threw `PatternSyntaxException` and crashed the stream thread.
  Literal text is now quoted, and the Sigma escapes `\*`, `\?` and `\\` are supported.
- Keyword lists, which have no field name, threw `ClassCastException`. They now match
  against any value in the record.
- `field: null` threw `NullPointerException`. It now matches when the field is missing or
  empty.
- `greater_than` and `less_than` threw `NumberFormatException` when a record value was not
  a number. Such a value is now treated as no match. A non-numeric value in the rule itself
  is rejected when the rule is loaded.
- Regex named-group capture had three problems:
  - Lookbehinds such as `(?<=…)` and `(?<!…)` were mistaken for group names, which threw an
    exception.
  - Captured values were stored on the shared detection object, so they leaked between
    records and between threads. Captures are now collected separately for each record.
  - Captures were printed with `System.out`. They now go to the logger.

#### Aggregation
- `count(field) by g > N` counted events instead of distinct values of `field`. The
  topology now keeps a set of distinct values for each group and compares the size of that
  set. The set is exposed as `AggregateResults.distinctValues`.

#### Thread safety
- `SigmaRulesFactory.sigmaRules` was a plain `HashMap`. The rules-topic callback thread
  wrote to it while stream threads read from it. It is now a `ConcurrentHashMap`.
- The `StreamManager` counters `recordsProcessed` and `numMatches` were updated with a
  non-atomic get-then-set, so counts were lost when several stream threads ran. They are
  now `AtomicInteger`s, with new `incrementRecordsProcessed()` and `incrementNumMatches()`
  methods.

### Changed
- Regex patterns are compiled once for each detection value and cached. Previously they
  were recompiled for every record.
- Model classes ignore unknown JSON properties, so `AggregateResults` that were serialized
  before this change still load.

### Tests
- Added `SigmaRuleCheckRegressionTest`, with 16 tests that cover the matching fixes above.
- Added `BundledRulesParseTest`, which checks that every rule bundled in the repository
  still parses.
- Rewrote `AggregateParserTest` to cover the two-character operators, `=`,
  `count(field) by group`, and conditions with no space after `|`.
- Added `AggregateStreamTest.checkDistinctCountByGroup`.
- `SimpleStreamTest.checkObjectWithoutDetectionField` previously relied on the old buggy
  behaviour. It now expects that a record without `EventID` does not match.
