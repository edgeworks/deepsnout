# Backlog analysis and counts-only export

Run from an updated Compose deployment with a running database. Workers can stay online.
The command reads existing findings once. It skips secret initialization, migrations,
collection, snapshot writes, analyst actions and detector changes. PostgreSQL uses
a read-only transaction. SQLite uses a read-only file connection with query-only mode.

```sh
umask 077
docker compose exec -T web deepsnout analyze-backlog > deepsnout-backlog.json
```

To try the command from an updated checkout without restarting services, build the
image and run it as a one-off container in the **existing Compose project** instead.

```sh
umask 077
docker compose build web &&
  docker compose run --rm --no-deps -T web analyze-backlog > deepsnout-backlog.json
```

Check the exit code and inspect the JSON locally. Share only the JSON if your
organization permits aggregate statistics. Keep stderr separate. Do not attach logs,
the individual findings CSV, or raw evidence. There is no automatic upload.
The output uses fixed labels and integer counts. It excludes hostnames, user data,
paths, filenames, namespaces, commands, source pointers, addresses, GUIDs, hashes,
exact dates, identifiers and free text. Exact volumes and small counts can still
reveal operational information. This is not differential privacy.

As of v0.1.0a33 the additional `promotion_shadow` section includes only
[shadow evaluation counts](binary-review.md#historical-replay). Automatic matches do
not count as analyst decisions in the historical replay.

## Shadow workload in report version 3

The original `promotion_shadow` section still counts individual findings.
The additional `shadow_workload` estimates review cards over the same 30
complete UTC arrival days. It shares the hourly snapshot's scoring pass.
Discovery examples and promotion links stay in the authenticated UI.

- `total.cards` counts new reviews. The replay starts empty on day one.
  Only promoted and held rows can open cards. Automatic matches are counted
  under `auto_expected` and never open or extend a card. Discovery remains
  searchable in production and contributes no simulated cards.
- The same binary identity used at inbox arrival groups qualifying findings
  until the last member closes. Other findings keep individual identities.
  A later arrival can start another card. The first member determines the
  stream and outcome of a card, even if a later promotion joins a hold.
  Simultaneous arrivals use finding ID order. Missing closures, reopenings
  and different future analyst decisions can change actual review counts.
- Check `promoted + held = cards + joined + auto_expected` and
  `cards = promoted_cards + held_cards`. Peak and days at or above 12 refer
  to new cards. Use `days_with_arrivals` to spot short observation windows.
  Zero arrivals alone cannot distinguish a quiet day from a collection gap.
- `daily.days_ago_01` is yesterday in UTC. Its `promotion_signals` counts
  each contributing signal on promoted findings before grouping. They overlap.
  `cards_by_stream` counts openings. `discovery_signals` splits Discovery by
  its single signal or no signal.

The mutually exclusive `by_stream` groups are assigned in this order.

1. `tail` records temporary live-tail polls alongside recovery. `catchup`
   records the historical side of that split or ordinary polls starting over
   twice the larger of the configured window and interval behind the index head.
2. Other arrivals over 24 hours after the event go to `late`, then those with
   incomplete baselines go to `partial`. Delay alone cannot prove catch-up.
3. `normal` requires a recorded routine poll. `unknown` covers remaining
   untagged findings, including older records, imports and pre-upgrade batches.
   Routine polls use the backfill queue too. Queue lane alone is insufficient.

Collection mode describes the first finding creation. It does not affect
scoring, prior-day cutoffs, grouping keys, approvals or production routing.
The buckets partition a single replay, not independent simulations.

## Coverage and inbox metrics added in v0.1.0a34

`production_reviews.inbox_open_reviews` uses the exact default open inbox
partition at query time. It includes demo rows for parity with that view.
`inbox_open_findings` counts its underlying open rows. Neither value is a
simulated reduction. The remaining analyses exclude demo findings.

`production_reviews.reconstructed_30d` applies the deployed binary grouping to
the retained creation and closure intervals. Each finding that joined an
already open review counts under `joined_open_card`. The next arrival after
the last member closed opens a new review. Automatically expected findings
count under `auto_expected` and never create a new review at arrival.
From a40 these two counts, `new_reviews` and `routed_outside_inbox` sum to
`findings_created`. The latter routing count excludes Discovery and Delayed
from reconstructed inbox volume. A legacy record later archived still counts
on its original arrival day. The historical shadow comparison includes late
holds and can differ from the live workload.
`days_ago_01` is yesterday UTC and `days_ago_30` is the oldest complete day.
Reconstruction includes matching cards open before the window. It cannot
reproduce past GUI states exactly, including reopenings, changes to protected
states, rows removed by retention or the period before binary grouping shipped.

`promotion_shadow` covers 30 complete UTC arrival days of DS-BEH-001. Check
`arrivals = scored + held_for_review` and `scored = discovery + promoted`.
Every held record gets the first applicable reason, in this order.

1. Partial baseline
2. Missing process evidence or filename
3. Missing or invalid SHA-256
4. Unknown parent
5. Unknown location
6. Missing or malformed command flags
7. Event on a later UTC day than the recorded arrival
8. Arrival more than 24 hours after the event

Compare `last_7d_old_held`, `last_7d_held` and `last_7d_delayed_scored` on
the same seven complete UTC days. A later run will cover different dates.
The `held_*` and `last_7d_held_*` reason fields explain the 30- and 7-day
totals. Fields ending in `now_flagged` are outcome checks, not reasons.
`days_at_or_above_12_including_held` counts days with at least 12 proposed
investigations plus unscored findings. It counts individual findings before
grouping. Use the production section to measure review cards separately.
The scan includes one extra prior day for delayed records, and older findings
that overlap the review period. The 100,000-row bound applies to this union.

## Report version 2

Use the same command to generate the expanded report. Start with
`recent_intake.replay` to estimate how many arrivals would still require review.
Use `recent_intake.scenarios` for retrospective grouping comparisons. The two
calculations answer different questions and their savings overlap.

### Binary groups and the remaining workload

`open_binary_analysis` and `recent_intake.binary_analysis` cover open findings
and the full intake respectively. Each renamed group shares namespace, detector,
category, parent, location, flags and a valid nonzero SHA-256, with at least two
different names. The same hash can occur in multiple contexts. The 20 largest
groups are ranked by counts only. Ranks are local to each report and scope.
Counts include distinct hosts, first-seen UTC event days, distinct filenames
and findings in temporary locations. Totals include groups beyond the first 20.

`context_variation` compares all findings with a usable process shape and hash
within each namespace, including protected findings. Each field counts hashes
with at least two known observations, the subset with multiple values, and
known findings for that subset. Variation is a cross-sectional measure. It
cannot establish which observation caused a change.

Compare `combined` (time first), `binary_first` (renamed binaries first, then
timed groups, variable names and numeric shapes) and `families_first` (numeric
shapes, variable names, renamed binaries, timed groups). In `binary_first`,
reviews equal groups plus held-separate findings plus unmatched eligible
findings. The latter have a profile and a breakdown by whether their binary
appears elsewhere in the same population and namespace. The version 2 grouping
checks also require a complete set of boolean command flags.

### Chronological replay

Both models score the same 30 complete UTC days, including retained closed
findings. A match always requires the same binary and context as above, with
no requirement that the name changed. For each arrival, the model uses
only records available from exactly 7, 14 or 28 days earlier up to, but
excluding, that arrival time. Equal creation timestamps cannot teach each other.
Earlier arrivals provide up to 28 days of warmup and do not count as reviews.

- `prior_observation` uses any earlier eligible creation. Every observation
  refreshes the window. This is an optimistic estimate of repeat volume.
- `prior_expected` requires an earlier retained expected decision. Only its
  recorded closure time refreshes the window, including decisions on older
  findings. Reopened or overwritten decisions cannot be reconstructed.
- `matches_requiring_name_change` counts matches that would disappear if the
  filename had to match as well.
- `matched_now_investigating` and `matched_now_malicious` flag potential missed
  reviews. Current labels are evaluated after matching. They do not guide
  predictions. Check both counts before interpreting any reduction.

Arrival eligibility uses frozen context, priority, detector and baseline flags.
The simulation reads retained findings, without individual repeat occurrences,
full command lines or the complete decision history. It cannot demonstrate
preserved detection quality. No simulated decision affects the live inbox.

## Reading the report

- `open` covers all retained new, investigating and malicious findings outside the
  demo namespace, regardless of age. Each finding counts once, regardless of occurrences.
- `current_families` distinguishes the top 30, additional qualifying families,
  and findings outside every family. It recomputes membership from frozen evidence
  using the same shape rules as Finding quality. The live snapshot may be older.
- `outside_families` describes the last population only. Each profile includes
  mutually exclusive eligibility reasons, coverage of process metadata, and observed
  peer matches. Category and location counts include only recognized labels.
- `open_scenarios` and `outside_scenarios` estimate grouped reviews for each population.
  Each matched group keeps one review. Each unmatched finding keeps its own.
  Compare `reviews` and `fewer_reviews` against `unchanged`. Never add independent savings.
- `recent_intake` includes retained findings **created** in the previous 30 complete
  UTC days, including those already closed. It excludes today. Check
  `days_with_arrivals` for sparse data. Compare `days_at_or_above_12` and
  `peak_reviews` under `unchanged` and `combined_timed`. A grouped review is
  assigned to its earliest creation day. The comparison uses hindsight.
  `open_matching_earlier_expected` counts eligible open arrivals matching an
  eligible expected finding closed before arrival within that same sample,
  using the exact wave signature. No decision or peer match grants trust.

## What the scenarios test

Only review-priority DS-BEH-001 records with usable context, no active command
flags and no flagged partial baseline can group. Investigating and malicious
findings always stay separate. All scenarios respect namespace boundaries.

| Scenario | Hypothetical review unit |
| --- | --- |
| same_parent_10m | Two or more findings on one host sharing parent name and parent process GUID within ten minutes |
| exact_wave_2h | At least five hosts sharing family, exact executable name and hash (missing hashes grouped separately) |
| repeated_sibling_sets_2h | Five or more hosts with identical sets of sibling findings, including multiplicity, signatures and hash availability, by group start |
| variable_temp_wave_2h | Five hosts and five distinct temporary names matching the variable name rule |
| current_family_shape | All qualifying families among eligible rows, including those beyond the UI limit |
| renamed_binary | Same valid SHA-256 under different names in the same parent, category and location |
| variable_temp_names | Five or more distinct temporary executable names across at least two hosts sharing two initial letters, a variable alphanumeric middle and the .tmp.exe suffix, parent and category |

Two-hour windows use first-seen event times. `combined_timed` applies repeated
sibling sets, same parent, exact waves, then variable temporary waves. `combined`
then tries renamed binaries, variable temporary names and current family shapes
across the full period. Each step removes all grouped members from later steps.
This order is a heuristic. Alternative orders can give different counts.

These are workload estimates. Coordinated malicious activity can also cluster.
A shared parent is evidence of sibling execution, not proof of one deployment.
The report cannot reconstruct missing events, deleted findings, prior suppression
or full process trees. Retention, outages and previous decisions affect estimates.
Review exceptions and test known incidents before considering live grouping.
The scan fails without a report above 100,000 distinct input rows including
warmup and earlier decisions. No partial sample is exported.
