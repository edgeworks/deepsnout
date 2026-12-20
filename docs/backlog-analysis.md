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
The scan fails without a report above 100,000 distinct input rows across both
populations. No partial sample is exported.
