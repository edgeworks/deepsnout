# Binary reviews and Phase 2 · v0.1.0a42

## Production routing

See the [upgrade from a39](deployment.md#upgrade-from-a39) for backlog cleanup.
There is no mode switch. Ordinary review-priority DS-BEH-001 findings outside
demo enter the inbox pending analysis, unless they match an existing analyst
decision or arrive over 24 hours after the event. Those late arrivals have a
separate Delayed view. Protected findings remain visible. No daily cap is applied.

The insight worker checks about once a minute, including during catch-up. It
processes the oldest pending UTC arrival day first. Two or more signals open
a promoted review. Zero or one goes to Discovery. Incomplete evidence stays
in the inbox as Held. Use the Promoted filter to see individual promotions.
The default inbox keeps binary grouping and puts protected cards first, then
promotions. Open the evidence to see contributing signals or the hold reason.
Each view supports endpoint search. The findings table also searches process
paths and parents. Investigate a Discovery or Delayed item to bring it back
to the inbox. Existing approval, Undo and revocation rules still apply.

The scorer below also powers production. Live scoring uses same-day siblings
available at each pass. Later candidates on that arrival day can promote an
earlier Discovery member. The worker never withdraws a promotion. Failed
scoring or more than 100,000 input findings leave pending rows in the inbox
with a warning. Collection, receipt accounting and detector thresholds are
unchanged. Discovery, Delayed and Archived are retained under the closed
finding policy (90 days by default). Each releases its active key, preserving
eligibility for future findings. None grants future trust.

**Binary approvals & workload** reconstructs daily card openings from retained
arrival and closure times. Active endpoints have non-demo Sysmon Event 1
coverage on the same UTC day. The rate is reviews per 1,000 of these endpoints.
It is omitted when coverage is unavailable. Arrival days may differ from
event days during recovery. Historical replay still includes older arrivals
and delayed holds for comparison. Replay samples do not route live findings.

The following sections document earlier upgrades and the reference replay.


## Update from a35 or a36 on schema 5

Keep the Compose project, volumes, proxy environment, .env and current storage
budget. No migration or source checkpoint change is required. The collector now
records poll type and the four analysis workers carry it to new findings. Recreate
all application workers after building. Collection pauses briefly and resumes
from committed checkpoints. The database and HTTPS edge can stay online.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
      --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
  services=(web ingest-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d insight-worker)
  sudo docker compose stop -t 120 "${services[@]}"
  sudo docker compose up -d --no-deps --no-build --force-recreate "${services[@]}"
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
)
```

Check for 0.1.0a37 and four detection heartbeats in Operations. Reload open
review tabs. On a34 or a33 first follow the [shard cutover](deployment.md#upgrade-from-a34)
and update the ingest and insight workers as well.

## Upgrade from schema 4

Use the existing Compose directory, project name, volumes and .env. Allow a
maintenance window. Back up PostgreSQL, app-secrets, db-secret and caddy-data
together using your [recovery procedure](deployment.md#backups-and-recovery).
Keep these backups encrypted and outside the build directory. The following
commands assume an existing healthy database and exported proxy variables.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
      --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web

  # All seven application services share the same image.
  services=(web ingest-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d insight-worker)
  sudo docker compose stop -t 120 "${services[@]}"
  sudo docker compose run --rm --no-deps -T web migrate-v5
  sudo docker compose up -d --no-deps --no-build --force-recreate "${services[@]}"
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
)
```

The migration requires schema 4. It takes an exclusive findings lock, adds the
indexed context key and approval table, and derives keys from frozen evidence
in batches of 500. It does not change original evidence, dispositions, active
keys, policies, staged batches or source checkpoints. It is safe to rerun.
Do not proceed past a failed migration. Check logs locally and fix the cause
before retrying. To roll back after migration restore the coordinated pre-upgrade
backup with the previous code and image. Older versions reject schema 5.

Confirm version 0.1.0a37 and healthy services. Open the inbox and compare the
review count with the underlying Findings table. Inspect individual members
before applying any decision. After the insight worker runs, open **Binary
approvals & shadow**. A stale snapshot can indicate worker pressure.

## Working through the inbox

**Priority first** preserves the original order. **Newest first** and
**Oldest first** use the card’s last-seen timestamp across all matching cards,
including high-priority ones. A family uses its most recent member. Identical
timestamps have a stable ID tie-breaker.

Review links carry the state filter, endpoint search, ordering and page in
the URL. Each tab keeps its own view, including on reload. Choose **Reset**
for the default inbox. If a decision removes the last item on a page, the
inbox shows the nearest remaining page.

**Resolved**, scoped expectations and binary approvals return to that inbox.
**New**, **Investigating** and **Malicious** stay open on the evidence page.
Investigation notes and scoped expectation reasons are optional. The audit
history still records the actor, action and time.

## What changes in the inbox

- The default open view groups eligible findings by namespace, SHA-256, parent
  basename, image location class and DS-BEH-001 trigger. Filenames and hosts may
  differ. Grouping is applied before pagination. Endpoint searches, individual
  states and the findings table still show the original rows.
- Groups require an established baseline, a usable hash and context, and all
  known command flags explicitly false. Demo, high-priority, investigating,
  malicious, flagged and incomplete findings stay separate. Earlier open records
  remain available. A repeated filename cannot absorb changed hashes, parents,
  location classes or flags among new detector candidates. The detector still
  requires environmental novelty and does not trigger on every hash change.
- Each eligible new finding records the most recent earlier retained observation of
  its context in the preceding 28 days when available. The review page also shows
  rolling 28-day intake across retained open and closed findings. The group itself
  includes all open members regardless of age. Familiarity never approves a group.
- Analysts and administrators can mark the reviewed set expected. The server
  rechecks scope, membership, state and occurrence counts. It rejects a stale
  preview or a group containing protected findings. The reason is optional
  (up to 500 characters). Approval applies to every page and returns to the
  filtered inbox. Undo is available there.
- The default includes matching arrivals for 28 days from approval, including
  delayed observations processed in that window. Choose 7 days, 14 days or
  reviewed findings only to narrow it. New filenames and endpoints can match
  the same binary key. Matches remain searchable in Expected and do not extend
  expiry. Investigating or malicious dispositions revoke the matching rule.
- **Undo approval** is available after approval and in **Binary approvals &
  workload → Approval history**. It stops that decision's rule and reopens its
  retained original and automatic findings, including after revocation or
  expiry. Later analyst changes and replacement rules are preserved. When
  two rows share a launch context, each remains reviewable and one receives
  new occurrences. Undo cannot recover purged findings. Decision history
  follows the 365-day audit retention period.
- **Revoke future matches** in Active rules leaves existing dispositions
  unchanged. Pre-a36 approvals support revocation only because they lack
  explicit decision links. Broader filename family approvals and individual
  expectations keep their existing workflow.
- Existing exact and filename expectations remain independent. Legacy behavioral
  expectations require compatible reviewed binary evidence for the older broad
  identity. A previously hidden variant can therefore surface after upgrade.
  The group scope is not a verified signer, command line or full path. Multiple
  uses of a signed tool can have the same coarse flags.

## Historical replay

Hourly, when ingestion pressure permits, the insight worker evaluates the last
30 completed UTC arrival days using 28 preceding event days for each event.
The earlier 7-day scope remains available for exclusion comparisons.
It reads retained DS-BEH-001 findings including closed records. It writes only
a separate diagnostic snapshot. Failure or a scan exceeding 100,000 input rows
produces a visible status, without altering live routing or approvals.

A binary observed on two earlier days has an established parent and location
set. A new parent or location is counted separately. Other signals are a
previously unseen binary, positive command flags, and a changed set of sibling
executions under a parent with a recurring workflow. Workflows use a common
host and valid parent process GUID within ten minutes and at least two distinct
child hash/location pairs. Recurrence requires the same parent basename and
child set on two earlier days in the namespace. This is a proxy for possible
installation/update behavior. It cannot establish intent or recover omitted
processes. Cross-midnight delays of at most 24 hours can be evaluated when
the other evidence is usable. Both the event and the arrival of each reference
must predate the start of the target event day. Sibling sets are compared at
the end of each arrival day, within the same event day. A finding arriving
later cannot revise an earlier day's sibling set. Source gaps, future-day
events, longer delays and incomplete evidence are reported separately.

Two signals propose investigation. The rest remain discovery candidates.
Review daily peaks, held findings, proposed examples and flagged cases missed
by the proposal. This threshold is experimental. It never caps the inbox.
Select **Jump to historical replay** under **Binary approvals & workload**.
Compare the daily count of new cards against the target of fewer than 12.
Expand a spike to compare the signal counts and collection types. These are
estimates from recorded lifetimes. See [the replay rules](backlog-analysis.md#shadow-workload-in-report-version-3)
before comparing against production.

The authenticated page links up to 25 proposed investigations and a separate
sample of up to 25 Discovery findings. The latter interleaves currently flagged
cases, one-signal cases by signal type and zero-signal cases, using stable
finding IDs within each group. Examine the underlying evidence locally.
This deliberately seeks varied examples and cannot estimate recall. Links and
states reflect a snapshot and can become stale after review or retention.

The first new snapshot runs on the regular hourly schedule when queue pressure
permits. For an immediate counts-only report including shadow metrics, run

```bash
umask 077
sudo docker compose exec -T web deepsnout analyze-backlog > deepsnout-backlog-a37.json
```

The report retains exact aggregate volumes. Check your sharing policy. Do not
share screenshots of the local member lists, raw exports or backup files.
