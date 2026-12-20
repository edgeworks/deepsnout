# Binary reviews and shadow evaluation · v0.1.0a34

## Update from v0.1.0a33 on schema 5

No migration is needed. In the same Compose project with a running database and
the usual exported proxy variables, update the web and insight services. The
ingest and analysis workers can keep running. No detector or policy changed.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
      --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
  sudo docker compose up -d --no-deps --no-build --force-recreate web insight-worker
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
  umask 077
  sudo docker compose exec -T web deepsnout analyze-backlog > deepsnout-backlog-a34.json
)
```

The command evaluates current data immediately. The Binary approvals & shadow
page waits for the next hourly snapshot. It shows the timestamp of the counts.
For the new fields see [the export guide](backlog-analysis.md).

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

  # All five application services share the same image.
  services=(web ingest-worker analysis-worker analysis-worker-b insight-worker)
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

Confirm version 0.1.0a34 and healthy services. Open the inbox and compare the
review count with the underlying Findings table. Inspect individual members
before applying any decision. After the insight worker runs, open **Binary
approvals & shadow**. A stale snapshot can indicate worker pressure.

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
  preview or a group containing protected findings. Current members only is the
  default. Explicit future approval lasts 7, 14 or 28 days. It can cover a new
  filename or endpoint but never a different binary key. Future matches remain
  searchable as Expected and do not renew the rule. Revoke from Binary approvals.
  Marking a member investigating or malicious revokes its matching rule.
- Existing exact and filename expectations remain independent. Legacy behavioral
  expectations require compatible reviewed binary evidence for the older broad
  identity. A previously hidden variant can therefore surface after upgrade.
  The group scope is not a verified signer, command line or full path. Multiple
  uses of a signed tool can have the same coarse flags.

## Shadow only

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
The authenticated page links up to 25 local examples. For a fresh counts-only
report including the shadow metrics, use the existing command.

```bash
umask 077
sudo docker compose exec -T web deepsnout analyze-backlog > deepsnout-backlog-a34.json
```

The report retains exact aggregate volumes. Check your sharing policy. Do not
share screenshots of the local member lists, raw exports or backup files.
