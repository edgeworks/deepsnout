# Deployment and operator boundary

`docker compose up --build -d` provisions random application/DB secrets, PostgreSQL,
schema v5, the Python web/worker services and a bundled Caddy edge. Retrieve first-run
protection with `docker compose exec web deepsnout setup-token`, then create the
administrator in the GUI. Setup refuses to run again after an account exists.

Normal configuration, users, collection, retention jobs, expectations, demo removal
and investigation are GUI operations. Host installation, network firewalling,
infrastructure backup and disaster recovery remain host-administrator tasks. No
container shell/control is exposed by the web interface.

Run one ingest worker, one insight worker and one analysis worker per shard.
PostgreSQL advisory locks exclude overlapping writers. One web process
is also recommended; login throttling is process-local. Web/worker run as UID10001
with read-only root filesystems and dropped capabilities. Secret initialization
uses root only to create/chown files. PostgreSQL uses its standard container startup
in a thin derived image. Bootstrap scripts are copied into that image with explicit
read permissions; they are not bind-mounted from the host checkout. A separate
bootstrap admin secret is mounted only in the DB service; the application role is
not a PostgreSQL superuser and cannot create other databases or roles.

## Upgrade from a41

Run in the existing Compose checkout with HTTP_PROXY, HTTPS_PROXY and NO_PROXY
exported. The script verifies the image version and recreates only the web
service. Workers can keep running. No migration or archive step is needed.

```bash
git switch main &&
git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main &&
bash tools/upgrade-a42.sh
```

Reload the inbox once after the update so that review links carry your filters.

## Upgrade from a40

Run from the existing a40 checkout with your proxy environment exported.
This recreates the application services and leaves PostgreSQL, Caddy,
volumes and Phase 2 routing in place. No migration or archive command.

```bash
git switch main &&
git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main &&
bash tools/upgrade-a41.sh
```

### Enable browser searches

In **Sources**, enter the **Splunk Web base URL** for the appropriate source,
for example `https://search.example.org:8000` or `https://portal.example.org/splunk`.
Use the trusted analyst-facing HTTPS address before the locale and app path.
Select **Save search links**. No source pause or token change is needed.
Clear the value to disable links for that source.

Open a known finding and compare the original event time and ProcessGuid.
The link opens a new tab in the analyst's Splunk session. It searches the
recorded index for the process GUID (or SHA-256) within two minutes of the
sample event. A binary review also links to the shared SHA-256 over the
displayed set's first to last event times across all pages, with the same
margin. Results can include other uses of that hash and events referring
to the process. Large time spans can be expensive. Check timestamp alignment,
index permissions and retention if results are empty.

Search URLs contain the index, time range and GUID or hash. These may appear
in browser history, Splunk and proxy logs. No API credential or command line
is put in the link. New polls record the originating source ID. Earlier
evidence needs a unique matching namespace and configured index. New local
imports, demo events and unresolved sources have no link.

## Upgrade from a39

Use your existing schema 5 Compose project, .env, exported proxy variables,
named volumes and [coordinated backups](#backups-and-recovery). In the checkout
run the following commands together. The script builds the application image,
checks its version and previews the eligible finding count before pausing the
web and worker services. It then applies the one-time archive and recreates
those services. The database and Caddy stay up.

```bash
git switch main &&
git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main &&
bash tools/upgrade-a40.sh
```

The command `deepsnout archive-legacy` previews only. The script uses
`--confirm` while the applications are stopped. One transaction closes untouched
new review-priority DS-BEH-001, DS-EXEC-001/002 and DS-NET-001 records as
Archived. It skips demo hosts, routed records, recorded individual analyst
actions, high priority and all other states. The count is individual findings,
not grouped cards. It releases the active keys, keeps evidence, resets cached
reports and records the total in the audit trail. It grants no approvals.
Rerunning after commit skips the archive. A failed transaction rolls back.
Correct the failure and rerun the script if it stopped before service startup.

Verify version 0.1.0a40, healthy workers and **Inbox → Promoted**. The archive
is visible under **Archived**. Open and closed records keep their original event
times. A pending warning that persists calls for checking the insight worker.
See [production routing](binary-review.md#production-routing) for details.

## Upgrade from a38

Use the existing checkout, Compose project, .env and exported proxy variables.
Recreating only web applies the dashboard changes. The shared queue aggregation
also benefits worker-side checks when workers are recreated. The commands below
update all application services together. Collection and analysis pause briefly.
Keep the database, its existing volume and the a38 shared-memory setting.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo docker compose config --quiet
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
  services=(web ingest-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d insight-worker)
  sudo docker compose up -d --no-deps --no-build --force-recreate -t 120 \
    --wait --wait-timeout 180 "${services[@]}"
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
)
```

Check for version 0.1.0a39 and current heartbeats. Load **Operations** twice
and expand **Dashboard timings** at the bottom. The first visit can include
template compilation. Each value measures elapsed server time for that section.
The Server-Timing response header also includes rendering and the handler total.
These times exclude browser work, network transfer and waiting for a web thread.
For successful requests taking at least one second the web log includes section
names and durations only. The exact report has a separate `exact` measurement.

```bash
sudo docker compose logs --since=30m web | grep -F 'Slow Operations request'
```

**Retained analysis state** uses the maintained event receipt counter when
available. Values marked ≈ come from PostgreSQL statistics and may lag, especially
after a reset. Missing values, including missing process creation counts and
unavailable SQLite estimates, display a dash. **Calculate exact counts** runs
a separate, read-only snapshot and can cause significant disk reads. PostgreSQL
allows one such report at a time. No background recount is scheduled. Estimates
never control ingestion limits, detection, queue status or retention.

## Upgrade from a37

The database service now sets a 1 GiB ceiling on its private Linux `/dev/shm`
mount. This is available on demand and shares VM memory with other processes.
It does not change PostgreSQL shared_buffers, data volume size or the independent
observation store budget. To choose another ceiling, set `DEEPSNOUT_DB_SHM_SIZE`
in .env before recreating db. A restart alone keeps the previous mount size.

Use the same Bash shell, exported proxy variables, Compose project, .env and
named volumes. Keep the usual coordinated backups. This update reuses the
existing database image and volume. Allow a brief outage for the database
and application. Checkpoints survive, and no schema migration is needed.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo docker compose config --quiet
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
      --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
  services=(web ingest-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d insight-worker)
  sudo docker compose stop -t 120 "${services[@]}"
  sudo docker compose up -d --no-deps --no-build --force-recreate --wait --wait-timeout 180 db
  sudo docker compose exec -T db df -h /dev/shm
  sudo docker compose up -d --no-deps --no-build --force-recreate "${services[@]}"
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
)
```

Confirm the new size, version 0.1.0a38 and all four detector heartbeats.
If the database health check fails, inspect `sudo docker compose logs --tail=50 db`
locally before starting the applications. Preserve the named volumes.

Use **Operations → Failed analysis batches** to review any existing failures.
Old 53100 records lack enough detail to distinguish a data-volume failure from
a shared-memory failure. Correlate the database log at the failure time. Check
`df -h` and `df -i` for both /dev/shm and /var/lib/postgresql/data inside db.
Usage can fall again after a failed query releases its memory. Retry confirmed
shared-memory failures once after the update and check that the cursor advances.
If failures recur, check VM memory and swap activity before raising the limit.

A blocked live queue head prevents analysis on both lanes of that shard. A
blocked backfill head stops routine polls and historical analysis while the
live tail can still run. The four shards are independent. Collection remains
subject to storage limits. The authenticated pipeline metrics include
`live_blocked`, `backfill_blocked` and `automatic_retries` (pending retry heads)
per shard, without batch identifiers.

## Upgrade from a34

Keep the same Compose directory, database, volumes, exported proxy variables and
.env file. The existing observation budget is preserved. No schema migration,
ingest restart or checkpoint reset is needed. The shared application image is
built once. Wait for any manual analysis job to finish before stopping writers.
The ingest service can continue collecting on its existing image.

```bash
(
  set -eu
  git switch main
  git -c http.proxy="$HTTPS_PROXY" pull --ff-only origin main
  sudo --preserve-env=HTTP_PROXY,HTTPS_PROXY,NO_PROXY \
    docker compose --progress=plain build \
      --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg NO_PROXY web
  sudo docker compose stop analysis-worker analysis-worker-b
  sudo docker compose up -d --no-deps --no-build --force-recreate \
    web analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d
  sudo docker compose exec -T web deepsnout version
  sudo docker compose ps
)
```

The old pair owned 0/2 and 1/3. The new services in the order above own
0, 1, 2 and 3 separately. All four use the original host hash, shard locks
and cursors. The two additional processes require CPU, memory and database
connections. Check all four heartbeats in Operations and monitor disk space,
live lag and failed batches. Avoid running mixed analysis versions. If rollback
is necessary, stop and remove all four analysis **containers** while the a35
Compose file is present, then restore a34 and rebuild and start its original
pair and web. Preserve volumes. On a subsequent upgrade the receipt counter
is rebuilt from committed data when analysis starts.

Operations estimates time from the net decrease of each shard over 2 to 15
complete minutes. It uses the longest estimate and omits it on failure,
insufficient history, recent inactivity or a queue that is growing on any
nonempty shard. Changing backfill volume can change the estimate significantly.
The authenticated counts-only pipeline endpoint exposes the same per-shard
values under `analysis.shards`.

Analysis rechecks the queue after each committed chunk. Automatic retries are
limited to PostgreSQL serialization failures, deadlocks, unavailable locks
(40001, 40P01, 55P03) and confirmed shared-memory resize failures. Each
chunk has at most three automatic retries, delayed by 5, 15 and 45 seconds.
For 53100, the PostgreSQL primary diagnostic must also match the English
POSIX shared-memory resize failure with “No space left on device”. Unrecognized
or localized messages and regular disk-full errors require inspection.
After a confirmed shared-memory error the next attempt uses
`SET LOCAL max_parallel_workers_per_gather = 0` for the affected chunk
transaction only. The four shard workers continue to operate independently.
Live work still preempts delayed backfill. Other errors and exhausted retries
remain visible for operator investigation. An old failed batch still requires
manual review.

## Browser-facing HTTPS

The Compose deployment no longer publishes FastAPI directly. Caddy is the only
browser-facing service:

```text
browser -> TCP 80 (redirect only) / TCP+UDP 443 -> Caddy -> web:8000
                                                -> private Docker network
```

PostgreSQL is not published. The application service has no host port in the
standard Compose file.

Copy `.env.example` to `.env` and set the ONE DNS name or IP address that operators
will use in the browser:

```dotenv
DEEPSNOUT_PUBLIC_HOST=deepsnout.example.internal
DEEPSNOUT_ALLOWED_HOSTS=localhost,127.0.0.1,[::1]
DEEPSNOUT_SECURE_COOKIES=1
```

An IPv4 address is also valid; bracket an IPv6 literal. Do not put a URL, port,
space or comma in `DEEPSNOUT_PUBLIC_HOST`. The Caddy startup wrapper rejects values
that could become Caddyfile syntax.

Compose automatically adds `DEEPSNOUT_PUBLIC_HOST` to the application's Host
allowlist. `DEEPSNOUT_ALLOWED_HOSTS` is only for extra HTTP Host aliases. The current
Caddy configuration issues a certificate for one primary name/address, so extra
aliases do not automatically become valid TLS names.

Port 80 performs a permanent redirect to the corresponding HTTPS URL. Setup, login
and authenticated pages are therefore served through HTTPS in the Compose path.
`DEEPSNOUT_SECURE_COOKIES=1` is the deployment default.

### Bootstrap certificate

The first Caddy startup creates a persistent **DeepSnout Local CA** in the
`caddy-data` Docker volume and automatically issues/renews the leaf certificate for
`DEEPSNOUT_PUBLIC_HOST`. Caddy is explicitly told not to modify the container's own
trust stores. Trust on administrator workstations is an operator decision.

A browser will normally warn about the local CA until its public root is trusted.
For a short isolated pilot you can proceed through that warning according to local
policy. For deliberate trust distribution, export the public root only:

```sh
docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > deepsnout-local-ca.crt
docker compose exec -T caddy sha256sum /data/caddy/pki/authorities/local/root.crt
```

Verify the fingerprint over a trusted channel before importing the CA on another
machine. The same public certificate is available over the already-TLS-protected
endpoint at `/deepsnout-local-ca.crt`, mainly as a convenience after the server
identity has been verified.

**Never export or distribute the Caddy local CA private key.** Any machine that
possesses it can mint certificates trusted by clients that trust this root.

The CA identity lives in `caddy-data`. Removing that volume creates a new CA on the
next start, invalidating trust you established in the old one. This is one reason
`docker compose down -v` is destructive, not a normal reset procedure.

### Organization certificates and ACME

The architecture deliberately keeps TLS ownership in Caddy rather than Uvicorn.
The current alpha does **not yet** provide GUI upload/activation of an organization
certificate or automatic public/internal ACME enrollment. Those are planned as
Caddy-management features; FastAPI will not be given normal read access to the
active TLS private key.

Until that management path is implemented, the supported bundled mode is the local
CA described above. Do not bake organization private keys into the application
Docker image. If a production environment requires its own TLS identity before the
integrated certificate manager exists, keep the deployment in a controlled pilot
scope or use an infrastructure-approved external TLS terminator rather than
modifying application code to disable TLS validation.

No SSO/MFA exists yet. HTTPS protects transport; it does not make an Internet-facing
pilot appropriate. Restrict ports 80/443 to the intended analyst/admin network.

## Health and retention

Operations shows heartbeats, queue errors, retained count estimates, dashboard
timings and the latest ingestion and maintenance reports. Minimum source
coverage is visible on findings. No input is not a clean endpoint verdict.
Tune explicit limits in Analysis policy; a failed slice does not advance a cursor.
A full queue/fingerprint cap requires investigation, not silent data dropping.

The web container still has an internal HTTP health check because that traffic
never leaves the Docker network. External Compose smoke tests verify the Caddy TLS
chain using the exported local root.

## Backups and recovery

Back up PostgreSQL, `app-secrets`, `db-secret` and `caddy-data` TOGETHER. The first
three contain sensitive application/DB state; `caddy-data` contains the DeepSnout
Local CA private key and certificate state. Losing only `caddy-data` does not erase
DeepSnout findings, but it changes the TLS trust identity and may break trusted
clients.

A logical database backup:

```sh
docker compose exec -T db pg_dump -U deepsnout -d deepsnout -Fc > deepsnout.dump
```

This alone is not a full backup. Preserve secret and Caddy volumes through
infrastructure backup, preferably with sources paused for a coherent snapshot.
Encrypt backups and test isolated restore. Unknown schema versions require an
explicit migration, not a blind init. GUI disaster-recovery restore is not
implemented.

Emergency host-admin account recovery:

```sh
docker compose exec web deepsnout reset-password --username admin
```

The interactive prompt avoids secrets in arguments. That account's sessions are
revoked and the action is audited. Normal changes are in Accounts.

## Offline, proxies and updates

Image builds need registry/package access. Prebuild and export/import the images
for disconnected deployment. The bundled local-CA Caddy runtime does not need
Internet access. No automatic reputation calls, downloads or model fetches run in
local analysis. The operator-configured Splunk connection is the intentional
collection dependency.

If the host requires an outbound proxy, Docker registry access and Dockerfile
`RUN` downloads are separate layers. Configure the daemon/builder as required or
preserve `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` through `sudo` and pass the standard
proxy build arguments. Do not put proxy credentials in the Dockerfiles.

The libpsl snapshot ages with the application image. Rebuild and scan dependencies
under normal change control; back up before updating. Direct Python dependencies
and the Caddy image tag are pinned, but transitive dependencies/base-image digests
are not a complete cryptographic lockfile. A future release should provide pinned
digests and reproducible offline bundles after the pilot is validated.

## Interrupted PostgreSQL bootstrap: script permission denied

Earlier pilot versions bind-mounted `deployment/postgres-init.sh`. A host checkout
not readable by the container's `postgres` user (for example because of a restrictive
umask, ACL, or security label) can produce `001-app.sh: Permission denied`. This is
a read failure while sourcing the script, not simply a missing executable bit.
PostgreSQL may then restart with an existing cluster but no `deepsnout` login.
The upstream entrypoint deliberately does not rerun init scripts on an existing
cluster. Repeated restarts or correcting the file mode alone do not finish setup.

Current Compose builds `deepsnout-postgres:local` from
`deployment/postgres.Dockerfile`, packages the scripts with mode 0644, and verifies
an actual application connection/query for database health. The earlier
`pg_isready` probe could succeed even with a nonexistent application user.

For this specific interrupted initial installation, preserve all named volumes
and both existing secret sets. From the repository directory, run the following
steps individually; stop on any error. Prefix Docker commands with sudo when
required by your host. Back up first if you have already stored application data.

```sh
git pull --ff-only
docker compose stop web ingest-worker insight-worker analysis-worker analysis-worker-b analysis-worker-c analysis-worker-d init
docker compose build db
docker compose up -d db
```

Wait until PostgreSQL reports `database system is ready to accept connections` in
`docker compose logs --tail=30 db`. It may remain *unhealthy* until its missing
application role is restored. Complete only the application bootstrap:

```sh
docker compose exec -T --user postgres db sh /docker-entrypoint-initdb.d/001-app.sh
docker compose exec -T --user postgres db sh /usr/local/bin/deepsnout-db-healthcheck
docker compose up --build -d
docker compose ps -a
docker compose exec web deepsnout setup-token
```

The bootstrap creates the app role only if absent, uses the existing mounted
application password, and assigns ownership of the dedicated `deepsnout` database.
It does not drop a database, table, volume, or existing role, and does not overwrite
an existing role's password. Successful reruns are idempotent. A password mismatch
is a separate recovery problem: restore a consistent DB/secret backup rather than
silently rotating credentials. Never post the password files or setup token.

Do NOT use `docker compose down -v` as a fix: it deletes persistent volumes.
The repair does not change the database major version or application schema.
