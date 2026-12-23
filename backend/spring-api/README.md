# Packet Analyzer REST API

Spring Boot REST API for running the C++ DPI engine from the React dashboard.

## API access

Set `ANALYZER_API_KEYS` in the backend environment before starting the API.
Each entry is `owner:role:token`. Separate entries with commas. Owners are
case-sensitive (1–64 letters, digits, underscores or hyphens). Each token must
be unique, random and 32–128 characters from the same character set.
Missing, malformed or duplicate tokens prevent startup.

Generate a random token locally in PowerShell, then launch Maven in that shell.
Use `$token` privately for the dashboard. Never commit or post it.

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$token = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
$env:ANALYZER_API_KEYS = "amit:run:$token"
```

For Render, copy the full value of `$env:ANALYZER_API_KEYS` into the web
service secret. Paste only the token after the last colon into **Connect**.
Use HTTPS outside localhost. Send `Authorization: Bearer <token>` on each API
request except public health and readiness checks. Never put keys in URLs.

- `run` can submit analyses and read that owner's jobs. `read` can poll and
  download any result for that owner, including PCAPs. Give unrelated users
  different owner names. Example format for sharing a demo only:
  `demo:run:<first-token>,demo:read:<second-token>`.
- Rotate a token by changing the secret and restarting the API. Keep the owner
  unchanged to retain access. Reusing an owner gives access to its previous jobs.
  V3 adds ownership. Pre-upgrade jobs remain private until normal expiry.
- `GET /api/me` returns the owner and `canRun`. Missing or invalid credentials
  return 401, disallowed submissions 403 and nonexistent or foreign jobs 404.
- Per minute, each owner has 10 submissions and 180 reads. Failed credentials
  have a separate 20-attempt window per direct peer address, which may be shared
  behind a proxy. Rate limits return 429 with `Retry-After` in seconds. The
  existing full queue also returns 429. Counters are local and reset on restart.
  Tune `packet.security.submissions-per-minute`, `packet.security.reads-per-minute`
  and `packet.security.failures-per-minute`. Use gateway limits for public traffic.
- The local API allows cross-origin calls from `http://localhost:8000`.
  Docker defaults to same-origin with Render's public URL when provided.
  Override with `ANALYZER_ALLOWED_ORIGINS` as comma-separated exact origins
  without paths, trailing slashes or wildcards. Browser cookies are not used.

## Run

Use Java 17, Maven, PostgreSQL and the built DPI executable. Set
`DATABASE_URL` to a JDBC URL such as `jdbc:postgresql://localhost:5432/packet_analyzer`
and supply `DATABASE_USERNAME` and `DATABASE_PASSWORD` through the environment.
The database must exist and the migration role needs permission to create and alter tables.
Run the following command from `backend/spring-api`.

```powershell
mvn spring-boot:run
```

Health check:

```text
http://localhost:8080/api/health
```

Latest completed sample report for the authenticated owner (uploads excluded):

```text
http://localhost:8080/api/report
```

Run analyzer:

```http
POST http://localhost:8080/api/jobs/json
Authorization: Bearer <token>
Content-Type: application/json

{
  "blockApps": ["YouTube", "TikTok"],
  "blockIps": ["192.168.1.50"],
  "blockDomains": ["*.facebook.com"],
  "lbs": 2,
  "fps": 2
}
```

For uploads, use multipart `POST /api/jobs` with an application/json part named
`request` and a classic PCAP part named `file`. Both submission endpoints return
HTTP 202 and a job ID. Poll `GET /api/jobs/{id}` until COMPLETED or FAILED.
Download a completed report from `/api/jobs/{id}/report` and the filtered
capture from `/api/jobs/{id}/pcap`.

## Custom rules and history

Use `GET /api/rules/apps` for the supported application names. Both submission
endpoints accept up to 32 entries per category before removing duplicates.
Applications are normalized to engine names. Source IPs must be dotted IPv4
addresses without CIDR or leading zeros. Use exact DNS names or a leading
`*.` to cover a domain and its subdomains. Invalid entries return HTTP 400
before a job is queued. Empty lists leave that category unfiltered.

```http
GET /api/jobs?q=test_dpi&status=COMPLETED&page=0&size=5
Authorization: Bearer <token>
```

Both key roles can list only their owner's retained jobs. All parameters are
optional. `q` is a literal, case-insensitive filename or job ID substring
(up to 255 characters). Status accepts QUEUED, RUNNING, COMPLETED or FAILED.
Pages start at zero and default to 10 items (1–50). The response contains
`items` ordered newest first and `hasMore`. Each item includes the job ID,
filename, upload flag, creation time, status, packet count, error and request
settings in `rules`. Fetch the individual completed job to retrieve its result.
V4 adds the owner and creation-time index without changing retention.

## Live progress

Rebuild the engine before starting this API. Flyway V5 adds a nullable JSONB
column for the latest snapshot. No additional environment variables are needed.
The owner-authenticated `GET /api/jobs/{id}` returns `progress`, `stage`,
`packetsProcessed` and `telemetry`. History summaries also include `progress`.

- Queued and counting jobs start at 0 with no snapshot. Once available,
  `telemetry` contains `total`, `done`, `skipped` and `workers`.
  `packetsProcessed` counts all settled records, including skipped frames.
- Progress is the integer percentage of settled records, capped at 99 until
  output validation and database completion. An empty capture goes from
  0 directly to 100 on success. Failures keep the last known progress.
- `workers.elapsed_ns` covers processing, including thread startup and queue
  drain, excluding the counting pass. Both `workers.load_balancers` and
  `workers.fast_paths` contain entries with `id`, `packets` and `busy_ns`.
  Each stage must account for all non-skipped records at completion.

The API reads appended lines from the per-job `progress.log` roughly every
400 ms and stores only the latest snapshot. Standard output stays in
`analyzer.log`. Both files follow the existing job cleanup policy.

## Database upgrades

Before upgrading an existing installation, let active jobs finish, stop old API
instances and back up PostgreSQL. Start the updated API against the same dedicated
database. Flyway uses `packet_analyzer_schema_history` and baseline version 0.
V1 creates the original table if missing. V2 adds queue and heartbeat fields and
indexes. Earlier unfinished jobs have no reliable upload flag and become FAILED
with a resubmission message. Completed records keep their reports until expiry.
Add future migrations under `src/main/resources/db/migration` with a new version.

## Recovery and retention

- PostgreSQL stores settings, queue state, timestamps, packet counts and JSON results.
  Full console logs for new jobs stay on disk. The latest sample endpoint excludes
  legacy records whose origin is unknown.
- Workers claim queued jobs once per second using row locks. The default capacity
  is ten outstanding jobs with two workers per API instance. HTTP 429 indicates saturation.
- Queued jobs resume after restart if the capture is available. Running jobs with
  no heartbeat for 120 seconds are marked FAILED on the next 30-second recovery sweep.
  Resubmit failed analyses. A native process cannot resume partway through a PCAP.
- Keep `runtime/jobs` on persistent storage (`/app/runtime` in Docker) for uploads
  and filtered PCAPs to survive redeploys. Instances sharing a database need the
  same job storage. JSON downloads use PostgreSQL even if local files disappear.
- Hourly cleanup removes completed and failed jobs 24 hours after completion.
  Cleanup retries unsuccessful file removal before deleting the database row.
  It also checks old UUID directories without matching records for leftover job files.
  The first sweep runs at startup, including for existing expired records.

Configure timing with `packet.analyzer.retention-hours`, `packet.analyzer.cleanup-interval-ms`,
`packet.analyzer.stale-seconds`, `packet.analyzer.recovery-interval-ms` and
`packet.analyzer.dispatch-interval-ms` in Spring configuration.
