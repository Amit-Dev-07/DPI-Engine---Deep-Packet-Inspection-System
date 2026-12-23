# Docker and Render deployment

The web image serves the dashboard and Spring Boot API on one port and runs
the C++ engine locally. PostgreSQL holds the job queue and JSON results.
The disk at `/app/runtime` holds uploads, logs and filtered PCAPs under
`jobs/<id>`. Preserve **both** stores across deployments.

## Existing Render service

1. Back up the current database and any files you need before changing the
   mount. Attaching a disk does not copy files from the ephemeral filesystem.
   Let jobs finish and stop the old worker before switching the database.
2. Use the repository root as the Docker context, `./Dockerfile` as the
   Dockerfile and leave Docker Command blank. Use one paid web instance
   with a persistent disk mounted at **`/app/runtime`**. Start with 5 GB.
   The mount must allow UID and GID 10001 to create the `jobs` directory.
3. Reuse the dedicated PostgreSQL database in the same region and private
   network. Set the following secret values in the web service environment.

   | Variable | Value |
   | --- | --- |
   | `DATABASE_URL` | Internal Database URL |
   | `DATABASE_USERNAME` | Username |
   | `DATABASE_PASSWORD` | Password |
   | `ANALYZER_API_KEYS` | Separate application secret, e.g. `amit:run:<random-token>` |

   Generate a fresh token using the [API access instructions](backend/spring-api/README.md#api-access).
   The API will not start with missing or invalid keys. For custom domains set
   `ANALYZER_ALLOWED_ORIGINS` to exact HTTPS origins, separated by commas.
   The default Docker profile uses Render's `RENDER_EXTERNAL_URL` when present.

4. Remove obsolete `SPRING_DATASOURCE_*` overrides. Keep the image's
   `docker` profile. Render supplies `PORT`. The entrypoint converts the
   private URI to JDBC format and uses the separate username and password.
   Direct Java runs outside Docker still require a JDBC URL.
5. Set the HTTP health check path to **`/api/ready`** and deploy. Check the
   logs for Flyway migration errors. The database role must be able to
   create and alter the application tables. No pre-deploy command is required.

## New Render deployment

Push the full source, including `docker/start.sh`, `JobStore.java`, `security/` and all
Flyway migrations, then create a Blueprint from [render.yaml](render.yaml).
Review the **paid resources** before approving. The Blueprint requests one
512 MB web instance, a 5 GB persistent disk and private PostgreSQL 16 with
1 GB of storage in Oregon. Change both region fields together if needed.
It wires the three database variables automatically. Enter `ANALYZER_API_KEYS`
when prompted. For existing Blueprints, add the secret in the service environment
before syncing. Sync again after
rotating credentials. Docker Desktop is not required for Render.

A [Render disk](https://render.com/docs/disks) limits the web service to one
instance and causes brief downtime during deploys. A free web instance loses
local files when replaced. For an existing service, follow the manual steps
above to avoid creating duplicate resources.

## Local Docker Compose

Install Docker with Compose v2. In the repository root create an untracked
`.env` file with two lines. Replace both placeholders with independent secrets.
Reuse the database password for an existing volume.

```dotenv
DATABASE_PASSWORD=<database-password>
ANALYZER_API_KEYS=amit:run:<random-token>
```

```sh
docker compose up --build -d --wait
docker compose ps
docker compose logs --tail=100 web
```

Open [the dashboard](http://localhost:8080) and connect with just the token.
Only the web port is published
on loopback. Compose waits for PostgreSQL before starting the API. Use
`docker compose down` to stop and retain the volumes. Adding `-v` deletes
both stores. Changing the environment file does not reset an initialized
PostgreSQL password.

## Health, recovery and limits

- `GET /api/health` reports that Spring Boot is alive. `GET /api/ready`
  returns 200 when the migrated jobs table, executable, sample capture and
  writable job directory are available. A failure returns 503. Check logs
  for the failing dependency. A successful write does not prove durability.
- After deployment, run a sample and save the job ID. Confirm that
  `/api/jobs/{id}/report` and `/api/jobs/{id}/pcap` remain available after
  a restart within the retention period. A missing PCAP with a working
  report points to missing job files or a changed mount.
- The Docker profile defaults to one active analysis, eight queued jobs
  and 50 MB per upload. Monitor memory and free disk space. Size storage
  for inputs **and** outputs over the retention window. Hourly cleanup
  removes finished jobs after 24 hours. See [recovery details](backend/spring-api/README.md).
- The image runs as UID 10001. Compose also drops all Linux capabilities,
  uses a read-only web filesystem and mounts temporary space at `/tmp`.
  Keep secrets out of Git. Restrict access before accepting sensitive PCAPs.
  Use a separate owner for each user. A read key can access all of that
  owner's captures and results. Never share a personal key for a public demo.
