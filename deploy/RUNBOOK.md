# Runbook: what to do when something is wrong

For whoever runs the platform. The headings under "Alerts" are the names of the alerts in the Helm chart (`metrics.alerts`).
In the commands, `REL` is the name of the Helm release and `NS` its namespace. Commands that change data are marked **changes data**.

First look, for any problem:

1. `kubectl -n NS get pods` : are they running and ready?
2. `kubectl -n NS logs deploy/REL-ucp-trust --since=15m | grep -E '"level": ?"(ERROR|WARNING)"'`
3. `GET /v1/ready` names the part that does not answer: `aggregates`, `ledger`, `graph` (PostgreSQL), `events` (Redis), `keys` (the key module).

## Alerts

### UcpDown
No server answers. People cannot sign in anywhere that depends on the platform.
- Pods restart over and over: read the log of the previous start (`kubectl logs --previous`). Usual causes are a missing value in the Secret, a database that cannot be reached, or a database that needs an upgrade while `UCP_AUTO_MIGRATE=off`.
- Pods run but are not ready: see which part `/v1/ready` names and check that service first.
- It started with a new release: `helm rollback REL` (**changes data** only in the cluster; the previous release works on the upgraded database).

### UcpErrors
More requests than usual end with a server error. Find the route in the dashboard or in the log.
- Status 503 means "busy": the database refuses connections or all workers are occupied. Compare the database's connection limit with replicas × processes × `UCP_WORKER_THREADS`.
- Status 500 on one route only: a defect. Keep the log lines and roll back if it came with a release.

### UcpSlow
Look at the database first (CPU, locks, slow queries). Then add replicas. Password checks are slow on purpose and limited to a few at a time.

### UcpEventsWaiting
Changes are saved, but events and evidence are not passed on. Nothing is lost while the database is intact.
- Redis unreachable or full: repair it; the queue empties by itself.
- One entry that can never be delivered shows up again and again in the log with its reason.

### UcpMessagesFail
Codes, invitations and reset links do not arrive, so people cannot get in for the first time or after losing a password.
- Operator console → Email → Test. A refused login means the password at the mail service changed. Messages are retried for about 36 minutes.

### UcpJobsLate
The scheduled jobs did not finish lately: retries of mail, expiry of access, clean-up and seals wait.
- `kubectl -n NS get cronjob,job | grep jobs` and read the log of the last one.
- Run them once by hand: `kubectl -n NS create job --from=cronjob/REL-ucp-trust-jobs jobs-now`

### UcpJobsFail
The jobs run, but at least one ends with an error. Its log names the job and the organization. The other jobs are not affected.

### UcpBackupLate
There is no good backup from the last day. Operator console → Backups shows the reason.
- The volume is full: raise `backup.storage` or lower `backup.keep`.
- The off-site storage refuses: use Test there. The copy on the volume may still have been made.
- After the repair: `kubectl -n NS create job --from=cronjob/REL-ucp-trust-backup backup-now`

### UcpRestoreUntested
The weekly test that restores a backup into a new database and checks every organization has not passed. Treat this like a missing backup:
run `kubectl -n NS create job --from=cronjob/REL-ucp-trust-backup-drill drill-now` and read its log.

## Restoring after a disaster

You need: `UCP_BACKUP_KEY`, the key module with its keys (a backup does **not** contain them; use the copy or replica its vendor provides), and either a
backup on the volume or the access data of the off-site storage. Keep all of this outside the platform. Practise it before you need it.

1. Create an empty PostgreSQL database and a Redis.
2. Get the latest off-site copy. There is no console to read the settings from now, so set `UCP_OFFSITE_ENDPOINT`, `UCP_OFFSITE_REGION`, `UCP_OFFSITE_BUCKET`,
   `UCP_OFFSITE_FOLDER`, `UCP_OFFSITE_ACCESS_KEY` and `UCP_OFFSITE_SECRET_KEY`: `python modules/backup.py fetch --out ./restore`
3. `python modules/backup.py verify --in ./restore`
4. `python modules/backup.py restore --in ./restore --pg-dsn postgresql://…` (**changes data**: only an empty database is accepted)
5. Install the release with the new addresses in its Secret, and check `/v1/ready` and a sign-in.

What is lost: everything after the last backup, up to a day with the default schedule. To lose minutes instead, use a managed PostgreSQL with
**point-in-time recovery** and restore to a moment there; these backups are then the second line of defence.

## Things that happen

- **A company cannot get in because all its administrators lost access**: operator console → Companies → Reset an administrator's sign-in. Call back on a number you know first.
- **All operators are locked out**: start one server with `UCP_PLATFORM_KEY_RECOVERY=1`, sign in with the platform key, repair, then remove the setting.
- **A key of an outside service leaked**: replace it at the service, then in the operator console. Old values cannot be read back.
- **Upgrade**: take a backup, then `helm upgrade`. To control the moment of the database change, set `UCP_AUTO_MIGRATE=off` and run `serve.py --migrate` first.
- **A security incident**: do not delete anything. Suspend the company or person concerned in the console, save the logs, and record a breach case: notification deadlines start when you learn of it.
