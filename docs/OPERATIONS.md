# Operations

## Smoke test

```bash
python scripts/smoke_test.py --site https://firmscope-lac.vercel.app --api https://firmscope-scanner.vercel.app
python scripts/smoke_test.py --api http://127.0.0.1:8000 --scan firmware.bin   # local installs only
```

It checks the site's security headers and sample scans, health, that accounts are available, that a protected route answers 401 and that a cross-site write is refused. It creates no account and uploads nothing without `--scan`. Run it after every deployment. The account checks fail against a deployment from before accounts were added.

## Uptime alerts

`.github/workflows/uptime.yml` runs the smoke test every 30 minutes and on demand (Actions, Uptime, Run workflow). A failed run is the alert: GitHub emails the account that last changed the schedule, if Actions notifications are on in that account's settings.

- Schedules run only from the default branch (`main`), so the workflow and `scripts/smoke_test.py` must be merged there.
- Runs can be delayed, and GitHub disables schedules in a public repository after 60 days without activity.

## Logs

| Where | How to read |
|---|---|
| Vercel | Project, Logs, or `vercel logs <deployment-url>`; the free plan keeps them only briefly |
| Docker | `docker compose logs backend` |
| Local | the uvicorn terminal |

Logged: requests (client address, method, path, status; by uvicorn locally and by Vercel online), account ids when accounts are created or deleted, scan ids, refusals and unexpected errors with a traceback.

Never logged: passwords, password hashes, session tokens, tickets, API keys, the database token, request bodies.

Personal data that is logged: client addresses, and in the local API the uploaded file's name with its size and a shortened hash. A traceback can also name a file inside the firmware. Treat logs as private and do not paste them into public issues.

## Backup and restore (local and Docker installs)

```bash
python scripts/backup_db.py backup              # workspace/backups/, keeps the newest 7
python scripts/backup_db.py restore FILE        # stop the server first
```

With Docker: `docker compose exec backend python scripts/backup_db.py backup`. To restore, stop the service and use `docker compose run --rm backend python scripts/backup_db.py restore FILE`.

- A backup holds password hashes and every scan result. The script restricts it to the current user where the file system allows (not on every mounted volume). Never commit it or share it.
- Restore checks the backup first, saves the current database beside it (`*.pre-restore-*.db`), refuses a locked database and signs everyone out. Accounts and passwords go back to the state of the backup.
- A backup on the same disk does not survive losing that disk. Copy it elsewhere.
- Tested by `tests/test_backup.py`: back up, change the data, restore, compare users, scans and findings.
- The online database (Turso) is not covered by this script. With the Turso CLI, `turso db shell <name> .dump > backup.sql` exports it; this has not been tested here.

## Rolling back a bad deployment

- **Vercel:** in each of the two projects (website and scanner), `vercel rollback`, or open Deployments and promote the previous one. The free plan can roll back to the previous production deployment only. Then run the smoke test.
- **Docker:** `git log --oneline`, `git checkout <previous commit>`, `docker compose up -d --build`.
- A rollback changes code, not data.

## Staging

Every branch or `vercel deploy` (without `--prod`) makes a preview deployment. Check it before promoting. A website preview still sends `/api` and the WebSocket to the production scanner, which refuses writes and uploads from origins it does not list. So a preview shows pages and sample data; test sign-in and upload on a local install, or add the preview address to the scanner's allowed origins for the test and use test accounts only.

## Costs

The services used (Vercel Hobby, Turso free plan, GitHub with Actions for a public repository) are free plans that need no payment card. When a limit is reached the service stops or refuses instead of charging. Vercel Hobby is for non-commercial use. Check the current limits on each provider's pricing page.

## A key has leaked

1. Revoke it at its source first: Turso token (`turso db tokens invalidate <name>`, then create a new one), Vercel token (Account Settings, Tokens), GitHub token (Settings, Developer settings).
2. Put the new value in the Vercel project's environment variables and redeploy. For `AICUXORA_API_KEY`, set a new value and restart.
3. If the database may have been read, delete all rows of `sessions`, `devices` and `tickets`, and ask users to change their passwords.
4. Check the provider's logs for use of the old key.
5. Removing it from git history does not take the place of step 1: a public repository must be assumed copied.

GitHub secret scanning and push protection (repository Settings, Code security) are free for public repositories; keep them on.

## Dependency audits

The `audit` job in `.github/workflows/tests.yml` runs `npm audit` and `pip-audit` and does not block. Update in a branch, then run the tests.
