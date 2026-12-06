# Restoring the hub database

Backups are gzipped SQLite files in the Tigris bucket `collectandcrawl-backups` under `hub-db/` (one a day, kept 30 days).

1. List them: `fly storage dashboard collectandcrawl-backups` (or any S3 client with the app's AWS_* secrets).
2. Download one, `gunzip` it, and check it: `sqlite3 snap.db "select count(*) from users"`.
3. Stop writes: `fly machine stop -a collectandcrawl`.
4. Copy it onto the volume as `/data/hub.db` (`fly ssh sftp shell -a collectandcrawl`, or start the machine and `put`), remove any `hub.db-wal` / `hub.db-shm`, then `fly machine start`.

Photos live in the same bucket under `photos/`, with a server-side copy under `photo-backup/` (new photos are copied nightly; copies of deleted photos are dropped after 30 days). To recover one, copy it back from `photo-backup/<user>/<id>` to `photos/<user>/<id>`.
