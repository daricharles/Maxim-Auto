# Manual recovery after an unconfirmed or failed stop

Use this when emergency stop stays at `stop_unconfirmed` or `stop_failed`. Stopping the backend does
**not** stop containers.

## Rules

- Handle the rootful and rootless daemons separately, each with an explicit `--host`.
- Remove a container only when **all** of these hold:
  1. the daemon's engine ID matches the one recorded for the execution
     (`assessment_executions.daemon_id`);
  2. it has the label `cybersentinel.execution_id=<id>`, or is named `cs-env-probe-<id>`;
  3. that ID exists in the CyberSentinelAI database.
- Remove by full container ID, one at a time. Never use `prune`, wildcards or bulk commands.
- Never stop or restart the rootful daemon. Do not stop the rootless daemon while it may also be your
  own user's daemon.
- Never edit the database. Builds you cannot verify, and anything uncertain, stay unresolved, and new
  work stays blocked.

## Steps

1. In system mode, close the desktop, then stop both units (the socket alone would restart the
   service): `sudo systemctl stop cybersentinel.socket cybersentinel.service`.
2. Read IDs from the database, read-only:
   `sqlite3 "file:<database>?mode=ro" "select id, status, daemon_id from assessment_executions"`.
3. For each daemon (`unix:///var/run/docker.sock`, and the service account's
   `unix:///run/user/<uid>/docker.sock`):

   ```bash
   docker --host "$HOST" info --format '{{.ID}}'
   docker --host "$HOST" ps -a --no-trunc --filter label=cybersentinel.execution_id \
       --format '{{.ID}} {{.Names}} {{.Label "cybersentinel.execution_id"}} {{.State}}'
   docker --host "$HOST" ps -a --no-trunc --filter name=cs-env-probe- \
       --format '{{.ID}} {{.Names}} {{.State}}'
   ```

4. For each container that passes all three rules: `docker --host "$HOST" rm -f <full-id>`.
5. Start the socket again. The backend re-verifies cleanup itself.
