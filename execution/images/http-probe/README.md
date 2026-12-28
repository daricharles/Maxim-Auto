# cs-http-probe: the first flat-output tool

A purpose-built, minimal HTTP probe used to prove the whole `real` pipeline against a loopback
fixture without weakening any containment boundary. It is not a scanner and decides nothing about
scope.

| Property | Value |
| --- | --- |
| Output | one file, `/mnt/output/results.jsonl`, one JSON line, created `O_EXCL\|O_NOFOLLOW` |
| Directories | never created (the runtime's seccomp denies `mkdir`/`mkdirat`; this tool needs none) |
| Network | `--egress <url>` (real): one unix-socket connection to the egress proxy at `/mnt/runtime/egress.sock`, credential from `/mnt/runtime/egress.auth`, absolute-form request; no DNS, no redirects, 64 KiB read cap. `<url>` alone (host-free tests only): one direct TCP connection |
| Proxy refusals | a response carrying `X-CS-Egress-Error` is the proxy refusing, reported as `connect_failed` (never as a finding) |
| File mode | `0644` through the baked `cs-umask-exec` wrapper (`umask 022`) so the reaper can harvest it |
| Identity | uid/gid 65532, read-only root, no shell, `FROM scratch` |

## Building (reproducible image id)

```sh
docker build --no-cache --provenance=false --sbom=false \
  --build-arg BUILDER_IMAGE=<name>@sha256:<64 hex> --build-arg SOURCE_DATE_EPOCH=0 \
  -o type=image,name=cs-http-probe:local,rewrite-timestamp=true .
```

All four are required for two builds to produce the same image id: a digest-pinned builder,
`SOURCE_DATE_EPOCH`, `--provenance=false --sbom=false` and `rewrite-timestamp=true`. Build twice on
the reviewed builder and compare ids before recording one as approved. The image id observed on the
lab host is recorded in `deploy/lab/README.md`; nothing here claims a digest.

## Broker policy entry (root-owned configuration, not shipped enabled)

```json
"entrypoints": {
  "http-probe-v1": ["/usr/local/bin/cs-umask-exec", "/usr/local/bin/cs-http-probe"]
}
```

The AppArmor profile `cs-tool-v1` allows exactly those two executables. The image digest, once
built on a reviewed builder, is added to the broker's approved images and to the backend's approved
list as data; neither is shipped, so `real` stays denied.

## Runtime mount (egress mode)

The broker mounts the reaper-owned runtime directory read-only at `/mnt/runtime` (handle `runtime`).
It holds exactly two entries the backend created: `egress.sock` (a socket, closed ACL, mode 0620)
and `egress.auth` (a protected file, mode 0440). `connect()` to a socket on a read-only bind mount
is allowed; `cs-tool-v1` grants exactly `/mnt/runtime/egress.sock rw`, `/mnt/runtime/egress.auth r`
and the host-path `/run/cybersentinel-reaper/*/egress.sock rw` (Session F), plus the same three
rules for `llm.sock`/`llm.auth` (ADR-020 §24.2; not used by this probe). Broker configuration it needs:

```json
"mount_handles": {"runtime": {"mode": "ro", "path": "/run/cybersentinel-reaper"}},
"per_execution_mounts": ["output", "runtime"],
"permission_profiles": {
  "rt-socket-v1": {"owner": "backend", "mode": "0620", "acl": "user::rw-,user:mapped:-w-,group::---,mask::-w-,other::---"},
  "rt-file-v1":   {"owner": "backend", "mode": "0440", "acl": "user::r--,user:mapped:r--,group::---,mask::r--,other::---"}
}
```

## Output schema `cs-http-probe/1`

Success: `{"schema","url","status","bytes","server","elapsed_ms"}`.
Failure: `{"schema","url","error"}` with `error` one of `invalid_target`, `connect_failed`,
`timeout`, `bad_response`, `io_error`. The backend parser rejects anything else.
