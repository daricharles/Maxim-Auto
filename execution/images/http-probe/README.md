# cs-http-probe: the first flat-output tool

A purpose-built, minimal HTTP probe used to prove the whole `real` pipeline against a loopback
fixture without weakening any containment boundary. It is not a scanner and decides nothing about
scope.

| Property | Value |
| --- | --- |
| Output | one file, `/mnt/output/results.jsonl`, one JSON line, created `O_EXCL\|O_NOFOLLOW` |
| Directories | never created (the runtime's seccomp denies `mkdir`/`mkdirat`; this tool needs none) |
| Network | one TCP connection to a plain-HTTP IPv4 literal; no DNS, no redirects, 64 KiB read cap |
| File mode | `0644` through the baked `cs-umask-exec` wrapper (`umask 022`) so the reaper can harvest it |
| Identity | uid/gid 65532, read-only root, no shell, `FROM scratch` |

## Broker policy entry (root-owned configuration, not shipped enabled)

```json
"entrypoints": {
  "http-probe-v1": ["/usr/local/bin/cs-umask-exec", "/usr/local/bin/cs-http-probe"]
}
```

The AppArmor profile `cs-tool-v1` allows exactly those two executables. The image digest, once
built on a reviewed builder, is added to the broker's approved images and to the backend's approved
list as data; neither is shipped, so `real` stays denied.

## Output schema `cs-http-probe/1`

Success: `{"schema","url","status","bytes","server","elapsed_ms"}`.
Failure: `{"schema","url","error"}` with `error` one of `invalid_target`, `connect_failed`,
`timeout`, `bad_response`, `io_error`. The backend parser rejects anything else.
