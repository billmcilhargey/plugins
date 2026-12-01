# OPNsense Speedtest proof of concept

`benchmarks/speedtest` runs opt-in WAN download, upload, latency and jitter
tests from the firewall against Cloudflare or LibreSpeed HTTP endpoints.

## Scope

The plugin provides:

- Cloudflare automatic-edge and LibreSpeed one-click tests;
- provider policy and data-disclosure links;
- public target discovery and operator-managed custom HTTP targets;
- live progress, normalized local history, recent/statistics APIs and CSV export;
- MVC/API integration, configd actions, ACL, Settings and Log navigation.

It deliberately does not install packages, download binaries, expose Ookla or
NDT7, schedule jobs, change traffic shaping, migrate community history or add a
dashboard widget. A public target catalog is cached below `/var/db/speedtest`
and is never stored in `config.xml`.

## API

The UI uses these endpoints:

- `GET /api/speedtest/service/providers`
- `GET /api/speedtest/service/targets/{provider}`
- `POST /api/speedtest/service/refresh/{provider}`
- `POST /api/speedtest/service/run`
- `GET /api/speedtest/service/progress`
- `GET /api/speedtest/service/results/{limit}`
- `GET /api/speedtest/service/recent`
- `GET /api/speedtest/service/statistics`
- `GET /api/speedtest/service/csv`
- `POST /api/speedtest/service/clear`

Run requests accept `provider` (`auto`, `cloudflare` or `librespeed`) and
`target` (`auto` or a target identifier). The UI also supplies an opaque
`runId`; progress responses echo it so a completed previous run cannot stop
polling for the active request.

## Data handling

Starting a measurement is explicit opt-in. The selected endpoint receives the
firewall's public IP and HTTP request metadata. Provider-specific details are
shown on the page before a run. Results remain in the local CSV history;
Cloudflare result sharing and LibreSpeed telemetry are not enabled.

The HTTP opener disables environment proxies and FTP, rejects redirects, and
checks public targets for global addresses.
Public connections use the validated address while retaining the hostname for
TLS verification. Intentionally configured private custom targets remain
supported. Scheme-relative LibreSpeed server URLs are normalized to HTTPS, and
the six-hour public catalog cache is scoped to the configured catalog URL.

Measurements run in a killable child process with a hard 480-second wall-clock
budget; this prevents a slow reader from retaining the configd measurement
lock indefinitely. At maximum settings that budget covers 30 seconds for
catalog discovery, 300 seconds for probes, 60 seconds per transfer direction,
and 30 seconds for client information. The controller allows 540 seconds for
process cleanup and response overhead. Upload requests adapt from 8 KiB up to a
16 MiB safety ceiling while download and upload accounting retain the same
byte and timeout bounds.

History and API responses preserve source values. Spreadsheet exports prefix
formula-like cells with an apostrophe; this escaping is not written back to
local history.

## Development

Run focused tests with:

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
node tests/test_speedtest_view.js
```

The first implementation was reduced and rewritten from
`blackoutsecure/opn-repo` commit
`8689c2c004ba72dfe5bcf519942c4dc0bcfb0b58`,
`net-mgmt/speedtest-community`. Bill Mcilhargey authored that prototype and the
selected code remains BSD-2-Clause.
