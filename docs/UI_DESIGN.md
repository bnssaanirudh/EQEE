# Local research console

The user requested a working UI on 2026-09-16. This supersedes the initial
frontend deferral. Use the existing standard-library Python stack to avoid
a second installation/build toolchain. A loopback HTTP server serves packaged
HTML/CSS/JavaScript and exposes a bounded protocol-trial endpoint. A separate
SPA framework or public service would add deployment requirements without
improving this local workflow.

The console offers scenario, client count (10–100), seed, application-byte
budget and ablation controls. It shows actual coordinator outputs, bytes,
recovery actions, compensation checks and source hashes. Users can download
the result JSON and revisit the last 20 runs during the browser session.
No claimed training, dataset evaluation or patent conclusion is shown.

Security boundaries: bind only to 127.0.0.1; validate Host and Origin;
allowlist static paths; cap request bodies and concurrent computation;
reject duplicate JSON keys, nonfinite numbers and unknown fields. Requests
have socket timeouts. Serve a restrictive content-security policy. The local
service is not an authenticated multi-user deployment.

Verification: real HTTP tests for normal and malformed requests, concurrent
work rejection, response headers, static routes and packaged assets; browser
checks for controls, result rendering, errors, responsive layout and export.
Core adversarial regressions cover digest, aggregate and replay boundaries.
