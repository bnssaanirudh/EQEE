# Reference release 0.4.0 checklist

This release scope is the existing local reference implementation plus the
user-requested console and adversarial hardening. It is not completion of the
PDF's full research and deployment programme.

- UI: configure, run, inspect, revisit, export; empty/loading/error states.
- Boundary tests: malformed numeric/schema/capsule inputs, oversized requests,
  spoofed Host/Origin, concurrent trials, persistent replay limits.
- Semantics: incompatible state abstains, signature/digest checks retained,
  bounded cache reuses immutable decoding only.
- Scalability: compare same threshold seed at 10/50/100/500 logical clients.
- Reproducibility: preserve source/config hashes and replay archived benchmark.
- Verification: complete unit/integration suite, Python compilation, CLI smoke.
- Packaging: include HTML/CSS/JS in package data; record actual build outcome.
- History: update tasksheet, HISTORY and WORKTREE from observed evidence.

Open programme gates remain in tasksheet.md: full baselines, real framework and
workloads, integrated durable orchestration, multi-host tests, independent
validation and human patent review. Do not convert these to DONE on the basis
of UI or unit-test success.
