# Working tree

## GitHub publication

The project is published at https://github.com/bnssaanirudh/EQEE on `main`.
Full snapshot commit: `c64ca57f76a8d81ee7dd6a65766f53019337c097`.
All 345 snapshot files were verified against their local Git blob hashes.
The GitHub connector created the remote commits; this Documents checkout's
local `.git` remains unborn and permission-blocked. No local remote/tracking
configuration or linked worktree is claimed. Once local Git access is repaired,
reconcile it with the published history before committing further changes.

The following entries describe the local checkout and earlier blocked attempts.

2026-09-16 release 0.4.0 recheck: project write access and a separate `.git` /
`.worktrees` grant were both obtained, but `git add README.md` still failed
creating `.git/index.lock`. The Documents repository still has no committed
history or linked worktree. Release evidence and HISTORY are preserved as files.

> Historical note: this file originally described the Codex workspace repository. The user-facing project now lives directly at `C:\Users\aniru\Documents\EQEE` and has its own Git repository.

The repository is `C:\Users\aniru\Documents\EQEE`, currently an **unborn main branch with no commits**. On 2026-09-16, `git worktree list --porcelain` showed only this checkout and a zero HEAD. Staging failed at `.git/index.lock` even after an explicit metadata write-permission grant. No deletion, ACL change or relocation was attempted. The user-requested linked worktree in this location remains incomplete; the old workspace's worktree is historical, not evidence of a linked Documents checkout.

When the OS/sandbox Git metadata restriction is resolved, create a verified snapshot commit and then `.worktrees/<feature>` on a `codex/<feature>` branch. `.worktrees/` is ignored. No remote is configured or publication requested.

```text
EQEE/
  README.md                 entry point and commands
  tasksheet.md              project-wide task register
  HISTORY.md                factual work log
  WORKTREE.md               this guide
  eqee/                     reference implementation
  tests/                    scientific and protocol invariants
  configs/                  reproducible experiment settings
  docs/                     architecture, benchmark and patent research
  evidence/                 source provenance and verified smoke results
  runs/                     ignored local experiment bundles
  .worktrees/<feature>/      optional independent development checkout
```

Inspect with `git worktree list`, `git status --short`, `git log --oneline --all`. When a linked worktree is created, commit and test there, then integrate explicitly into main. Both checkouts share Git objects. Do not manually move linked checkouts; use `git worktree move` if relocating one.
