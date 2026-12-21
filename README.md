# APM, patched (`lk` builder branch)

This branch builds [microsoft/apm](https://github.com/microsoft/apm) with a small patch series and publishes
the wheel as a GitHub release (`v<upstream>+lk.<n>`). It holds no APM source: CI checks out the upstream tag
named in the `Makefile`, applies `patches/`, runs upstream's unit tests, builds the wheel and verifies it.

## Patches

| Patch | What it does |
|---|---|
| 0001 | A Codex connection APM owns keeps the settings the user added to it (per-tool approvals, timeouts, extra env) and still receives manifest changes; upstream reports a conflict, leaves the entry stale and fails the install |

Upstream covers the rest: Claude user-scope `${VAR}` references (since 0.40.0), Codex and OpenCode
references, and per-server MCP targets.

`tests/secret-references.sh` checks the built wheel: with fake values in the environment, no value may
land in `~/.claude.json` or `~/.codex/config.toml`. Upstream passes it since 0.40.0; it stays as a guard.

## Releases

- A push to `lk` that changes the `Makefile` or `patches/` builds and, when every step passes, releases
  `v<APM_VERSION>+lk.<n>` with the wheel and `SHA256SUMS`. `n` restarts at 1 for each upstream version.
- Renovate bumps `APM_VERSION` when upstream releases. Every release (patch, minor or major) merges on its
  own once CI is green.
- If the patches no longer apply to the new tag, CI re-applies them with a three-way merge
  (`scripts/refresh-patches.sh`), commits the refreshed `patches/` to the Renovate PR and starts a new run.
- `make verify` checks the wheel's behavior: no secret values written (`tests/secret-references.sh`) and
  Codex connections keep hand-set settings while receiving manifest changes (`tests/codex-local-prefs.sh`).
- When CI fails on a Renovate PR or a release fails, it opens (or comments on) an issue
  "CI fails for APM v<version>".
- dotfiles' `apm-bump` workflow opens a PR there for each new release (version, URL, sha256).
- Wheels are reproducible (`SOURCE_DATE_EPOCH`), so a rebuild of the same commit has the same sha256.

## When a patch no longer applies

Only needed when the three-way refresh reports a conflict (the issue says so).

The series is authored on `lk-patches/v<version>` (upstream tag + one commit per patch):

```sh
git fetch upstream --tags
git switch -c lk-patches/v0.38.0 lk-patches/v0.37.0
git rebase --onto v0.38.0 v0.37.0        # resolve conflicts, run the tests
git switch lk                            # on the Renovate PR branch
make refresh-patches APM_VERSION=0.38.0  # re-export patches/ from the new branch
```

Commit the refreshed `patches/` to the Renovate PR; CI builds it. Patches never touch the version,
`CHANGELOG.md` or `README.md`, so they don't conflict on every upstream release.

## Local build

Needs git, GNU make and [uv](https://docs.astral.sh/uv/):

```sh
make checkouts patches test
make wheel VERSION=$(make -s next-version)
make verify
```
