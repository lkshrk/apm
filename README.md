# APM, patched (`lk` builder branch)

This branch builds [microsoft/apm](https://github.com/microsoft/apm) with a small patch series and publishes
the wheel as a GitHub release (`v<upstream>+lk.<n>`). It holds no APM source: CI checks out the upstream tag
named in the `Makefile`, applies `patches/`, runs upstream's unit tests, builds the wheel and verifies it.

## Patches

| Patch | What it does |
|---|---|
| 0001 | At user scope (`apm install -g`), Claude keeps MCP secrets as `${VAR}` references in `~/.claude.json`; upstream writes the value there |
| 0002 | A Codex connection APM owns keeps the settings the user added to it (per-tool approvals, timeouts, extra env); upstream reports a conflict and fails the install |

Upstream covers the rest since 0.39.4: Codex and OpenCode references, and per-server MCP targets.

`tests/secret-references.sh` checks 0002 against the built wheel: with fake values in the
environment, no value may land in `~/.claude.json` or `~/.codex/config.toml`. Upstream fails it for Claude.

## Releases

- A push to `lk` that changes the `Makefile` or `patches/` builds and, when every step passes, releases
  `v<APM_VERSION>+lk.<n>` with the wheel and `SHA256SUMS`. `n` restarts at 1 for each upstream version.
- Renovate bumps `APM_VERSION` when upstream releases. Patch releases merge on their own once CI is green;
  minor and major releases wait for review.
- Wheels are reproducible (`SOURCE_DATE_EPOCH`), so a rebuild of the same commit has the same sha256.

## When a patch no longer applies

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
