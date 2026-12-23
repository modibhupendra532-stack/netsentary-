# Part 1 integration review

The integration branch is `codex/part1-integration`. The starting point was `feat/skeleton-batch1` at `932481f`. The previous `main` tip was `855f8a0`. Both remain available for comparison. The commands below read the differences without switching branches or changing local data.

## Compare the work

```powershell
git diff --stat 932481f..codex/part1-integration
git diff 932481f..codex/part1-integration -- src/netsentry/forecast.py
git log --first-parent --oneline 932481f..codex/part1-integration
git diff --stat 855f8a0..codex/part1-integration
```

The first three commands isolate Part 1. The last comparison also includes the work already present on the starting branch, such as the session tracker, slow-scan rule, health checks and inference-only Forecast v2.

## Branch decisions

| Original branches | Disposition |
| --- | --- |
| `perf-check`, `perf-cache`, `split-process` | The starting commit already contained the performance and split-process work. |
| `feat/forecast-eval`, `feat/forecast-eval-3`, `feat/forecast-novelty` | The starting commit already contained the chronological evaluation, controls and lead-time work. |
| `feat/forecast-honesty`, `main` | Both pointed to `855f8a0`. Their reporting caveats remain in place. |
| `feat/forecast-v2-prep`, `feat/skeleton-batch1` | The latter includes the former and served as the integration base. |
| `feat/cicids-rule-eval` | Merged both commits at `038f172`. The follow-up at `8864621` protects report files and tests the full CSV path in both modes. |
| `forecast-live` | Reconciled manually at `22bd078`. Kept the current model handling and restored stale-history resets and missing sequence handling. |
| `feat/forecast-eval-2` | Reconciled manually at `335561f`. Kept the newer training, model validation and evaluation controls. Restored host-specific refresh and overlap checks, then tested actual train and test timestamps. |

The two manual merges use the current tree as the starting point and port the selected changes. Their original commits remain in the history. No source branch was deleted or moved.

## Reproduce the checks

Use a fresh checkout of the integration branch and the [Windows startup instructions](../README.md#windows-startup). With the environment active, run the following in PowerShell.

```powershell
$env:NETSENTRY_NATIVE_TEST = "0"
python -m pip check
python -m pytest -q
git diff --check 932481f..HEAD
git branch --no-merged HEAD
```

During this review the last command returned no branches. Later commits on other branches can change that result. The nine runtime logs and the retired generated document remained local. The document matched its last tracked version exactly. Databases, recorded traffic and existing models were excluded from the test copies.

## Results on 23 December 2026

Both runs used isolated copies on Windows. All 76 tracked files other than Markdown matched the source by SHA-256 in both test copies. The tested code is at `8864621`.

| Interpreter | Dependencies | Full offline suite | Elapsed |
| --- | --- | --- | ---: |
| Python 3.12.16, fresh environment | `pip check` passed | 236 passed, 2 skipped | 184.06 s |
| Python 3.15.2, existing environment | `pip check` passed | 236 passed, 2 skipped | 177.79 s |

The two skips exercise native Windows restriction and blocking rollback. They require an explicit opt-in and administrator access. No real firewall policy was applied.

- All 11 CIC evaluation tests passed, including the path from CSV to reports in both flag modes. These checks use synthetic metadata. They provide no estimate of detection accuracy on CIC-IDS2017.
- Startup ran twice against the same empty temporary SQLite database. The health command reported no heartbeats, as expected with no workers running. SQLite reported a successful integrity check and zero captured events.
- The GitHub Actions workflow passed `actionlint` 1.7.12 locally. Its Windows and Ubuntu jobs use the Python version in `.python-version`.
- **UNVERIFIED** — Hosted GitHub Actions and a Linux Docker build. The integration branch stayed local. Docker was unavailable on the test machine.
