# Collecting a skill corpus for the v5.3.0 scanner

The published census covers 916,018 unique trees and 1,623,629 valid occurrences in the frozen collection. The archive includes the paper, checksum manifests and statistics. The dataset provides categorical audit ledgers, strata and sampling weights.
[Paper and reproducibility archive (Zenodo)](https://doi.org/10.5281/zenodo.24970043) · [Public audit tables (Hugging Face)](https://huggingface.co/datasets/RedinGhost/agent-skill-security-census-2026).

The scanner baseline is Git tag `v5.3.0`, commit `5a93240f3850d912582b0fd2d65603c3a7c0120f`. Use the checkout containing these census commands. The collector uses the Python standard library. The queue builder uses `jsonschema` from `census/requirements.txt` to validate every input row against the shipped v2 schema.

```bash
python -m pip install -r census/requirements.txt
python census/collect_ecosystem.py --output-dir work/corpus --state-db work/state.sqlite3 \
  --checkpoint-dir drive/checkpoints --checkpoint-every 500 --max-skills-per-wild-repo 500
python census/scan_sharded_corpus.py --packages-dir work/corpus/packages \
  --workers 4 --output work/scans.jsonl
python census/build_audit_queue.py --scan-jsonl work/scans.jsonl --state-db work/state.sqlite3 \
  --output-dir work/audit --seed 20261124 --ab-sample-size 1500
```

Set `GITHUB_TOKEN` or `GH_TOKEN` in the environment for GitHub Code Search. Finish the collection or checkpoint restore before scanning so the file tree and provenance database describe the same population.

## Acquisition

| Collector argument | Meaning |
| --- | --- |
| `--manifest FILE` | Defaults to the adjacent `sources_manifest.json`. Tier 1 lists official repositories. Tier 2 lists registry repositories, explicit Markdown indexes and directories containing immediate Markdown catalog pages. The collector follows GitHub repository, tree and blob links from those pages. Tier 3 supplies code search templates, inclusive byte bounds and fallback directory qualifiers. |
| `--output-dir DIR` | Required corpus root. An exact file tree is stored once at `packages/<bucket>/<tree_key>/`. The key is the 64 lowercase hexadecimal digits of its canonical SHA-256, and the bucket is its first two digits (`00` through `ff`). |
| `--state-db FILE` | Live SQLite discovery and provenance database. Defaults to `OUTPUT_DIR/state.sqlite3`. Reuse it with the same manifest to resume. |
| `--checkpoint-dir DIR` | Optional durable destination for `latest.sqlite3`, written with the SQLite backup API and atomic replacement. |
| `--checkpoint-every N` | Positive interval, default 500. Each committed search page counts once. Each repository transaction adds its package outcomes, or one for an empty/unavailable repository. Checkpoints occur after transactions and again on exit. |
| `--max-skills-per-wild-repo N` | Nonnegative, default 500, inclusive. A Tier 3-only repository with more than N skill roots goes into `bulk_mirrors`. Resume a sharded run with its recorded cutoff. |
| `--reconcile-disk` | On startup, hash the files in each correctly bucketed skill tree. Report the initial `disk_trees` and `missing_repos` counts. If any recorded tree is missing or incomplete, remove that repository's package rows in one transaction and requeue completed repositories at their pinned commits. Completed search pages and mirror classifications are preserved. |
| `--workers N` | Positive integer, default 1. With N greater than 1, up to N tarball downloads run concurrently and at most 2 × N repositories are queued, downloading or awaiting publication. Each worker stages trees in a private directory under the output root. The main thread publishes directories by rename and commits SQLite. Code Search stays serial. |
| `--max-minutes M` | Nonnegative finite minutes, default 0 (unlimited). On expiry, stop scheduling, finish the submitted window, truncate the live SQLite WAL and finish the latest checkpoint. Exit 3 signals that the resulting state and packages are ready to sync. An ongoing startup reconciliation, request or final backup can extend past M. |
| `--heartbeat-seconds S` | Emit a JSON heartbeat on stderr every S seconds and once on exit. The default 0 disables it. The final result on stdout keeps its existing format. |

The heartbeat identifies startup repair, disk reconciliation, existence checks, pinning, archive work, publication, search and checkpoint writes. It reports checked trees and buckets, terminal/known repositories and processed/known shards, repository outcomes this invocation, in-flight jobs, waiting HTTP requests and remaining cooldown time. Counts come from a short read-only SQLite transaction. Both discovery denominators can grow. `meta.progress` accumulates committed search pages and repository outcomes with package-dependent weights. It has no fixed manifest total and can stay constant throughout hashing, a download or a quota wait.

Commit pins accept full, non-null 40-hex SHA-1 and 64-hex SHA-256 object IDs. A discovery tier with a missing repository row is requeued on resume. If existing occurrences have lost their original pin, or a stored pin is malformed, the collector quarantines the owner and retains the evidence. Whole-repository failures use the empty `skill_path` in `rejections`; a root skill uses `.`. Malformed search items with no usable identity use an empty repository and a shard/page/item location. Local storage and service-wide failures keep their normal error/checkpoint handling.

Physical copies owned exclusively by recorded rejected or unavailable repositories remain in the corpus. The queue builder reports their count as `rejected_only_trees` and excludes them from eligible lineage and grade counts. Trees shared with an eligible source retain that source, and an unexplained provenance gap still stops the queue build.

Small repositories normally use one commit-addressed ZIP (serial) or tarball (parallel). Each archive is limited to 128 MiB on the wire, 512 MiB expanded and a 180-second response-body budget checked between reads. A newly observed wild repository reporting at least 128 MiB goes directly to the Git Trees API. An interrupted or oversized archive also switches to Git objects at the original pin, including when resuming an older checkpoint. A truncated recursive listing is expanded by subtree. Only blobs inside skill roots and the configured registry index files are requested. Their raw bytes are verified against both the declared size and Git object ID. Both acquisition paths use the same nearest-skill-root assignment, package validation and canonical digest. [Git Trees](https://docs.github.com/en/rest/git/trees#get-a-tree) · [Git Blobs](https://docs.github.com/en/rest/git/blobs#get-a-blob)

Git recovery retries an interrupted tree or blob once. If both attempts fail, the collector checks repository metadata through a separate API request. When GitHub responds, the main thread commits the rejection reason and repository status together and continues discovery. A connectivity outage or exhausted token quota leaves the affected repository pending in the checkpoint. Git recovery allows 256 object requests, 250,000 tree entries and five minutes of active work, checked before starting an object request. Quota waits are excluded. Incomplete inventories and failed integrity checks are recorded without publishing partial packages.

Tier 3 searches use GitHub Code Search's default fork exclusion. The collector checks repository metadata and skips wild-only forks. It counts skill roots from archive headers or the complete Git tree before reading package files. The `bulk_mirrors` table stores `repo_full_name`, `commit_sha`, `stars` and `skill_count`. Tier 1 and Tier 2 repositories, including those discovered through registry indexes, are exempt from both wild filters. The collector records all discovery tiers, the pinned commit, observed stars, SPDX license (nullable), skill paths and file inventories. The effective tier is the highest-priority observed tier, with Tier 1 first.

The `packages` table retains a row for each repository, pinned commit and skill path. Its `source` ID identifies that occurrence. The `canonical_tree_sha256` column links all identical trees to one directory. Extra or modified files, including mirror-injected `metadata.json`, change the canonical digest.

Each package is limited to **10 MiB of combined uncompressed files**. Paths, member types, portable filename collisions and actual byte counts are checked before publication. Files are stored as ordinary data. Nested skills are separate packages and v5.3.0's VCS, cache and environment exclusions apply. The `rejections` table records per-package exclusions. Repository-level refusals and unavailable sources are recorded in `repos.status` and `repos.reason`.

Queries exceeding 900 hits, or reporting incomplete results, are bisected over disjoint inclusive byte ranges. A dense single-byte leaf also schedules the configured `path:` searches and reads up to ten 100-result pages. Unresolved leaves retain `status='partial'` with counts and a reason in `shards`. This makes the API's per-query ceiling and indexing restrictions visible in the coverage denominator. Additional path queries may overlap. A Code Search result count measures files in the GitHub index at query time. [GitHub REST search](https://docs.github.com/en/rest/search/search#search-code) · [Legacy Code Search indexing and qualifiers](https://docs.github.com/en/search-github/searching-on-github/searching-code)

All collection threads and archive redirects share a cooldown on rate-limited 403s and 429s. Each request gets up to nine attempts. The client honors `Retry-After` and exhausted quota resets. Without a usable server deadline it waits 90 seconds, doubling up to 30 minutes. An exhausted request reports the next allowed time as `retry_at` (Unix seconds). A repository-specific access denial (403 or 451) records the reason under `unavailable` and collection continues. Search errors apply to the run. Exit 0 means discovery finished, 1 means a request or local operation failed, 2 means terminal search coverage gaps remain, and 3 means a completed time-limited stop. On leaving collection the main thread backs up committed SQLite work and checkpoints the live WAL. [GitHub rate-limit behavior](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit)

After a Colab disconnect, copy `latest.sqlite3` to a separate live `--state-db` and rerun the same command. Keeping `--output-dir` on persistent storage also preserves the corpus. If the package directory was lost, the collector fetches the missing repositories at their **recorded commits**. Completed search pages survive restoration. Transient incomplete/short terminal pages are retried at the next invocation. A saturated one-byte shard retains its recorded coverage gap.

For a six-hour Colab slice, add `--reconcile-disk --workers 4 --max-minutes 360` to the collector command. Resume a sharded checkpoint after restoring its package buckets. Reconciliation checks actual file bytes once per physical tree, including trees shared across repositories. It removes all package occurrences for each affected repository. Previously excluded repositories retain their status and any `bulk_mirrors` entry. Run without this flag to retain historical occurrence rows for trees that were intentionally never materialized. The checkpoint directory holds one published `latest.sqlite3`. Its atomic replacement temporarily needs space for a second database file.

**Recovering a flat corpus.** Copy the previous SQLite checkpoint to a new live database, use a fresh `--output-dir` and point `--checkpoint-dir` at a new backup directory. Use the updated manifest with the same source lists. On first open, the collector retains pinned commits and historical occurrences, supersedes the old `fork:true` query, and rechecks repository eligibility. A completed pinned snapshot already records the root count as accepted plus rejected roots. The collector can quarantine such a mirror without fetching the ZIP again. Eligible trees are restored into buckets. Historical occurrences of quarantined repositories stay in SQLite and are excluded from the active queue.

## Sharded scan

| Scanner driver argument | Meaning |
| --- | --- |
| `--packages-dir DIR` | Required collector `packages/` directory. The driver visits populated buckets in hexadecimal order. |
| `--workers N` | Positive number of scanner workers per bucket, default 1. One bucket runs at a time. |
| `--output FILE` | Required UTF-8 JSONL destination outside `packages/`. The driver publishes it after all buckets finish. |

Each bucket is passed to `scripts/scan.py --batch-dir <bucket> --workers N --format jsonl`. Each JSONL source is relative to `packages/`, for example `ab/ab…`. Successful records use the same path for `target`. Exit 0 means the scan completed, 1 indicates D/F findings, and 2 indicates at least one malformed package. All three produce complete output streams. An operational failure exits 3 and preserves any earlier output.

## Audit queue

| Queue argument | Meaning |
| --- | --- |
| `--scan-jsonl FILE` | Required v5.3.0 JSONL produced by the sharded scan. |
| `--state-db FILE` | Required matching collector database, opened read-only. Each scanned tree joins to every eligible occurrence by canonical digest. A missing scan for a collected tree stops publication of the queue. |
| `--output-dir DIR` | Required destination for the three JSONL files below. |
| `--full-grades GRADES` | C, D and F always receive full review. Use `--full-grades B` to include B. Commas and spaces are accepted. |
| `--seed N` | Default 20261124. Ranks trees deterministically by SHA-256 of the seed and tree digest within each stratum. |
| `--ab-sample-size N` | Total sample from remaining A/B trees, default 1500. Zero selects only full-review grades. |

- `malformed_packages.jsonl` retains each valid v2 `complete: false` record and its original error message. Standard output reports counts by error class. Invalid JSON, a schema mismatch, a different scanner version or a missing provenance binding stops the build before new outputs are published.
- `lineage_map.jsonl` groups all distinct repository/commit/skill-path occurrences by `canonical_tree_sha256`, including each origin's metadata and tiers. `clone_count` is `occurrence_count - 1`. Repeated input lines have no effect on this count. The digest measures identical file trees; it supplies no direction of copying.
- `stage2_audit_queue.jsonl` contains one dossier per selected tree. The worst observed grade determines full review. Remaining unique trees are stratified by grade and effective tier. The allocation gives each nonempty stratum one slot when the budget permits, then uses proportional largest remainders. Each UTF-8 JSONL record is at most **12,000 Unicode characters including its LF**. The dossier combines the declared intent, a file list and the scanner's redacted evidence windows. Omission counts identify bounded file and issue lists. File content is never reread to reconstruct evidence.

The queue builder prints a JSON summary with malformed counts, unique trees, full-review and sampled counts, quotas by stratum and the seed.

## Offline verification

```bash
python -m unittest discover -s census/tests -p "test_*.py" -v
```

The loopback service supplies GitHub metadata, pages and repository archives. The tests exercise all 256 bucket prefixes, identical trees across skill paths and tiers, the 500/501 boundary, and restoration of a flat-corpus checkpoint. The end-to-end test runs the sharded scan driver with the real `scripts/scan.py`, mixes valid trees and a corrupt archive, and checks the queue and provenance totals.

## Frozen Stage 1 and Stage 2 reproduction

The entry points in `census/repro/` retain collector commit `d6f49dd06ee719c5b327df6894d7928110241232`, scanner v5.3.0, and frozen progress 2770342. Run the Python module commands from the repository root. Study files are supplied separately by the data custodian.

| Entry point | Inputs and outputs |
| --- | --- |
| `python -m census.repro.stage1_colab` | Colab launcher for the pinned collector. Reads the private repository using the Colab `GITHUB_TOKEN` Secret and uses the verified checkpoint workspace. Optional `--project-dir` and `--local-root` set the paths. |
| `python -m census.repro.stage1_freeze` | Colab freeze and physical tree reconciliation. Optional `--project-dir`, `--local-root`, `--progress` and `--move-archive` select the input and archive handling. Uses the pinned scanner and queue builder. |
| `python -m census.repro.stage2_sampling --frozen-dir FROZEN --output-dir DEST` | Rebuilds the 7,500-unit, 95-stratum sample and the nested 120-unit pilot using seed `20261208` and the original sealed Stage 1 outputs. The 89 C/D/F strata use level, source Tier and signal signature. Six A/B strata retain the Stage 1 probability sample. |
| `python -m census.repro.stage2_audit --stage2-dir STAGE2` | Runs the calibrated v4 audit using `DEEPSEEK_API_KEY` if work is pending. Starting an audit with pending requests can incur charges. The legacy ledgers and calibration records support idempotent replay and request identity validation. |
| `python -m census.repro.stage2_close --stage2-dir STAGE2 --fallback-adjudication ACCEPTED.jsonl --output-dir DEST` | Reuses the validator and summary logic offline. Requires a valid result or an Offline Fallback Adjudication for every sample. Writes the results and manifest to a separate directory and reads the source ledgers in place. |
| `python -m census.repro.statistics --sample SAMPLE.jsonl --results RESULTS.jsonl --selection-manifest PLAN.json` | Prints HT estimates with FPC, pending-label sensitivity bounds, and Hájek ratios with paired Taylor-linearized residuals on complete data. |

Stage 1 queue sampling uses seed `20261124`. `selection_manifest.json` locks the source and sample sizes and SHA-256 hashes and records `N_h`, `n_h`, occurrence denominators and Tier for each stratum. `stage2_frozen_manifest.json` records completion and offline fallback counts, unknown token reservations, each artifact and wave checksum, and the canonical execution-contract bytes. The calibrated request and full replay contract SHA-256 values are `1ef490301d2f83cb92aa5686faa0865174240bcba102ed5b3f739c4371616afb` and `00711f8834c7215115297f094256d255de92450901b36bd7fd80818987681d30`. The model body format, evidence-index normalization, and reservation accounting stay aligned with those contracts.

The frozen ledger stores Offline Fallback Adjudication under `manual_adjudication_full_7500.jsonl`. The legacy `reviewer` field records the adjudicating agent identity, `adjudication_source: "manual"` identifies the offline source, and `completed_manually` counts those adjudications. The legacy `pending_manual_review` status, `pending_manual_review_count` and `complete_with_pending_manual_review` stop reason identify unresolved samples eligible for fallback.

For an occurrence-weighted classification use `occurrence_count` times the design weight. The HT rate uses the known occurrence total. Hájek divides by the sampled HT estimate of that total. Taylor residuals are the product of the occurrence count and the difference between the outcome indicator and estimated ratio. A census stratum contributes zero variance. For a non-census singleton the estimated variance is unavailable and the summary exposes the bound-based approximation separately.

## Cross-Model Independent Blind Audit

Generate the self-contained notebook from the Python packer.

```bash
python -m census.repro.make_blind_notebook --output colab_stage2_blind_pack_160.ipynb
```

Run the notebook's single code cell in a standard CPU Colab session and grant Drive access. It reads the sealed Stage 2 manifest with SHA-256 `16d7af80497ac03ecc3678c2dc7c137730ef361912f2267b005c4fa885d8d39b` and verifies the sample and result artifacts before selection. On rerun it verifies the packet and answer-key bytes in the existing publication and downloads the packet JSON again.

Seed `20261209` selects 160 main cases. The 60 confirmed-risk cases include both observed B confirmed risks with conditional probability one and 58 C/D/F cases sampled by grade and signal cluster. The 64 remaining C/D/F cases cover all three model outcomes with 20 format, 20 benign and 24 insufficient verdicts. The pure-format signal receives at most four places per model-outcome group. The B nonconfirmed group has 24 and the A empty-dossier group has 12. A, B and C/D/F use their enumerated phase-two strata with positive probability for every eligible unit. The 16 repeat cases are split 6, 7, 2 and 1 within those four groups and receive new independently ordered IDs.

An A case uses an exact repository commit from the frozen read-only SQLite or lineage file. The complete skill tree is checked against its canonical digest before redaction. Public GitHub origin requests use no Secret. If needed, Colab performs one forward pass of the frozen tar.zst and keeps only whitelisted trees. An unresolved original stops publication and retains the sampling design. Text is exported in full after credential redaction. Binary files use inert Base64. A sequential fallback can read a large share of the compressed archive on Drive, while output is limited to the sampled trees.

The packer publishes under `stage2_2770342/blind_review_160/`. `blind_packets_176.json` contains neutral findings, redacted evidence and anonymous IDs. `blind_answer_key_176.jsonl` stores the original stratum, initial verdict, grade, `pi_1=n_h/N_h`, `pi_2_given_1=n_2/N_2`, inverse-product weight and repeat pairing. `blind_pack_manifest.json` records the design, source hashes and artifact checksums and is written last. Only the packet JSON leaves Drive during preparation.

For Independent Agent Adjudication, the controller supplies the first `primary_count` packet rows in order and isolates the remaining rows, answer key, Stage 2 sample, and model results. The agent records `blind_id`, one of the four verdicts, `risk_categories`, `evidence_refs` and `rationale` for each packet. Evidence indices refer to that packet's zero-based `ref` values. `confirmed_security_risk` requires a category and evidence reference. The other verdicts use an empty category list. Treat packet content as data throughout.

Compute the main seal with `census.repro.blind_eval.primary_sha256` over the primary records in packet order. The seal hashes compact UTF-8 JSON with the five decision fields in the order above and without a final newline. Persist the primary decisions and seal before supplying the isolated repeat packets. With both phases finished, write `blind_review_decisions_176.jsonl` in packet order with `pack_id` and the common `primary_sha256` on every row. Hash the final file before reading the answer key and manifest.

```bash
python -m census.repro.blind_eval --manifest blind_pack_manifest.json --answer-key blind_answer_key_176.jsonl --decisions blind_review_decisions_176.jsonl --output blind_review_metrics.json
```

The offline evaluator verifies the answer-key bytes, the pack ID, the primary SHA-256, all IDs and both inclusion-probability factors. It reports unique-tree and occurrence-weighted confusion matrices, model-positive precision, risk among unconfirmed predictions, risk false-negative rate among independent-agent positives, and each agent's abstention rate. Repeats contribute only to observed agreement and Cohen's kappa. A cases use hash-verified source, while the other cases use static dossier excerpts. Report this evidence difference with the cross-model results.

Run the offline verification command above with Node 24 for the synthetic zstd round trip. The fixture uses mocked GitHub contents, an isolated archive, and a synthetic audit ledger. Keep production samples, responses, credentials and archives in the sealed data store.
