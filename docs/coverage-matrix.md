# RustFS DST Complete 35-Scenario Coverage Matrix (7 Core + 19 Enterprise + 7 Scanner + 2 Composite)

> **Model Scope Note**: All 35 scenarios below execute against standalone deterministic behavioral models (`SimECStore`, `QuorumLockClient`, Turmoil TCP quorum model, and domain simulators in `crates/rustfs-dst-sim`) built over `rustfs-dst-runtime`. Upstream `rustfs/rustfs` production crates are not yet linked into this workspace.

## Core Storage & Consensus Scenarios (7, `--scenario core`)

| Scenario Slug | Verified Invariants & Fault Modes |
|---|---|
| `erasure-quorum` | Quorum PUT/GET/DELETE, concurrent interleaved `tokio::join!` `If-None-Match` / `If-Match` / `DeleteObject` races, single-node crash degraded quorum, minority partition and drive-level sub-quorum write rejection & rollback, `ListObjectsV2` convergence |
| `crash-consistency` | Exhaustive `xl.meta` commit `CrashPoint` windows rotated across seeded drives + `SimDiskIo::crash_and_reboot` un-fsynced page-cache drop ("old-or-new-never-mixed") |
| `bitrot-heal` | Silent bitrot up to `parity_shards` drives, SHA-256 detection, GF(2^8) RS reconstruction, online healing |
| `multipart-commit` | Staged parts, both `MultipartBeforeCommitRename` and `MultipartAfterCommitBeforeCleanup` crash windows on seeded drives, all-or-nothing visibility, abort cleanup |
| `distributed-lock-skew` | Minority/majority network partition enforcement, quorum lock mutual exclusion & strictly monotonic fencing epochs across sequential acquisitions under +60s wall-clock jumps, storage-node stale-fence rejection, and wall-clock negative control |
| `turmoil-tcp-cluster` | Real Tokio `turmoil::Sim` topology-sized (`3` or `4` nodes) virtual TCP cluster (`partition`, `hold`, `release`, `bounce`, `repair`) |
| `swizzle-clog-chaos` | Combined partitions, asymmetric link cuts, link clog, opaque post-dispatch reply loss, node crashes, drive offline/online recovery, `BitrotDrive` injection, concurrent interleaved client operations, and post-heal convergence |

## Enterprise Domain Scenarios (19, `--scenario enterprise`)

| # | Scenario Slug | Domain | Chaos States & Key Invariants |
|---:|---|---|---|
| 1 | `site-replication` | Site Replication | 3-site active-active mesh, partitions, asymmetric cuts, +/-30s clock skew, site crash -> identical convergence, zero lost IAM/policy/bucket entities, zero replication loops |
| 2 | `bucket-replication` | Bucket Replication | Target outage + spill retry, flaky link + opaque reply loss, out-of-order delayed `gen=1` after `gen=2` -> zero stale clobber, exact SHA-256, delete-marker rules, `REPLICA` loop guard |
| 3 | `worm-object-lock` | WORM / Object Lock | Crash-safe persisted logical high-water-mark WORM clock surviving OS monotonic reset across reboot, hostile +/-365d NTP step attacks, admin bypass attempts, `COMPLIANCE` / `GOVERNANCE` / `LegalHold` -> zero early deletion |
| 4 | `lifecycle-transition` | Lifecycle Transition | Virtual-clock age trigger, stateful `SimNetwork` remote tier outage, crash before stub fsync, concurrent `PutObject` overwrite CAS -> zero silent regression to cold stub |
| 5 | `lifecycle-expiration` | Lifecycle Expiration | Current, noncurrent, orphan delete-marker, incomplete multipart expiry under +30d wall-clock skew & WORM locks -> zero premature/locked expiry |
| 6 | `lifecycle-tag-expiration` | Tag-Based Lifecycle | `Prefix + Tag` AND-rules racing with `PutObjectTagging` -> TOCTOU generation re-validation cancels stale delete |
| 7 | `pool-expansion` | Pool Expansion | Live `Pool 0` -> `Pool 0+1+2` expansion during node restarts -> zero downtime, multi-pool placement, exact cross-pool `ListObjectsV2` union |
| 8 | `pool-decommission` | Pool Decommission | Write-admission fence (`Decommissioning` rejects new writes), full version drain under node crash -> 0 objects left on source |
| 9 | `pool-rebalance` | Pool Rebalance | Skewed multi-pool utilization rebalance under live linearizable reads -> converged spread, zero missing/duplicate keys |
| 10 | `decommission-consistency-safety` | Decommission Data Safety | Concurrent overwrite & delete races, WORM retention preservation, crash between dest commit & source cleanup -> zero clobber, zero resurrection, WORM intact |
| 11 | `rebalance-consistency-safety` | Rebalance Data Safety | Source-shard bitrot RS-reconstructed before cross-pool move, generation fence, dest-durable-before-source-delete -> zero bitrot propagation |
| 12 | `oidc-sts-auth` | OIDC / STS | Rotating JWKS (`kid-1` -> `kid-2`), IdP outage JWKS cache survival, real `SimClock` skew & advancement across `nbf`/`exp` boundaries, forged/wrong-aud/revoked tokens -> 100% fail-closed |
| 13 | `bucket-notification` | Bucket Notification | Webhook + Kafka fan-out, prefix/suffix filters, target outage + crash-durable spill queue -> non-blocking S3 writes, at-least-once delivery |
| 14 | `audit-logging` | Audit Logging | Cryptographic hash-chained WAL, power-loss recovery, credential/token redaction -> zero missing entries, unbroken chain, zero secret leaks |
| 15 | `tiering-management` | Tiering Management | Stateful `SimNetwork` + `SimDiskIo` multi-tier registry (S3/GCS/Azure), credential rotation, live tier outage rejection, in-use deletion guard (`TierInUse`) -> zero dangling stubs |
| 16 | `tiered-remote-restore` | Tiered Remote Restore | Stateful `SimDiskIo` + `SimNetwork` `RestoreObject` bit-exactness across crash/reboot, tier outage retry, anti-rollback protection (`#3074` never bumps `mod_time` even on post-`v2` restore), hot-cache TTL eviction keeping cold stub re-restorable |
| 17 | `s3-tables` | S3 Tables | Table Buckets, Namespaces, concurrent Iceberg `UpdateTableMetadataLocation` `versionToken` CAS + crashes -> strictly 1 winner/token, unbroken snapshot lineage |
| 18 | `capacity-quota` | Capacity Quota | `HARD` & `FIFO` quotas across `PUT`, `CopyObject` (`#7947`), multipart reserve/abort, deletes, and WORM-safe FIFO eviction -> zero over-quota breach or byte leak |
| 19 | `on-demand-migration` | On-Demand Migration | Lazy pull-through from legacy S3/MinIO, legacy outage, background sync -> local `PutObject` & delete tombstones strictly shadow legacy source (zero resurrection) |

## Scanner-Centric Issue-Driven Chaos Scenarios (7, `--scenario scanner`)

Mapped to real `rustfs/rustfs` and `rustfs/backlog` scanner, heal, bitrot, MRF, delete-recovery, lifecycle, replication, and pool-fencing failure classes:

| # | Scenario Slug | Upstream Issues Covered | Chaos States & Key Invariants |
|---:|---|---|---|
| S1 | `scanner-checkpoint-failover` | `#7108`, `#8494`, `#7964`, `#8461`, `#8457`, `#8618`, `#8141`, `#8297`, `#8888`, `#9462`, `backlog#3118`, `backlog#3282` | SATB termination under continuous foreground writes + `PutBucketLifecycle` churn, 5s lock timeout & failed object without halting checkpointing, leader crash/failover checkpoint resume, disk-backed `scanner_cycle_mismatch` epoch self-recovery, `SimNetwork`-backed planned restart follower backoff vs legacy 5-retry pause control, `cycle_max_directories` resumption |
| S2 | `scanner-usage-census-durability` | `#9520`, `#9471`, `#9664`, `#9672`, `#8305`, `#8478`, `#9543`, `#8670`, `#6907`, `#6951`, `#6958`, `#8106`, `#8924`, `backlog#3350` | Leader drains follower dirty-usage journals (exits `usage_not_durable` & `Partial`), mid-walk `ENOENT` preserves siblings with 0 `bucket_failure_debt`, read-only `/tmp` faulted `SimDiskIo` fallback, corrupt legacy `.usage.json` quarantine/self-heal, publication lease heartbeat renewal across multi-chunk flush, post-ILM-expiry count/byte decrement, non-blocking per-bucket quota serving |
| S3 | `scanner-mrf-heal-starvation` | `#9629`, `#9370`, `#8192`, `#5950`, `#7951`, `#7997`, `#8590`, `#8608`, `#9671`, `#9669`, `#9554`, `#9154`, `backlog#2577` | MRF discharge for already-healthy, MinIO-adopted legacy, and absent/deleted-bucket objects (`absent` != `recreate_failed`), weighted priority lanes proving scanner & read-repair complete strictly before MRF burst finishes, stranded `xl.meta.bkp` rollback backup convergence without deleting valid children |
| S4 | `scanner-deep-bitrot-heal` | `#5821`, `#5837`, `#8005`, `#8007`, `#5863`, `#8015`, `#8377`, `#8764`, `backlog#2905` | Real `SimECStore` in-place bitrot heal avoiding `EEXIST`, `xl.meta` CRC/JSON bitrot classification & repair, 1-byte tail-truncated shard (`SimDiskIo::inject_tail_truncate`) detection & RS rebuild, stale delete-marker reconciliation on drive rejoin, Deep-mode cadence budget, real multi-drive `wipe_drive()` coalesced into 1 batched replacement generation and fully healed |
| S5 | `scanner-delete-recovery-and-enospc` | `#9517`, `#9560`, `#8464`, `#8666`, `#9673`, `#9594`, `#9461`, `#9647`, `#9015`, `backlog#3286` | Mid-delete crash consistency (zero phantom invisible keys or bucket resurrection), outdated generation reconciliation on rejoined drive, ignoring `.rustfs` system dirs, per-key exponential backoff + quarantine for ambiguous legacy residue, `SimCluster::delete_object` succeeding on 100%-full (`ENOSPC`) cluster to reclaim space for follow-up PUTs, sub-quorum stale multipart cleanup |
| S6 | `scanner-ilm-repl-tier-coupling` | `#8620`, `#8454`, `#8768`, `#9354`, `#9670`, `#8834`, `#8758`, `#9434`, `#8321`, `#7959`, `#8362`, `backlog#2606` | Deleted lifecycle rule stops expiring across restart, `SimDiskIo` expiry batch handling 450 `NotFound` objects with O(1) error retention while capturing real `DiskError::Io`, replication existing-object backfill resume across restart & zero site-repl size inflation, `SimNetwork` HEAD 405 delete-marker propagation vs HTTP 500 retry control, restore copy-back atomicity, `SimDiskIo`-backed tierless no-op & single-leader tier recovery quarantining bitrotted orphans |
| S7 | `scanner-pacing-memory-and-pool-fence` | `#8456`, `#8961`, `#8121`, `#8477`, `#9469`, `#9488`, `#7967`, `#8667`, `#7968`, `#9196`, `#8564`, `backlog#2932`, `backlog#3296`, `backlog#2147` | Strictly bounded scanner `old_cache` working set, dynamic concurrency recovery after transient `GetObject`, online local drive recovery from transient fault, lock-free periodic status reads, >64 `part.N` paginated probe, crash-persisted monotonic `PauseBacklogProof` rejecting stale epochs, real `QuorumLockClient` contention & retry on `SimCluster` source cleanup, `SimDiskIo` walker excluding internal MRF/usage-progress metadata |

## Composite Multi-Pool Expansion + All-Features Scenarios (2, `--scenario composite`)

| # | Scenario Slug | Features Combined | Chaos States & Key Invariants |
|---:|---|---|---|
| C1 | `expansion-decommission-all-features` | Live Multi-Pool Expansion + Pool Decommission + CRUD, Multipart, CAS, WORM, ILM Tag-Expiry, Tight Quota Boundary, Bitrot RS-Healing | Expands `Pool 0 -> Pool 0+1`, sets `Pool 0` to `Decommissioning` (write-admission fence), injects source bitrot & mid-move crash, executes forbidden WORM `delete_object` (must fail closed) and explicit over-quota `put_object` (must fail closed without double-charging moves), drains `Pool 0` to 0 keys with 100% SHA-256 & cross-pool `ListObjectsV2` parity |
| C2 | `expansion-rebalance-all-features` | Live Multi-Pool Expansion + Pool Rebalance + CRUD, Multipart, CAS, WORM, ILM Tag-Expiry, Tight Quota Boundary, Bitrot RS-Healing | Expands `Pool 0 -> Pool 0+1`, interleaves cross-pool rebalance with live writes, CAS overwrites, ILM tag-retag races, forbidden WORM `delete_object` rejection, tight quota boundary enforcement, source bitrot RS-healing, and mid-move crash while keeping both pools serving with 100% SHA-256 & cross-pool `ListObjectsV2` parity |
