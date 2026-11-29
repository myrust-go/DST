// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Simulated RustFS distributed quorum lock manager over [`SimNetwork`] and
//! [`SimClock`].
//!
//! Models RustFS's `crates/lock` quorum acquisition, lease TTL expiration, and
//! monotonically increasing fencing tokens (`fence_epoch`), allowing DST to
//! verify mutual exclusion under partitions, message drops, and wall-clock skew.

use bytes::Bytes;
use rustfs_dst_faults::buggify::Buggify;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::SimRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

pub const METHOD_LOCK_ACQUIRE: &str = "rustfs.lock.Acquire";
pub const METHOD_LOCK_CONFIRM: &str = "rustfs.lock.Confirm";
pub const METHOD_LOCK_RELEASE: &str = "rustfs.lock.Release";

/// Default maximum lease TTL configured for crash-safe Gray & Cheriton grace
/// periods after abrupt node power loss.
pub const DEFAULT_MAX_LEASE_TTL_MS: u64 = 10_000;
const LOCK_EPOCH_PATH: &str = ".rustfs.sys/lock/epoch.json";

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LockError {
    #[error("quorum not reached for lock on {resource}: got {granted}, need {quorum}")]
    QuorumNotReached {
        resource: String,
        granted: usize,
        quorum: usize,
    },
    #[error("lock contention on {resource}")]
    Contended { resource: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireReq {
    pub resource: String,
    pub owner: String,
    pub lease_ms: u64,
    /// When `true`, uses wall-clock time (vulnerable to clock skew — used in negative tests).
    /// Production RustFS lock leases should always use monotonic instants (`false`).
    pub use_wall_clock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireResp {
    pub granted: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockConfirmReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedLockEpoch {
    next_fence: u64,
}

#[derive(Clone, Debug)]
struct LeaseEntry {
    owner: String,
    fence_token: u64,
    expires_monotonic: SimInstant,
    expires_wall_ms: i64,
}

/// Per-node lock table participating in distributed quorum locking.
#[derive(Clone, Debug)]
pub struct NodeLockService {
    clock: SimClock,
    leases: Arc<Mutex<BTreeMap<String, LeaseEntry>>>,
    next_fence: Arc<Mutex<u64>>,
    /// Monotonic lease-recovery grace deadline set after node crash/reboot so a
    /// rebooted node cannot vote for conflicting quorum locks before any pre-crash
    /// lease TTL could have expired (`Gray & Cheriton` crash-safe lease rule).
    recovery_grace_until: Arc<Mutex<SimInstant>>,
    /// Configured maximum lease TTL used to compute `now + max_lease_ttl` on
    /// crash recovery WITHOUT reading lost volatile RAM state.
    max_lease_ttl: Duration,
    /// Durable storage backing monotonic lock-epoch persistence across crashes.
    epoch_disk: Arc<SimDiskIo>,
    buggify: Buggify,
    probes: ProbeRegistry,
}

impl NodeLockService {
    pub fn new(clock: SimClock) -> Self {
        Self::with_runtime(
            clock,
            Arc::new(SimDiskIo::new("lock-epoch", SimRng::from_seed(0x10C4_0001))),
            Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS),
            Buggify::disabled(),
            ProbeRegistry::new(),
        )
    }

    pub fn with_runtime(
        clock: SimClock,
        epoch_disk: Arc<SimDiskIo>,
        max_lease_ttl: Duration,
        buggify: Buggify,
        probes: ProbeRegistry,
    ) -> Self {
        let persisted = epoch_disk
            .read_durable_file_sync(LOCK_EPOCH_PATH)
            .and_then(|b| serde_json::from_slice::<PersistedLockEpoch>(&b).ok())
            .map(|e| e.next_fence)
            .unwrap_or(1);
        Self {
            clock,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(persisted.max(1))),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
            max_lease_ttl,
            epoch_disk,
            buggify,
            probes,
        }
    }

    async fn persist_fence_floor(&self, next_fence: u64) -> Result<(), NetError> {
        let payload = serde_json::to_vec(&PersistedLockEpoch { next_fence })
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .create_dir_all(".rustfs.sys/lock")
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .write_file(LOCK_EPOCH_PATH, Bytes::from(payload))
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        self.epoch_disk
            .fsync_file(LOCK_EPOCH_PATH)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        for dir in [".rustfs.sys/lock", ".rustfs.sys", ""] {
            self.epoch_disk
                .fsync_dir(dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        Ok(())
    }

    pub fn try_acquire(&self, req: &LockAcquireReq) -> LockAcquireResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        if !req.use_wall_clock && now_mono < *self.recovery_grace_until.lock().unwrap() {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        }
        let max_ttl_ms =
            u64::try_from(self.max_lease_ttl.as_millis()).unwrap_or(DEFAULT_MAX_LEASE_TTL_MS);
        let bounded_lease_ms = req.lease_ms.min(max_ttl_ms);

        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let expired = match table.get(&req.resource) {
            None => true,
            Some(existing) if existing.owner == req.owner => true,
            Some(existing) => {
                if req.use_wall_clock {
                    now_wall >= existing.expires_wall_ms
                } else {
                    now_mono >= existing.expires_monotonic
                }
            }
        };
        if !expired {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        }

        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let token = *fence;
        *fence = fence.saturating_add(1);

        table.insert(
            req.resource.clone(),
            LeaseEntry {
                owner: req.owner.clone(),
                fence_token: token,
                expires_monotonic: now_mono.saturating_add(Duration::from_millis(bounded_lease_ms)),
                expires_wall_ms: now_wall
                    .saturating_add(i64::try_from(bounded_lease_ms).unwrap_or(0)),
            },
        );
        LockAcquireResp {
            granted: true,
            fence_token: token,
        }
    }

    /// Synchronize this node's fence floor up to a quorum-selected `fence_token + 1`
    /// so every subsequent intersecting quorum is guaranteed a strictly higher token.
    pub fn confirm_fence(&self, req: &LockConfirmReq) -> Option<u64> {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let entry = table.get_mut(&req.resource)?;
        if entry.owner != req.owner {
            return None;
        }
        if req.fence_token > entry.fence_token {
            entry.fence_token = req.fence_token;
        }
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let min_next = req.fence_token.saturating_add(1);
        if min_next > *fence {
            *fence = min_next;
        }
        Some(*fence)
    }

    pub fn release(&self, req: &LockReleaseReq) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        if let Some(existing) = table.get(&req.resource)
            && existing.owner == req.owner
            && existing.fence_token <= req.fence_token
        {
            table.remove(&req.resource);
        }
    }

    /// Simulate hard power loss on this lock peer: discard ALL volatile leases
    /// without inspecting RAM, arm the conservative Gray & Cheriton grace window
    /// `now + max_configured_lease_ttl`, reboot the epoch disk, and advance the
    /// fencing epoch strictly above the last durably persisted floor.
    pub fn clear_on_crash(&self) {
        {
            let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
            table.clear();
        }
        self.epoch_disk.crash_and_reboot();

        let durable_floor = self
            .epoch_disk
            .read_durable_file_sync(LOCK_EPOCH_PATH)
            .and_then(|b| serde_json::from_slice::<PersistedLockEpoch>(&b).ok())
            .map(|e| e.next_fence)
            .unwrap_or(1);

        let grace_deadline = self.clock.now_instant().saturating_add(self.max_lease_ttl);
        let mut grace = self
            .recovery_grace_until
            .lock()
            .expect("grace lock poisoned");
        if grace_deadline > *grace {
            *grace = grace_deadline;
        }

        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        *fence = durable_floor.max(1).saturating_add(1_000);
    }
}

#[async_trait::async_trait]
impl RpcHandler for NodeLockService {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE => {
                let extra_yield = self
                    .buggify
                    .should_fire_with_prob("lock.extra_acquire_yield", 0.20);
                self.probes.sometimes(
                    "ecstore.buggify_fired",
                    extra_yield,
                    json!({"site": "lock.extra_acquire_yield"}),
                );
                if extra_yield {
                    tokio::task::yield_now().await;
                }
                let req: LockAcquireReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_acquire(&req);
                if resp.granted {
                    let floor = *self.next_fence.lock().expect("fence counter poisoned");
                    self.persist_fence_floor(floor).await?;
                }
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_ACQUIRE, payload))
            }
            METHOD_LOCK_CONFIRM => {
                let req: LockConfirmReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let Some(floor) = self.confirm_fence(&req) else {
                    return Err(NetError::Io("lock confirmation rejected".to_string()));
                };
                self.persist_fence_floor(floor).await?;
                Ok(RpcFrame::new(METHOD_LOCK_CONFIRM, Vec::new()))
            }
            METHOD_LOCK_RELEASE => {
                let req: LockReleaseReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.release(&req);
                Ok(RpcFrame::new(METHOD_LOCK_RELEASE, Vec::new()))
            }
            other => Err(NetError::Io(format!("unknown lock RPC method: {other}"))),
        }
    }
}

/// Active distributed lock grant carrying its monotonic fencing epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributedLease {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    pub granted_on: Vec<String>,
}

/// Quorum lock coordinator talking to all cluster lock peers over [`SimNetwork`].
#[derive(Clone, Debug)]
pub struct QuorumLockClient {
    caller_node: String,
    lock_peers: Vec<String>,
    quorum: usize,
    network: SimNetwork,
}

impl QuorumLockClient {
    pub fn new(
        caller_node: impl Into<String>,
        lock_peers: Vec<String>,
        network: SimNetwork,
    ) -> Self {
        let quorum = lock_peers.len() / 2 + 1;
        Self {
            caller_node: caller_node.into(),
            lock_peers,
            quorum,
            network,
        }
    }

    pub async fn acquire(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<DistributedLease, LockError> {
        // Resolve transient split-vote contention (where `0 < granted < quorum`
        // while `>= quorum` peers responded) with bounded deterministic yields
        // so concurrent writers under interleaved scheduling serialize cleanly
        // without delaying already-held or minority-partition rejections.
        let mut last_err = LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: 0,
            quorum: self.quorum,
        };
        let owner_jitter = owner
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_add(usize::from(b)))
            % 3
            + 1;

        for attempt in 0..4usize {
            match self
                .acquire_once(resource, owner, lease_ms, use_wall_clock)
                .await
            {
                Ok(lease) => return Ok(lease),
                Err(LockError::Contended { resource: r }) => {
                    last_err = LockError::Contended { resource: r };
                    if attempt < 3 {
                        for _ in 0..(owner_jitter + attempt) {
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    async fn acquire_once(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<DistributedLease, LockError> {
        let req = LockAcquireReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            lease_ms,
            use_wall_clock,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");
        let mut granted_entries: Vec<(String, u64)> = Vec::new();
        let mut reply_lost_peers: Vec<String> = Vec::new();
        let mut responded = 0usize;
        let mut max_fence = 0u64;

        let mut join_set = tokio::task::JoinSet::new();
        for (idx, peer) in self.lock_peers.iter().cloned().enumerate() {
            let net = self.network.clone();
            let caller = self.caller_node.clone();
            let frame = RpcFrame::new(METHOD_LOCK_ACQUIRE, payload.clone());
            join_set
                .spawn(async move { (idx, peer.clone(), net.call(&caller, &peer, frame).await) });
        }
        let mut ordered = vec![None; self.lock_peers.len()];
        while let Some(Ok((idx, peer, res))) = join_set.join_next().await {
            ordered[idx] = Some((peer, res));
        }

        for (peer, res) in ordered.into_iter().flatten() {
            match res {
                Ok(resp_frame) => {
                    responded += 1;
                    if let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&resp_frame.payload)
                        && resp.granted
                    {
                        max_fence = max_fence.max(resp.fence_token);
                        granted_entries.push((peer, resp.fence_token));
                    }
                }
                Err(NetError::ReplyLost { .. }) => {
                    // Opaque reply loss: the peer might have granted the lease.
                    reply_lost_peers.push(peer);
                }
                Err(_) => {}
            }
        }

        if granted_entries.len() >= self.quorum {
            // Propagate `max_fence` to any lagging peers in the granted quorum so
            // quorum intersection mathematically guarantees strictly monotonic
            // fencing tokens across crashes and partition shifts.
            let mut confirmed = Vec::with_capacity(granted_entries.len());
            let confirm_req = LockConfirmReq {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: max_fence,
            };
            let confirm_payload = serde_json::to_vec(&confirm_req).expect("serialize confirm");
            for (peer, peer_fence) in &granted_entries {
                let ok = *peer_fence == max_fence
                    || self
                        .network
                        .call(
                            &self.caller_node,
                            peer,
                            RpcFrame::new(METHOD_LOCK_CONFIRM, confirm_payload.clone()),
                        )
                        .await
                        .is_ok();
                if ok {
                    confirmed.push(peer.clone());
                }
            }
            if confirmed.len() >= self.quorum {
                for peer in reply_lost_peers {
                    if !confirmed.contains(&peer) {
                        confirmed.push(peer);
                    }
                }
                return Ok(DistributedLease {
                    resource: resource.to_string(),
                    owner: owner.to_string(),
                    fence_token: max_fence,
                    granted_on: confirmed,
                });
            }
        }

        // Roll back partial grants AND indeterminate reply-lost peers so we never
        // leak stale leases on minority partitions or asymmetric return cuts.
        for (peer, _) in &granted_entries {
            let rel = LockReleaseReq {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: max_fence,
            };
            let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
            let _ = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RELEASE, rel_payload),
                )
                .await;
        }
        for peer in &reply_lost_peers {
            let rel = LockReleaseReq {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: u64::MAX,
            };
            let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
            let _ = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RELEASE, rel_payload),
                )
                .await;
        }
        if responded >= self.quorum && !granted_entries.is_empty() {
            return Err(LockError::Contended {
                resource: resource.to_string(),
            });
        }
        Err(LockError::QuorumNotReached {
            resource: resource.to_string(),
            granted: granted_entries.len(),
            quorum: self.quorum,
        })
    }

    pub async fn release(&self, lease: &DistributedLease) {
        let rel = LockReleaseReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            fence_token: lease.fence_token,
        };
        let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
        for peer in &lease.granted_on {
            let _ = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RELEASE, rel_payload.clone()),
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustfs_dst_runtime::rng::SimRng;

    #[tokio::test]
    async fn single_node_crash_and_reboot_cannot_cause_quorum_lock_split_brain() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(42));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        let mut svcs = BTreeMap::new();
        for p in &peers {
            let svc = NodeLockService::new(clock.for_node(p));
            net.register(p.clone(), Arc::new(svc.clone()));
            svcs.insert(p.clone(), svc);
        }

        // Partition n3 so owner-1 acquires quorum lock on {n1, n2}.
        net.isolate_node("n3");
        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        let lease1 = c1
            .acquire("bucket/obj", "owner-1", 10_000, false)
            .await
            .expect("owner-1 acquires on {n1, n2}");

        // Crash & reboot n2 while healing n3, and isolate n1 so owner-2 talks to {n2, n3}.
        svcs["n2"].clear_on_crash();
        net.heal_all();
        net.isolate_node("n1");

        let c3 = QuorumLockClient::new("n3", peers.clone(), net.clone());
        let split_attempt = c3.acquire("bucket/obj", "owner-2", 10_000, false).await;
        assert!(
            split_attempt.is_err(),
            "rebooted n2 voted before pre-crash lease grace expired: {split_attempt:?}"
        );

        // Once monotonic time advances past the 10s pre-crash lease TTL, owner-2 acquires
        // with a strictly higher epoch-bumped fence token.
        clock.advance(Duration::from_secs(11));
        let lease2 = c3
            .acquire("bucket/obj", "owner-2", 10_000, false)
            .await
            .expect("acquire after grace period");
        assert!(lease2.fence_token > lease1.fence_token);

        // Even if n2 crashes again without holding any lease in RAM, Gray & Cheriton
        // recovery MUST still enforce `max_lease_ttl` and preserve strictly monotonic
        // fence epochs across quorum shifts ({n2, n3} -> {n1, n3})!
        c3.release(&lease2).await;
        net.heal_all();
        svcs["n2"].clear_on_crash();
        // While n2 is in its grace window, {n1, n3} can still acquire and MUST get a
        // fence token strictly greater than `lease2.fence_token` (because n3 confirmed it).
        let lease3 = c1
            .acquire("bucket/obj", "owner-3", 10_000, false)
            .await
            .expect("quorum {n1, n3} succeeds while n2 is in grace");
        assert!(
            lease3.fence_token > lease2.fence_token,
            "fence regressed across quorum shift: {} -> {}",
            lease2.fence_token,
            lease3.fence_token
        );
    }
}
