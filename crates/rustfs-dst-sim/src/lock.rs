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
//! Models RustFS's `crates/lock` quorum acquisition (`WLock` exclusive &
//! `RLock` shared), lease TTL expiration, lease renewal, monotonically
//! increasing fencing tokens (`fence_epoch`), Gray-Cheriton crash-safe
//! recovery grace barriers (without peeking into lost volatile RAM), and
//! rollback cleanup including indeterminate (`ReplyDroppedAfterApply`) peers.

use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

pub const METHOD_LOCK_ACQUIRE: &str = "rustfs.lock.Acquire";
pub const METHOD_LOCK_RENEW: &str = "rustfs.lock.Renew";
pub const METHOD_LOCK_RELEASE: &str = "rustfs.lock.Release";

/// Upper bound on lease TTL enforced by [`NodeLockService`] so rebooted nodes
/// can compute a realistic Gray-Cheriton recovery grace barrier (`now + max_lease_ms`)
/// purely from configuration without reading wiped volatile RAM.
pub const DEFAULT_MAX_LEASE_MS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockMode {
    #[default]
    Exclusive,
    Shared,
}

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
    #[serde(default)]
    pub mode: LockMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockAcquireResp {
    pub granted: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockRenewReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    pub lease_ms: u64,
    pub use_wall_clock: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockRenewResp {
    pub renewed: bool,
    pub fence_token: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockReleaseReq {
    pub resource: String,
    pub owner: String,
    pub fence_token: u64,
    /// When `true` (e.g., rolling back an acquire that hit `ReplyDroppedAfterApply`),
    /// release any grant owned by `owner` regardless of exact local fence token.
    #[serde(default)]
    pub force_owner_rollback: bool,
}

#[derive(Clone, Debug)]
struct LeaseHolder {
    owner: String,
    fence_token: u64,
    expires_monotonic: SimInstant,
    expires_wall_ms: i64,
}

#[derive(Clone, Debug)]
enum ResourceLease {
    Exclusive(LeaseHolder),
    Shared(BTreeMap<String, LeaseHolder>),
}

/// Per-node lock table participating in distributed quorum locking.
#[derive(Clone, Debug)]
pub struct NodeLockService {
    clock: SimClock,
    max_lease_ms: u64,
    /// Gray-Cheriton recovery grace duration after a crash/reboot. For distributed
    /// multi-node clusters this equals `max_lease_ms` (preventing split-brain with
    /// surviving peers); for single-node standalone (`LocalLocker`) deployments,
    /// all lock holders die with the sole process so recovery grace is `0`.
    recovery_grace_ms: u64,
    leases: Arc<Mutex<BTreeMap<String, ResourceLease>>>,
    /// Durable fencing epoch counter (persisted across reboots via boot-epoch bump).
    next_fence: Arc<Mutex<u64>>,
    /// Monotonic lease-recovery grace deadline set after node crash/reboot to
    /// `now_mono + recovery_grace_ms` (`Gray & Cheriton` crash-safe lease rule).
    recovery_grace_until: Arc<Mutex<SimInstant>>,
}

impl NodeLockService {
    pub fn new(clock: SimClock) -> Self {
        Self::with_max_lease_ms(clock, DEFAULT_MAX_LEASE_MS)
    }

    /// Single-node standalone (`LocalLocker`) mode: all lock holders live in the
    /// sole node process and die on reboot, so `clear_on_crash` bumps the durable
    /// fencing epoch without blocking local recovery behind a remote-peer grace barrier.
    pub fn new_local(clock: SimClock) -> Self {
        Self {
            clock,
            max_lease_ms: DEFAULT_MAX_LEASE_MS,
            recovery_grace_ms: 0,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(1)),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
        }
    }

    pub fn with_max_lease_ms(clock: SimClock, max_lease_ms: u64) -> Self {
        Self {
            clock,
            max_lease_ms,
            recovery_grace_ms: max_lease_ms,
            leases: Arc::new(Mutex::new(BTreeMap::new())),
            next_fence: Arc::new(Mutex::new(1)),
            recovery_grace_until: Arc::new(Mutex::new(SimInstant::ZERO)),
        }
    }

    fn is_holder_expired(
        holder: &LeaseHolder,
        now_mono: SimInstant,
        now_wall: i64,
        use_wall_clock: bool,
    ) -> bool {
        if use_wall_clock {
            now_wall >= holder.expires_wall_ms
        } else {
            now_mono >= holder.expires_monotonic
        }
    }

    fn alloc_fence(&self) -> u64 {
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        let token = *fence;
        *fence += 1;
        token
    }

    pub fn try_acquire(&self, req: &LockAcquireReq) -> LockAcquireResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        let clamped_lease_ms = req.lease_ms.min(self.max_lease_ms);

        if !req.use_wall_clock && now_mono < *self.recovery_grace_until.lock().unwrap() {
            return LockAcquireResp {
                granted: false,
                fence_token: 0,
            };
        }

        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        // Purge expired holders on this resource first.
        let remove_entry = match table.get_mut(&req.resource) {
            None => false,
            Some(ResourceLease::Exclusive(h)) => {
                Self::is_holder_expired(h, now_mono, now_wall, req.use_wall_clock)
            }
            Some(ResourceLease::Shared(holders)) => {
                holders.retain(|_, h| {
                    !Self::is_holder_expired(h, now_mono, now_wall, req.use_wall_clock)
                });
                holders.is_empty()
            }
        };
        if remove_entry {
            table.remove(&req.resource);
        }

        let new_holder = |token: u64| LeaseHolder {
            owner: req.owner.clone(),
            fence_token: token,
            expires_monotonic: now_mono.saturating_add(Duration::from_millis(clamped_lease_ms)),
            expires_wall_ms: now_wall.saturating_add(i64::try_from(clamped_lease_ms).unwrap_or(0)),
        };

        match (req.mode, table.get_mut(&req.resource)) {
            (LockMode::Exclusive, None) => {
                let token = self.alloc_fence();
                table.insert(
                    req.resource.clone(),
                    ResourceLease::Exclusive(new_holder(token)),
                );
                LockAcquireResp {
                    granted: true,
                    fence_token: token,
                }
            }
            (LockMode::Exclusive, Some(ResourceLease::Exclusive(existing)))
                if existing.owner == req.owner =>
            {
                let token = self.alloc_fence();
                *existing = new_holder(token);
                LockAcquireResp {
                    granted: true,
                    fence_token: token,
                }
            }
            (LockMode::Exclusive, _) => LockAcquireResp {
                granted: false,
                fence_token: 0,
            },
            (LockMode::Shared, None) => {
                let token = self.alloc_fence();
                let mut holders = BTreeMap::new();
                holders.insert(req.owner.clone(), new_holder(token));
                table.insert(req.resource.clone(), ResourceLease::Shared(holders));
                LockAcquireResp {
                    granted: true,
                    fence_token: token,
                }
            }
            (LockMode::Shared, Some(ResourceLease::Shared(holders))) => {
                let token = self.alloc_fence();
                holders.insert(req.owner.clone(), new_holder(token));
                LockAcquireResp {
                    granted: true,
                    fence_token: token,
                }
            }
            (LockMode::Shared, Some(ResourceLease::Exclusive(_))) => LockAcquireResp {
                granted: false,
                fence_token: 0,
            },
        }
    }

    pub fn try_renew(&self, req: &LockRenewReq) -> LockRenewResp {
        let now_mono = self.clock.now_instant();
        let now_wall = self.clock.now_unix_ms();
        let clamped_lease_ms = req.lease_ms.min(self.max_lease_ms);

        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let holder = match table.get_mut(&req.resource) {
            Some(ResourceLease::Exclusive(h))
                if h.owner == req.owner && h.fence_token <= req.fence_token =>
            {
                Some(h)
            }
            Some(ResourceLease::Shared(holders)) => holders
                .get_mut(&req.owner)
                .filter(|h| h.fence_token <= req.fence_token),
            _ => None,
        };

        if let Some(h) = holder
            && !Self::is_holder_expired(h, now_mono, now_wall, req.use_wall_clock)
        {
            h.expires_monotonic = now_mono.saturating_add(Duration::from_millis(clamped_lease_ms));
            h.expires_wall_ms =
                now_wall.saturating_add(i64::try_from(clamped_lease_ms).unwrap_or(0));
            return LockRenewResp {
                renewed: true,
                fence_token: h.fence_token,
            };
        }
        LockRenewResp {
            renewed: false,
            fence_token: 0,
        }
    }

    pub fn release(&self, req: &LockReleaseReq) {
        let mut table = self.leases.lock().expect("NodeLockService lock poisoned");
        let mut remove_key = false;
        match table.get_mut(&req.resource) {
            Some(ResourceLease::Exclusive(existing))
                if existing.owner == req.owner
                    && (req.force_owner_rollback || existing.fence_token <= req.fence_token) =>
            {
                remove_key = true;
            }
            Some(ResourceLease::Shared(holders)) => {
                if let Some(existing) = holders.get(&req.owner)
                    && (req.force_owner_rollback || existing.fence_token <= req.fence_token)
                {
                    holders.remove(&req.owner);
                }
                if holders.is_empty() {
                    remove_key = true;
                }
            }
            _ => {}
        }
        if remove_key {
            table.remove(&req.resource);
        }
    }

    /// Clear volatile in-memory leases on simulated node crash/restart while
    /// arming a realistic Gray-Cheriton lease-recovery grace barrier of
    /// `now_mono + max_lease_ms` (never peeking at lost volatile RAM!) and
    /// advancing the durable boot fencing epoch.
    pub fn clear_on_crash(&self) {
        self.leases
            .lock()
            .expect("NodeLockService lock poisoned")
            .clear();

        if self.recovery_grace_ms > 0 {
            let now_mono = self.clock.now_instant();
            let grace_deadline =
                now_mono.saturating_add(Duration::from_millis(self.recovery_grace_ms));
            let mut grace = self
                .recovery_grace_until
                .lock()
                .expect("grace lock poisoned");
            if grace_deadline > *grace {
                *grace = grace_deadline;
            }
        }
        let mut fence = self.next_fence.lock().expect("fence counter poisoned");
        *fence = fence.saturating_add(1_000);
    }
}

#[async_trait::async_trait]
impl RpcHandler for NodeLockService {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE => {
                let req: LockAcquireReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_acquire(&req);
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_ACQUIRE, payload))
            }
            METHOD_LOCK_RENEW => {
                let req: LockRenewReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let resp = self.try_renew(&req);
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_LOCK_RENEW, payload))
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
    pub mode: LockMode,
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
        self.acquire_with_mode(
            resource,
            owner,
            lease_ms,
            use_wall_clock,
            LockMode::Exclusive,
        )
        .await
    }

    pub async fn acquire_with_mode(
        &self,
        resource: &str,
        owner: &str,
        lease_ms: u64,
        use_wall_clock: bool,
        mode: LockMode,
    ) -> Result<DistributedLease, LockError> {
        let req = LockAcquireReq {
            resource: resource.to_string(),
            owner: owner.to_string(),
            lease_ms,
            use_wall_clock,
            mode,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");
        let mut granted_on = Vec::new();
        let mut indeterminate_peers = Vec::new();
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
                    if let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&resp_frame.payload)
                        && resp.granted
                    {
                        granted_on.push(peer);
                        max_fence = max_fence.max(resp.fence_token);
                    }
                }
                Err(NetError::ReplyDroppedAfterApply { .. } | NetError::Timeout { .. }) => {
                    indeterminate_peers.push(peer);
                }
                Err(_) => {}
            }
        }

        if granted_on.len() >= self.quorum {
            Ok(DistributedLease {
                resource: resource.to_string(),
                owner: owner.to_string(),
                fence_token: max_fence,
                mode,
                granted_on,
            })
        } else {
            // Roll back partial grants AND indeterminate (reply-dropped/timed-out) peers
            // so a failed acquire never leaks hidden leases on minority partitions!
            for peer in granted_on.iter().chain(indeterminate_peers.iter()) {
                let rel = LockReleaseReq {
                    resource: resource.to_string(),
                    owner: owner.to_string(),
                    fence_token: max_fence,
                    force_owner_rollback: true,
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
            Err(LockError::QuorumNotReached {
                resource: resource.to_string(),
                granted: granted_on.len(),
                quorum: self.quorum,
            })
        }
    }

    /// Renew an active lease across quorum peers before its TTL expires.
    pub async fn renew(
        &self,
        lease: &DistributedLease,
        lease_ms: u64,
        use_wall_clock: bool,
    ) -> Result<usize, LockError> {
        let req = LockRenewReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            fence_token: lease.fence_token,
            lease_ms,
            use_wall_clock,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockRenewReq");
        let mut renewed = 0usize;
        for peer in &self.lock_peers {
            if let Ok(frame) = self
                .network
                .call(
                    &self.caller_node,
                    peer,
                    RpcFrame::new(METHOD_LOCK_RENEW, payload.clone()),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<LockRenewResp>(&frame.payload)
                && resp.renewed
            {
                renewed += 1;
            }
        }
        if renewed >= self.quorum {
            Ok(renewed)
        } else {
            Err(LockError::QuorumNotReached {
                resource: lease.resource.clone(),
                granted: renewed,
                quorum: self.quorum,
            })
        }
    }

    pub async fn release(&self, lease: &DistributedLease) {
        let rel = LockReleaseReq {
            resource: lease.resource.clone(),
            owner: lease.owner.clone(),
            fence_token: lease.fence_token,
            force_owner_rollback: false,
        };
        let rel_payload = serde_json::to_vec(&rel).expect("serialize LockReleaseReq");
        for peer in &self.lock_peers {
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
    use rustfs_dst_runtime::network::LinkFaultProfile;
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

        // Once monotonic time advances past the 10s max_lease_ms grace period, owner-2 acquires
        // with a strictly higher epoch-bumped fence token.
        clock.advance(Duration::from_secs(11));
        let lease2 = c3
            .acquire("bucket/obj", "owner-2", 10_000, false)
            .await
            .expect("acquire after grace period");
        assert!(lease2.fence_token > lease1.fence_token);
    }

    #[tokio::test]
    async fn shared_rlocks_coexist_and_block_exclusive_wlock_with_renewal() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(7));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        for p in &peers {
            net.register(p.clone(), Arc::new(NodeLockService::new(clock.for_node(p))));
        }

        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        let c2 = QuorumLockClient::new("n2", peers.clone(), net.clone());
        let c3 = QuorumLockClient::new("n3", peers.clone(), net.clone());

        let r1 = c1
            .acquire_with_mode("b/k", "reader-1", 5_000, false, LockMode::Shared)
            .await
            .expect("reader-1 shared lock");
        let r2 = c2
            .acquire_with_mode("b/k", "reader-2", 5_000, false, LockMode::Shared)
            .await
            .expect("reader-2 shared lock coexists");
        // Exclusive writer MUST be blocked while shared locks are held!
        assert!(c3.acquire("b/k", "writer-1", 5_000, false).await.is_err());

        // Renew reader-1 at t=4s, advance past original 5s -> reader-1 still blocks writer!
        clock.advance(Duration::from_secs(4));
        assert!(c1.renew(&r1, 5_000, false).await.is_ok());
        c2.release(&r2).await;
        clock.advance(Duration::from_secs(2));
        assert!(c3.acquire("b/k", "writer-1", 5_000, false).await.is_err());

        c1.release(&r1).await;
        let w1 = c3
            .acquire("b/k", "writer-1", 5_000, false)
            .await
            .expect("writer acquires after all readers release");
        assert!(w1.fence_token > r2.fence_token);
    }

    #[tokio::test]
    async fn failed_acquire_rolls_back_reply_dropped_peer_without_leaking_lease() {
        let clock = SimClock::new();
        let net = SimNetwork::new(clock.clone(), SimRng::from_seed(13));
        let peers = vec!["n1".to_string(), "n2".to_string(), "n3".to_string()];
        for p in &peers {
            net.register(p.clone(), Arc::new(NodeLockService::new(clock.for_node(p))));
        }

        // n3 is down; n1->n2 succeeds remotely on n2, but reply is dropped (1 granted on n1 < quorum 2).
        net.set_node_down("n3", true);
        net.set_link_profile(
            "n1",
            "n2",
            LinkFaultProfile {
                post_apply_reply_drop_prob: 1.0,
                ..Default::default()
            },
        );
        let c1 = QuorumLockClient::new("n1", peers.clone(), net.clone());
        assert!(c1.acquire("b/k", "owner-1", 10_000, false).await.is_err());

        // Heal network: rollback MUST have released n2 so owner-2 acquires immediately!
        net.heal_all();
        net.set_node_down("n3", false);
        let c2 = QuorumLockClient::new("n2", peers.clone(), net.clone());
        let lease2 = c2
            .acquire("b/k", "owner-2", 10_000, false)
            .await
            .expect("reply-dropped partial lease was rolled back cleanly");
        assert!(lease2.fence_token >= 1);
    }
}
