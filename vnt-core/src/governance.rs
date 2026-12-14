use crate::capabilities::CapabilitySet;
use crate::identity::{
    ED25519_SIG_LEN, NETWORK_ID_LEN, NODE_ID_LEN, NetworkId, NetworkRootFile, NodePublicId,
    verify_ed25519,
};
use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Notify;

const REVOKE_DOMAIN: &[u8] = b"GBOX-REVOKE-V2\0";
const GRANT_DOMAIN: &[u8] = b"GBOX-GRANT-V2\0";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub root_pub: NetworkId,
    pub revoked_node_pub: NodePublicId,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub reason: String,
    pub root_sig_b64: String,
}

impl RevocationRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.reason.len());
        out.extend_from_slice(REVOKE_DOMAIN);
        out.extend_from_slice(&self.root_pub.0);
        out.extend_from_slice(&self.revoked_node_pub.0);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&(self.reason.len() as u32).to_be_bytes());
        out.extend_from_slice(self.reason.as_bytes());
        out
    }

    pub fn sign(
        root: &NetworkRootFile,
        revoked_node_pub: NodePublicId,
        seq: u64,
        issued_at_ms: u64,
        reason: String,
    ) -> anyhow::Result<Self> {
        if reason.len() > 256 {
            bail!("revocation reason exceeds 256 bytes");
        }
        let mut record = Self {
            root_pub: root.root_pub,
            revoked_node_pub,
            seq,
            issued_at_ms,
            reason,
            root_sig_b64: String::new(),
        };
        let sig = root.sign(&record.canonical_bytes())?;
        record.root_sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(record)
    }

    pub fn verify(&self, expected_root: NetworkId) -> anyhow::Result<()> {
        if self.root_pub != expected_root {
            bail!("revocation root_pub mismatch");
        }
        if self.reason.len() > 256 {
            bail!("revocation reason exceeds 256 bytes");
        }
        let sig = self.signature_bytes()?;
        verify_ed25519(&expected_root.0, &self.canonical_bytes(), &sig)
    }

    pub fn signature_bytes(&self) -> anyhow::Result<[u8; ED25519_SIG_LEN]> {
        let raw = URL_SAFE_NO_PAD
            .decode(self.root_sig_b64.trim())
            .context("invalid revocation signature base64url")?;
        raw.try_into()
            .map_err(|_| anyhow::anyhow!("invalid revocation Ed25519 signature length"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapabilityGrantRecord {
    pub root_pub: NetworkId,
    pub target_node_pub: NodePublicId,
    pub granted_caps: u32,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub root_sig_b64: String,
}

impl CapabilityGrantRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(GRANT_DOMAIN);
        out.extend_from_slice(&self.root_pub.0);
        out.extend_from_slice(&self.target_node_pub.0);
        out.extend_from_slice(&self.granted_caps.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out
    }

    pub fn sign(
        root: &NetworkRootFile,
        target_node_pub: NodePublicId,
        granted_caps: CapabilitySet,
        seq: u64,
        issued_at_ms: u64,
    ) -> anyhow::Result<Self> {
        let mut record = Self {
            root_pub: root.root_pub,
            target_node_pub,
            granted_caps: granted_caps.bits(),
            seq,
            issued_at_ms,
            root_sig_b64: String::new(),
        };
        let sig = root.sign(&record.canonical_bytes())?;
        record.root_sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(record)
    }

    pub fn verify(&self, expected_root: NetworkId) -> anyhow::Result<()> {
        if self.root_pub != expected_root {
            bail!("capability grant root_pub mismatch");
        }
        let sig = self.signature_bytes()?;
        verify_ed25519(&expected_root.0, &self.canonical_bytes(), &sig)
    }

    pub fn signature_bytes(&self) -> anyhow::Result<[u8; ED25519_SIG_LEN]> {
        let raw = URL_SAFE_NO_PAD
            .decode(self.root_sig_b64.trim())
            .context("invalid capability grant signature base64url")?;
        raw.try_into()
            .map_err(|_| anyhow::anyhow!("invalid capability grant Ed25519 signature length"))
    }

    pub fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::from_bits_truncate(self.granted_caps)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GovernanceSnapshot {
    #[serde(default)]
    pub revocations: Vec<RevocationRecord>,
    #[serde(default)]
    pub grants: Vec<CapabilityGrantRecord>,
}

#[derive(Debug, Default)]
struct GovernanceInner {
    revocations: HashMap<[u8; NODE_ID_LEN], RevocationRecord>,
    grants: HashMap<[u8; NODE_ID_LEN], CapabilityGrantRecord>,
}

/// 每网络独立的去中心化治理状态（吊销列表 + 5 项原子能力授权），
/// 支持离线文件读写、Gossip 秒级合并以及 SIGHUP/文件变更重载。
#[derive(Clone)]
pub struct GovernanceState {
    root_pub: NetworkId,
    file_path: Option<PathBuf>,
    inner: Arc<RwLock<GovernanceInner>>,
    changed: Arc<Notify>,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct MergeOutcome {
    pub updated: bool,
    pub newly_revoked: bool,
    pub grants_changed: bool,
}

impl GovernanceState {
    pub fn new(root_pub: NetworkId, file_path: Option<PathBuf>) -> anyhow::Result<Self> {
        let state = Self {
            root_pub,
            file_path,
            inner: Arc::new(RwLock::new(GovernanceInner::default())),
            changed: Arc::new(Notify::new()),
        };
        if let Some(path) = state.file_path.as_deref()
            && path.exists()
        {
            state.reload_from_disk()?;
        }
        Ok(state)
    }

    pub fn root_pub(&self) -> NetworkId {
        self.root_pub
    }

    pub fn file_path(&self) -> Option<&Path> {
        self.file_path.as_deref()
    }

    pub fn is_revoked(&self, node_pub: &[u8; NODE_ID_LEN]) -> bool {
        self.inner.read().revocations.contains_key(node_pub)
    }

    pub fn granted_capabilities(&self, node_pub: &[u8; NODE_ID_LEN]) -> CapabilitySet {
        if self.root_pub.0 == *node_pub {
            return CapabilitySet::ALL;
        }
        self.inner
            .read()
            .grants
            .get(node_pub)
            .map(CapabilityGrantRecord::capabilities)
            .unwrap_or(CapabilitySet::DEFAULT_GRANT)
    }

    pub fn next_revocation_seq(&self, node_pub: &[u8; NODE_ID_LEN]) -> u64 {
        self.inner
            .read()
            .revocations
            .get(node_pub)
            .map_or(1, |entry| entry.seq.saturating_add(1))
    }

    pub fn next_grant_seq(&self, node_pub: &[u8; NODE_ID_LEN]) -> u64 {
        self.inner
            .read()
            .grants
            .get(node_pub)
            .map_or(1, |entry| entry.seq.saturating_add(1))
    }

    pub fn snapshot(&self) -> GovernanceSnapshot {
        let guard = self.inner.read();
        let mut revocations: Vec<_> = guard.revocations.values().cloned().collect();
        revocations.sort_by_key(|r| (r.revoked_node_pub, r.seq));
        let mut grants: Vec<_> = guard.grants.values().cloned().collect();
        grants.sort_by_key(|g| (g.target_node_pub, g.seq));
        GovernanceSnapshot {
            revocations,
            grants,
        }
    }

    pub fn merge_snapshot(&self, snapshot: GovernanceSnapshot) -> anyhow::Result<MergeOutcome> {
        let mut outcome = MergeOutcome::default();
        for rev in &snapshot.revocations {
            rev.verify(self.root_pub)?;
        }
        for grant in &snapshot.grants {
            grant.verify(self.root_pub)?;
        }
        {
            let mut guard = self.inner.write();
            for rev in snapshot.revocations {
                let key = rev.revoked_node_pub.0;
                let replace = guard
                    .revocations
                    .get(&key)
                    .is_none_or(|cur| rev.seq > cur.seq);
                if replace {
                    if !guard.revocations.contains_key(&key) {
                        outcome.newly_revoked = true;
                    }
                    guard.revocations.insert(key, rev);
                    outcome.updated = true;
                }
            }
            for grant in snapshot.grants {
                let key = grant.target_node_pub.0;
                let replace = guard.grants.get(&key).is_none_or(|cur| grant.seq > cur.seq);
                if replace {
                    guard.grants.insert(key, grant);
                    outcome.updated = true;
                    outcome.grants_changed = true;
                }
            }
        }
        if outcome.updated {
            if let Err(err) = self.persist_to_disk() {
                log::warn!(
                    "failed to persist governance state for {}: {err:#}",
                    self.root_pub.short_hex()
                );
            }
            self.changed.notify_waiters();
        }
        Ok(outcome)
    }

    pub fn reload_from_disk(&self) -> anyhow::Result<MergeOutcome> {
        let Some(path) = self.file_path.as_deref() else {
            return Ok(MergeOutcome::default());
        };
        if !path.exists() {
            return Ok(MergeOutcome::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read governance file {}", path.display()))?;
        let snapshot: GovernanceSnapshot = serde_json::from_str(&text)
            .with_context(|| format!("invalid governance JSON in {}", path.display()))?;
        self.merge_snapshot(snapshot)
    }

    pub fn persist_to_disk(&self) -> anyhow::Result<()> {
        let Some(path) = self.file_path.as_deref() else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let snapshot = self.snapshot();
        let json = serde_json::to_string_pretty(&snapshot)?;
        let tmp = path.with_extension("gov.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    pub fn notify_changed(&self) {
        self.changed.notify_waiters();
    }
}

pub fn default_governance_file_path(dir: &Path, root_pub: NetworkId) -> PathBuf {
    dir.join(format!("{}.gov.json", root_pub.to_hex()))
}

pub fn verify_raw_revocation(
    expected_root: &[u8; NETWORK_ID_LEN],
    revoked_node_pub: &[u8; NODE_ID_LEN],
    seq: u64,
    issued_at_ms: u64,
    reason: &str,
    root_sig: &[u8],
) -> anyhow::Result<RevocationRecord> {
    if reason.len() > 256 {
        bail!("revocation reason exceeds 256 bytes");
    }
    let record = RevocationRecord {
        root_pub: NetworkId(*expected_root),
        revoked_node_pub: NodePublicId(*revoked_node_pub),
        seq,
        issued_at_ms,
        reason: reason.to_string(),
        root_sig_b64: URL_SAFE_NO_PAD.encode(root_sig),
    };
    record.verify(NetworkId(*expected_root))?;
    Ok(record)
}

pub fn verify_raw_grant(
    expected_root: &[u8; NETWORK_ID_LEN],
    target_node_pub: &[u8; NODE_ID_LEN],
    granted_caps: u32,
    seq: u64,
    issued_at_ms: u64,
    root_sig: &[u8],
) -> anyhow::Result<CapabilityGrantRecord> {
    let record = CapabilityGrantRecord {
        root_pub: NetworkId(*expected_root),
        target_node_pub: NodePublicId(*target_node_pub),
        granted_caps,
        seq,
        issued_at_ms,
        root_sig_b64: URL_SAFE_NO_PAD.encode(root_sig),
    };
    record.verify(NetworkId(*expected_root))?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeKeypair;

    #[test]
    fn revocation_and_grant_verification_and_monotonic_seq() {
        let root = NetworkRootFile::generate("mesh", None).unwrap();
        let node = NodeKeypair::generate().unwrap();
        let rogue = NetworkRootFile::generate("other", None).unwrap();

        let state = GovernanceState::new(root.root_pub, None).unwrap();
        assert!(!state.is_revoked(&node.public_id().0));
        assert_eq!(
            state.granted_capabilities(&node.public_id().0),
            CapabilitySet::DEFAULT_GRANT
        );

        let forged_rev =
            RevocationRecord::sign(&rogue, node.public_id(), 1, 100, "forged".to_string()).unwrap();
        assert!(forged_rev.verify(root.root_pub).is_err());

        let grant1 = CapabilityGrantRecord::sign(
            &root,
            node.public_id(),
            CapabilitySet::L3_MESH.union(CapabilitySet::SUBNET_EXPORT),
            1,
            1000,
        )
        .unwrap();
        let out1 = state
            .merge_snapshot(GovernanceSnapshot {
                revocations: vec![],
                grants: vec![grant1],
            })
            .unwrap();
        assert!(out1.updated && out1.grants_changed);
        assert!(
            state
                .granted_capabilities(&node.public_id().0)
                .contains(CapabilitySet::SUBNET_EXPORT)
        );

        // Stale seq cannot overwrite newer grant
        let stale_grant =
            CapabilityGrantRecord::sign(&root, node.public_id(), CapabilitySet::ALL, 1, 999)
                .unwrap();
        let out_stale = state
            .merge_snapshot(GovernanceSnapshot {
                revocations: vec![],
                grants: vec![stale_grant],
            })
            .unwrap();
        assert!(!out_stale.updated);

        let rev =
            RevocationRecord::sign(&root, node.public_id(), 1, 2000, "compromised".to_string())
                .unwrap();
        let out_rev = state
            .merge_snapshot(GovernanceSnapshot {
                revocations: vec![rev],
                grants: vec![],
            })
            .unwrap();
        assert!(out_rev.newly_revoked);
        assert!(state.is_revoked(&node.public_id().0));
    }
}
