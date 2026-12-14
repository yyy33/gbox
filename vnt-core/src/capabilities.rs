use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};
use std::str::FromStr;

/// 阶段 2 五项原子能力位图（按虚拟网络独立配置与动态生效）。
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilitySet(u32);

impl CapabilitySet {
    pub const EMPTY: Self = Self(0);
    /// 能力 1：公网流量出口
    pub const PUBLIC_EGRESS: Self = Self(1 << 0);
    /// 能力 2：L3 三层隧道互通
    pub const L3_MESH: Self = Self(1 << 1);
    /// 能力 3：物理子网暴露
    pub const SUBNET_EXPORT: Self = Self(1 << 2);
    /// 能力 4：无服务器种子锚点与中继转发
    pub const ANCHOR_RELAY: Self = Self(1 << 3);
    /// 能力 5：远端私有 DNS 代解析
    pub const REMOTE_DNS: Self = Self(1 << 4);

    pub const ALL: Self = Self(
        Self::PUBLIC_EGRESS.0
            | Self::L3_MESH.0
            | Self::SUBNET_EXPORT.0
            | Self::ANCHOR_RELAY.0
            | Self::REMOTE_DNS.0,
    );

    /// 普通节点在网络内获得的默认授权上限（Grant）：允许 L3 互通与潜在中继，
    /// 公网出口、子网暴露、远端 DNS 默认关闭。
    pub const DEFAULT_GRANT: Self = Self(Self::L3_MESH.0 | Self::ANCHOR_RELAY.0);

    /// 节点本机默认供给（Offer）：仅开启 L3 互通，避免普通端意外替他人中继。
    pub const DEFAULT_OFFER: Self = Self(Self::L3_MESH.0);

    /// 消费端默认信任掩码：信任网络内持有有效授权与供给的对等节点能力。
    pub const DEFAULT_TRUST: Self = Self::ALL;

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[inline]
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// 实际生效能力 = 本机供给(Offer) ∩ 根密钥授权(Grant) ∩ 消费端信任(Trust)
    #[inline]
    pub const fn effective(offer: Self, grant: Self, trust: Self) -> Self {
        Self(offer.0 & grant.0 & trust.0 & Self::ALL.0)
    }

    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (flag, name) in ALL_NAMED {
            if self.contains(flag) {
                out.push(name);
            }
        }
        out
    }

    pub fn from_name_list<'a>(names: impl IntoIterator<Item = &'a str>) -> anyhow::Result<Self> {
        let mut set = Self::EMPTY;
        for raw in names {
            for token in raw.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                set.insert(token.parse::<Self>()?);
            }
        }
        Ok(set)
    }
}

const ALL_NAMED: [(CapabilitySet, &str); 5] = [
    (CapabilitySet::PUBLIC_EGRESS, "public_egress"),
    (CapabilitySet::L3_MESH, "l3_mesh"),
    (CapabilitySet::SUBNET_EXPORT, "subnet_export"),
    (CapabilitySet::ANCHOR_RELAY, "anchor_relay"),
    (CapabilitySet::REMOTE_DNS, "remote_dns"),
];

impl Default for CapabilitySet {
    fn default() -> Self {
        Self::DEFAULT_OFFER
    }
}

impl Display for CapabilitySet {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let names = self.names();
        if names.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&names.join(","))
        }
    }
}

impl FromStr for CapabilitySet {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::EMPTY);
        }
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::ALL);
        }
        let mut set = Self::EMPTY;
        for part in trimmed.split(',') {
            let token = part.trim().to_ascii_lowercase().replace('-', "_");
            if token.is_empty() {
                continue;
            }
            let cap = match token.as_str() {
                "public_egress" | "egress" => Self::PUBLIC_EGRESS,
                "l3_mesh" | "l3" | "mesh" => Self::L3_MESH,
                "subnet_export" | "subnet" | "export" => Self::SUBNET_EXPORT,
                "anchor_relay" | "anchor" | "relay" => Self::ANCHOR_RELAY,
                "remote_dns" | "dns" => Self::REMOTE_DNS,
                _ => anyhow::bail!("unknown capability name '{part}'"),
            };
            set.insert(cap);
        }
        Ok(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_capability_rules_match_architect_spec() {
        assert_eq!(CapabilitySet::DEFAULT_OFFER, CapabilitySet::L3_MESH);
        assert_eq!(
            CapabilitySet::DEFAULT_GRANT,
            CapabilitySet::L3_MESH.union(CapabilitySet::ANCHOR_RELAY)
        );
        assert!(!CapabilitySet::DEFAULT_OFFER.contains(CapabilitySet::ANCHOR_RELAY));
        assert!(!CapabilitySet::DEFAULT_OFFER.contains(CapabilitySet::PUBLIC_EGRESS));
        assert!(!CapabilitySet::DEFAULT_OFFER.contains(CapabilitySet::SUBNET_EXPORT));
        assert!(!CapabilitySet::DEFAULT_OFFER.contains(CapabilitySet::REMOTE_DNS));
    }

    #[test]
    fn effective_intersection_revokes_any_removed_side() {
        let offer = CapabilitySet::L3_MESH.union(CapabilitySet::SUBNET_EXPORT);
        let grant = CapabilitySet::DEFAULT_GRANT; // lacks SUBNET_EXPORT
        let trust = CapabilitySet::ALL;
        assert_eq!(
            CapabilitySet::effective(offer, grant, trust),
            CapabilitySet::L3_MESH
        );

        let full_grant = grant.union(CapabilitySet::SUBNET_EXPORT);
        assert_eq!(
            CapabilitySet::effective(offer, full_grant, CapabilitySet::L3_MESH),
            CapabilitySet::L3_MESH
        );
    }

    #[test]
    fn capability_name_round_trip() {
        let parsed = "l3_mesh, anchor_relay, subnet_export"
            .parse::<CapabilitySet>()
            .unwrap();
        assert_eq!(
            parsed,
            CapabilitySet::L3_MESH
                .union(CapabilitySet::ANCHOR_RELAY)
                .union(CapabilitySet::SUBNET_EXPORT)
        );
        assert_eq!(parsed.to_string().parse::<CapabilitySet>().unwrap(), parsed);
    }
}
