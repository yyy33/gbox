use crate::context::config::VirtualIp;
use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ipnet::{Ipv4Net, Ipv6Net};
use ring::digest::{SHA256, digest};
use ring::hkdf;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const NETWORK_ID_LEN: usize = 32;
pub const NODE_ID_LEN: usize = 32;
pub const NETWORK_TAG_LEN: usize = 8;
pub const NETWORK_PSK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

const INVITE_PREFIX: &str = "gbox://join";
const INVITE_VERSION: u8 = 2;

const NETWORK_TAG_DOMAIN: &[u8] = b"GBOX-NET-TAG-V2\0";
const NETWORK_V4_DOMAIN: &[u8] = b"GBOX-NET-V4-V2\0";
const NODE_V4_DOMAIN: &[u8] = b"GBOX-NODE-V4-V2\0";
const NETWORK_ULA_DOMAIN: &[u8] = b"GBOX-NET-ULA-V2\0";
const NODE_IID_DOMAIN: &[u8] = b"GBOX-NODE-IID-V2\0";
const AEAD_KEY_SALT_PREFIX: &[u8] = b"GBOX-AEAD-SALT-V2\0";

/// 100.64.0.0/10 划归两部分正交池：
/// - 虚拟网络主地址池：100.64.0.0 ~ 100.123.255.255（60 * 256 = 15,360 个 /24 网段）
/// - 本机子网冲突透明映射池：100.124.0.0/14（100.124.0.0 ~ 100.127.255.255，1,024 个 /24 槽位）
pub const MAIN_V4_POOL_SECOND_OCTET_START: u8 = 64;
pub const MAIN_V4_POOL_SECOND_OCTET_END: u8 = 123;
pub const MAIN_V4_POOL_SLASH24_COUNT: u16 =
    ((MAIN_V4_POOL_SECOND_OCTET_END - MAIN_V4_POOL_SECOND_OCTET_START + 1) as u16) * 256;

/// 本机侧物理子网冲突透明映射专属 CIDR 池。
pub fn conflict_mapping_pool() -> Ipv4Net {
    Ipv4Net::new_assert(Ipv4Addr::new(100, 124, 0, 0), 14)
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NetworkId(pub [u8; NETWORK_ID_LEN]);

impl NetworkId {
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let arr: [u8; NETWORK_ID_LEN] = bytes.try_into().map_err(|_| {
            anyhow::anyhow!("invalid NetworkId length {}, expected 32", bytes.len())
        })?;
        Ok(Self(arr))
    }

    pub fn from_hex_or_b64(value: &str) -> anyhow::Result<Self> {
        let trimmed = value.trim();
        if trimmed.len() == 64 {
            let decoded = hex::decode(trimmed).context("invalid hex NetworkId")?;
            return Self::from_bytes(&decoded);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .context("invalid base64url NetworkId")?;
        Self::from_bytes(&decoded)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(self) -> String {
        hex::encode(&self.0[..6])
    }

    pub fn to_b64(self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn tag(self) -> [u8; NETWORK_TAG_LEN] {
        network_tag(&self.0)
    }
}

impl std::fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "NetworkId({})", self.short_hex())
    }
}

impl Display for NetworkId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for NetworkId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64())
    }
}

impl<'de> Deserialize<'de> for NetworkId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::from_hex_or_b64(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct NodePublicId(pub [u8; NODE_ID_LEN]);

impl NodePublicId {
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let arr: [u8; NODE_ID_LEN] = bytes.try_into().map_err(|_| {
            anyhow::anyhow!("invalid NodePublicId length {}, expected 32", bytes.len())
        })?;
        Ok(Self(arr))
    }

    pub fn from_hex_or_b64(value: &str) -> anyhow::Result<Self> {
        let trimmed = value.trim();
        if trimmed.len() == 64 {
            let decoded = hex::decode(trimmed).context("invalid hex NodePublicId")?;
            return Self::from_bytes(&decoded);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .context("invalid base64url NodePublicId")?;
        Self::from_bytes(&decoded)
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(self) -> String {
        hex::encode(&self.0[..6])
    }

    pub fn to_b64(self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn verify(self, message: &[u8], signature: &[u8]) -> anyhow::Result<()> {
        verify_ed25519(&self.0, message, signature)
    }
}

impl std::fmt::Debug for NodePublicId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeId({})", self.short_hex())
    }
}

impl Display for NodePublicId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for NodePublicId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64())
    }
}

impl<'de> Deserialize<'de> for NodePublicId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::from_hex_or_b64(&raw).map_err(serde::de::Error::custom)
    }
}

/// Ed25519 节点永久身份密钥对（替代易伪造的 machine_uid）。
pub struct NodeKeypair {
    keypair: Ed25519KeyPair,
    pkcs8: Vec<u8>,
    public_id: NodePublicId,
}

impl Clone for NodeKeypair {
    fn clone(&self) -> Self {
        let keypair =
            Ed25519KeyPair::from_pkcs8(&self.pkcs8).expect("valid cached PKCS#8 Ed25519 keypair");
        Self {
            keypair,
            pkcs8: self.pkcs8.clone(),
            public_id: self.public_id,
        }
    }
}

impl std::fmt::Debug for NodeKeypair {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKeypair")
            .field("public_id", &self.public_id)
            .finish()
    }
}

impl NodeKeypair {
    pub fn generate() -> anyhow::Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow::anyhow!("failed to generate Ed25519 node keypair"))?;
        Self::from_pkcs8_bytes(pkcs8.as_ref())
    }

    pub fn from_pkcs8_bytes(pkcs8: &[u8]) -> anyhow::Result<Self> {
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|err| anyhow::anyhow!("invalid Ed25519 PKCS#8 keypair: {err}"))?;
        let public_id = NodePublicId::from_bytes(keypair.public_key().as_ref())?;
        Ok(Self {
            keypair,
            pkcs8: pkcs8.to_vec(),
            public_id,
        })
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read node identity file {}", path.display()))?;
        let pkcs8 = URL_SAFE_NO_PAD.decode(text.trim()).with_context(|| {
            format!("invalid base64url in node identity file {}", path.display())
        })?;
        Self::from_pkcs8_bytes(&pkcs8)
    }

    pub fn load_or_generate(path: &Path) -> anyhow::Result<Self> {
        if path.exists() {
            return Self::load(path);
        }
        let generated = Self::generate()?;
        generated.save(path)?;
        Ok(generated)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        let encoded = URL_SAFE_NO_PAD.encode(&self.pkcs8);
        write_secret_file(path, &(encoded + "\n"))
    }

    pub fn public_id(&self) -> NodePublicId {
        self.public_id
    }

    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIG_LEN] {
        let sig = self.keypair.sign(message);
        let mut out = [0u8; ED25519_SIG_LEN];
        out.copy_from_slice(sig.as_ref());
        out
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8
    }
}

/// 虚拟网络根密钥文件（仅创建者/管理员持有私钥）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkRootFile {
    pub version: u8,
    pub network_name: String,
    pub root_pub: NetworkId,
    pub root_pkcs8_b64: String,
    pub network_psk_b64: String,
    pub ip_prefix_v4: Ipv4Net,
    pub ula_prefix_v6: Ipv6Net,
}

impl NetworkRootFile {
    pub fn generate(network_name: &str, custom_v4_prefix: Option<Ipv4Net>) -> anyhow::Result<Self> {
        let network_name = normalize_network_name(network_name)?;
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow::anyhow!("failed to generate Ed25519 network root key"))?;
        let keypair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|err| anyhow::anyhow!("invalid generated root key: {err}"))?;
        let root_pub = NetworkId::from_bytes(keypair.public_key().as_ref())?;
        let mut psk = [0u8; NETWORK_PSK_LEN];
        ring::rand::SecureRandom::fill(&rng, &mut psk)
            .map_err(|_| anyhow::anyhow!("failed to generate network_psk"))?;
        let ip_prefix_v4 = match custom_v4_prefix {
            Some(prefix) => {
                if prefix.prefix_len() > 30 {
                    bail!("network ip_prefix_v4 prefix must be <= 30");
                }
                Ipv4Net::new_assert(prefix.network(), prefix.prefix_len())
            }
            None => derive_network_v4_prefix(&root_pub.0),
        };
        let ula_prefix_v6 = derive_network_v6_ula(&root_pub.0);
        Ok(Self {
            version: INVITE_VERSION,
            network_name,
            root_pub,
            root_pkcs8_b64: URL_SAFE_NO_PAD.encode(doc.as_ref()),
            network_psk_b64: URL_SAFE_NO_PAD.encode(psk),
            ip_prefix_v4,
            ula_prefix_v6,
        })
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read root key file {}", path.display()))?;
        let file: Self = toml::from_str(&content)
            .with_context(|| format!("invalid root key TOML in {}", path.display()))?;
        let _ = file.root_keypair()?;
        let _ = file.network_psk()?;
        Ok(file)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        write_secret_file(path, &body)
    }

    pub fn root_keypair(&self) -> anyhow::Result<Ed25519KeyPair> {
        let pkcs8 = URL_SAFE_NO_PAD
            .decode(self.root_pkcs8_b64.trim())
            .context("invalid root_pkcs8_b64")?;
        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|err| anyhow::anyhow!("invalid root Ed25519 keypair: {err}"))?;
        if kp.public_key().as_ref() != self.root_pub.0 {
            bail!("root_pkcs8 public key does not match root_pub");
        }
        Ok(kp)
    }

    pub fn network_psk(&self) -> anyhow::Result<[u8; NETWORK_PSK_LEN]> {
        let bytes = URL_SAFE_NO_PAD
            .decode(self.network_psk_b64.trim())
            .context("invalid network_psk_b64")?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid network_psk length, expected 32 bytes"))
    }

    pub fn sign(&self, message: &[u8]) -> anyhow::Result<[u8; ED25519_SIG_LEN]> {
        let kp = self.root_keypair()?;
        let sig = kp.sign(message);
        let mut out = [0u8; ED25519_SIG_LEN];
        out.copy_from_slice(sig.as_ref());
        Ok(out)
    }

    pub fn to_invite(&self, seed_peers: Vec<String>) -> anyhow::Result<InvitePayload> {
        Ok(InvitePayload {
            version: INVITE_VERSION,
            network_name: self.network_name.clone(),
            root_pub: self.root_pub,
            network_psk_b64: self.network_psk_b64.clone(),
            seed_peers,
            ip_prefix_v4: Some(self.ip_prefix_v4),
            ula_prefix_v6: Some(self.ula_prefix_v6),
        })
    }
}

/// 无服务器入网邀请链接载荷（仅 URI：gbox://join?v=2&p=...，不含二维码）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvitePayload {
    pub version: u8,
    pub network_name: String,
    pub root_pub: NetworkId,
    pub network_psk_b64: String,
    #[serde(default)]
    pub seed_peers: Vec<String>,
    #[serde(default)]
    pub ip_prefix_v4: Option<Ipv4Net>,
    #[serde(default)]
    pub ula_prefix_v6: Option<Ipv6Net>,
}

impl InvitePayload {
    pub fn network_psk(&self) -> anyhow::Result<[u8; NETWORK_PSK_LEN]> {
        decode_psk(&self.network_psk_b64)
    }

    pub fn effective_v4_prefix(&self) -> Ipv4Net {
        self.ip_prefix_v4
            .unwrap_or_else(|| derive_network_v4_prefix(&self.root_pub.0))
    }

    pub fn effective_v6_ula(&self) -> Ipv6Net {
        self.ula_prefix_v6
            .unwrap_or_else(|| derive_network_v6_ula(&self.root_pub.0))
    }

    pub fn to_uri(&self) -> anyhow::Result<String> {
        let json = serde_json::to_vec(self)?;
        let encoded = URL_SAFE_NO_PAD.encode(json);
        Ok(format!("{INVITE_PREFIX}?v={}&p={encoded}", self.version))
    }

    pub fn from_uri(uri: &str) -> anyhow::Result<Self> {
        let trimmed = uri.trim();
        let rest = trimmed
            .strip_prefix("gbox://join?")
            .ok_or_else(|| anyhow::anyhow!("invite URI must start with 'gbox://join?'"))?;
        let mut version_param: Option<u8> = None;
        let mut payload_param: Option<&str> = None;
        for part in rest.split('&') {
            let Some((key, val)) = part.split_once('=') else {
                continue;
            };
            match key {
                "v" => {
                    version_param = Some(
                        val.parse::<u8>()
                            .context("invalid invite version query param")?,
                    );
                }
                "p" => payload_param = Some(val),
                _ => {}
            }
        }
        let encoded =
            payload_param.ok_or_else(|| anyhow::anyhow!("invite URI missing 'p' payload"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("invalid base64url invite payload")?;
        let payload: Self =
            serde_json::from_slice(&bytes).context("invalid JSON invite payload")?;
        if let Some(v) = version_param
            && v != payload.version
        {
            bail!(
                "invite query version {v} does not match payload version {}",
                payload.version
            );
        }
        if payload.version != INVITE_VERSION {
            bail!("unsupported invite version {}", payload.version);
        }
        let _ = normalize_network_name(&payload.network_name)?;
        let _ = payload.network_psk()?;
        if let Some(v4) = payload.ip_prefix_v4
            && v4.prefix_len() > 30
        {
            bail!("invite ip_prefix_v4 prefix must be <= 30");
        }
        if let Some(v6) = payload.ula_prefix_v6
            && v6.prefix_len() != 64
        {
            bail!("invite ula_prefix_v6 prefix must be /64");
        }
        Ok(payload)
    }
}

pub fn decode_psk(raw: &str) -> anyhow::Result<[u8; NETWORK_PSK_LEN]> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(trimmed).context("invalid hex network_psk")?
    } else {
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .context("invalid base64url network_psk")?
    };
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("network_psk must be 32 bytes"))
}

pub fn encode_psk(psk: &[u8; NETWORK_PSK_LEN]) -> String {
    URL_SAFE_NO_PAD.encode(psk)
}

pub fn verify_ed25519(pub_key: &[u8; 32], message: &[u8], sig: &[u8]) -> anyhow::Result<()> {
    if sig.len() != ED25519_SIG_LEN {
        bail!("invalid Ed25519 signature length {}", sig.len());
    }
    UnparsedPublicKey::new(&ED25519, pub_key)
        .verify(message, sig)
        .map_err(|_| anyhow::anyhow!("Ed25519 signature verification failed"))
}

pub fn network_tag(root_pub: &[u8; NETWORK_ID_LEN]) -> [u8; NETWORK_TAG_LEN] {
    let mut input = Vec::with_capacity(NETWORK_TAG_DOMAIN.len() + root_pub.len());
    input.extend_from_slice(NETWORK_TAG_DOMAIN);
    input.extend_from_slice(root_pub);
    let d = digest(&SHA256, &input);
    let mut out = [0u8; NETWORK_TAG_LEN];
    out.copy_from_slice(&d.as_ref()[..NETWORK_TAG_LEN]);
    out
}

/// 从根公钥确定性派生 `100.64.0.0 ~ 100.123.255.0/24` 主池中的专属 `/24` 网段。
pub fn derive_network_v4_prefix(root_pub: &[u8; NETWORK_ID_LEN]) -> Ipv4Net {
    let mut input = Vec::with_capacity(NETWORK_V4_DOMAIN.len() + root_pub.len());
    input.extend_from_slice(NETWORK_V4_DOMAIN);
    input.extend_from_slice(root_pub);
    let d = digest(&SHA256, &input);
    let raw = u16::from_be_bytes([d.as_ref()[0], d.as_ref()[1]]);
    let idx = raw % MAIN_V4_POOL_SLASH24_COUNT;
    let second = MAIN_V4_POOL_SECOND_OCTET_START + (idx / 256) as u8;
    let third = (idx % 256) as u8;
    Ipv4Net::new_assert(Ipv4Addr::new(100, second, third, 0), 24)
}

/// 基于网络根公钥与节点公钥确定性派生 IPv4（`attempt == 0` 为首选，`attempt > 0` 为冲突探针顺延）。
pub fn derive_node_v4_with_probe(
    root_pub: &[u8; NETWORK_ID_LEN],
    node_pub: &[u8; NODE_ID_LEN],
    net: Ipv4Net,
    attempt: u32,
) -> anyhow::Result<VirtualIp> {
    if net.prefix_len() > 30 {
        bail!(
            "cannot derive node host IP inside prefix /{}",
            net.prefix_len()
        );
    }
    let start = u32::from(net.network()).saturating_add(1);
    let end = u32::from(net.broadcast()).saturating_sub(1);
    if end < start {
        bail!("network {net} has no usable host IP");
    }
    let usable = (end - start) + 1;
    let mut input = Vec::with_capacity(NODE_V4_DOMAIN.len() + root_pub.len() + node_pub.len());
    input.extend_from_slice(NODE_V4_DOMAIN);
    input.extend_from_slice(root_pub);
    input.extend_from_slice(node_pub);
    let d = digest(&SHA256, &input);
    let base =
        u32::from_be_bytes([d.as_ref()[0], d.as_ref()[1], d.as_ref()[2], d.as_ref()[3]]) % usable;
    let step = if usable <= 2 {
        1
    } else {
        let candidate = (u32::from(d.as_ref()[4]) % (usable - 1)).max(1);
        next_coprime(usable, candidate)
    };
    let offset =
        ((u64::from(base) + u64::from(attempt) * u64::from(step)) % u64::from(usable)) as u32;
    let ip = Ipv4Addr::from(start + offset);
    VirtualIp::new(ip, net.prefix_len())
}

fn next_coprime(modulo: u32, mut step: u32) -> u32 {
    if step == 0 || step >= modulo {
        step = 1;
    }
    for _ in 0..modulo {
        if gcd_u32(modulo, step) == 1 {
            return step;
        }
        step = (step + 1) % modulo;
        if step == 0 {
            step = 1;
        }
    }
    1
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// 依据 RFC 4193 从根公钥生成 `fd<40位GlobalID>:0001::/64` 专属 IPv6 ULA 网段。
pub fn derive_network_v6_ula(root_pub: &[u8; NETWORK_ID_LEN]) -> Ipv6Net {
    let mut input = Vec::with_capacity(NETWORK_ULA_DOMAIN.len() + root_pub.len());
    input.extend_from_slice(NETWORK_ULA_DOMAIN);
    input.extend_from_slice(root_pub);
    let d = digest(&SHA256, &input);
    let b = d.as_ref();
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..6].copy_from_slice(&b[..5]);
    octets[6] = 0x00;
    octets[7] = 0x01;
    Ipv6Net::new_assert(Ipv6Addr::from(octets), 64)
}

/// 基于网络 ULA `/64` 与节点公钥生成确定性 IPv6 地址（64 位 IID 规避全零与 Universal/Local 冲突位）。
pub fn derive_node_v6_ula(
    root_pub: &[u8; NETWORK_ID_LEN],
    node_pub: &[u8; NODE_ID_LEN],
    ula_prefix: Ipv6Net,
) -> Ipv6Addr {
    let mut input = Vec::with_capacity(NODE_IID_DOMAIN.len() + root_pub.len() + node_pub.len());
    input.extend_from_slice(NODE_IID_DOMAIN);
    input.extend_from_slice(root_pub);
    input.extend_from_slice(node_pub);
    let d = digest(&SHA256, &input);
    let mut octets = ula_prefix.network().octets();
    octets[8..16].copy_from_slice(&d.as_ref()[..8]);
    // RFC 4291: clear the u (universal/local) bit (bit 6 of first IID byte) for locally generated IID
    octets[8] &= !0x02;
    if octets[8..16].iter().all(|&byte| byte == 0) {
        octets[15] = 1;
    }
    Ipv6Addr::from(octets)
}

/// 使用 HKDF-SHA256 从 (network_psk, root_pub, optional_password) 派生 32 字节 AEAD 数据面密钥。
pub fn derive_data_plane_key(
    root_pub: &[u8; NETWORK_ID_LEN],
    network_psk: &[u8; NETWORK_PSK_LEN],
    password: Option<&str>,
) -> [u8; 32] {
    let mut salt_bytes = Vec::with_capacity(AEAD_KEY_SALT_PREFIX.len() + root_pub.len());
    salt_bytes.extend_from_slice(AEAD_KEY_SALT_PREFIX);
    salt_bytes.extend_from_slice(root_pub);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_bytes);
    let prk = salt.extract(network_psk);
    let info_password = password.unwrap_or("");
    let info_slices = [b"GBOX-CHACHA20-V2".as_slice(), info_password.as_bytes()];
    let okm = prk
        .expand(&info_slices, HkdfLen32)
        .expect("32-byte HKDF expansion never fails");
    let mut out = [0u8; 32];
    okm.fill(&mut out).expect("fill 32 bytes");
    out
}

struct HkdfLen32;
impl hkdf::KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// 校验并规范化网络名称/DNS 标签候选（用于 `<device>.<network_alias>.vnt`）。
pub fn normalize_network_name(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("network_name cannot be empty");
    }
    if trimmed.len() > 32 {
        bail!("network_name length exceeds 32 characters");
    }
    Ok(trimmed.to_string())
}

/// 将任意名称转为合法 DNS 单标签（用于 *.vnt 域名解析匹配）。
pub fn sanitize_dns_label(raw: &str) -> String {
    let mut label = String::with_capacity(raw.len().min(63));
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '-' {
            label.push(lower);
        } else if matches!(lower, '_' | ' ' | '.') && !label.ends_with('-') && !label.is_empty() {
            label.push('-');
        }
        if label.len() >= 63 {
            break;
        }
    }
    while label.ends_with('-') {
        label.pop();
    }
    label
}

pub struct NodeIdentitySigningFields<'a> {
    pub root_pub: &'a [u8; NETWORK_ID_LEN],
    pub node_pub: &'a [u8; NODE_ID_LEN],
    pub ip: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub name: &'a str,
    pub version: &'a str,
    pub offered_caps: u32,
    pub advertised_subnets: &'a [Ipv4Net],
    pub seq: u64,
}

pub fn canonical_node_identity_signing_bytes(fields: &NodeIdentitySigningFields<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        160 + fields.name.len() + fields.version.len() + fields.advertised_subnets.len() * 5,
    );
    out.extend_from_slice(b"GBOX-NODE-ID-SIG-V2\0");
    out.extend_from_slice(fields.root_pub);
    out.extend_from_slice(fields.node_pub);
    out.extend_from_slice(&fields.ip.octets());
    match fields.ipv6 {
        Some(addr) => {
            out.push(1);
            out.extend_from_slice(&addr.octets());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 16]);
        }
    }
    out.extend_from_slice(&(fields.name.len() as u32).to_be_bytes());
    out.extend_from_slice(fields.name.as_bytes());
    out.extend_from_slice(&(fields.version.len() as u32).to_be_bytes());
    out.extend_from_slice(fields.version.as_bytes());
    out.extend_from_slice(&fields.offered_caps.to_be_bytes());
    out.extend_from_slice(&(fields.advertised_subnets.len() as u32).to_be_bytes());
    for net in fields.advertised_subnets {
        out.extend_from_slice(&net.network().octets());
        out.push(net.prefix_len());
    }
    out.extend_from_slice(&fields.seq.to_be_bytes());
    out
}

fn write_secret_file(path: &Path, content: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to write {}", path.display()))?;
        file.write_all(content.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_uri_round_trip_and_no_qr() {
        let root = NetworkRootFile::generate("home-lan", None).unwrap();
        let invite = root
            .to_invite(vec!["198.51.100.10:29973".to_string()])
            .unwrap();
        let uri = invite.to_uri().unwrap();
        assert!(uri.starts_with("gbox://join?v=2&p="));
        let parsed = InvitePayload::from_uri(&uri).unwrap();
        assert_eq!(parsed, invite);
        assert_eq!(parsed.root_pub, root.root_pub);
    }

    #[test]
    fn deterministic_v4_and_ula_v6_respect_pool_boundaries() {
        let root_a = NetworkRootFile::generate("net-a", None).unwrap();
        let root_b = NetworkRootFile::generate("net-b", None).unwrap();
        let v4_a = root_a.ip_prefix_v4;
        let v4_b = root_b.ip_prefix_v4;
        let main_cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let conflict_pool = conflict_mapping_pool();

        assert!(main_cgnat.contains(&v4_a.network()));
        assert!(!conflict_pool.contains(&v4_a.network()));
        assert!(main_cgnat.contains(&v4_b.network()));
        assert!(!conflict_pool.contains(&v4_b.network()));
        assert_ne!(v4_a, v4_b);

        let node = NodeKeypair::generate().unwrap();
        let n0 =
            derive_node_v4_with_probe(&root_a.root_pub.0, &node.public_id().0, v4_a, 0).unwrap();
        let n0_again =
            derive_node_v4_with_probe(&root_a.root_pub.0, &node.public_id().0, v4_a, 0).unwrap();
        let n1 =
            derive_node_v4_with_probe(&root_a.root_pub.0, &node.public_id().0, v4_a, 1).unwrap();
        assert_eq!(n0, n0_again);
        assert_ne!(n0, n1);
        assert!(v4_a.contains(&n0.ip()));
        assert!(v4_a.contains(&n1.ip()));

        let ula = root_a.ula_prefix_v6;
        assert_eq!(ula.prefix_len(), 64);
        assert_eq!(ula.network().octets()[0], 0xfd);
        let node_v6 = derive_node_v6_ula(&root_a.root_pub.0, &node.public_id().0, ula);
        assert!(ula.contains(&node_v6));
        assert_eq!(node_v6.octets()[8] & 0x02, 0);
    }

    #[test]
    fn ed25519_node_signature_and_data_key_separation() {
        let root = NetworkRootFile::generate("mesh", None).unwrap();
        let node = NodeKeypair::generate().unwrap();
        let ip = Ipv4Addr::new(100, 64, 1, 10);
        let ipv6 = Some(derive_node_v6_ula(
            &root.root_pub.0,
            &node.public_id().0,
            root.ula_prefix_v6,
        ));
        let subnets = ["192.168.10.0/24".parse().unwrap()];
        let msg = canonical_node_identity_signing_bytes(&NodeIdentitySigningFields {
            root_pub: &root.root_pub.0,
            node_pub: &node.public_id().0,
            ip,
            ipv6,
            name: "laptop",
            version: "0.1.0",
            offered_caps: 0b11,
            advertised_subnets: &subnets,
            seq: 1,
        });
        let sig = node.sign(&msg);
        verify_ed25519(&node.public_id().0, &msg, &sig).unwrap();

        let tampered = canonical_node_identity_signing_bytes(&NodeIdentitySigningFields {
            root_pub: &root.root_pub.0,
            node_pub: &node.public_id().0,
            ip: Ipv4Addr::new(100, 64, 1, 11),
            ipv6,
            name: "laptop",
            version: "0.1.0",
            offered_caps: 0b11,
            advertised_subnets: &subnets,
            seq: 1,
        });
        assert!(verify_ed25519(&node.public_id().0, &tampered, &sig).is_err());

        let psk = root.network_psk().unwrap();
        let k1 = derive_data_plane_key(&root.root_pub.0, &psk, None);
        let k2 = derive_data_plane_key(&root.root_pub.0, &psk, Some("secret"));
        assert_ne!(k1, k2);
    }
}
