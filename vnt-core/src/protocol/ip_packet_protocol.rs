/*
   0                                            15                                              31
   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5  6  7  8  9  0  1
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   | 1 |    msg_type(7)  |max ttl(4) |curr ttl(4)| C | G | F | E |        reserve(12)             |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                                            seq(32)                                          |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                                         src ID(32)                                          |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                                         dest ID(32)                                         |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  |                                         payload(n)                                          |
  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
#![allow(dead_code)]
use crate::protocol::transmission::TransmissionBytes;
use bytes::{Bytes, BytesMut};
use std::io;
use zerocopy::byteorder::{NetworkEndian, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Debug, FromBytes, IntoBytes, Unaligned, KnownLayout, Immutable)]
#[repr(C)]
pub struct NetHeader {
    /// Byte 0: bit7 = 1, bit0..6 = msg_type
    pub type_byte: u8,
    /// Byte 1: high 4 = max ttl, low 4 = curr ttl
    pub ttl_byte: u8,
    /// Byte 2: C(0x80) | G(0x40) | F(0x20) | ETHERNET(0x10) | reserve
    pub flags_byte: u8,
    /// Byte 3: reserve
    pub _reserved: u8,

    pub seq: U32<NetworkEndian>,
    pub src_id: U32<NetworkEndian>,
    pub dest_id: U32<NetworkEndian>,
    /// Bytes 16..24: 虚拟网络短标识标签 SHA256("GBOX-NET-TAG-V2\0" || root_pub)[..8]
    pub network_tag: [u8; 8],
}
const COMPRESSED: u8 = 0x80;
const GATEWAY: u8 = 0x40;
const FEC: u8 = 0x20;
const ETHERNET: u8 = 0x10;
impl NetHeader {
    #[inline]
    pub fn msg_type(&self) -> u8 {
        self.type_byte & 0x7F
    }

    #[inline]
    pub fn set_msg_type(&mut self, msg_type: u8) {
        self.type_byte = (msg_type & 0x7F) | 0x80;
    }

    #[inline]
    pub fn max_ttl(&self) -> u8 {
        self.ttl_byte >> 4
    }

    #[inline]
    pub fn curr_ttl(&self) -> u8 {
        self.ttl_byte & 0x0F
    }

    #[inline]
    pub fn set_ttl(&mut self, max: u8, curr: u8) {
        self.ttl_byte = (max << 4) | (curr & 0x0F);
    }

    #[inline]
    pub fn decr_ttl(&mut self) {
        let curr = self.curr_ttl();
        if curr == 0 {
            return;
        }
        self.ttl_byte = (self.ttl_byte & 0xF0) | (curr - 1);
    }

    fn set_flag(&mut self, mask: u8, val: bool) {
        if val {
            self.flags_byte |= mask;
        } else {
            self.flags_byte &= !mask;
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum MsgType {
    Turn = 1,
    Broadcast = 2,
    TargetBroadcast = 4,

    Ping = 5,
    Pong = 6,

    PunchStart1 = 9,
    PunchStart2 = 10,
    PunchReq = 11,
    PunchRes = 12,

    Quic = 17,
    DirectConnectReq = 20,
    DirectConnectRes = 21,

    NodeAnnouncement = 29,
    DestinationUnreachable = 30,
    GovernanceUpdate = 31,
    DnsQuery = 32,
    DnsResponse = 33,
}
impl From<MsgType> for u8 {
    fn from(val: MsgType) -> Self {
        val as u8
    }
}

impl TryFrom<u8> for MsgType {
    type Error = io::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        let val = match value {
            1 => MsgType::Turn,
            2 => MsgType::Broadcast,
            4 => MsgType::TargetBroadcast,

            5 => MsgType::Ping,
            6 => MsgType::Pong,

            9 => MsgType::PunchStart1,
            10 => MsgType::PunchStart2,
            11 => MsgType::PunchReq,
            12 => MsgType::PunchRes,

            17 => MsgType::Quic,
            20 => MsgType::DirectConnectReq,
            21 => MsgType::DirectConnectRes,
            29 => MsgType::NodeAnnouncement,
            30 => MsgType::DestinationUnreachable,
            31 => MsgType::GovernanceUpdate,
            32 => MsgType::DnsQuery,
            33 => MsgType::DnsResponse,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid msg type:{value}"),
                ));
            }
        };
        Ok(val)
    }
}

pub const HEAD_LENGTH: usize = std::mem::size_of::<NetHeader>();

pub struct NetPacket<B> {
    buffer: B,
}
impl<B: AsRef<[u8]>> NetPacket<B> {
    pub fn new(buffer: B) -> io::Result<NetPacket<B>> {
        if buffer.as_ref().len() < HEAD_LENGTH {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(NetPacket { buffer })
    }
    pub fn buffer(&self) -> &[u8] {
        self.buffer.as_ref()
    }
    pub fn into_buffer(self) -> B {
        self.buffer
    }
    pub fn source_buf(&self) -> &B {
        &self.buffer
    }
    pub fn msg_type(&self) -> io::Result<MsgType> {
        (self.buffer.as_ref()[0] & 0x7F).try_into()
    }
    pub fn max_ttl(&self) -> u8 {
        self.buffer.as_ref()[1] >> 4
    }
    pub fn ttl(&self) -> u8 {
        self.buffer.as_ref()[1] & 0x0F
    }

    pub fn seq(&self) -> u32 {
        let buf = self.buffer.as_ref();
        u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]])
    }

    pub fn src_id(&self) -> u32 {
        let buf = self.buffer.as_ref();
        u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]])
    }

    pub fn dest_id(&self) -> u32 {
        let buf = self.buffer.as_ref();
        u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]])
    }
    pub fn network_tag(&self) -> [u8; 8] {
        let buf = self.buffer.as_ref();
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&buf[16..24]);
        tag
    }
    pub fn is_compressed(&self) -> bool {
        (self.buffer.as_ref()[2] & COMPRESSED) != 0
    }
    pub fn is_gateway(&self) -> bool {
        (self.buffer.as_ref()[2] & GATEWAY) != 0
    }
    pub fn is_fec(&self) -> bool {
        (self.buffer.as_ref()[2] & FEC) != 0
    }
    pub fn is_ethernet(&self) -> bool {
        (self.buffer.as_ref()[2] & ETHERNET) != 0
    }
    pub fn head(&self) -> &[u8] {
        &self.buffer.as_ref()[..HEAD_LENGTH]
    }
    pub fn payload(&self) -> &[u8] {
        &self.buffer.as_ref()[HEAD_LENGTH..]
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> NetPacket<B> {
    pub fn set_msg_type(&mut self, msg_type: MsgType) {
        self.buffer.as_mut()[0] = (u8::from(msg_type) & 0x7F) | 0x80;
    }

    pub fn decr_ttl(&mut self) {
        let ttl_byte = &mut self.buffer.as_mut()[1];
        let current = *ttl_byte & 0x0F;
        if current != 0 {
            *ttl_byte = (*ttl_byte & 0xF0) | (current - 1);
        }
    }

    pub fn set_ttl(&mut self, ttl: u8) {
        self.buffer.as_mut()[1] = (ttl << 4) | (ttl & 0x0F);
    }

    pub fn set_seq(&mut self, seq: u32) {
        self.buffer.as_mut()[4..8].copy_from_slice(&seq.to_be_bytes());
    }

    pub fn set_src_id(&mut self, id: u32) {
        self.buffer.as_mut()[8..12].copy_from_slice(&id.to_be_bytes());
    }

    pub fn set_dest_id(&mut self, id: u32) {
        self.buffer.as_mut()[12..16].copy_from_slice(&id.to_be_bytes());
    }
    pub fn set_network_tag(&mut self, tag: [u8; 8]) {
        self.buffer.as_mut()[16..24].copy_from_slice(&tag);
    }

    fn set_flag(&mut self, mask: u8, value: bool) {
        let flags = &mut self.buffer.as_mut()[2];
        if value {
            *flags |= mask;
        } else {
            *flags &= !mask;
        }
    }

    pub fn set_compressed_flag(&mut self, compressed: bool) {
        self.set_flag(COMPRESSED, compressed);
    }
    pub fn set_gateway_flag(&mut self, gateway: bool) {
        self.set_flag(GATEWAY, gateway);
    }
    pub fn set_fec_flag(&mut self, fec: bool) {
        self.set_flag(FEC, fec);
    }
    pub fn set_ethernet_flag(&mut self, ethernet: bool) {
        self.set_flag(ETHERNET, ethernet);
    }

    pub fn set_payload(&mut self, data: &[u8]) -> io::Result<()> {
        let buf = self.buffer.as_mut();
        if buf.len() < HEAD_LENGTH + data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid message length",
            ));
        }
        buf[HEAD_LENGTH..HEAD_LENGTH + data.len()].copy_from_slice(data);
        Ok(())
    }
    pub fn head_mut(&mut self) -> &mut [u8] {
        &mut self.buffer.as_mut()[..HEAD_LENGTH]
    }
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buffer.as_mut()[HEAD_LENGTH..]
    }
    pub fn source_buf_mut(&mut self) -> &mut B {
        &mut self.buffer
    }
}

impl Clone for NetPacket<Bytes> {
    fn clone(&self) -> Self {
        NetPacket {
            buffer: self.buffer.clone(),
        }
    }
}

impl NetPacket<BytesMut> {
    pub fn into_bytes(self) -> NetPacket<Bytes> {
        NetPacket {
            buffer: self.buffer.freeze(),
        }
    }
}

impl NetPacket<TransmissionBytes> {
    pub fn into_bytes(self) -> NetPacket<Bytes> {
        NetPacket {
            buffer: self.buffer.into_bytes().freeze(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg_type_round_trip() {
        let all = [
            MsgType::Turn,
            MsgType::Broadcast,
            MsgType::TargetBroadcast,
            MsgType::Ping,
            MsgType::Pong,
            MsgType::PunchStart1,
            MsgType::PunchStart2,
            MsgType::PunchReq,
            MsgType::PunchRes,
            MsgType::Quic,
            MsgType::DirectConnectReq,
            MsgType::DirectConnectRes,
            MsgType::NodeAnnouncement,
            MsgType::DestinationUnreachable,
            MsgType::GovernanceUpdate,
            MsgType::DnsQuery,
            MsgType::DnsResponse,
        ];
        for msg_type in all {
            let byte = u8::from(msg_type);
            assert_eq!(
                MsgType::try_from(byte).unwrap(),
                msg_type,
                "round trip failed for {msg_type:?} ({byte})"
            );
        }
        // 未分配或已删除的取值必须报错
        for invalid in [
            0u8, 3, 7, 8, 13, 14, 15, 18, 19, 22, 23, 24, 25, 26, 27, 28, 34, 35,
        ] {
            assert!(
                MsgType::try_from(invalid).is_err(),
                "{invalid} should be rejected"
            );
        }
    }

    #[test]
    fn ethernet_flag_round_trip() {
        let mut packet = NetPacket::new(BytesMut::from(&[0u8; HEAD_LENGTH][..])).unwrap();
        assert!(!packet.is_ethernet());
        packet.set_ethernet_flag(true);
        assert!(packet.is_ethernet());
        packet.set_fec_flag(true);
        assert!(packet.is_ethernet());
        packet.set_ethernet_flag(false);
        assert!(!packet.is_ethernet());
        assert!(packet.is_fec());
    }
}
