pub(crate) use crate::protocol::control_message::proto::SelectiveBroadcast;
use bytes::Bytes;
use std::net::Ipv4Addr;

mod proto {
    include!(concat!(env!("OUT_DIR"), "/protocol.control_message.rs"));
}

impl SelectiveBroadcast {
    pub fn new(ips: &[Ipv4Addr], data: Bytes) -> Self {
        SelectiveBroadcast {
            ips: ips.iter().map(|v| (*v).into()).collect(),
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProtoToBytesMut;
    use prost::Message;

    #[test]
    fn selective_broadcast_keeps_payload_reference_counted() {
        let data = bytes::Bytes::from_static(b"inner packet");
        let original_ptr = data.as_ptr();
        let message = SelectiveBroadcast::new(&[Ipv4Addr::new(10, 0, 0, 2)], data);
        assert_eq!(message.data.as_ptr(), original_ptr);

        let encoded = message.encode_bytes_mut().freeze();
        let start = encoded.as_ptr() as usize;
        let end = start + encoded.len();
        let decoded = SelectiveBroadcast::decode(encoded).unwrap();
        let decoded_ptr = decoded.data.as_ptr() as usize;
        assert!(decoded_ptr >= start && decoded_ptr < end);
        assert_eq!(decoded.data.as_ref(), b"inner packet");
    }
}
