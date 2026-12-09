use std::net::IpAddr;
use std::ops::Range;

use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet};

pub(super) struct IpPacket {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: IpProtocol,
    pub payload: Range<usize>,
}

impl IpPacket {
    pub(super) fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                if ip.header_len() < 20 || ip.more_frags() || ip.frag_offset() != 0 {
                    return None;
                }
                Some(Self {
                    source: ip.src_addr().into(),
                    destination: ip.dst_addr().into(),
                    protocol: ip.next_header(),
                    payload: usize::from(ip.header_len())..usize::from(ip.total_len()),
                })
            }
            6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                // Only base IPv6 headers with TCP or UDP next are dispatched. In
                // particular, fragments are never handed to either transport.
                Some(Self {
                    source: ip.src_addr().into(),
                    destination: ip.dst_addr().into(),
                    protocol: ip.next_header(),
                    payload: 40..40 + usize::from(ip.payload_len()),
                })
            }
            _ => None,
        }
    }
}
