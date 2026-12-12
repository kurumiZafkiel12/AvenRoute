//! Mihomo MRS v1. Keep provider lookups independent of the number of entries.
use ruzstd::decoding::StreamingDecoder;
use std::{
    io::{self, Read},
    net::{IpAddr, Ipv6Addr},
};
#[cfg(feature = "full")]
const MAX: usize = 32 << 20;
#[cfg(not(feature = "full"))]
const MAX: usize = 4 << 20;

#[derive(Debug)]
pub enum Set {
    Domains {
        offsets: Vec<u32>,
        labels: Vec<u8>,
        leaves: Vec<u64>,
    },
    Ranges(Vec<(IpAddr, IpAddr)>),
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or oversized MRS v1 rule set",
    )
}
fn take<'a>(s: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    s.split_off(..n).ok_or_else(invalid)
}
fn number(s: &mut &[u8]) -> io::Result<usize> {
    let n = u64::from_be_bytes(take(s, 8)?.try_into().map_err(|_| invalid())?);
    usize::try_from(n)
        .ok()
        .filter(|&x| x <= MAX)
        .ok_or_else(invalid)
}
fn words(s: &mut &[u8]) -> io::Result<Vec<u64>> {
    let n = number(s)?;
    let (chunks, _) = take(s, n * 8)?.as_chunks::<8>();
    Ok(chunks.iter().map(|w| u64::from_be_bytes(*w)).collect())
}
fn bit(words: &[u64], n: usize) -> bool {
    words.get(n / 64).is_some_and(|v| v & (1 << (n % 64)) != 0)
}
impl Set {
    #[cfg(not(feature = "full"))]
    pub fn storage(&self) -> usize {
        match self {
            Self::Domains {
                offsets,
                labels,
                leaves,
            } => offsets.capacity() * 4 + labels.capacity() + leaves.capacity() * 8,
            Self::Ranges(r) => r.capacity() * std::mem::size_of::<(IpAddr, IpAddr)>(),
        }
    }
    pub fn read(data: &[u8], behavior: &str) -> io::Result<Self> {
        let mut reader =
            // Zstd streaming encoders can declare an 8 MiB window even for small files.
            StreamingDecoder::new_with_max_window_size(data, MAX.max(8 << 20) as u64).map_err(|_| invalid())?;
        let mut buf = Vec::new();
        reader.by_ref().take(MAX as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX
            || !reader.decoder.is_finished()
            || !reader.get_ref().is_empty()
            || reader
                .decoder
                .get_checksum_from_data()
                .is_some_and(|sum| Some(sum) != reader.decoder.get_calculated_checksum())
        {
            return Err(invalid());
        }
        Self::parse(&buf, behavior)
    }
    fn parse(mut s: &[u8], behavior: &str) -> io::Result<Self> {
        if take(&mut s, 4)? != b"MRS\x01" {
            return Err(invalid());
        }
        let kind = take(&mut s, 1)?[0];
        if !matches!((kind, behavior), (0, "domain") | (1, "ipcidr")) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MRS behavior mismatch: expected domain or ipcidr",
            ));
        }
        let _count = number(&mut s)?;
        let extra = number(&mut s)?;
        take(&mut s, extra)?;
        if take(&mut s, 1)? != [1] {
            return Err(invalid());
        }
        if kind == 1 {
            let count = number(&mut s)?;
            if count == 0 || s.len() != count * 32 {
                return Err(invalid());
            }
            let mut ranges = Vec::with_capacity(count);
            for _ in 0..count {
                let mut next = || -> io::Result<IpAddr> {
                    let bytes: [u8; 16] = take(&mut s, 16)?.try_into().map_err(|_| invalid())?;
                    Ok(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
                };
                let (a, b) = (next()?, next()?);
                if a.is_ipv4() != b.is_ipv4() || a > b {
                    return Err(invalid());
                }
                ranges.push((a, b))
            }
            ranges.sort_unstable();
            // Providers can contain nested and duplicate networks. Keep the exact union.
            ranges.dedup_by(|next, prev| {
                if next.0 <= prev.1 {
                    prev.1 = prev.1.max(next.1);
                    true
                } else {
                    false
                }
            });
            return Ok(Self::Ranges(ranges));
        }
        let leaves = words(&mut s)?;
        let bitmap = words(&mut s)?;
        let n = number(&mut s)?;
        if n == 0
            || n != s.len()
            || n > 8 << 20
            || bitmap.len() != (2 * n + 1).div_ceil(64)
            || leaves.len() > (n + 1).div_ceil(64)
            || leaves.iter().all(|&x| x == 0)
            || bit(&leaves, 0)
        {
            return Err(invalid());
        }
        // In breadth-first order, each zero is an edge and each one ends a node.
        let mut offsets = Vec::with_capacity(n + 2);
        offsets.push(0);
        let mut edges = 0usize;
        for i in 0..=2 * n {
            if bit(&bitmap, i) {
                if offsets.len() > edges + 1 || offsets.len() > n + 1 {
                    return Err(invalid());
                }
                offsets.push(edges as u32);
            } else {
                edges += 1;
                if edges > n {
                    return Err(invalid());
                }
            }
        }
        if offsets.len() != n + 2 || edges != n || offsets[n + 1] as usize != n {
            return Err(invalid());
        }
        for (id, p) in offsets.windows(2).enumerate() {
            let labels = &s[p[0] as usize..p[1] as usize];
            if labels.is_empty() && !bit(&leaves, id) || labels.windows(2).any(|w| w[0] >= w[1]) {
                return Err(invalid());
            }
        }
        Ok(Self::Domains {
            offsets,
            labels: s.to_vec(),
            leaves,
        })
    }
    pub fn ip(&self, ip: IpAddr) -> bool {
        let Self::Ranges(r) = self else { return false };
        let ip = ip.to_canonical();
        r.get(r.partition_point(|&(_, end)| end < ip))
            .is_some_and(|&(start, _)| start <= ip)
    }
    pub fn domain(&self, host: &str) -> bool {
        let Self::Domains {
            offsets,
            labels,
            leaves,
        } = self
        else {
            return false;
        };
        if host.is_empty() || host.len() > 253 {
            return false;
        }
        let h = host.as_bytes();
        let mut pending = vec![(0usize, h.len())];
        while let Some((id, pos)) = pending.pop() {
            if pos == 0 {
                if bit(leaves, id) {
                    return true;
                }
                continue;
            }
            let start = offsets[id] as usize;
            let children = &labels[start..offsets[id + 1] as usize];
            let edge = |b| children.binary_search(&b).ok().map(|i| start + i + 1);
            if pos == h.len() || h[pos] == b'.' {
                if edge(b'+').is_some_and(|i| bit(leaves, i)) {
                    return true;
                }
                if let Some(next) = edge(b'*') {
                    pending.push((
                        next,
                        h[..pos]
                            .iter()
                            .rposition(|&b| b == b'.')
                            .map_or(0, |i| i + 1),
                    ));
                }
            }
            if let Some(next) = edge(h[pos - 1].to_ascii_lowercase()) {
                pending.push((next, pos - 1))
            }
        }
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_and_corruption() {
        // Two leaves: exact "a" and subdomains of "a".
        let mut b = b"MRS\x01\x00".to_vec();
        for num in [1u64, 0] {
            b.extend(num.to_be_bytes())
        }
        b.push(1);
        for num in [1u64, 10, 1, 0b1101010, 3] {
            b.extend(num.to_be_bytes())
        }
        b.extend(b"a.+");
        let set = Set::parse(&b, "domain").unwrap();
        assert!(set.domain("a") && set.domain("sub.x.a") && !set.domain("ba"));
        assert!(Set::parse(&b, "ipcidr").is_err());
        for i in 0..b.len() {
            assert!(Set::parse(&b[..i], "domain").is_err())
        }
        b[22..30].fill(255);
        assert!(Set::parse(&b, "domain").is_err());
    }
    #[test]
    fn ip_ranges() {
        let mut b = b"MRS\x01\x01".to_vec();
        for num in [3u64, 0] {
            b.extend(num.to_be_bytes())
        }
        b.push(1);
        b.extend(3u64.to_be_bytes());
        for addr in [
            "::ffff:192.0.2.3",
            "::ffff:192.0.2.9",
            "::ffff:192.0.2.4",
            "::ffff:192.0.2.5",
            "2001:db8::",
            "2001:db8::ffff",
        ] {
            b.extend(addr.parse::<Ipv6Addr>().unwrap().octets())
        }
        let s = Set::parse(&b, "ipcidr").unwrap();
        for addr in ["192.0.2.3", "192.0.2.9", "2001:db8::7"] {
            assert!(s.ip(addr.parse().unwrap()))
        }
        assert!(!s.ip("192.0.2.10".parse().unwrap()));
        b.pop();
        assert!(Set::parse(&b, "ipcidr").is_err())
    }
}

#[test]
fn local_mrs_corpus() {
    fn scan(dir: &std::path::Path, counts: &mut [usize; 3]) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                scan(&path, counts)
            } else if path.extension().is_some_and(|s| s == "mrs") {
                let data = std::fs::read(path).unwrap();
                if Set::read(&data, "domain").is_ok() {
                    counts[0] += 1
                } else if Set::read(&data, "ipcidr").is_ok() {
                    counts[1] += 1
                } else {
                    counts[2] += 1
                }
            }
        }
    }
    if let Some(dir) = std::env::var_os("AVEN_MRS_DIR") {
        let mut counts = [0; 3];
        scan(std::path::Path::new(&dir), &mut counts);
        println!(
            "MRS domain={} ipcidr={} rejected={}",
            counts[0], counts[1], counts[2]
        );
        assert!(counts[0] + counts[1] > 0);
        assert_eq!(counts[2], 0);
    }
}
