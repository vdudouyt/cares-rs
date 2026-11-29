use arrayvec::ArrayVec;
use std::net::IpAddr;
use std::ops::Deref;

use crate::mem::{CString, String};
#[cfg(test)]
use crate::mem::BufMut;

/// DNS label segments per name ("www.example.com" = 3). IPv6 reverse DNS
/// (ip6.arpa) needs up to 34.
const MAX_LABEL_PARTS: usize = 40;

pub type LabelVec<'a> = ArrayVec<&'a [u8], MAX_LABEL_PARTS>;

#[derive(Clone, Debug)]
pub struct SliceBuf<'a> {
    data: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> SliceBuf<'a> {
    pub fn new(data: &'a [u8]) -> Self { Self { data, pos: 0 } }
    pub fn remaining(&self) -> usize { self.data.len() - self.pos }
    #[cfg(test)]
    pub fn chunk(&self) -> &'a [u8] { &self.data[self.pos..] }

    pub fn get_u8(&mut self) -> Option<u8> {
        let val = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(val)
    }

    pub fn get_u16(&mut self) -> Option<u16> {
        let hi = *self.data.get(self.pos)? as u16;
        let lo = *self.data.get(self.pos + 1)? as u16;
        self.pos += 2;
        Some((hi << 8) | lo)
    }

    pub fn get_u32(&mut self) -> Option<u32> {
        let b0 = *self.data.get(self.pos)? as u32;
        let b1 = *self.data.get(self.pos + 1)? as u32;
        let b2 = *self.data.get(self.pos + 2)? as u32;
        let b3 = *self.data.get(self.pos + 3)? as u32;
        self.pos += 4;
        Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
    }

    pub fn get_slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos + n;
        if end > self.data.len() { return None; }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    pub fn get_str(&mut self, n: usize) -> Option<&'a str> {
        let slice = self.get_slice(n)?;
        std::str::from_utf8(slice).ok()
    }
}

#[derive(Debug, PartialEq)]
pub struct DnsHeader {
    pub transaction_id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn parse(buf: &mut SliceBuf<'_>) -> Option<DnsHeader> {
        let h = DnsHeader {
            transaction_id: buf.get_u16()?,
            flags:   buf.get_u16()?,
            qdcount: buf.get_u16()?,
            ancount: buf.get_u16()?,
            nscount: buf.get_u16()?,
            arcount: buf.get_u16()?,
        };
        Some(h)
    }

    #[cfg(test)]
    #[allow(unused_must_use)]
    pub fn write<B: BufMut>(&self, b: &mut B) {
        b.put_u16(self.transaction_id);
        b.put_u16(self.flags);
        b.put_u16(self.qdcount);
        b.put_u16(self.ancount);
        b.put_u16(self.nscount);
        b.put_u16(self.arcount);
    }
}

#[derive(Debug, PartialEq, Clone)]
pub struct DnsQuery<'a> {
    pub name: LabelVec<'a>,
    pub qtype: u16,
    pub qclass: u16,
}

impl<'a> DnsQuery<'a> {
    #[cfg(test)]
    pub fn new(domain: &'a str, qtype: u16, qclass: u16) -> DnsQuery<'a> {
        DnsQuery {
            name: domain.split('.').map(str::as_bytes).collect(),
            qtype,
            qclass
        }
    }
    pub fn parse(buf: &mut SliceBuf<'a>) -> Option<DnsQuery<'a>> {
        let label = DnsLabel::parse(buf)?;
        let qtype = buf.get_u16()?;
        let qclass = buf.get_u16()?;
        Some(DnsQuery { name: label.name, qtype, qclass })
    }
    #[cfg(test)]
    #[allow(unused_must_use)]
    pub fn write<B: BufMut>(&self, b: &mut B) {
        for label in &self.name {
            b.put_u8(label.len() as u8);
            b.put_slice(label);
        }
        b.put_u8(0);
        b.put_u16(self.qtype);
        b.put_u16(self.qclass);
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct DnsLabel<'a> {
    pub name: LabelVec<'a>,
    pub offset: Option<u16>,
}

impl<'a> DnsLabel<'a> {
    #[cfg(test)]
    pub fn new(name: &[&'a str], offset: Option<u16>) -> DnsLabel<'a> {
        let mut v = LabelVec::new();
        for &s in name { v.push(s.as_bytes()); }
        DnsLabel { name: v, offset }
    }
    pub fn parse(buf: &mut SliceBuf<'a>) -> Option<DnsLabel<'a>> {
        let saved_pos = buf.pos;
        let mut name = LabelVec::new();
        let mut offset: Option<u16> = None;

        loop {
            let Some(len) = buf.get_u8() else { buf.pos = saved_pos; return None; };
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                // Compression pointer: top two bits are 11.
                let high_byte = len & 0x3f;
                let Some(low_byte) = buf.get_u8() else { buf.pos = saved_pos; return None; };
                offset = Some(((high_byte as u16) << 8) | (low_byte as u16));
                break;
            }
            if len & 0xc0 != 0 {
                // Top bits 01/10 are neither a label nor a pointer.
                buf.pos = saved_pos;
                return None;
            }
            if len > 63 {
                buf.pos = saved_pos;
                return None;
            }

            let Some(s) = buf.get_slice(len as usize) else { buf.pos = saved_pos; return None; };
            if name.try_push(s).is_err() { buf.pos = saved_pos; return None; }
        }

        Some(DnsLabel { name, offset })
    }
    pub(crate) fn build_string(
        &self,
        main_buf: &[u8],
    ) -> Result<String, crate::core::AresError> {
        let mut result = String::new_in(crate::mem::allocator());
        self.write_to(main_buf, &mut result)?;
        Ok(result)
    }

    /// Render into caller-provided storage; traversing labels never allocates.
    pub(crate) fn write_to(&self, packet: &[u8], out: &mut impl std::fmt::Write) -> Result<(), crate::core::AresError> {
        use crate::ffi::error::{ARES_EBADRESP, ARES_ENOMEM};
        let suffix = self.offset.map(|off| {
            crate::core::wire_name::Name::parse(packet, &mut usize::from(off)).ok_or(ARES_EBADRESP)
        }).transpose()?;
        let labels = self.name.iter().copied().chain(suffix.into_iter().flat_map(|n| n.labels()));
        for (i, label) in labels.enumerate() {
            if i != 0 { out.write_char('.').map_err(|_| ARES_ENOMEM)?; }
            for &b in label {
                if !(0x20..=0x7e).contains(&b) {
                    write!(out, "\\{b:03}").map_err(|_| ARES_ENOMEM)?;
                } else {
                    if matches!(b, b'"' | b'.' | b';' | b'\\' | b'(' | b')' | b'@' | b'$') {
                        out.write_char('\\').map_err(|_| ARES_ENOMEM)?;
                    }
                    out.write_char(b as char).map_err(|_| ARES_ENOMEM)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn try_cstring(&self, packet: &[u8]) -> Result<crate::mem::CString, i32> {
        let mut out = crate::mem::String::new_in(crate::mem::allocator());
        self.write_to(packet, &mut out).map_err(|e| e.code())?;
        crate::mem::CString::from_string(out.as_str()).map_err(|e| e.code())
    }
    /// `build_string` as a C string; an embedded NUL is `ARES_EBADRESP`.
    pub(crate) fn build_cstring(
        &self,
        main_buf: &[u8],
    ) -> Result<CString, crate::core::AresError> {
        CString::new(self.build_string(main_buf)?.as_bytes())
    }
}

impl RRParser<'_> for CString {
    fn parse_rr(answer: &DnsAnswer<'_>) -> Option<CString> {
        let mut buf = SliceBuf::new(answer.data);
        let name = DnsLabel::parse(&mut buf)?;
        // A compression pointer is relative to the start of the DNS message,
        // which this impl cannot see (only the RRDATA slice is available).
        // Refuse compressed names rather than resolve them against the wrong
        // base; callers that need pointer support use the `DnsLabel` parsers,
        // which expand against the full message later.
        if name.offset.is_some() {
            return None;
        }
        name.build_cstring(answer.data).ok()
    }
}

#[derive(Debug, PartialEq)]
pub struct DnsAnswer<'a> {
    pub name: DnsLabel<'a>,
    pub record_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: &'a [u8],
}

impl<'a> DnsAnswer<'a> {
    pub fn parse(buf: &mut SliceBuf<'a>) -> Option<DnsAnswer<'a>> {
        let name = DnsLabel::parse(buf)?;
        let record_type = buf.get_u16()?;
        let class = buf.get_u16()?;
        let ttl = buf.get_u32()?;
        let data_length = buf.get_u16()? as usize;
        let data = buf.get_slice(data_length)?;
        Some(DnsAnswer { name, record_type, class, ttl, data })
    }
}

/// Test-only whole-frame helper; the hot path parses sections directly.
#[cfg(test)]
#[derive(Debug, PartialEq)]
pub struct DnsFrame<'a> {
    pub transaction_id: u16,
    pub flags: u16,
    pub queries: Vec<DnsQuery<'a>>,
    pub answers: Vec<DnsAnswer<'a>>,
}

#[cfg(test)]
impl<'a> DnsFrame<'a> {
    pub fn parse(buf: &mut SliceBuf<'a>) -> Option<DnsFrame<'a>> {
        let header = DnsHeader::parse(buf)?;
        let mut queries: Vec<DnsQuery<'a>> = Vec::with_capacity(header.qdcount as usize);
        let mut answers: Vec<DnsAnswer<'a>> = Vec::with_capacity(header.ancount as usize);
        for _ in 0..header.qdcount {
            queries.push(DnsQuery::parse(buf)?);
        }
        for _ in 0..header.ancount {
            answers.push(DnsAnswer::parse(buf)?);
        }
        Some(DnsFrame { transaction_id: header.transaction_id, flags: header.flags, queries, answers })
    }
    pub fn write<B: BufMut>(&self, b: &mut B) {
        let header = DnsHeader {
            transaction_id: self.transaction_id,
            flags: self.flags,
            qdcount: self.queries.len() as u16,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        };
        header.write(b);
        for query in &self.queries {
            query.write(b);
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct MxReply<'a> {
    pub priority: u16,
    pub label: DnsLabel<'a>,
}

pub trait Parser<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<Self> where Self: Sized;
}

impl<'a> Parser<'a> for MxReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<MxReply<'a>> {
        let priority = buf.get_u16()?;
        let label = DnsLabel::parse(buf)?;
        Some(MxReply { priority, label })
    }
}

#[derive(Debug, PartialEq)]
pub struct CaaReply<'a> {
    pub critical: u32,
    pub property: &'a str,
    pub plength: u64,
    pub value: &'a str,
    pub length: u64,
}

impl<'a> Parser<'a> for CaaReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<CaaReply<'a>> {
        let flags = buf.get_u8()?;
        let tag_len = buf.get_u8()? as usize;

        let property = buf.get_str(tag_len)?;

        let val_len = buf.remaining();
        let value = buf.get_str(val_len)?;

        if tag_len == 0 {
            return None;
        }

        Some(CaaReply {
            critical: flags as u32,
            property,
            plength: tag_len as u64,
            value,
            length: val_len as u64,
        })
    }
}

/// A TXT value: the common single segment borrows the packet, while joined
/// segments own callback-backed storage.
#[derive(Debug, PartialEq)]
#[allow(dead_code)] // Constructed by the legacy TXT parser.
pub enum TxtData<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl Deref for TxtData<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        match self { Self::Borrowed(text) => text, Self::Owned(text) => text }
    }
}

#[derive(Debug, PartialEq)]
#[allow(dead_code)] // public parser type; the C TXT path consumes owned records.
pub struct TxtReply<'a> {
    pub txt: TxtData<'a>,
    pub length: usize,
}

impl<'a> Parser<'a> for TxtReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<TxtReply<'a>> {
        // Fast path: a single TXT segment (most common).
        let first = parse_prefixed_str(buf)?;
        if buf.remaining() == 0 {
            let length = first.len();
            return Some(TxtReply { txt: TxtData::Borrowed(first), length });
        }
        let mut joined = crate::mem::string_from(first).ok()?;
        while buf.remaining() > 0 {
            joined.push_str(parse_prefixed_str(buf)?).ok()?;
        }
        let length = joined.len();
        Some(TxtReply { txt: TxtData::Owned(joined), length })
    }
}

#[derive(Debug, PartialEq)]
#[allow(dead_code)] // Used by the C TXT reply builder.
pub struct TxtReplyExt<'a> {
    pub txt: &'a str,
    pub length: usize,
    pub record_start: bool,
}


impl<'a, T: Parser<'a>> RRParser<'a> for T {
    fn parse_rr(answer: &DnsAnswer<'a>) -> Option<T> {
        let mut buf = SliceBuf::new(answer.data);
        T::parse(&mut buf)
    }
}

#[derive(Debug, PartialEq)]
pub struct NaptrReply<'a> {
    pub order: u16,
    pub preference: u16,
    pub flags: &'a str,
    pub service: &'a str,
    pub regexp: &'a str,
    /// RFC 2915: the replacement is a possibly-compressed `<domain-name>`
    /// (upstream ares_parse_naptr_reply expands it against the message), not
    /// a character-string.
    pub replacement: DnsLabel<'a>,
}

fn parse_prefixed_str<'a>(buf: &mut SliceBuf<'a>) -> Option<&'a str> {
    let len = buf.get_u8()? as usize;
    buf.get_str(len)
}

impl<'a> Parser<'a> for NaptrReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<NaptrReply<'a>> {
        let order = buf.get_u16()?;
        let preference = buf.get_u16()?;
        let flags = parse_prefixed_str(buf)?;
        let service = parse_prefixed_str(buf)?;
        let regexp = parse_prefixed_str(buf)?;
        // The replacement is a domain name, resolved later against the whole
        // message (a compression pointer is relative to its start).
        let replacement = DnsLabel::parse(buf)?;

        Some(NaptrReply {
            order,
            preference,
            flags,
            service,
            regexp,
            replacement,
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct SoaReply<'a> {
    pub nsname: DnsLabel<'a>,
    pub hostmaster: DnsLabel<'a>,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minttl: u32,
}

impl<'a> Parser<'a> for SoaReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<SoaReply<'a>> {
        let nsname = DnsLabel::parse(buf)?;
        let hostmaster = DnsLabel::parse(buf)?;

        let serial = buf.get_u32()?;
        let refresh = buf.get_u32()?;
        let retry = buf.get_u32()?;
        let expire = buf.get_u32()?;
        let minttl = buf.get_u32()?;

        Some(SoaReply {
            nsname,
            hostmaster,
            serial,
            refresh,
            retry,
            expire,
            minttl,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SrvReply<'a> {
    pub host: DnsLabel<'a>,
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
}

impl<'a> Parser<'a> for SrvReply<'a> {
    fn parse(buf: &mut SliceBuf<'a>) -> Option<SrvReply<'a>> {
        let priority = buf.get_u16()?;
        let weight = buf.get_u16()?;
        let port = buf.get_u16()?;
        let host = DnsLabel::parse(buf)?;

        Some(SrvReply {
            host,
            priority,
            weight,
            port,
        })
    }
}

pub trait RRParser<'a> {
    fn parse_rr(answer: &DnsAnswer<'a>) -> Option<Self> where Self: Sized;
}

#[derive(Debug, PartialEq)]
pub struct UriReply<'a> {
    pub priority: u16,
    pub weight: u16,
    pub uri: &'a str,
    pub ttl: u32,
}

impl<'a> RRParser<'a> for UriReply<'a> {
    fn parse_rr(answer: &DnsAnswer<'a>) -> Option<UriReply<'a>> {
        let mut buf = SliceBuf::new(answer.data);
        let priority = buf.get_u16()?;
        let weight = buf.get_u16()?;

        let uri_len = buf.remaining();
        let uri = buf.get_str(uri_len)?;

        if uri_len == 0 {
            return None;
        }

        Some(UriReply {
            priority,
            weight,
            uri,
            ttl: answer.ttl
        })
    }
}

/// A single A/AAAA answer; the payload address lookups accumulate and sort.
#[derive(Debug)]
pub struct AddrRecord {
    pub ip: IpAddr,
    pub ttl: u32,
}

impl RRParser<'_> for AddrRecord {
    fn parse_rr(answer: &DnsAnswer<'_>) -> Option<Self> {
        Some(Self { ip: buf_to_ip(answer.data).ok()?, ttl: answer.ttl })
    }
}

pub fn buf_to_ip(buf: &[u8]) -> Result<IpAddr, &'static str> {
    if let Ok(v4) = <[u8; 4]>::try_from(buf) {
        return Ok(IpAddr::from(v4));
    }
    if let Ok(v6) = <[u8; 16]>::try_from(buf) {
        return Ok(IpAddr::from(v6));
    }
    Err("invalid IP byte length")
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;
    #[test]
    fn test_parse_dns_header() {
        let buf: Vec<u8> = b"\x8a\x70\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00ASDF".to_vec();
        let mut cur = SliceBuf::new(&buf);
        let expected = DnsHeader {
            transaction_id: 0x8a70,
            flags: 0x100,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0
        };
        assert_eq!(DnsHeader::parse(&mut cur), Some(expected));
        assert_eq!(cur.chunk(), b"ASDF");
    }
    #[test]
    fn test_write_dns_header() {
        let header = DnsHeader {
            transaction_id: 0x8a70,
            flags: 0x100,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0
        };
        let mut vec = crate::mem::Vec::new_in(crate::mem::allocator());
        header.write(&mut vec);
        let expected = b"\x8a\x70\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
        assert_eq!(vec, expected);
    }
    #[test]
    fn test_parse_dns_label() {
        let buf: Vec<u8> = b"\x06google\x03com\x00asdf".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), Some(DnsLabel::new(&["google", "com"], None)));
        assert_eq!(cur.chunk(), b"asdf");

        let buf: Vec<u8> = b"\x06google\x03com".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.chunk(), b"\x06google\x03com");

        let buf: Vec<u8> = b"\x06google\x03com\xc0\x0casdf".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), Some(DnsLabel::new(&["google", "com"], Some(0x0c))));
        assert_eq!(cur.chunk(), b"asdf");

        let buf: Vec<u8> = b"\xff\xffasdf".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), Some(DnsLabel::new(&[], Some(0x3fff))));
        assert_eq!(cur.chunk(), b"asdf");
    }
    #[test]
    fn test_parse_dns_label_invalid_bits() {
        // Top 2 bits = 01 (0x40) — invalid, neither label nor compression pointer
        let buf: Vec<u8> = b"\x40abcd".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0); // position restored

        // Top 2 bits = 10 (0x80) — also invalid
        let buf: Vec<u8> = b"\x80abcd".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0);

        // 0x7f = 0b01111111 — top 2 bits are 01, invalid
        let buf: Vec<u8> = b"\x7fabcd".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0);

        // Valid label followed by invalid bits
        let buf: Vec<u8> = b"\x03abc\x80xx".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0);
    }
    #[test]
    fn test_parse_dns_label_truncated_compression() {
        // Compression pointer byte without the second byte
        let buf: Vec<u8> = b"\xc0".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0);
    }
    #[test]
    fn test_parse_dns_label_truncated_label_data() {
        // Label says 5 bytes but only 3 available
        let buf: Vec<u8> = b"\x05abc".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsLabel::parse(&mut cur), None);
        assert_eq!(cur.pos, 0);
    }
    #[test]
    fn test_parse_dns_query() {
        let buf: Vec<u8> = b"\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01ASDF".to_vec();
        let mut cur = SliceBuf::new(&buf);
        assert_eq!(DnsQuery::parse(&mut cur), Some(DnsQuery::new("google.com", 1, 1)));
        assert_eq!(cur.chunk(), b"ASDF");
    }
    #[test]
    fn test_write_dns_query() {
        let question = DnsQuery::new("google.com", 1, 1);
        let mut vec = crate::mem::Vec::new_in(crate::mem::allocator());
        question.write(&mut vec);
        assert_eq!(vec, b"\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01");
    }
    #[test]
    fn test_parse_dns_answer() {
        let buf: Vec<u8> = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x8e\xfa\xb8\x8eASDF".to_vec();
        let mut cur = SliceBuf::new(&buf);
        let expected = DnsAnswer {
            name: DnsLabel::new(&[], Some(0x0c)),
            record_type: 1, // Host address
            class: 1, // IN
            ttl: 0x012c, // 5 minutes
            data: &[0x8e, 0xfa, 0xb8, 0x8e],
        };
        assert_eq!(DnsAnswer::parse(&mut cur), Some(expected));
        assert_eq!(cur.chunk(), b"ASDF");
    }
    #[test]
    fn test_parse_dns_frame() {
        let buf: Vec<u8> = b"\x8a\x70\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x8e\xfa\xb8\x8e".to_vec();
        let mut cur = SliceBuf::new(&buf);
        let query = DnsQuery::new("google.com", 1, 1);
        let answer = DnsAnswer {
            name: DnsLabel::new(&[], Some(0x0c)),
            record_type: 1, // Host address
            class: 1, // IN
            ttl: 0x012c, // 5 minutes
            data: &[0x8e, 0xfa, 0xb8, 0x8e],
        };
        let expected = DnsFrame {
            transaction_id: 0x8a70,
            flags: 0x8180,
            queries: vec![query],
            answers: vec![answer],
        };
        assert_eq!(DnsFrame::parse(&mut cur), Some(expected));
    }
    #[test]
    fn test_write_dns_frame() {
        let query = DnsQuery::new("google.com", 1, 1);
        let frame = DnsFrame {
            transaction_id: 0x8a70,
            flags: 0x100,
            queries: vec![query],
            answers: vec![],
        };
        let mut vec = crate::mem::Vec::new_in(crate::mem::allocator());
        frame.write(&mut vec);
        assert_eq!(&vec[..], b"\x8a\x70\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06\x67\x6f\x6f\x67\x6c\x65\x03\x63\x6f\x6d\x00\x00\x01\x00\x01");
    }
    #[test]
    fn test_parse_mx_response() {
        let buf: Vec<u8> = b"\x00\x14\x07\x73\x6d\x74\x70\x69\x6e\x32\xc0\x0c".to_vec();
        let mut cur = SliceBuf::new(&buf);
        let expected = MxReply { priority: 20, label: DnsLabel::new(&["smtpin2"], Some(0x0c)) };
        assert_eq!(MxReply::parse(&mut cur), Some(expected));
    }
    #[test]
    fn test_parse_txt_response() {
        let buf: Vec<u8> = b"\x04abcd".to_vec();
        let mut cur = SliceBuf::new(&buf);
        let expected = TxtReply { length: 4, txt: TxtData::Borrowed("abcd") };
        assert_eq!(TxtReply::parse(&mut cur), Some(expected));
    }

    /// The blanket `RRParser for CString` cannot see the message a
    /// compression pointer is relative to, so it must refuse names that use
    /// one instead of resolving them against the RRDATA slice (wrong base).
    #[test]
    fn cstring_parser_refuses_compressed_names() {
        let data: &[u8] = b"\x03foo\xc0\x0c";
        let answer = DnsAnswer {
            name: DnsLabel::new(&[], Some(0x0c)),
            record_type: 12,
            class: 1,
            ttl: 0,
            data,
        };
        assert!(<CString as RRParser>::parse_rr(&answer).is_none());

        // Uncompressed names still resolve.
        let answer = DnsAnswer {
            name: DnsLabel::new(&[], Some(0x0c)),
            record_type: 12,
            class: 1,
            ttl: 0,
            data: b"\x03foo\x03bar\x00",
        };
        let parsed = <CString as RRParser>::parse_rr(&answer).unwrap();
        assert_eq!(parsed.as_bytes(), b"foo.bar");
    }

    /// RFC 2915: the NAPTR replacement is a domain name — multi-label values
    /// parse as labels, and a compression pointer is preserved for expansion
    /// against the message.
    #[test]
    fn naptr_replacement_parses_as_a_domain_name() {
        // order 100, pref 10, flags "S", service "SIP+D2U", empty regexp,
        // then the replacement as a wire-format name.
        let data: &[u8] = b"\x00\x64\x00\x0a\x01S\x07SIP+D2U\x00\x07replace\x07example\x03com\x00";
        let mut cur = SliceBuf::new(data);
        let naptr = NaptrReply::parse(&mut cur).unwrap();
        assert_eq!(naptr.replacement.name.len(), 3);
        assert_eq!(naptr.replacement.offset, None);

        // A compressed replacement keeps the pointer, resolved later against
        // the full message by `try_cstring`.
        let data: &[u8] = b"\x00\x64\x00\x0a\x01S\x07SIP+D2U\x00\xc0\x0c";
        let mut cur = SliceBuf::new(data);
        let naptr = NaptrReply::parse(&mut cur).unwrap();
        assert_eq!(naptr.replacement.offset, Some(0x0c));
        // Offset 12 of the message holds "example.com".
        let message = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00";
        let cstring = naptr.replacement.try_cstring(message).unwrap();
        assert_eq!(cstring.as_bytes(), b"example.com");
    }
}
