//! Parsed-reply engine for the legacy `ares_parse_*` API and lookup callbacks:
//! classify replies by rcode, follow CNAME chains, and collect typed records.

use crate::mem::{CString, Vec};

use crate::core::packets::{DnsAnswer, DnsHeader, DnsLabel, DnsQuery, RRParser, SliceBuf};
use crate::core::AresError;
use crate::core::dns_record::{class_isvalid, rec_type_isvalid};
use crate::ffi::dns_record::ARES_REC_TYPE_OPT;
use crate::ffi::error::{
    ARES_EBADNAME, ARES_EBADRESP, ARES_EFORMERR, ARES_ENODATA, ARES_ENOTFOUND, ARES_ENOTIMP, ARES_EREFUSED,
    ARES_ESERVFAIL,
};
use crate::ffi::{
    RECORD_TYPE_A, RECORD_TYPE_AAAA, RECORD_TYPE_CNAME, RECORD_TYPE_NS, RECORD_TYPE_PTR,
};

/// Expand a compressed DNS name at `start`; returns the dotted name and the
/// number of bytes the encoding occupies there.
pub fn expand_name_at(
    full_buf: &[u8],
    start: usize,
) -> Result<(CString, usize), AresError> {
    let Some(local_buf) = full_buf.get(start..) else {
        return Err(ARES_EBADNAME.into());
    };
    let mut sbuf = SliceBuf::new(local_buf);
    let label = DnsLabel::parse(&mut sbuf).ok_or(AresError::from(ARES_EBADNAME))?;
    let consumed = sbuf.pos;
    // The legacy expand_name API reports every malformed name as EBADNAME;
    // build_string uses EBADRESP for the modern DNS-record path's bad suffix.
    let name_str = label.build_string(full_buf).map_err(|e| {
        if e.code() == ARES_EBADRESP { AresError::from(ARES_EBADNAME) } else { e }
    })?;
    Ok((CString::new(name_str.as_bytes())?, consumed))
}

/// Expand a length-prefixed character-string; a body with an embedded NUL is
/// rejected because a strlen-based C consumer would silently truncate it.
/// `start` past the end is `None` (EBADSTR at the boundary), not a panic.
pub fn expand_string_at(full_buf: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let remaining = full_buf.get(start..)?;
    if remaining.is_empty() {
        return None;
    }
    let str_len = remaining[0] as usize;
    if str_len + 1 > remaining.len() {
        return None;
    }
    let str_data = &remaining[1..1 + str_len];
    if str_data.contains(&0) {
        return None;
    }
    Some((str_data, str_len + 1))
}

#[derive(Debug)]
pub struct ParsedResponse<'a> {
    pub query: DnsQuery<'a>,
    pub answers: AnswerSection<'a>,
}

/// A validated answer section. Iterating reparses borrowed views, not owned
/// records, so validation and repeated scans need no heap storage.
#[derive(Debug)]
pub struct AnswerSection<'a> { data: &'a [u8], count: usize }
impl<'a> AnswerSection<'a> {
    pub fn len(&self) -> usize { self.count }
    pub fn iter(&self) -> Answers<'a> {
        Answers { buf: SliceBuf::new(self.data), remaining: self.count }
    }
}
pub struct Answers<'a> { buf: SliceBuf<'a>, remaining: usize }
impl<'a> Iterator for Answers<'a> {
    type Item = DnsAnswer<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 { return None; }
        self.remaining -= 1;
        DnsAnswer::parse(&mut self.buf)
    }
}
impl<'a> IntoIterator for AnswerSection<'a> {
    type Item = DnsAnswer<'a>;
    type IntoIter = Answers<'a>;
    fn into_iter(self) -> Self::IntoIter { self.iter() }
}

/// One CNAME hop in answer order: `alias` is the owner and `name` the target.
/// Both are absent only for synthetic hosts-file canonical entries.
#[derive(Debug)]
pub(crate) struct CnameEntry {
    pub ttl: u32,
    pub alias: Option<CString>,
    pub name: Option<CString>,
}

#[derive(Debug)]
pub(crate) struct ParsedRRs<T> {
    pub items: Vec<T>,
    pub name: CString,
    pub aliases: Vec<CString>,
    pub cnames: Vec<CnameEntry>,
    pub _limit_ttl: Option<u32>,
}

impl<'a> ParsedResponse<'a> {
    /// Legacy parsers validate the echoed name and CNAME chain even when their
    /// output type does not use those names. Do so without materializing them.
    pub(crate) fn validate_names(&self, packet: &[u8]) -> Result<(), i32> {
        struct Sink;
        impl std::fmt::Write for Sink {
            fn write_str(&mut self, _: &str) -> std::fmt::Result { Ok(()) }
        }
        for answer in self.answers.iter().filter(|a| a.class == 1 && a.record_type == RECORD_TYPE_CNAME) {
            let target = DnsLabel::parse(&mut SliceBuf::new(answer.data)).ok_or(ARES_EBADRESP)?;
            target.write_to(packet, &mut Sink).map_err(|_| ARES_EBADRESP)?;
            answer.name.write_to(packet, &mut Sink).map_err(|_| ARES_EBADRESP)?;
        }
        Ok(())
    }

    pub(crate) fn from_buf(buf: &'a [u8]) -> Result<Self, AresError> {
        let mut sbuf = SliceBuf::new(buf);
        let header = DnsHeader::parse(&mut sbuf).ok_or(ARES_EBADRESP)?;
        match header.flags & 0x0f {
            0 => {},
            1 => return Err(ARES_EFORMERR.into()),
            2 => return Err(ARES_ESERVFAIL.into()),
            3 => return Err(ARES_ENOTFOUND.into()),
            4 => return Err(ARES_ENOTIMP.into()),
            5 => return Err(ARES_EREFUSED.into()),
            _ => return Err(ARES_ENODATA.into()),
        };
        if header.qdcount != 1 {
            return Err(ARES_EBADRESP.into());
        }
        let query = DnsQuery::parse(&mut sbuf).ok_or(ARES_EBADRESP)?;
        let answer_count = header.ancount as usize;
        if answer_count == 0 {
            return Err(ARES_ENODATA.into());
        }
        // Validate once; retain only the byte range and count. Each iteration
        // consumes >= 11 bytes, bounding work even for forged counts.
        let start = sbuf.pos;
        for _ in 0..answer_count {
            let answer = DnsAnswer::parse(&mut sbuf).ok_or(ARES_EBADRESP)?;
            // Mirror ares_dns_parse: raw/unknown types skip class validation,
            // OPT is allowed with class IN, everything else must be valid.
            if rec_type_isvalid(answer.record_type as u32, false)
                && answer.record_type != ARES_REC_TYPE_OPT
                && !class_isvalid(
                    answer.class,
                    answer.record_type as u32,
                    false,
                )
            {
                return Err(ARES_EFORMERR.into());
            }
        }
        Ok(Self {
            query,
            answers: AnswerSection { data: &buf[start..sbuf.pos], count: answer_count },
        })
    }

    pub(crate) fn process_answers<T: RRParser<'a>>(self, buf: &[u8], expected_record_type: u16) -> Result<ParsedRRs<T>, AresError> {
        // The echoed question name is untrusted and may contain any wire byte;
        // escape it before it reaches a NUL-terminated C string.
        let query_name = DnsLabel { name: self.query.name.clone(), offset: None }
            .build_string(buf)?;
        let mut name = CString::new(query_name.as_bytes())?;
        let mut items: Vec<T> = Vec::with_capacity_in(self.answers.len(), crate::mem::allocator())?;
        let mut aliases = Vec::new_in(crate::mem::allocator());
        let mut cnames = Vec::new_in(crate::mem::allocator());
        // Upstream clamps every A/AAAA TTL to the smallest CNAME TTL anywhere in
        // the answer section, regardless of record order.
        let min_cname_ttl = self
            .answers
            .iter()
            .filter(|a| {
                a.class == crate::ffi::dns_record::ARES_CLASS_IN
                    && a.record_type == RECORD_TYPE_CNAME
            })
            .map(|a| a.ttl)
            .min();
        let mut first_cname: Option<CString> = None;
        for mut answer in self.answers {
            // Only IN records affect CNAME chains, names and TTL clamps.
            if answer.class != crate::ffi::dns_record::ARES_CLASS_IN {
                continue;
            }
            if answer.record_type == RECORD_TYPE_CNAME {
                let mut cname_buf = SliceBuf::new(answer.data);
                let alias_of = DnsLabel::parse(&mut cname_buf).ok_or(AresError::from(ARES_EBADRESP))?;
                let alias_of = alias_of.build_cstring(buf)?;
                let owner = answer.name.build_cstring(buf)?;
                cnames.push(CnameEntry {
                    ttl: answer.ttl,
                    alias: Some(owner),
                    name: Some(alias_of.try_clone()?),
                })?;
                if expected_record_type != RECORD_TYPE_PTR {
                    aliases.push(name)?;
                    if first_cname.is_none() {
                        first_cname = Some(alias_of.try_clone()?);
                    }
                    name = alias_of;
                }
            }

            if answer.record_type != expected_record_type {
                continue;
            }

            if answer.record_type == RECORD_TYPE_PTR || answer.record_type == RECORD_TYPE_NS {
                let mut ptr_buf = SliceBuf::new(answer.data);
                let alias_of = DnsLabel::parse(&mut ptr_buf).ok_or(AresError::from(ARES_EBADRESP))?;
                let alias_of = alias_of.build_cstring(buf)?;
                aliases.push(alias_of.try_clone()?)?;
                if answer.record_type == RECORD_TYPE_PTR { name = alias_of; }
                continue;
            }

            if expected_record_type == RECORD_TYPE_A || expected_record_type == RECORD_TYPE_AAAA {
                if let Some(limit_ttl) = min_cname_ttl {
                    if answer.ttl > limit_ttl {
                        answer.ttl = limit_ttl;
                    }
                }
            }

            let Some(parsed) = T::parse_rr(&answer) else {
                continue;
            };
            items.push(parsed)?;
        }
        // hostent h_name is the first CNAME target, not the end of the chain.
        if matches!(expected_record_type, RECORD_TYPE_A | RECORD_TYPE_AAAA) {
            if let Some(first) = first_cname {
                name = first;
            }
        }
        Ok(ParsedRRs { items, name, aliases, cnames, _limit_ttl: min_cname_ttl })
    }
}

/// What an address-record reply must contain to count as an answer.
pub enum ReplyRequire {
    Items,
    ItemsOrAliases,
    Aliases,
}

/// Parse an address-record reply, returning ENODATA when the acceptance rule fails.
pub fn addr_reply(buf: &[u8], expected_rtype: u16, require: ReplyRequire) -> Result<ParsedRRs<crate::core::packets::AddrRecord>, AresError> {
    let res = ParsedResponse::from_buf(buf)?;
    let rrs = res.process_answers::<crate::core::packets::AddrRecord>(buf, expected_rtype)?;
    let ok = match require {
        ReplyRequire::Items => !rrs.items.is_empty(),
        ReplyRequire::ItemsOrAliases => !(rrs.items.is_empty() && rrs.aliases.is_empty()),
        ReplyRequire::Aliases => !rrs.aliases.is_empty(),
    };
    if !ok {
        return Err(ARES_ENODATA.into());
    }
    Ok(rrs)
}

/// PTR flows also report the queried address itself as a zero-TTL record.
pub fn push_synthetic_ptr(
    rrs: &mut ParsedRRs<crate::core::packets::AddrRecord>,
    ip: std::net::IpAddr,
) -> Result<(), AresError> {
    rrs.items.push(crate::core::packets::AddrRecord { ip, ttl: 0 })?;
    Ok(())
}

/// An empty typed chain succeeds if at least one RR of the type was seen;
/// otherwise EBADRESP.
pub(crate) fn empty_chain_status(success: usize) -> AresError {
    if success > 0 { crate::ffi::error::ARES_SUCCESS.into() } else { ARES_EBADRESP.into() }
}

/// ares_parse_soa_reply reports a missing SOA as EBADRESP where the generic
/// machinery says ENODATA.
pub fn soa_status(status: AresError) -> AresError {
    if status.code() == ARES_ENODATA { ARES_EBADRESP.into() } else { status }
}

#[cfg(test)]
#[allow(unused_must_use)]
mod tests {
    use super::*;

    /// Minimal one-question/one-A-answer reply with a caller-chosen RR class.
    fn a_reply(class: u16) -> Vec<u8> {
        let mut buf = Vec::new_in(crate::mem::allocator());
        buf.extend_from_slice(&[0, 1]); // id
        buf.extend_from_slice(&[0x80, 0]); // response
        buf.extend_from_slice(&[0, 1]); // qdcount
        buf.extend_from_slice(&[0, 1]); // ancount
        buf.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
        buf.extend_from_slice(&[1, b'a', 0]); // question name
        buf.extend_from_slice(&[0, 1]); // qtype A
        buf.extend_from_slice(&[0, 1]); // qclass IN
        buf.extend_from_slice(&[0xc0, 0x0c]); // answer name ptr
        buf.extend_from_slice(&[0, 1]); // type A
        buf.extend_from_slice(&class.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]); // ttl
        buf.extend_from_slice(&[0, 4, 1, 2, 3, 4]); // rdlength + rdata
        buf
    }

    #[test]
    fn valid_rr_classes_are_accepted() {
        for class in [1u16, 3, 4, 254] {
            let buf = a_reply(class);
            assert!(ParsedResponse::from_buf(&buf).is_ok(), "class {class}");
        }
    }

    #[test]
    fn invalid_rr_class_is_formerr() {
        let buf = a_reply(2);
        let err = ParsedResponse::from_buf(&buf).unwrap_err();
        assert_eq!(err.code(), ARES_EFORMERR);
    }

    #[test]
    fn expand_string_at_rejects_out_of_range_start_without_panicking() {
        // A start past the end must be None (the FFI shim maps it to
        // ARES_EBADSTR), never an out-of-bounds slice panic that would abort
        // the host process from an extern "C" frame.
        let buf = b"\x03abc".as_slice();
        assert_eq!(expand_string_at(buf, 0), Some((&b"abc"[..], 4)));
        assert_eq!(expand_string_at(buf, 4), None, "start == len has no length byte");
        assert_eq!(expand_string_at(buf, 5), None, "start > len must be rejected");
        assert_eq!(expand_string_at(buf, usize::MAX), None);
    }

    fn push_name(buf: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
    }

    /// A CNAME chain (two hops) followed by an A record. The hostent name is
    /// the first target, while the addrinfo chain retains both hops in order.
    #[test]
    fn cname_chain_records_owner_target_and_ttl() {
        let mut buf = Vec::new_in(crate::mem::allocator());
        buf.extend_from_slice(&[0, 1]); // id
        buf.extend_from_slice(&[0x80, 0]); // response
        buf.extend_from_slice(&[0, 1]); // qdcount
        buf.extend_from_slice(&[0, 3]); // ancount
        buf.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
        push_name(&mut buf, "query.example");
        buf.extend_from_slice(&[0, 1, 0, 1]); // A IN

        // query.example CNAME first.example (TTL 120)
        buf.extend_from_slice(&[0xc0, 0x0c]);
        buf.extend_from_slice(&[0, 5, 0, 1]);
        buf.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new_in(crate::mem::allocator());
        push_name(&mut rdata, "first.example");
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(&rdata);

        // first.example CNAME second.example (TTL 60)
        push_name(&mut buf, "first.example");
        buf.extend_from_slice(&[0, 5, 0, 1]);
        buf.extend_from_slice(&60u32.to_be_bytes());
        let mut rdata = Vec::new_in(crate::mem::allocator());
        push_name(&mut rdata, "second.example");
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(&rdata);

        // second.example A 1.2.3.4
        push_name(&mut buf, "second.example");
        buf.extend_from_slice(&[0, 1, 0, 1]);
        buf.extend_from_slice(&300u32.to_be_bytes());
        buf.extend_from_slice(&[0, 4, 1, 2, 3, 4]);

        let rrs = addr_reply(&buf, RECORD_TYPE_A, ReplyRequire::Items).expect("parse");
        assert_eq!(rrs.cnames.len(), 2);
        assert_eq!(rrs.cnames[0].ttl, 120);
        assert_eq!(rrs.cnames[0].alias.as_ref().map(|s| s.to_str().unwrap()), Some("query.example"));
        assert_eq!(rrs.cnames[0].name.as_ref().map(|s| s.to_str().unwrap()), Some("first.example"));
        assert_eq!(rrs.cnames[1].ttl, 60);
        assert_eq!(rrs.cnames[1].alias.as_ref().map(|s| s.to_str().unwrap()), Some("first.example"));
        assert_eq!(rrs.cnames[1].name.as_ref().map(|s| s.to_str().unwrap()), Some("second.example"));
        assert_eq!(rrs.name.to_str().unwrap(), "first.example");
        assert_eq!(rrs.items[0].ttl, 60);
    }
}
