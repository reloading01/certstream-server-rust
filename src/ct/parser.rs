use ahash::AHashSet;
use base64::{Engine, engine::general_purpose::STANDARD};
use quick_cache::sync::Cache;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::cell::RefCell;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use x509_parser::asn1_rs::{Any, Tag};
use x509_parser::der_parser::oid;
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::{
    OID_HASH_SHA1, OID_NIST_HASH_SHA256, OID_NIST_HASH_SHA384, OID_NIST_HASH_SHA512, Oid,
};
use x509_parser::prelude::*;
use x509_parser::signature_algorithm::SignatureAlgorithm;

use crate::models::{ChainCert, DomainList, Extensions, LeafCert, Subject};

// DN attribute OIDs, compared against the certificate's OIDs directly rather
// than by rendering each attribute to a string.
const OID_CN: Oid<'static> = oid!(2.5.4.3);
const OID_C: Oid<'static> = oid!(2.5.4.6);
const OID_L: Oid<'static> = oid!(2.5.4.7);
const OID_ST: Oid<'static> = oid!(2.5.4.8);
const OID_O: Oid<'static> = oid!(2.5.4.10);
const OID_OU: Oid<'static> = oid!(2.5.4.11);
const OID_EMAIL: Oid<'static> = oid!(1.2.840.113549.1.9.1);

const OID_MD2_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.2);
const OID_MD5_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.4);
const OID_SHA1_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.5);
const OID_SHA256_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.11);
const OID_SHA384_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.12);
const OID_SHA512_RSA: Oid<'static> = oid!(1.2.840.113549.1.1.13);
const OID_RSA_PSS: Oid<'static> = oid!(1.2.840.113549.1.1.10);
const OID_DSA_SHA1: Oid<'static> = oid!(1.2.840.10040.4.3);
const OID_DSA_SHA256: Oid<'static> = oid!(2.16.840.1.101.3.4.3.2);
const OID_ECDSA_SHA1: Oid<'static> = oid!(1.2.840.10045.4.1);
const OID_ECDSA_SHA256: Oid<'static> = oid!(1.2.840.10045.4.3.2);
const OID_ECDSA_SHA384: Oid<'static> = oid!(1.2.840.10045.4.3.3);
const OID_ECDSA_SHA512: Oid<'static> = oid!(1.2.840.10045.4.3.4);
const OID_ED25519: Oid<'static> = oid!(1.3.101.112);

pub struct ParsedEntry {
    pub update_type: Cow<'static, str>,
    pub leaf_cert: LeafCert,
    /// Submission timestamp: the moment the CT log issued the SCT for this entry
    /// (RFC 6962 §3.1, `TimestampedEntry.timestamp`).  Extracted from bytes 2–9
    /// of the decoded `leaf_input` as a uint64 big-endian milliseconds value and
    /// converted to seconds with millisecond precision.  This records when the
    /// certificate was submitted to and accepted by the log — not when the cert
    /// was issued or when the Merkle tree was updated.
    pub submission_timestamp: f64,
    /// Raw extra_data bytes and the offset where chain parsing should begin.
    /// Chain parsing is deferred so that duplicate certificates (caught by the
    /// dedup filter) never pay the cost of DER-parsing 2-4 chain certs.
    chain_extra_bytes: Vec<u8>,
    chain_offset: usize,
    /// Inherited from `parse_leaf_input_with_options`: chain certs honour the
    /// same `parse_extensions` choice as the leaf, so a domains_only-only
    /// deployment skips chain extension parsing too.
    parse_opts: ParseOptions,
}

impl ParsedEntry {
    /// Parse the certificate chain from the stored extra_data.
    /// Call this only after confirming the leaf cert passes dedup filtering.
    pub fn parse_chain(&self) -> Vec<Arc<ChainCert>> {
        parse_chain_from_bytes(&self.chain_extra_bytes, self.chain_offset, self.parse_opts)
    }
}

/// §1.5a: options controlling optional parser work. Construct via
/// [`ParseOptions::default`] (matches the historical [`parse_certificate`]
/// and [`parse_leaf_input`] behaviour) and tweak fields as needed.
#[derive(Debug, Clone, Copy)]
pub struct ParseOptions {
    /// If true, populate `LeafCert::as_der` with the base64-encoded DER input.
    /// Set false on chain certs (the runtime doesn't broadcast chain DERs).
    pub include_der: bool,
    /// If true, run the full extension-display-string pass (SAN, AIA, policy,
    /// AKI, SKI, KU, EKU, BasicConstraints). Setting false leaves the
    /// `Extensions` block defaulted — useful when only the `domains_only`
    /// stream is subscribed since that variant doesn't emit `extensions`.
    /// `all_domains` (which feeds the DNS list and the domains_only payload)
    /// is still populated from the SAN extension regardless of this flag.
    pub parse_extensions: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            include_der: true,
            parse_extensions: true,
        }
    }
}

/// Backwards-compat wrapper: equivalent to `parse_leaf_input_with_options`
/// with `ParseOptions::default()`. Retained as part of the public lib surface
/// for external integration tests and the fuzz harness — the bin's hot path
/// uses `parse_leaf_input_with_options` directly to honour StreamConfig.
#[allow(dead_code)]
pub fn parse_leaf_input(leaf_input: &str, extra_data: &str) -> Option<ParsedEntry> {
    parse_leaf_input_with_options(leaf_input, extra_data, ParseOptions::default())
}

pub fn parse_leaf_input_with_options(
    leaf_input: &str,
    extra_data: &str,
    opts: ParseOptions,
) -> Option<ParsedEntry> {
    let leaf_bytes = STANDARD.decode(leaf_input).ok()?;
    let extra_bytes = STANDARD.decode(extra_data).ok()?;

    if leaf_bytes.len() < 15 {
        return None;
    }

    // The length check above (< 15) guarantees at least 15 bytes, so indexing
    // into [2..10] (the 8-byte timestamp) and [10..12] (the entry type) is safe.
    // RFC 6962 MerkleTreeLeaf: byte 0 = version, byte 1 = leaf_type,
    // bytes 2–9 = uint64 big-endian timestamp (milliseconds since Unix epoch).
    let ts_ms = u64::from_be_bytes([
        leaf_bytes[2],
        leaf_bytes[3],
        leaf_bytes[4],
        leaf_bytes[5],
        leaf_bytes[6],
        leaf_bytes[7],
        leaf_bytes[8],
        leaf_bytes[9],
    ]);
    let submission_timestamp = ts_ms as f64 / 1000.0;

    let entry_type = u16::from_be_bytes([leaf_bytes[10], leaf_bytes[11]]);

    match entry_type {
        0 => parse_x509_entry(&leaf_bytes, extra_bytes, submission_timestamp, opts),
        1 => parse_precert_entry(extra_bytes, submission_timestamp, opts),
        _ => None,
    }
}

fn parse_x509_entry(
    leaf_bytes: &[u8],
    extra_bytes: Vec<u8>,
    submission_timestamp: f64,
    opts: ParseOptions,
) -> Option<ParsedEntry> {
    if leaf_bytes.len() < 15 {
        return None;
    }

    let cert_data = &leaf_bytes[12..];
    if cert_data.len() < 3 {
        return None;
    }

    let cert_len = u32::from_be_bytes([0, cert_data[0], cert_data[1], cert_data[2]]) as usize;
    if cert_data.len() < 3 + cert_len {
        return None;
    }

    let cert_bytes = &cert_data[3..3 + cert_len];
    let leaf_cert = parse_certificate_with_options(cert_bytes, opts)?;

    Some(ParsedEntry {
        update_type: Cow::Borrowed("X509LogEntry"),
        leaf_cert,
        submission_timestamp,
        chain_extra_bytes: extra_bytes,
        chain_offset: 0,
        parse_opts: opts,
    })
}

fn parse_precert_entry(
    extra_bytes: Vec<u8>,
    submission_timestamp: f64,
    opts: ParseOptions,
) -> Option<ParsedEntry> {
    // RFC 6962: extra_data for precert contains:
    // - 3 bytes: pre-certificate length
    // - pre-certificate (full X509 with CT poison extension)
    // - 3 bytes: certificate chain length
    // - certificate chain
    if extra_bytes.len() < 3 {
        return None;
    }

    let precert_len =
        u32::from_be_bytes([0, extra_bytes[0], extra_bytes[1], extra_bytes[2]]) as usize;

    if extra_bytes.len() < 3 + precert_len {
        return None;
    }

    let precert_bytes = &extra_bytes[3..3 + precert_len];
    let mut leaf_cert = parse_certificate_with_options(precert_bytes, opts)?;
    leaf_cert.extensions.ctl_poison_byte = true;

    let chain_offset = 3 + precert_len;

    Some(ParsedEntry {
        update_type: Cow::Borrowed("PrecertLogEntry"),
        leaf_cert,
        submission_timestamp,
        chain_extra_bytes: extra_bytes,
        chain_offset,
        parse_opts: opts,
    })
}

/// Backwards-compat wrapper: equivalent to `parse_certificate_with_options`
/// with `parse_extensions: true` and the caller's `include_der`. See
/// [`parse_leaf_input`] for the rationale on why this still exists.
#[allow(dead_code)]
pub fn parse_certificate(der_bytes: &[u8], include_der: bool) -> Option<LeafCert> {
    parse_certificate_with_options(
        der_bytes,
        ParseOptions {
            include_der,
            parse_extensions: true,
        },
    )
}

pub fn parse_certificate_with_options(der_bytes: &[u8], opts: ParseOptions) -> Option<LeafCert> {
    let (_, cert) = X509Certificate::from_der(der_bytes).ok()?;

    let mut subject = extract_name(cert.subject());
    let mut issuer = extract_name(cert.issuer());
    subject.build_aggregated();
    issuer.build_aggregated();

    let serial_number = format_serial_number(cert.serial.to_bytes_be());

    let sha1_hash = calculate_sha1(der_bytes);
    let (sha256_raw, sha256_hash) = calculate_sha256(der_bytes);
    // `fingerprint` and `sha1` are the same value; sharing one allocation
    // between them keeps a single copy per certificate.
    let fingerprint: Arc<str> = Arc::from(sha1_hash.as_str());

    let signature_algorithm = parse_signature_algorithm(&cert);
    let is_ca = cert.is_ca();

    let mut all_domains = DomainList::new();
    // Borrows from the parsed certificate rather than owning, so deduplicating
    // SANs costs nothing until a name is actually kept. Sized for the common
    // case of fewer than 16 SANs.
    let mut seen_domains: AHashSet<&str> = AHashSet::with_capacity(8);

    if let Some(ref cn) = subject.cn
        && !cn.is_empty()
        && !is_ca
    {
        seen_domains.insert(cn.as_str());
        all_domains.push(cn.clone());
    }

    let extensions = parse_extensions(
        &cert,
        &mut all_domains,
        &mut seen_domains,
        opts.parse_extensions,
    );

    let as_der = if opts.include_der {
        Some(STANDARD.encode(der_bytes))
    } else {
        None
    };

    Some(LeafCert {
        subject,
        issuer,
        serial_number,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        fingerprint,
        sha1: sha1_hash,
        sha256: sha256_hash,
        sha256_raw,
        signature_algorithm: Cow::Borrowed(signature_algorithm),
        is_ca,
        all_domains,
        as_der,
        extensions,
    })
}

/// Largest chain certificate kept for reuse. With the entry limit of
/// `CHAIN_CERTS`, this bounds what a hostile log can make the server hold.
const MAX_CACHED_CHAIN_DER: usize = 4 * 1024;

/// Chain certificates by DER: RFC 6962 entries repeat their issuers in full.
static CHAIN_CERTS: LazyLock<Cache<Box<[u8]>, Arc<ChainCert>>> = LazyLock::new(|| Cache::new(1024));

fn parse_chain_cert(der_bytes: &[u8], opts: ParseOptions) -> Option<Arc<ChainCert>> {
    // `extensions` differs without `parse_extensions`; only the default is kept.
    let cacheable = opts.parse_extensions && der_bytes.len() <= MAX_CACHED_CHAIN_DER;
    if cacheable && let Some(cert) = CHAIN_CERTS.get(der_bytes) {
        return Some(cert);
    }
    let leaf = parse_certificate_with_options(der_bytes, opts)?;
    let cert = Arc::new(ChainCert::from(leaf));
    if cacheable {
        CHAIN_CERTS.insert(der_bytes.into(), Arc::clone(&cert));
    }
    Some(cert)
}

fn parse_chain_from_bytes(
    bytes: &[u8],
    start_offset: usize,
    opts: ParseOptions,
) -> Vec<Arc<ChainCert>> {
    let mut chain = Vec::with_capacity(4);

    if bytes.len() <= start_offset + 3 {
        return chain;
    }

    // RFC 6962 §3.1 `Certificate certificate_chain<0..2^24-1>`: the 3-byte
    // prefix is the BYTE length of the chain blob, and parsing must stop
    // there. Running to `bytes.len()` instead would let a server pad
    // `extra_data` with further certificate structures past the declared
    // boundary and have them surface as part of the chain.
    let chain_byte_len = u32::from_be_bytes([
        0,
        bytes[start_offset],
        bytes[start_offset + 1],
        bytes[start_offset + 2],
    ]) as usize;
    let mut offset = start_offset + 3;
    let chain_end = offset.saturating_add(chain_byte_len).min(bytes.len());

    while offset + 3 < chain_end {
        let cert_len =
            u32::from_be_bytes([0, bytes[offset], bytes[offset + 1], bytes[offset + 2]]) as usize;
        offset += 3;

        if offset + cert_len > chain_end {
            break;
        }

        let cert_bytes = &bytes[offset..offset + cert_len];
        // Chain certs never include their DER in the broadcast payload, but
        // honour the caller's parse_extensions choice for consistency with
        // the leaf cert.
        let chain_opts = ParseOptions {
            include_der: false,
            parse_extensions: opts.parse_extensions,
        };
        chain.extend(parse_chain_cert(cert_bytes, chain_opts));

        offset += cert_len;
    }

    chain
}

/// Issuers put both UTF-8 and Latin-1 in a T61String; UTF-8 is tried first.
fn decode_name_value(value: &Any) -> Option<String> {
    let bytes = value.data;
    match value.tag() {
        Tag::BmpString if bytes.len().is_multiple_of(2) => {
            let units = bytes
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units).collect::<Result<_, _>>().ok()
        }
        Tag::UniversalString if bytes.len().is_multiple_of(4) => bytes
            .chunks_exact(4)
            .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect(),
        Tag::BmpString | Tag::UniversalString => None,
        tag => match std::str::from_utf8(bytes) {
            Ok(text) => Some(text.to_string()),
            Err(_) if tag == Tag::T61String => Some(bytes.iter().map(|&b| b as char).collect()),
            Err(_) => None,
        },
    }
}

/// Reads a DN by comparing attribute OIDs directly, rather than rendering
/// each attribute to a string first.
fn extract_name(name: &X509Name) -> Subject {
    let mut subject = Subject::default();

    for rdn in name.iter() {
        for attr in rdn.iter() {
            let oid = attr.attr_type();
            if let Some(value) = decode_name_value(attr.attr_value()) {
                if oid == &OID_CN {
                    subject.cn = Some(value);
                } else if oid == &OID_C {
                    subject.c = Some(value);
                } else if oid == &OID_L {
                    subject.l = Some(value);
                } else if oid == &OID_ST {
                    subject.st = Some(value);
                } else if oid == &OID_O {
                    subject.o = Some(value);
                } else if oid == &OID_OU {
                    subject.ou = Some(value);
                } else if oid == &OID_EMAIL {
                    subject.email_address = Some(value);
                }
            }
        }
    }

    subject
}

// §1.5b: thread-local scratch buffer for extension display-string building.
// `format!` on each SAN / AIA / policy entry was producing one fresh String
// per call with the macro-internal Vec growth pattern. Reusing a per-thread
// String + writing into it + cloning once at exact size eliminates the
// realloc churn — the clone alloc remains (we still need a heap String to
// push), but the buffer reuse avoids repeated mid-grow reallocs.
thread_local! {
    static EXT_SCRATCH: RefCell<String> = RefCell::new(String::with_capacity(128));
}

/// Push `format!(...)` output into `dest`, going through the thread-local
/// scratch to avoid the format!-macro internal realloc churn. The final
/// clone is unavoidable (dest stores owned Strings).
#[inline]
fn push_formatted<A: smallvec::Array<Item = String>>(
    dest: &mut SmallVec<A>,
    args: std::fmt::Arguments<'_>,
) {
    EXT_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        // write! into a String is infallible.
        let _ = std::fmt::Write::write_fmt(&mut *buf, args);
        dest.push(buf.clone());
    });
}

/// SAN deduplication borrows `&str` from the parsed certificate, so a
/// duplicate name costs a lookup and a new name costs one `to_string` into
/// `all_domains`.
///
/// §1.5a: `with_display_strings` controls whether to build the display-only
/// extension fields (subject_alt_name, AIA, policies, KU, EKU, AKI, SKI,
/// basicConstraints, ctl_poison_byte). When false, only `all_domains` is
/// populated from the SAN extension (still needed by the `domains_only`
/// stream); every other extension is left at its default. Deployments with
/// `full=false, lite=false, domains_only=true` therefore skip the bulk of
/// the per-cert allocation churn.
fn parse_extensions<'cert>(
    cert: &'cert X509Certificate,
    all_domains: &mut DomainList,
    seen_domains: &mut AHashSet<&'cert str>,
    with_display_strings: bool,
) -> Extensions {
    let mut ext = Extensions::default();
    // §1.5c: SmallVec with inline capacity for the common cases (most certs
    // have a handful of SANs; AIA / policy lists are typically ≤2-3 entries).
    // Spills to heap transparently for high-SAN certs.
    let mut san_parts: SmallVec<[String; 4]> = SmallVec::new();

    // SAN must always run (it feeds `all_domains` for domains_only).
    // Display strings inside the loop are gated.
    let mut add_san = |names: &[GeneralName<'cert>], mut malformed: bool| {
        for name in names {
            match name {
                GeneralName::DNSName(dns) => {
                    if seen_domains.insert(*dns) {
                        all_domains.push(dns.to_string());
                    }
                    if with_display_strings {
                        push_formatted(&mut san_parts, format_args!("DNS:{}", dns));
                    }
                }
                GeneralName::RFC822Name(email) if with_display_strings => {
                    push_formatted(&mut san_parts, format_args!("email:{}", email));
                }
                GeneralName::IPAddress(ip_bytes) if with_display_strings => {
                    if let Some(ip) = parse_ip_address(ip_bytes) {
                        push_formatted(&mut san_parts, format_args!("IP Address:{}", ip));
                    }
                }
                GeneralName::Invalid(..) => malformed = true,
                _ => {}
            }
        }
        if malformed {
            metrics::counter!("certstream_malformed_san_total").increment(1);
        }
    };

    for extension in cert.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => add_san(&san.general_names, false),
            ParsedExtension::ParseError { .. } if extension.oid == OID_X509_EXT_SAN => {
                add_san(&read_general_names(extension.value), true);
            }
            // All remaining extension types are display-only — skip when
            // the caller has signalled no display strings are needed.
            _ if !with_display_strings => {}
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(key_id) = &aki.key_identifier {
                    ext.authority_key_identifier = Some(format_key_id(key_id.0));
                }
            }
            ParsedExtension::SubjectKeyIdentifier(ski) => {
                ext.subject_key_identifier = Some(format_key_id(ski.0));
            }
            ParsedExtension::KeyUsage(ku) => {
                ext.key_usage = Some(key_usage_to_string(ku));
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                ext.extended_key_usage = Some(extended_key_usage_to_string(eku));
            }
            ParsedExtension::BasicConstraints(bc) => {
                let ca_str = if bc.ca {
                    "CA:TRUE".to_string()
                } else {
                    "CA:FALSE".to_string()
                };
                ext.basic_constraints = Some(ca_str);
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                let mut aia_parts: SmallVec<[String; 2]> = SmallVec::new();
                for desc in &aia.accessdescs {
                    if let GeneralName::URI(uri) = &desc.access_location {
                        push_formatted(&mut aia_parts, format_args!("URI:{}", uri));
                    }
                }
                if !aia_parts.is_empty() {
                    ext.authority_info_access = Some(aia_parts.join(", "));
                }
            }
            ParsedExtension::CertificatePolicies(policies) => {
                let mut policy_strs: SmallVec<[String; 2]> = SmallVec::new();
                for policy in policies.iter() {
                    push_formatted(
                        &mut policy_strs,
                        format_args!("Policy: {}\n", policy.policy_id),
                    );
                }
                if !policy_strs.is_empty() {
                    ext.certificate_policies = Some(policy_strs.concat());
                }
            }
            ParsedExtension::UnsupportedExtension { oid } if oid == &OID_X509_EXT_CT_POISON => {
                ext.ctl_poison_byte = true;
            }
            _ => {}
        }
    }

    if with_display_strings && !san_parts.is_empty() {
        ext.subject_alt_name = Some(san_parts.join(", "));
    }

    ext
}

/// Names of a SAN that does not parse as a whole, up to the first element
/// whose length is broken. An element that is not a GeneralName is skipped.
fn read_general_names(extension_value: &[u8]) -> Vec<GeneralName<'_>> {
    let mut names = Vec::new();
    let mut rest = match Any::from_der(extension_value) {
        Ok((_, value)) if value.tag() == Tag::Sequence => value.data,
        _ => return names,
    };
    while let Ok((after, element)) = Any::from_der(rest) {
        names.extend(GeneralName::try_from(element));
        rest = after;
    }
    names
}

fn parse_ip_address(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => {
            let ip: IpAddr = std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into();
            Some(ip.to_string())
        }
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            let ip: IpAddr = std::net::Ipv6Addr::from(arr).into();
            Some(ip.to_string())
        }
        _ => None,
    }
}

fn format_key_id(key_id: &[u8]) -> String {
    let mut result = String::with_capacity(6 + key_id.len() * 3);
    result.push_str("keyid:");
    for (i, b) in key_id.iter().enumerate() {
        if i > 0 {
            result.push(':');
        }
        let _ = write!(result, "{:02x}", b);
    }
    result
}

fn format_serial_number(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut serial_number = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(serial_number, "{:02X}", b);
    }
    serial_number
}

fn calculate_sha1(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = String::with_capacity(32 * 3);
    for (i, b) in result.iter().enumerate() {
        if i > 0 {
            hash.push(':');
        }
        let _ = write!(hash, "{:02X}", b);
    }
    hash
}

/// Returns the digest twice: raw bytes, which `DedupFilter` keys on without
/// allocating, and the colon-hex form the wire format carries.
fn calculate_sha256(data: &[u8]) -> ([u8; 32], String) {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let raw: [u8; 32] = result.into();
    let mut hash = String::with_capacity(32 * 3);
    for (i, b) in raw.iter().enumerate() {
        if i > 0 {
            hash.push(':');
        }
        let _ = write!(hash, "{:02X}", b);
    }
    (raw, hash)
}

/// Maps the signature OID to a static name, so neither the OID nor the result
/// is rendered to an owned string per certificate.
fn parse_signature_algorithm(cert: &X509Certificate) -> &'static str {
    let oid = &cert.signature_algorithm.algorithm;
    if oid == &OID_SHA256_RSA {
        "sha256, rsa"
    } else if oid == &OID_ECDSA_SHA256 {
        "ecdsa, sha256"
    } else if oid == &OID_SHA384_RSA {
        "sha384, rsa"
    } else if oid == &OID_SHA512_RSA {
        "sha512, rsa"
    } else if oid == &OID_SHA1_RSA {
        "sha1, rsa"
    } else if oid == &OID_RSA_PSS {
        parse_rsa_pss_hash(&cert.signature_algorithm)
    } else if oid == &OID_ECDSA_SHA384 {
        "ecdsa, sha384"
    } else if oid == &OID_ECDSA_SHA512 {
        "ecdsa, sha512"
    } else if oid == &OID_ECDSA_SHA1 {
        "ecdsa, sha1"
    } else if oid == &OID_MD5_RSA {
        "md5, rsa"
    } else if oid == &OID_MD2_RSA {
        "md2, rsa"
    } else if oid == &OID_DSA_SHA1 {
        "dsa, sha1"
    } else if oid == &OID_DSA_SHA256 {
        "dsa, sha256"
    } else if oid == &OID_ED25519 {
        "ed25519"
    } else {
        "unknown"
    }
}

/// One OID covers every RSASSA-PSS signature; the hash is in the parameters.
fn parse_rsa_pss_hash(algorithm: &AlgorithmIdentifier) -> &'static str {
    let Ok(SignatureAlgorithm::RSASSA_PSS(params)) = SignatureAlgorithm::try_from(algorithm) else {
        return "unknown";
    };
    let hash = params.hash_algorithm_oid();
    if hash == &OID_NIST_HASH_SHA256 {
        "sha256, rsa-pss"
    } else if hash == &OID_NIST_HASH_SHA384 {
        "sha384, rsa-pss"
    } else if hash == &OID_NIST_HASH_SHA512 {
        "sha512, rsa-pss"
    } else if hash == &OID_HASH_SHA1 {
        "sha1, rsa-pss"
    } else {
        "unknown"
    }
}

fn key_usage_to_string(ku: &KeyUsage) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if ku.digital_signature() {
        parts.push("Digital Signature");
    }
    if ku.non_repudiation() {
        parts.push("Content Commitment");
    }
    if ku.key_encipherment() {
        parts.push("Key Encipherment");
    }
    if ku.data_encipherment() {
        parts.push("Data Encipherment");
    }
    if ku.key_agreement() {
        parts.push("Key Agreement");
    }
    if ku.key_cert_sign() {
        parts.push("Certificate Signing");
    }
    if ku.crl_sign() {
        parts.push("CRL Signing");
    }
    if ku.encipher_only() {
        parts.push("Encipher Only");
    }
    if ku.decipher_only() {
        parts.push("Decipher Only");
    }
    parts.join(", ")
}

fn extended_key_usage_to_string(eku: &ExtendedKeyUsage) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if eku.server_auth {
        parts.push("serverAuth");
    }
    if eku.client_auth {
        parts.push("clientAuth");
    }
    if eku.code_signing {
        parts.push("codeSigning");
    }
    if eku.email_protection {
        parts.push("emailProtection");
    }
    if eku.time_stamping {
        parts.push("timeStamping");
    }
    if eku.ocsp_signing {
        parts.push("OCSPSigning");
    }
    if eku.any {
        parts.push("anyExtendedKeyUsage");
    }
    parts.join(", ")
}

const OID_X509_EXT_SAN: Oid<'static> = oid!(2.5.29.17);
const OID_X509_EXT_CT_POISON: Oid<'static> = oid!(1.3.6.1.4.1.11129.2.4.3);

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    fn generate_self_signed_der(cn: &str) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test Org");
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, "US");
        params
            .distinguished_name
            .push(rcgen::DnType::LocalityName, "San Francisco");
        params
            .distinguished_name
            .push(rcgen::DnType::StateOrProvinceName, "California");
        params.is_ca = rcgen::IsCa::NoCa;
        let cert = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        cert.der().to_vec()
    }

    fn generate_cert_with_sans(cn: &str, sans: &[&str]) -> Vec<u8> {
        let san_strings: Vec<String> = sans.iter().map(|s| s.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(san_strings).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::NoCa;
        let cert = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        cert.der().to_vec()
    }

    fn generate_ca_cert_der(cn: &str) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        cert.der().to_vec()
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = (body.len() as u32).to_be_bytes();
        [&[tag, 0x84][..], &len, body].concat()
    }

    /// Certificate with exactly the given signature AlgorithmIdentifier,
    /// subject attribute and extensions (OID and value), for encodings rcgen
    /// does not write.
    fn raw_cert(algorithm: &[u8], attribute: &[u8], extensions: &[(&[u8], &[u8])]) -> Vec<u8> {
        let date = der(0x17, b"260101000000Z");
        let extensions: Vec<u8> = extensions
            .iter()
            .flat_map(|(oid, value)| der(0x30, &[der(0x06, oid), der(0x04, value)].concat()))
            .collect();
        let tbs = [
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[1]),
            algorithm.to_vec(),
            der(0x30, &[]),
            der(0x30, &[date.clone(), date].concat()),
            der(0x30, &der(0x31, &der(0x30, attribute))),
            der(0x30, &[algorithm, &der(0x03, &[0, 0])].concat()),
            der(0xa3, &der(0x30, &extensions)),
        ];
        let signature = der(0x03, &[0, 0]);
        der(
            0x30,
            &[&der(0x30, &tbs.concat()), algorithm, &signature].concat(),
        )
    }

    const ECDSA_SHA256: &[u8] = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const COMMON_NAME: &[u8] = b"\x06\x03\x55\x04\x03";

    #[test]
    fn a_precert_is_marked_from_its_poison_extension() {
        let poison: (&[u8], &[u8]) = (b"\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x03", b"\x05\x00");
        let name = [COMMON_NAME, &der(0x0c, b"a.test")].concat();

        let precert = parse_certificate(&raw_cert(ECDSA_SHA256, &name, &[poison]), false).unwrap();
        assert!(precert.extensions.ctl_poison_byte);

        let issued = parse_certificate(&raw_cert(ECDSA_SHA256, &name, &[]), false).unwrap();
        assert!(!issued.extensions.ctl_poison_byte);
    }

    #[test]
    fn name_attributes_are_decoded_by_their_string_type() {
        let cn = |tag: u8, value: &[u8]| {
            let name = [COMMON_NAME, &der(tag, value)].concat();
            let cert = parse_certificate(&raw_cert(ECDSA_SHA256, &name, &[]), false).unwrap();
            (cert.subject.cn, cert.all_domains.into_vec())
        };
        let decoded = |s: &str| (Some(s.to_string()), vec![s.to_string()]);
        let utf16 = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_be_bytes).collect() };

        const UTF8: u8 = 0x0c;
        const T61: u8 = 0x14;
        const UNIVERSAL: u8 = 0x1c;
        const BMP: u8 = 0x1e;
        assert_eq!(cn(BMP, &utf16("a.test")), decoded("a.test"));
        assert_eq!(cn(BMP, &utf16("Müller 𝄞")), decoded("Müller 𝄞"));
        assert_eq!(cn(UNIVERSAL, b"\0\0\0a\0\x01\xd1\x1e"), decoded("a𝄞"));
        assert_eq!(cn(T61, b"M\xfcller"), decoded("Müller"));
        assert_eq!(cn(T61, "Müller".as_bytes()), decoded("Müller"));

        for (tag, malformed) in [
            (BMP, &b"\0a\0"[..]),
            (BMP, b"\xd8\x00\0a"),
            (UNIVERSAL, b"\0\0\0a\0"),
            (UNIVERSAL, b"\0\x11\0\0"),
            (UTF8, b"M\xfcller"),
        ] {
            assert_eq!(
                cn(tag, malformed),
                (None, vec![]),
                "{tag:#x} {malformed:x?}"
            );
        }
    }

    #[test]
    fn rsa_pss_reports_the_hash_from_its_parameters() {
        let signature_algorithm = |parameters: &[u8]| {
            let oid = der(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a");
            let algorithm = der(0x30, &[&oid, parameters].concat());
            let name = [COMMON_NAME, &der(0x0c, b"a.test")].concat();
            let cert = parse_certificate(&raw_cert(&algorithm, &name, &[]), false).unwrap();
            cert.signature_algorithm
        };
        let hash = |oid: &[u8]| {
            let algorithm = der(0x30, &[der(0x06, oid), der(0x05, &[])].concat());
            der(0x30, &der(0xa0, &algorithm))
        };

        let sha2 = |n| [b"\x60\x86\x48\x01\x65\x03\x04\x02".as_slice(), &[n]].concat();
        assert_eq!(signature_algorithm(&hash(&sha2(1))), "sha256, rsa-pss");
        assert_eq!(signature_algorithm(&hash(&sha2(2))), "sha384, rsa-pss");
        assert_eq!(signature_algorithm(&hash(&sha2(3))), "sha512, rsa-pss");
        // RFC 4055: an omitted hash means SHA-1.
        assert_eq!(signature_algorithm(&der(0x30, &[])), "sha1, rsa-pss");
        assert_eq!(signature_algorithm(&hash(b"\x2a\x03")), "unknown");
        assert_eq!(signature_algorithm(&[]), "unknown");
    }

    #[test]
    fn a_malformed_san_keeps_its_readable_names_and_is_counted() {
        const SAN: &[u8] = b"\x55\x1d\x11";
        const DNS: u8 = 0x82;
        let good = |name: &[u8]| der(DNS, name);
        let (a, b) = (good(b"a.test"), good(b"b.test"));
        let parse = |san: &[u8]| {
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let name = [COMMON_NAME, &der(0x0c, b"")].concat();
            let der = raw_cert(ECDSA_SHA256, &name, &[(SAN, san)]);
            let cert =
                metrics::with_local_recorder(&recorder, || parse_certificate(&der, false).unwrap());
            let counted = recorder
                .handle()
                .render()
                .contains("certstream_malformed_san_total 1");
            (
                cert.all_domains.into_vec(),
                cert.extensions.subject_alt_name.unwrap_or_default(),
                counted,
            )
        };
        let names = |domains: &[&str], san: &str, counted: bool| {
            let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
            (domains, san.to_string(), counted)
        };
        let both = |counted| names(&["a.test", "b.test"], "DNS:a.test, DNS:b.test", counted);
        let first = names(&["a.test"], "DNS:a.test", true);

        assert_eq!(parse(&der(0x30, &[&a[..], &b].concat())), both(false));

        // An element that is not a GeneralName, between two that are.
        let foreign = der(0x16, b"x.test");
        assert_eq!(
            parse(&der(0x30, &[&a[..], &foreign, &b].concat())),
            both(true)
        );
        let latin1 = good(b"m\xfc.test");
        assert_eq!(
            parse(&der(0x30, &[&a[..], &latin1, &b].concat())),
            both(true)
        );

        let overrun = [&a[..], &[DNS, 0x40], b"b.test"].concat();
        assert_eq!(parse(&der(0x30, &overrun)), first);
        assert_eq!(parse(&der(0x30, &[&a[..], &[DNS]].concat())), first);

        for unreadable in [&b""[..], b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x04\x01a"] {
            assert_eq!(parse(unreadable), names(&[], "", true), "{unreadable:x?}");
        }
    }

    #[test]
    fn test_format_key_id_empty() {
        assert_eq!(format_key_id(&[]), "keyid:");
    }

    #[test]
    fn test_format_key_id_single_byte() {
        assert_eq!(format_key_id(&[0xAB]), "keyid:ab");
    }

    #[test]
    fn test_format_key_id_multiple_bytes() {
        assert_eq!(
            format_key_id(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]),
            "keyid:01:23:45:67:89:ab:cd:ef"
        );
    }

    #[test]
    fn test_format_serial_number_basic() {
        assert_eq!(format_serial_number([0x00, 0xFF, 0x10]), "00FF10");
    }

    #[test]
    fn test_format_serial_number_empty() {
        let empty: &[u8] = &[];
        assert_eq!(format_serial_number(empty), "");
    }

    #[test]
    fn test_format_serial_number_single_byte() {
        assert_eq!(format_serial_number([0x0A]), "0A");
    }

    #[test]
    fn test_calculate_sha1_known_value() {
        // SHA1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709
        let hash = calculate_sha1(b"");
        assert_eq!(
            hash,
            "DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09"
        );
    }

    #[test]
    fn test_calculate_sha256_known_value() {
        // SHA256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let (raw, hash) = calculate_sha256(b"");
        assert_eq!(
            hash,
            "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
        );
        assert_eq!(raw[0], 0xe3);
        assert_eq!(raw[1], 0xb0);
    }

    #[test]
    fn test_calculate_sha1_nonempty() {
        // SHA1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        let hash = calculate_sha1(b"abc");
        assert_eq!(
            hash,
            "A9:99:3E:36:47:06:81:6A:BA:3E:25:71:78:50:C2:6C:9C:D0:D8:9D"
        );
    }

    #[test]
    fn test_parse_ip_address_ipv4() {
        let result = parse_ip_address(&[192, 168, 1, 1]);
        assert_eq!(result, Some("192.168.1.1".to_string()));
    }

    #[test]
    fn test_parse_ip_address_ipv6() {
        // ::1 (loopback)
        let mut bytes = [0u8; 16];
        bytes[15] = 1;
        let result = parse_ip_address(&bytes);
        assert_eq!(result, Some("::1".to_string()));
    }

    #[test]
    fn test_parse_ip_address_invalid_length() {
        // 5 bytes is neither IPv4 nor IPv6
        assert!(parse_ip_address(&[1, 2, 3, 4, 5]).is_none());
    }

    #[test]
    fn test_parse_ip_address_empty() {
        assert!(parse_ip_address(&[]).is_none());
    }

    #[test]
    fn test_parse_leaf_input_too_short() {
        let short = STANDARD.encode([0u8; 10]);
        let extra = STANDARD.encode([0u8; 0]);
        assert!(parse_leaf_input(&short, &extra).is_none());
    }

    #[test]
    fn test_parse_leaf_input_invalid_base64() {
        assert!(parse_leaf_input("not-valid-b64!!!", "also-bad!!!").is_none());
    }

    #[test]
    fn test_parse_leaf_input_unknown_entry_type() {
        // Entry type at bytes 10-11, set to 99 (unknown)
        let mut leaf = vec![0u8; 15];
        leaf[10] = 0;
        leaf[11] = 99;
        let encoded = STANDARD.encode(&leaf);
        let extra = STANDARD.encode([0u8; 0]);
        assert!(parse_leaf_input(&encoded, &extra).is_none());
    }

    #[test]
    fn test_parse_leaf_input_x509_entry_type_invalid_cert() {
        // Entry type 0 (x509) but the certificate data is garbage
        let mut leaf = vec![0u8; 20];
        leaf[10] = 0;
        leaf[11] = 0; // entry type = 0 (x509)
        // bytes 12..15 encode the cert length as 3 bytes: length = 2
        leaf[12] = 0;
        leaf[13] = 0;
        leaf[14] = 2;
        // 2 bytes of garbage cert data
        leaf[15] = 0xFF;
        leaf[16] = 0xFF;
        let encoded = STANDARD.encode(&leaf);
        let extra = STANDARD.encode([0u8; 4]);
        // Should return None because the cert bytes are not valid DER
        assert!(parse_leaf_input(&encoded, &extra).is_none());
    }

    #[test]
    fn test_parse_certificate_empty_bytes() {
        assert!(parse_certificate(&[], true).is_none());
    }

    #[test]
    fn test_parse_certificate_garbage() {
        assert!(parse_certificate(&[0, 1, 2, 3, 4], true).is_none());
    }

    #[test]
    fn test_parse_certificate_valid_der() {
        let der = generate_self_signed_der("test.com");
        let result = parse_certificate(&der, true);
        assert!(
            result.is_some(),
            "parse_certificate should succeed for a valid DER cert"
        );

        let leaf = result.unwrap();

        // Subject CN should be test.com
        assert_eq!(leaf.subject.cn.as_deref(), Some("test.com"));

        // Self-signed: issuer CN should also be test.com
        assert_eq!(leaf.issuer.cn.as_deref(), Some("test.com"));

        // Subject should contain O, C, L, ST from the generated cert
        assert_eq!(leaf.subject.o.as_deref(), Some("Test Org"));
        assert_eq!(leaf.subject.c.as_deref(), Some("US"));
        assert_eq!(leaf.subject.l.as_deref(), Some("San Francisco"));
        assert_eq!(leaf.subject.st.as_deref(), Some("California"));

        // Serial number should be non-empty hex
        assert!(!leaf.serial_number.is_empty());
        assert!(
            leaf.serial_number.chars().all(|c| c.is_ascii_hexdigit()),
            "serial number should be hex: {}",
            leaf.serial_number
        );

        // Signature algorithm: rcgen uses ECDSA P-256 by default
        assert_eq!(leaf.signature_algorithm.as_ref(), "ecdsa, sha256");

        // is_ca should be false (we set IsCa::NoCa)
        assert!(!leaf.is_ca);

        // SHA1 and SHA256 fingerprints should be colon-separated hex
        assert!(leaf.sha1.contains(':'), "sha1 should be colon-separated");
        assert!(
            leaf.sha256.contains(':'),
            "sha256 should be colon-separated"
        );

        // sha256_raw should be non-zero for a real cert
        assert_ne!(
            leaf.sha256_raw, [0u8; 32],
            "sha256_raw should not be all zeros"
        );

        // fingerprint == sha1
        assert_eq!(&*leaf.fingerprint, leaf.sha1.as_str());

        // as_der should be present when include_der=true
        assert!(leaf.as_der.is_some());
        // Round-trip: as_der should decode back to the original DER
        let decoded = STANDARD.decode(leaf.as_der.as_ref().unwrap()).unwrap();
        assert_eq!(decoded, der);

        // Validity: not_before and not_after should be nonzero timestamps
        assert!(leaf.not_before != 0);
        assert!(leaf.not_after != 0);
        assert!(leaf.not_after > leaf.not_before);

        // Subject aggregated field should contain /CN=test.com
        let agg = leaf.subject.aggregated.as_ref().unwrap();
        assert!(
            agg.contains("/CN=test.com"),
            "aggregated should contain /CN=test.com, got: {}",
            agg
        );
        assert!(
            agg.contains("/O=Test Org"),
            "aggregated should contain /O=Test Org, got: {}",
            agg
        );
        assert!(
            agg.contains("/C=US"),
            "aggregated should contain /C=US, got: {}",
            agg
        );

        // all_domains should include "test.com" from the CN (no SANs in this cert)
        assert!(
            leaf.all_domains.iter().any(|d| d == "test.com"),
            "all_domains should include test.com from CN"
        );

        // Extensions: rcgen with IsCa::NoCa omits BasicConstraints entirely,
        // which is valid per X.509 (absence means not a CA).
        // basic_constraints may be None or Some("CA:FALSE") depending on the generator.
        if let Some(ref bc) = leaf.extensions.basic_constraints {
            assert_eq!(bc, "CA:FALSE");
        }

        // subject_key_identifier may or may not be present depending on rcgen version.
        // If present, it should start with "keyid:"
        if let Some(ref ski) = leaf.extensions.subject_key_identifier {
            assert!(
                ski.starts_with("keyid:"),
                "SKI should start with keyid:, got: {}",
                ski
            );
        }
    }

    #[test]
    fn test_parse_certificate_no_der() {
        let der = generate_self_signed_der("example.org");
        let result = parse_certificate(&der, false);
        assert!(result.is_some());
        let leaf = result.unwrap();
        assert!(
            leaf.as_der.is_none(),
            "as_der should be None when include_der=false"
        );
    }

    #[test]
    fn test_parse_certificate_hashes_deterministic() {
        let der = generate_self_signed_der("deterministic.test");
        let a = parse_certificate(&der, true).unwrap();
        let b = parse_certificate(&der, true).unwrap();
        assert_eq!(a.sha1, b.sha1);
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.sha256_raw, b.sha256_raw);
        assert_eq!(a.serial_number, b.serial_number);
    }

    #[test]
    fn test_parse_certificate_with_sans() {
        let der =
            generate_cert_with_sans("primary.com", &["alt1.com", "alt2.com", "*.wildcard.com"]);
        let leaf = parse_certificate(&der, true).unwrap();

        assert_eq!(leaf.subject.cn.as_deref(), Some("primary.com"));

        // all_domains should contain the CN plus all SANs (deduplicated)
        assert!(
            leaf.all_domains.iter().any(|d| d == "primary.com"),
            "should contain CN"
        );
        assert!(
            leaf.all_domains.iter().any(|d| d == "alt1.com"),
            "should contain alt1.com SAN"
        );
        assert!(
            leaf.all_domains.iter().any(|d| d == "alt2.com"),
            "should contain alt2.com SAN"
        );
        assert!(
            leaf.all_domains.iter().any(|d| d == "*.wildcard.com"),
            "should contain wildcard SAN"
        );

        // SAN extension should be present
        let san = leaf.extensions.subject_alt_name.as_ref().unwrap();
        assert!(
            san.contains("DNS:alt1.com"),
            "SAN should contain DNS:alt1.com, got: {}",
            san
        );
        assert!(
            san.contains("DNS:alt2.com"),
            "SAN should contain DNS:alt2.com, got: {}",
            san
        );
        assert!(
            san.contains("DNS:*.wildcard.com"),
            "SAN should contain DNS:*.wildcard.com, got: {}",
            san
        );
    }

    #[test]
    fn test_parse_certificate_ca_cert() {
        let der = generate_ca_cert_der("My Root CA");
        let leaf = parse_certificate(&der, true).unwrap();

        assert_eq!(leaf.subject.cn.as_deref(), Some("My Root CA"));
        assert!(leaf.is_ca, "CA cert should have is_ca=true");
        assert_eq!(
            leaf.extensions.basic_constraints.as_deref(),
            Some("CA:TRUE")
        );

        // CA certs should NOT add the CN to all_domains
        assert!(
            !leaf.all_domains.iter().any(|d| d == "My Root CA"),
            "CA cert CN should not be added to all_domains"
        );
    }

    #[test]
    fn test_parse_chain_from_bytes_empty() {
        let chain = parse_chain_from_bytes(&[], 0, ParseOptions::default());
        assert!(chain.is_empty());
    }

    #[test]
    fn test_parse_chain_from_bytes_too_short() {
        // Only 3 bytes (the chain-length prefix) with zero length, no certs
        let chain = parse_chain_from_bytes(&[0, 0, 0], 0, ParseOptions::default());
        assert!(chain.is_empty());
    }

    #[test]
    fn test_parse_chain_from_bytes_with_one_cert() {
        let cert_der = generate_self_signed_der("chain-test.com");
        let cert_len = cert_der.len();

        // Build extra_bytes: 3-byte chain length + 3-byte cert length + cert DER
        let chain_total_len = 3 + cert_len;
        // 3-byte chain length (big-endian u24) + 3-byte cert length
        let mut extra = vec![
            ((chain_total_len >> 16) & 0xFF) as u8,
            ((chain_total_len >> 8) & 0xFF) as u8,
            (chain_total_len & 0xFF) as u8,
            ((cert_len >> 16) & 0xFF) as u8,
            ((cert_len >> 8) & 0xFF) as u8,
            (cert_len & 0xFF) as u8,
        ];
        // cert DER bytes
        extra.extend_from_slice(&cert_der);

        let chain = parse_chain_from_bytes(&extra, 0, ParseOptions::default());
        assert_eq!(chain.len(), 1, "should parse exactly one chain cert");
        assert_eq!(chain[0].subject.cn.as_deref(), Some("chain-test.com"));
    }

    #[test]
    fn a_repeated_chain_certificate_is_parsed_once() {
        let chain_of = |cert: &[u8]| {
            let prefixed = |body: &[u8]| [&(body.len() as u32).to_be_bytes()[1..], body].concat();
            parse_chain_from_bytes(&prefixed(&prefixed(cert)), 0, ParseOptions::default())
        };

        let issuer = generate_ca_cert_der("Shared Issuer");
        let (first, second) = (chain_of(&issuer), chain_of(&issuer));
        assert_eq!(second[0].subject.cn.as_deref(), Some("Shared Issuer"));
        assert!(Arc::ptr_eq(&first[0], &second[0]));

        let other = chain_of(&generate_ca_cert_der("Other Issuer"));
        assert_eq!(other[0].subject.cn.as_deref(), Some("Other Issuer"));

        // Too large to be worth holding, but still part of the chain.
        let name = [COMMON_NAME, &der(0x0c, &[b'a'; MAX_CACHED_CHAIN_DER])].concat();
        let large = raw_cert(ECDSA_SHA256, &name, &[]);
        let (first, second) = (chain_of(&large), chain_of(&large));
        assert_eq!(first[0].sha256, second[0].sha256);
        assert!(!Arc::ptr_eq(&first[0], &second[0]));
    }
}
