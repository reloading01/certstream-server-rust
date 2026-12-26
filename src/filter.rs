//! Server-side subscription filters.
//!
//! A consumer watching one organisation's domains does not need the whole
//! firehose. Subscribers with the same filter are served from one group, all
//! groups' domains are looked up together, and the already-serialized payload
//! is handed to the group rather than re-rendered per client.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, Ipv6Addr};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use futures_util::FutureExt;
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing::{debug, error, info};

use crate::lag_policy::UpstreamGap;
use crate::models::{LeafCert, PreSerializedMessage};

/// Terms one subscriber may give per field. A filter is a watchlist, not a
/// query language; a subscriber that wants hundreds of domains wants the
/// unfiltered stream and its own index.
pub const MAX_TERMS_PER_FIELD: usize = 20;

/// Distinct filters the server will evaluate. Each group is one bit of a
/// [`GroupSet`].
pub const MAX_GROUPS: usize = GroupSet::BITS as usize;

/// Longest `domain` term accepted, the limit for a DNS name. It also bounds
/// the work a certificate with absurdly long names can cause.
const MAX_DOMAIN_LEN: usize = 253;

/// Distinct filters one client may hold open, so that no single one can take
/// every group. Generous, because an office behind NAT counts as one client.
pub const MAX_GROUPS_PER_CLIENT: usize = 32;

/// Buffer depth of a group's channel. Filtered streams are a fraction of the
/// firehose, so a subscriber needs far less slack than on the main channel.
const GROUP_BUFFER: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum FilterError {
    TooManyTerms { field: &'static str, max: usize },
    EmptyTerm { field: &'static str },
    DomainTooLong,
    TooManyGroups,
    TooManyForClient,
}

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyTerms { field, max } => {
                write!(f, "at most {max} `{field}` terms are accepted")
            }
            Self::EmptyTerm { field } => write!(f, "`{field}` contains an empty term"),
            Self::DomainTooLong => {
                write!(
                    f,
                    "`domain` terms may be at most {MAX_DOMAIN_LEN} bytes long"
                )
            }
            Self::TooManyGroups => write!(
                f,
                "the server is already evaluating {MAX_GROUPS} distinct filters"
            ),
            Self::TooManyForClient => write!(
                f,
                "this address already has {MAX_GROUPS_PER_CLIENT} distinct filters open"
            ),
        }
    }
}

/// What a subscriber asked to see.
///
/// Terms within a field are OR'd; the fields are AND'd. `domain=a.com,b.com`
/// with `issuer=let's encrypt` means "a.com or b.com, issued by Let's
/// Encrypt".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Lowercased, dot-trimmed. Matches the name itself and any subdomain.
    domains: Vec<String>,
    /// Lowercased. Matched as a substring of the issuer CN and O, because
    /// the name a person knows ("let's encrypt") is the O while the CN is a
    /// rotating code ("R10").
    issuers: Vec<String>,
}

impl Filter {
    /// Build a filter from the raw query values. Returns `Ok(None)` when the
    /// subscriber asked for no filtering at all, which is the unfiltered
    /// firehose and not a filter group.
    pub fn parse(domain: Option<&str>, issuer: Option<&str>) -> Result<Option<Self>, FilterError> {
        let mut domains = parse_terms(domain, "domain", normalize_domain)?;
        let encoded: Vec<_> = domains.iter().filter_map(|d| punycode(d)).collect();
        domains.extend(encoded);
        let issuers = parse_terms(issuer, "issuer", |t| t.to_lowercase())?;
        if domains.iter().any(|d| d.len() > MAX_DOMAIN_LEN) {
            return Err(FilterError::DomainTooLong);
        }

        if domains.is_empty() && issuers.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { domains, issuers }))
    }

    /// Canonical form. Two subscribers that asked for the same thing in a
    /// different order must land in the same group, or the server evaluates
    /// the same predicate twice.
    pub fn key(&self) -> String {
        let mut domains = self.domains.clone();
        let mut issuers = self.issuers.clone();
        domains.sort_unstable();
        domains.dedup();
        issuers.sort_unstable();
        issuers.dedup();
        format!("d={}|i={}", domains.join(","), issuers.join(","))
    }

    fn issuer_matches(&self, leaf: &LeafCert) -> bool {
        let cn = leaf.issuer.cn.as_deref().unwrap_or("");
        let o = leaf.issuer.o.as_deref().unwrap_or("");
        self.issuers.is_empty()
            || self
                .issuers
                .iter()
                .any(|f| contains_ignore_case(cn, f) || contains_ignore_case(o, f))
    }
}

fn parse_terms(
    raw: Option<&str>,
    field: &'static str,
    normalize: impl Fn(&str) -> String,
) -> Result<Vec<String>, FilterError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut terms = Vec::new();
    for part in raw.split(',') {
        let term = normalize(part.trim());
        if term.is_empty() {
            return Err(FilterError::EmptyTerm { field });
        }
        terms.push(term);
    }
    if terms.len() > MAX_TERMS_PER_FIELD {
        return Err(FilterError::TooManyTerms {
            field,
            max: MAX_TERMS_PER_FIELD,
        });
    }
    Ok(terms)
}

/// Lowercase, without the root dot. A leading `.` or `*.` is dropped, since a
/// term matches subdomains anyway.
fn normalize_domain(raw: &str) -> String {
    let name = raw.trim().trim_end_matches('.');
    name.strip_prefix("*.")
        .unwrap_or(name)
        .trim_start_matches('.')
        .to_lowercase()
}

/// The name a certificate carries for `domain`, if it has non-ASCII letters.
fn punycode(domain: &str) -> Option<String> {
    let in_host = |c: char| c.is_alphanumeric() || c == '.' || c == '-';
    if domain.is_ascii() || !domain.chars().all(in_host) {
        return None;
    }
    let url = reqwest::Url::parse(&format!("http://{domain}")).ok()?;
    url.host_str().map(str::to_string)
}

/// `needle` is already lowercase; `haystack` comes off the certificate.
fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if !needle.is_ascii() {
        return haystack.to_lowercase().contains(needle);
    }
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// The client a subscription counts against [`MAX_GROUPS_PER_CLIENT`].
///
/// `None` for an address that is not public: that is the operator's own
/// network, or a proxy missing from `trusted_proxies` that hides every client.
fn limited_client(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let local = v4.is_loopback() || v4.is_private() || v4.is_link_local();
            (!local).then_some(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            let local = v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local();
            // A single IPv6 client usually controls a whole /64.
            let network = Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64));
            (!local).then_some(IpAddr::V6(network))
        }
    }
}

/// A set of open groups, one bit each.
type GroupSet = u64;

struct FilterGroup {
    /// This group's bit, unique among the open ones.
    bit: GroupSet,
    filter: Filter,
    tx: broadcast::Sender<Arc<PreSerializedMessage>>,
    /// One entry per open subscription, see [`limited_client`].
    seats: Vec<Option<IpAddr>>,
    /// Raw certificates the dispatcher missed upstream of this group.
    ///
    /// A subscriber's own channel shows it what *it* dropped. It cannot show
    /// what never reached the group, because the dispatcher lost those
    /// messages before it could match them. Counting here lets each
    /// subscriber notice the coverage gap and report it: the count is raw
    /// certificates, not matches, because once a message is gone nobody can
    /// say whether it would have matched.
    upstream_gap: Arc<AtomicU64>,
}

#[derive(Default)]
struct HubInner {
    groups: HashMap<String, FilterGroup>,
    /// Domain term to the groups that list it, so that a certificate costs one
    /// lookup per label of its names and not one comparison per term.
    by_domain: HashMap<String, GroupSet>,
    dispatching: bool,
}

impl HubInner {
    fn open_group(&mut self, key: &str, filter: Filter) {
        let taken = self.groups.values().fold(0, |set, group| set | group.bit);
        let bit = 1 << (!taken).trailing_zeros();
        for domain in &filter.domains {
            *self.by_domain.entry(domain.clone()).or_default() |= bit;
        }
        let group = FilterGroup {
            bit,
            filter,
            tx: broadcast::channel(GROUP_BUFFER).0,
            seats: Vec::new(),
            upstream_gap: Arc::new(AtomicU64::new(0)),
        };
        self.groups.insert(key.to_owned(), group);
    }

    fn close_group(&mut self, key: &str) {
        let Some(group) = self.groups.remove(key) else {
            return;
        };
        for domain in &group.filter.domains {
            if let Entry::Occupied(mut listed) = self.by_domain.entry(domain.clone()) {
                *listed.get_mut() &= !group.bit;
                if *listed.get() == 0 {
                    listed.remove();
                }
            }
        }
    }

    /// The groups whose `domain` terms cover one of `names`: the name itself
    /// or a parent of it, cut only at a `.` so that `notexample.com` is not
    /// covered by `example.com`. A wildcard counts as the name it wildcards.
    fn groups_covering(&self, names: &[String]) -> GroupSet {
        let mut covering = 0;
        if self.by_domain.is_empty() {
            return covering;
        }
        let mut lowercase = String::new();
        for name in names {
            lowercase.clear();
            lowercase.push_str(name);
            lowercase.make_ascii_lowercase();
            let name = lowercase.trim_end_matches('.');
            let name = name.strip_prefix("*.").unwrap_or(name);
            let parents = std::iter::successors(Some(name), |n| Some(n.split_once('.')?.1));
            for domain in parents.filter(|domain| domain.len() <= MAX_DOMAIN_LEN) {
                covering |= self.by_domain.get(domain).copied().unwrap_or(0);
            }
        }
        covering
    }

    fn matching(&self, leaf: &LeafCert) -> impl Iterator<Item = &FilterGroup> {
        let covering = self.groups_covering(&leaf.all_domains);
        self.groups.values().filter(move |group| {
            (group.filter.domains.is_empty() || covering & group.bit != 0)
                && group.filter.issuer_matches(leaf)
        })
    }
}

/// A seat in a filter group: the group's channel, plus a view of what the
/// dispatcher lost before it could match anything. Dropping the last seat
/// closes the group.
pub struct Subscription {
    pub rx: broadcast::Receiver<Arc<PreSerializedMessage>>,
    pub upstream_gap: UpstreamGap,
    hub: Arc<FilterHub>,
    key: String,
    client: Option<IpAddr>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut inner = self.hub.inner.lock();
        if let Some(group) = inner.groups.get_mut(&self.key) {
            if let Some(seat) = group.seats.iter().position(|client| *client == self.client) {
                group.seats.swap_remove(seat);
            }
            if group.seats.is_empty() {
                debug!(filter = %self.key, "closing empty filter group");
                inner.close_group(&self.key);
            }
        }
        metrics::gauge!("certstream_filter_groups").set(inner.groups.len() as f64);
    }
}

/// Owns the filter groups and the single task that feeds them.
///
/// The dispatcher exists only while at least one group does. That matters
/// beyond tidiness: a permanently-subscribed dispatcher would keep the main
/// channel's `receiver_count()` above zero forever and defeat the idle-server
/// guard that skips serialization when nobody is listening.
pub struct FilterHub {
    inner: Mutex<HubInner>,
    /// Read on the ingest path to decide whether to retain the parsed leaf
    /// for matching. An atomic so that check costs nothing when unused.
    active: AtomicBool,
    source: broadcast::Sender<Arc<PreSerializedMessage>>,
}

impl FilterHub {
    pub fn new(source: broadcast::Sender<Arc<PreSerializedMessage>>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HubInner::default()),
            active: AtomicBool::new(false),
            source,
        })
    }

    /// Whether any filtered subscriber exists. When false the ingest path
    /// does not retain parsed leaves, so an unfiltered deployment pays
    /// nothing for this feature.
    #[inline]
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn group_count(&self) -> usize {
        self.inner.lock().groups.len()
    }

    /// Join the group for `filter`, creating it (and the dispatcher) if this
    /// is the first subscriber for that exact filter.
    pub fn subscribe(
        self: &Arc<Self>,
        filter: Filter,
        ip: IpAddr,
    ) -> Result<Subscription, FilterError> {
        let key = filter.key();
        let client = limited_client(ip);
        let mut inner = self.inner.lock();

        if !inner.groups.contains_key(&key) {
            if inner.groups.len() >= MAX_GROUPS {
                return Err(FilterError::TooManyGroups);
            }
            let held = inner.groups.values().filter(|g| g.seats.contains(&client));
            if client.is_some() && held.count() >= MAX_GROUPS_PER_CLIENT {
                return Err(FilterError::TooManyForClient);
            }
            debug!(filter = %key, "opening filter group");
            inner.open_group(&key, filter);
        }

        let group = inner
            .groups
            .get_mut(&key)
            .expect("the group was just opened");
        group.seats.push(client);
        let subscription = Subscription {
            rx: group.tx.subscribe(),
            upstream_gap: UpstreamGap::new(&group.upstream_gap),
            hub: Arc::clone(self),
            key,
            client,
        };
        metrics::gauge!("certstream_filter_groups").set(inner.groups.len() as f64);

        self.active.store(true, Ordering::Relaxed);
        if !inner.dispatching {
            inner.dispatching = true;
            drop(inner);
            self.clone().spawn_dispatcher();
        }
        Ok(subscription)
    }

    fn spawn_dispatcher(self: Arc<Self>) {
        let mut rx = self.source.subscribe();
        tokio::spawn(async move {
            debug!("filter dispatcher started");
            // `dispatching` stays true across a panic: clearing it would let a
            // new subscriber start a second dispatcher and deliver twice.
            while AssertUnwindSafe(self.dispatch(&mut rx))
                .catch_unwind()
                .await
                .is_err()
            {
                metrics::counter!("certstream_worker_panics").increment(1);
                self.charge_groups(1);
                error!("filter dispatcher panicked, continuing with the next message");
            }
            info!("filter dispatcher stopped");
        });
    }

    /// Reports `n` messages lost before they could be matched to every group,
    /// because any of them might have wanted them.
    fn charge_groups(&self, n: u64) {
        for group in self.inner.lock().groups.values() {
            group.upstream_gap.fetch_add(n, Ordering::Relaxed);
        }
    }

    async fn dispatch(&self, rx: &mut broadcast::Receiver<Arc<PreSerializedMessage>>) {
        loop {
            let msg = match rx.recv().await {
                Ok(msg) => Some(msg),
                // The dispatcher is one subscriber among many and drops
                // the same messages a slow client would.
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    metrics::counter!("certstream_filter_dispatch_lagged").increment(n);
                    self.charge_groups(n);
                    None
                }
                Err(broadcast::error::RecvError::Closed) => break,
            };

            let mut inner = self.inner.lock();
            if inner.groups.is_empty() {
                inner.dispatching = false;
                self.active.store(false, Ordering::Relaxed);
                break;
            }

            if let Some(msg) = msg
                // No leaf means the message was serialized before any
                // filter existed. Nothing to match on, so it belongs to
                // no group.
                && let Some(leaf) = msg.leaf.as_deref()
            {
                for group in inner.matching(leaf) {
                    let _ = group.tx.send(Arc::clone(&msg));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Subject;
    use std::net::Ipv4Addr;

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn leaf_with(domains: &[&str], issuer_cn: &str, issuer_o: &str) -> LeafCert {
        LeafCert {
            subject: Subject::default(),
            issuer: Subject {
                cn: Some(issuer_cn.to_string()),
                o: Some(issuer_o.to_string()),
                ..Default::default()
            },
            serial_number: String::new(),
            not_before: 0,
            not_after: 0,
            fingerprint: std::sync::Arc::from(""),
            sha1: String::new(),
            sha256: String::new(),
            sha256_raw: [0u8; 32],
            signature_algorithm: std::borrow::Cow::Borrowed("test"),
            is_ca: false,
            all_domains: domains.iter().map(|d| d.to_string()).collect(),
            as_der: None,
            extensions: Default::default(),
        }
    }

    fn message(domains: &[&str]) -> Arc<PreSerializedMessage> {
        let text = tokio_tungstenite::tungstenite::Utf8Bytes::from_static("x");
        Arc::new(PreSerializedMessage {
            full: text.clone(),
            lite: text.clone(),
            domains_only: text.clone(),
            v2: text,
            leaf: Some(Arc::new(leaf_with(domains, "R10", "Let's Encrypt"))),
        })
    }

    fn filter(domain: Option<&str>, issuer: Option<&str>) -> Filter {
        Filter::parse(domain, issuer).unwrap().unwrap()
    }

    /// What the dispatcher does with one open group.
    fn matches(filter: &Filter, leaf: &LeafCert) -> bool {
        let mut inner = HubInner::default();
        inner.open_group("under test", filter.clone());
        inner.matching(leaf).count() == 1
    }

    /// The rule the whole domain matcher exists for.
    #[test]
    fn a_filter_does_not_match_a_name_that_merely_ends_with_it() {
        let f = filter(Some("example.com"), None);
        assert!(!matches(
            &f,
            &leaf_with(&["notexample.com"], "R10", "Let's Encrypt")
        ));
        assert!(!matches(
            &f,
            &leaf_with(&["myexample.com"], "R10", "Let's Encrypt")
        ));
        assert!(!matches(
            &f,
            &leaf_with(&["example.com.evil.net"], "R10", "X")
        ));
    }

    #[test]
    fn a_filter_matches_the_name_itself_and_its_subdomains() {
        let f = filter(Some("example.com"), None);
        for name in [
            "example.com",
            "www.example.com",
            "a.b.c.example.com",
            "EXAMPLE.COM",
            "WWW.Example.Com",
            "example.com.",
        ] {
            assert!(matches(&f, &leaf_with(&[name], "R10", "X")), "{name}");
        }
    }

    #[test]
    fn terms_outside_ascii_match_what_certificates_carry() {
        let leaf = leaf_with(&["www.xn--mnchen-3ya.de"], "R10", "X");
        for term in ["münchen.de", "MÜNCHEN.de", "*.münchen.de"] {
            assert!(matches(&filter(Some(term), None), &leaf), "{term}");
        }
        assert!(!matches(&filter(Some("munchen.de"), None), &leaf));

        for (issuer, term) in [
            ("TÜRKTRUST A.Ş.", "TÜRKTRUST A.Ş."),
            ("Česká pošta", "česká"),
            ("E-Tuğra", "E-TUĞRA"),
        ] {
            let leaf = leaf_with(&["a.example"], "CA", issuer);
            assert!(matches(&filter(None, Some(term)), &leaf), "{term}");
        }
    }

    #[test]
    fn a_wildcard_term_is_the_name_it_wildcards() {
        let f = filter(Some("*.example.com"), None);
        assert_eq!(f.key(), filter(Some("example.com"), None).key());
        assert!(matches(&f, &leaf_with(&["www.example.com"], "R10", "X")));
    }

    /// A wildcard SAN covers the name it wildcards, so it belongs to that
    /// name's watchlist.
    #[test]
    fn a_wildcard_san_matches_the_name_it_wildcards() {
        let f = filter(Some("example.com"), None);
        assert!(matches(&f, &leaf_with(&["*.example.com"], "R10", "X")));

        let deeper = filter(Some("sub.example.com"), None);
        assert!(matches(
            &deeper,
            &leaf_with(&["*.sub.example.com"], "R10", "X")
        ));
        assert!(!matches(
            &deeper,
            &leaf_with(&["*.other.example.com"], "R10", "X")
        ));
    }

    /// Certificate names are not always ASCII: an organisation name in the CN
    /// ends up in `all_domains`, and no filter length may split a character.
    #[test]
    fn a_name_outside_ascii_is_compared_like_any_other() {
        let leaf = leaf_with(&["Stadtwerke Köln GmbH", "www.köln.example"], "R10", "X");
        for len in 1..30 {
            assert!(
                !matches(&filter(Some(&"a".repeat(len)), None), &leaf),
                "{len} bytes"
            );
        }
        assert!(matches(&filter(Some("köln.example"), None), &leaf));
    }

    #[test]
    fn any_matching_san_is_enough() {
        let f = filter(Some("example.com"), None);
        assert!(matches(
            &f,
            &leaf_with(&["other.org", "www.example.com"], "R10", "X")
        ));
        assert!(!matches(
            &f,
            &leaf_with(&["other.org", "third.net"], "R10", "X")
        ));
    }

    #[test]
    fn each_group_is_matched_on_its_own_terms() {
        let mut inner = HubInner::default();
        for (key, domain, issuer) in [
            ("a", Some("example.com,www.example.com"), None),
            ("b", Some("example.com"), Some("other ca")),
            ("c", Some("sub.example.com"), None),
            ("d", None, Some("let's encrypt")),
        ] {
            inner.open_group(key, filter(domain, issuer));
        }
        let matching = |inner: &HubInner, names: &[&str]| {
            let leaf = leaf_with(names, "R10", "Let's Encrypt");
            let bits: Vec<_> = inner.matching(&leaf).map(|g| g.bit).collect();
            let mut keys: Vec<_> = inner
                .groups
                .iter()
                .filter(|(_, g)| bits.contains(&g.bit))
                .map(|(key, _)| key.clone())
                .collect();
            keys.sort();
            assert_eq!(
                bits.len(),
                keys.len(),
                "a group was handed the certificate twice"
            );
            keys.concat()
        };

        assert_eq!(matching(&inner, &["www.example.com", "example.com"]), "ad");
        assert_eq!(matching(&inner, &["x.sub.example.com"]), "acd");
        assert_eq!(matching(&inner, &["other.org"]), "d");

        // A new group reuses the bit of a closed one, not its terms.
        inner.close_group("a");
        inner.open_group("e", filter(Some("other.org"), None));
        assert_eq!(matching(&inner, &["www.example.com"]), "d");
        assert_eq!(matching(&inner, &["other.org"]), "de");
    }

    #[test]
    fn issuer_matches_the_cn_or_the_o() {
        let by_o = filter(None, Some("let's encrypt"));
        assert!(matches(
            &by_o,
            &leaf_with(&["a.com"], "R10", "Let's Encrypt")
        ));
        assert!(!matches(
            &by_o,
            &leaf_with(&["a.com"], "WE1", "Google Trust Services")
        ));

        let by_cn = filter(None, Some("r10"));
        assert!(matches(
            &by_cn,
            &leaf_with(&["a.com"], "R10", "Let's Encrypt")
        ));
        assert!(!matches(
            &by_cn,
            &leaf_with(&["a.com"], "R11", "Let's Encrypt")
        ));
    }

    #[test]
    fn domain_and_issuer_are_both_required_when_both_are_given() {
        let f = filter(Some("example.com"), Some("let's encrypt"));
        assert!(matches(
            &f,
            &leaf_with(&["www.example.com"], "R10", "Let's Encrypt")
        ));
        assert!(!matches(
            &f,
            &leaf_with(&["www.example.com"], "WE1", "Google Trust Services")
        ));
        assert!(!matches(
            &f,
            &leaf_with(&["www.other.org"], "R10", "Let's Encrypt")
        ));
    }

    #[test]
    fn terms_within_a_field_are_alternatives() {
        let f = filter(Some("example.com,other.org"), None);
        assert!(matches(&f, &leaf_with(&["a.example.com"], "R10", "X")));
        assert!(matches(&f, &leaf_with(&["b.other.org"], "R10", "X")));
        assert!(!matches(&f, &leaf_with(&["c.third.net"], "R10", "X")));
    }

    /// Same request, different spelling: one group, one evaluation.
    #[test]
    fn equivalent_filters_share_a_key() {
        let a = filter(Some("b.com,a.com"), Some("Let's Encrypt"));
        let b = filter(Some("A.COM, b.com."), Some("let's encrypt"));
        assert_eq!(a.key(), b.key());

        let different = filter(Some("a.com"), None);
        assert_ne!(a.key(), different.key());
    }

    #[test]
    fn no_terms_means_no_filter() {
        assert_eq!(Filter::parse(None, None), Ok(None));
        assert_eq!(Filter::parse(Some(""), Some("  ")), Ok(None));
    }

    #[test]
    fn malformed_and_oversized_filters_are_rejected() {
        assert_eq!(
            Filter::parse(Some("a.com,,b.com"), None),
            Err(FilterError::EmptyTerm { field: "domain" })
        );

        let longest = "a".repeat(MAX_DOMAIN_LEN);
        assert!(Filter::parse(Some(&longest), None).is_ok());
        assert_eq!(
            Filter::parse(Some(&format!("{longest}a")), None),
            Err(FilterError::DomainTooLong)
        );

        let too_many = (0..=MAX_TERMS_PER_FIELD)
            .map(|i| format!("d{i}.com"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            Filter::parse(Some(&too_many), None),
            Err(FilterError::TooManyTerms {
                field: "domain",
                max: MAX_TERMS_PER_FIELD
            })
        );
    }

    #[tokio::test]
    async fn subscribers_with_the_same_filter_share_one_group() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx);

        let _a = hub
            .subscribe(filter(Some("example.com"), None), LOCAL)
            .unwrap();
        let _b = hub
            .subscribe(filter(Some("EXAMPLE.COM"), None), LOCAL)
            .unwrap();
        assert_eq!(hub.group_count(), 1, "one predicate, one group");

        let _c = hub
            .subscribe(filter(Some("other.org"), None), LOCAL)
            .unwrap();
        assert_eq!(hub.group_count(), 2);
        assert!(hub.active());
    }

    /// A subscriber's own channel cannot show it what the dispatcher lost
    /// before matching. Without this counter that loss is invisible to it.
    #[tokio::test]
    async fn upstream_loss_is_reported_to_every_group_subscriber() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx);

        let mut a = hub
            .subscribe(filter(Some("example.com"), None), LOCAL)
            .unwrap();
        let mut b = hub
            .subscribe(filter(Some("other.org"), None), LOCAL)
            .unwrap();
        assert_eq!(a.upstream_gap.take(), 0);
        assert_eq!(b.upstream_gap.take(), 0);

        // What the dispatcher does when it lags: every group might have
        // wanted the messages that were lost before matching.
        for group in hub.inner.lock().groups.values() {
            group.upstream_gap.fetch_add(7, Ordering::Relaxed);
        }

        assert_eq!(a.upstream_gap.take(), 7);
        assert_eq!(b.upstream_gap.take(), 7, "each group must be told");
        assert_eq!(a.upstream_gap.take(), 0, "a gap is reported once");
    }

    /// A subscriber must not be blamed for loss that happened before it
    /// connected.
    #[tokio::test]
    async fn a_new_subscriber_does_not_inherit_an_earlier_gap() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx);

        let mut first = hub
            .subscribe(filter(Some("example.com"), None), LOCAL)
            .unwrap();
        for group in hub.inner.lock().groups.values() {
            group.upstream_gap.fetch_add(5, Ordering::Relaxed);
        }
        assert_eq!(first.upstream_gap.take(), 5);

        let mut late = hub
            .subscribe(filter(Some("example.com"), None), LOCAL)
            .unwrap();
        assert_eq!(late.upstream_gap.take(), 0);
    }

    #[tokio::test]
    async fn the_group_ceiling_is_enforced() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx);

        let mut held = Vec::new();
        for i in 0..MAX_GROUPS {
            held.push(
                hub.subscribe(filter(Some(&format!("d{i}.com")), None), LOCAL)
                    .unwrap(),
            );
        }
        let Err(err) = hub.subscribe(filter(Some("one.too.many.com"), None), LOCAL) else {
            panic!("the group ceiling must reject a new predicate");
        };
        assert_eq!(err, FilterError::TooManyGroups);

        // An existing group still accepts more subscribers at the ceiling.
        assert!(hub.subscribe(filter(Some("d0.com"), None), LOCAL).is_ok());

        // A closed filter makes room at once, not at the next certificate.
        held.pop();
        assert!(
            hub.subscribe(filter(Some("one.too.many.com"), None), LOCAL)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_name_outside_ascii_does_not_stop_the_dispatcher() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx.clone());
        let mut sub = hub
            .subscribe(filter(Some("example.com"), None), LOCAL)
            .unwrap();

        tx.send(message(&["Stadtwerke Köln GmbH xx"])).unwrap();
        tokio::task::yield_now().await;
        tx.send(message(&["www.example.com"])).unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(2), sub.rx.recv()).await;
        assert!(got.is_ok(), "the subscriber stopped receiving");
    }

    #[tokio::test]
    async fn filters_are_limited_per_client_not_per_address() {
        let (tx, _rx) = broadcast::channel(16);
        let hub = FilterHub::new(tx);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let mut held = Vec::new();
        for i in 0..MAX_GROUPS_PER_CLIENT {
            // Another address of the same /64 each time.
            let from = ip(&format!("2001:db8:0:1::{i:x}"));
            held.push(
                hub.subscribe(filter(Some(&format!("d{i}.com")), None), from)
                    .unwrap(),
            );
        }
        let extra = || filter(Some("extra.com"), None);
        let refusal = |from| hub.subscribe(extra(), ip(from)).err();
        assert_eq!(
            refusal("2001:db8:0:1::ffff"),
            Some(FilterError::TooManyForClient)
        );
        assert_eq!(refusal("2001:db8:0:2::1"), None);
        assert_eq!(refusal("203.0.113.9"), None);

        // Sharing a filter somebody already has costs nothing.
        assert!(
            hub.subscribe(filter(Some("d0.com"), None), ip("2001:db8:0:1::1"))
                .is_ok()
        );

        held.pop();
        assert_eq!(refusal("2001:db8:0:1::ffff"), None);
    }
}
