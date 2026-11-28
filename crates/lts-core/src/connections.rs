//! "Where does my data go?" – active network connections of this computer, grouped by
//! program, with the remote host name, the company behind it and whether it stays in the
//! local network or goes to the internet.
//!
//! Reads the system's connection table (no packet capture, no admin rights; connections of
//! other users' processes may lack the program name without them).

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// This computer itself
    Local,
    /// The own network (router, NAS, …)
    Lan,
    Internet,
}

#[derive(Debug, Clone, Serialize)]
pub struct Remote {
    pub ip: IpAddr,
    pub port: u16,
    pub host: Option<String>,
    /// Company/service guessed from the host name (Google, Microsoft, Cloudflare …).
    pub org: Option<&'static str>,
    pub scope: Scope,
    /// Well-known service of the remote port (HTTPS, DNS …).
    pub service: Option<&'static str>,
    /// Port typical for remote-control tools/malware (IRC, Metasploit …).
    pub unusual: bool,
    /// Number of connections to this destination.
    pub count: u32,
    /// Country of the remote address (ISO 3166-1 alpha-2), if the location data is available.
    pub country: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgramConnections {
    pub program: String,
    pub pids: Vec<u32>,
    pub remotes: Vec<Remote>,
    pub internet: u32,
    pub lan: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionReport {
    pub programs: Vec<ProgramConnections>,
    pub total: u32,
    pub internet: u32,
    /// Companies contacted, with the number of connections, most first.
    pub orgs: Vec<(String, u32)>,
    /// Countries contacted (ISO code, connections), most first – for the world map.
    pub countries: Vec<(String, u32)>,
    /// Country of this computer (from the system locale).
    pub home: Option<String>,
    /// Location data (`geo.bin`) is available.
    pub geo: bool,
    pub timestamp_unix: u64,
    /// Why the list is empty or incomplete (unsupported platform, …).
    pub note: Option<String>,
}

/// (pid, local port, remote ip, remote port)
type RawConn = (Option<u32>, u16, IpAddr, u16);
/// program → (pids, destination → connection count)
type ByProgram = BTreeMap<String, (HashSet<u32>, HashMap<(IpAddr, u16), u32>)>;

const PORTS: &[(u16, &str)] = &[
    (20, "FTP"), (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"), (80, "HTTP"), (110, "POP3"),
    (143, "IMAP"), (443, "HTTPS"), (445, "SMB"), (465, "SMTPS"), (587, "SMTP"), (853, "DNS over TLS"), (993, "IMAPS"),
    (995, "POP3S"), (1883, "MQTT"), (3306, "MySQL/MariaDB"), (3389, "RDP"), (3478, "STUN"), (5222, "XMPP"),
    (5228, "Google Play"), (5223, "Apple Push"), (5432, "PostgreSQL"), (5900, "VNC"), (8080, "HTTP"), (8443, "HTTPS"),
    (8883, "MQTT/TLS"), (19302, "STUN"), (27017, "MongoDB"),
];
/// Ports used by IRC botnets, Metasploit, Back Orifice, Tor and common RATs.
const UNUSUAL: &[u16] = &[1337, 4444, 5555, 6666, 6667, 6697, 9001, 9030, 12345, 31337, 54321];

/// Host-name suffix/keyword → company.
const ORGS: &[(&str, &str)] = &[
    ("1e100.net", "Google"), ("google", "Google"), ("gstatic", "Google"), ("youtube", "Google"), ("googleusercontent", "Google"),
    ("amazonaws", "Amazon AWS"), ("cloudfront", "Amazon CloudFront"), ("amazon", "Amazon"),
    ("microsoft", "Microsoft"), ("msedge", "Microsoft"), ("azure", "Microsoft Azure"), ("windows", "Microsoft"),
    ("live.com", "Microsoft"), ("office", "Microsoft"), ("skype", "Microsoft"), ("bing", "Microsoft"),
    ("akamai", "Akamai"), ("cloudflare", "Cloudflare"), ("fastly", "Fastly"),
    ("facebook", "Meta"), ("fbcdn", "Meta"), ("whatsapp", "Meta"), ("instagram", "Meta"),
    ("apple", "Apple"), ("icloud", "Apple"), ("mzstatic", "Apple"),
    ("github", "GitHub"), ("discord", "Discord"), ("spotify", "Spotify"), ("netflix", "Netflix"), ("nflx", "Netflix"),
    ("steam", "Valve/Steam"), ("valve", "Valve/Steam"), ("twitch", "Twitch"), ("telegram", "Telegram"),
    ("hetzner", "Hetzner"), ("your-server.de", "Hetzner"), ("ovh", "OVH"), ("digitalocean", "DigitalOcean"),
    ("t-ipconnect", "Telekom"), ("telekom", "Telekom"), ("vodafone", "Vodafone"), ("kabel", "Vodafone"),
    ("anthropic", "Anthropic"), ("openai", "OpenAI"), ("tiktok", "TikTok"), ("bytedance", "TikTok"),
    ("abuse.ch", "abuse.ch"), ("doubleclick", "Google Ads"), ("adnxs", "Xandr (ads)"), ("criteo", "Criteo (ads)"),
];

pub fn org_for(host: &str) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    ORGS.iter().find(|(k, _)| h.contains(k)).map(|(_, v)| *v)
}

pub fn scope_of(ip: &IpAddr) -> Scope {
    match ip {
        IpAddr::V4(v) if v.is_loopback() || v.is_unspecified() => Scope::Local,
        IpAddr::V4(v) if v.is_private() || v.is_link_local() || v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]) => Scope::Lan,
        IpAddr::V6(v) if v.is_loopback() || v.is_unspecified() => Scope::Local,
        // fe80::/10 link-local, fc00::/7 unique local
        IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80 || (v.segments()[0] & 0xfe00) == 0xfc00 => Scope::Lan,
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => scope_of(&IpAddr::V4(m)),
            None => Scope::Internet,
        },
        _ => Scope::Internet,
    }
}

/// Current connections, grouped by program. `data_dir` holds the location data for the world map.
pub fn list(data_dir: Option<&std::path::Path>) -> ConnectionReport {
    let geo = data_dir.and_then(crate::geo::shared);
    let mut note = None;
    let raw = raw_connections().unwrap_or_else(|e| {
        note = Some(e);
        Vec::new()
    });
    let names = crate::processes::names();

    // reverse DNS of all distinct remote addresses, in parallel (cached per run)
    let ips: Vec<IpAddr> = raw.iter().map(|c| c.2).filter(|ip| scope_of(ip) != Scope::Local).collect::<HashSet<_>>().into_iter().collect();
    let hosts = resolve_all(&ips);

    let mut by_program = ByProgram::new();
    for (pid, _local_port, ip, port) in &raw {
        if scope_of(ip) == Scope::Local {
            continue;
        }
        let program = pid
            .and_then(|p| names.get(&p).cloned())
            .unwrap_or_else(|| "?".to_owned());
        let e = by_program.entry(program).or_default();
        if let Some(p) = pid {
            e.0.insert(*p);
        }
        *e.1.entry((*ip, *port)).or_default() += 1;
    }

    let mut orgs: HashMap<String, u32> = HashMap::new();
    let mut countries: HashMap<String, u32> = HashMap::new();
    let (mut total, mut internet) = (0, 0);
    let mut programs: Vec<ProgramConnections> = by_program
        .into_iter()
        .map(|(program, (pids, dests))| {
            let mut remotes: Vec<Remote> = dests
                .into_iter()
                .map(|((ip, port), count)| {
                    let host = hosts.get(&ip).cloned().flatten();
                    let org = host.as_deref().and_then(org_for);
                    let scope = scope_of(&ip);
                    Remote {
                        country: (scope == Scope::Internet).then(|| geo.as_ref().and_then(|g| g.lookup(&ip))).flatten(),
                        ip,
                        port,
                        org,
                        scope,
                        service: PORTS.iter().find(|(p, _)| *p == port).map(|(_, n)| *n),
                        unusual: UNUSUAL.contains(&port),
                        host,
                        count,
                    }
                })
                .collect();
            remotes.sort_by(|a, b| (a.scope as u8).cmp(&(b.scope as u8)).reverse().then(b.count.cmp(&a.count)));
            let inet = remotes.iter().filter(|r| r.scope == Scope::Internet).map(|r| r.count).sum();
            let lan = remotes.iter().filter(|r| r.scope == Scope::Lan).map(|r| r.count).sum();
            for r in &remotes {
                if r.scope == Scope::Internet {
                    *orgs.entry(r.org.unwrap_or("?").to_owned()).or_default() += r.count;
                    if let Some(c) = &r.country {
                        *countries.entry(c.clone()).or_default() += r.count;
                    }
                }
            }
            total += inet + lan;
            internet += inet;
            let mut pids: Vec<u32> = pids.into_iter().collect();
            pids.sort_unstable();
            ProgramConnections { program, pids, remotes, internet: inet, lan }
        })
        .collect();
    programs.sort_by(|a, b| (b.internet + b.lan).cmp(&(a.internet + a.lan)).then(a.program.cmp(&b.program)));
    let mut orgs: Vec<(String, u32)> = orgs.into_iter().collect();
    orgs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut countries: Vec<(String, u32)> = countries.into_iter().collect();
    countries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ConnectionReport {
        programs,
        total,
        internet,
        orgs,
        countries,
        home: crate::geo::home_country(),
        geo: geo.is_some_and(|g| !g.is_empty()),
        timestamp_unix: crate::util::now_unix(),
        note,
    }
}

/// Reverse DNS with a process-wide cache (the live view refreshes every few seconds).
fn resolve_all(ips: &[IpAddr]) -> HashMap<IpAddr, Option<String>> {
    static CACHE: Mutex<Option<HashMap<IpAddr, Option<String>>>> = Mutex::new(None);
    let mut known = HashMap::new();
    let mut todo = Vec::new();
    {
        let mut g = CACHE.lock().unwrap();
        let cache = g.get_or_insert_with(HashMap::new);
        if cache.len() > 5000 {
            cache.clear();
        }
        for ip in ips {
            match cache.get(ip) {
                Some(n) => {
                    known.insert(*ip, n.clone());
                }
                None => todo.push(*ip),
            }
        }
    }
    let fresh = resolve_uncached(&todo);
    if let Some(cache) = CACHE.lock().unwrap().as_mut() {
        cache.extend(fresh.iter().map(|(k, v)| (*k, v.clone())));
    }
    known.extend(fresh);
    known
}

fn resolve_uncached(ips: &[IpAddr]) -> HashMap<IpAddr, Option<String>> {
    let out = Mutex::new(HashMap::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..16.min(ips.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(ip) = ips.get(i) else { return };
                let name = dns_lookup::lookup_addr(ip).ok().filter(|n| n.parse::<IpAddr>().is_err());
                out.lock().unwrap().insert(*ip, name);
            });
        }
    });
    out.into_inner().unwrap()
}

/// (pid, local port, remote ip, remote port) of established/connecting TCP connections.
#[cfg(not(target_os = "android"))]
fn raw_connections() -> Result<Vec<RawConn>, String> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let sockets = get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP).map_err(|e| e.to_string())?;
    Ok(sockets
        .into_iter()
        .filter_map(|s| match s.protocol_socket_info {
            ProtocolSocketInfo::Tcp(t) if matches!(t.state, TcpState::Established | TcpState::SynSent) => {
                Some((s.associated_pids.first().copied(), t.local_port, t.remote_addr, t.remote_port))
            }
            _ => None,
        })
        .collect())
}

/// Android doesn't let apps read the connection table – the app shows data usage per app instead.
#[cfg(target_os = "android")]
fn raw_connections() -> Result<Vec<RawConn>, String> {
    Err("not available on Android".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        assert_eq!(scope_of(&"127.0.0.1".parse().unwrap()), Scope::Local);
        assert_eq!(scope_of(&"192.168.178.20".parse().unwrap()), Scope::Lan);
        assert_eq!(scope_of(&"10.0.0.5".parse().unwrap()), Scope::Lan);
        assert_eq!(scope_of(&"fe80::1".parse().unwrap()), Scope::Lan);
        assert_eq!(scope_of(&"::ffff:192.168.1.1".parse().unwrap()), Scope::Lan);
        assert_eq!(scope_of(&"142.250.185.78".parse().unwrap()), Scope::Internet);
        assert_eq!(scope_of(&"2a00:1450:4001:82b::200e".parse().unwrap()), Scope::Internet);
    }

    #[test]
    fn orgs() {
        assert_eq!(org_for("fra16s52-in-f14.1e100.net"), Some("Google"));
        assert_eq!(org_for("server-18-66-15-41.fra56.r.cloudfront.net"), Some("Amazon CloudFront"));
        assert_eq!(org_for("example.org"), None);
    }

    #[test]
    fn sees_own_connection() {
        // a local client/server pair inside the test shows up as a LAN/loopback connection
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let raw = raw_connections().unwrap();
        assert!(raw.iter().any(|c| c.3 == l.local_addr().unwrap().port()));
        let me = std::process::id();
        assert!(raw.iter().any(|c| c.0 == Some(me)), "own pid missing");
    }
}
