//! Network check ("Wi-Fi scan"): the current Wi-Fi and nearby networks, devices in
//! the local network with their open services, router weaknesses and signs of
//! ARP spoofing.
//!
//! Only the own IPv4 subnet is scanned (at most a /24 around the own address) with
//! short TCP connection attempts – no raw packets, no admin rights needed. A refused
//! connection also proves that a device exists. Scan only networks you own or may test.

use crate::audit::{Finding, Severity, Status};
use crate::lang::Lang;
use crate::scanner::ScanControl;
use crate::tr;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The local network the device is connected to.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalNet {
    pub interface: String,
    pub ip: Option<Ipv4Addr>,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
    pub dns: Vec<IpAddr>,
    pub wireless: bool,
    /// The OS denies this app access to the local network (Android 17+ without permission).
    #[serde(default)]
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    /// Opportunistic Wireless Encryption ("Enhanced Open")
    Owe,
    /// WPA2/WPA3-Enterprise (802.1X)
    Enterprise,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: Option<String>,
    pub security: Security,
    /// Signal quality 0–100 %.
    pub signal: Option<u8>,
    pub channel: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiInfo {
    pub connected: Option<WifiNetwork>,
    pub nearby: Vec<WifiNetwork>,
    /// Why Wi-Fi details are missing (no Wi-Fi adapter, location access off, …).
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub port: u16,
    pub name: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub services: Vec<Service>,
    pub is_gateway: bool,
    pub is_self: bool,
    /// Announces itself via UPnP/SSDP (server string).
    pub upnp: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetReport {
    pub lan: Option<LocalNet>,
    pub wifi: WifiInfo,
    pub devices: Vec<Device>,
    pub findings: Vec<Finding>,
    pub score: u8,
    pub hosts_probed: usize,
    pub duration_ms: u64,
    pub timestamp_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetProgress {
    /// `discover`, `services`, `names`
    pub phase: &'static str,
    pub done: usize,
    pub total: usize,
    pub devices: usize,
}

/// Ports used to find devices (phase 1).
#[cfg(not(target_os = "android"))]
const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 62078];
/// Android can't read the ARP table, so more ports are tried to find silent devices.
#[cfg(target_os = "android")]
const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 62078, 8080, 139, 53, 5000, 8443, 3306, 9100, 554, 1883, 7000, 8008, 5900];
/// Services checked on every device found (phase 2).
const SERVICES: &[(u16, &str)] = &[
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"), (80, "HTTP"), (139, "NetBIOS"),
    (443, "HTTPS"), (445, "SMB"), (515, "LPD"), (554, "RTSP"), (631, "IPP"), (1883, "MQTT"), (3306, "MySQL"),
    (3389, "RDP"), (5000, "UPnP/HTTP"), (5432, "PostgreSQL"), (5900, "VNC"), (6379, "Redis"), (8008, "Cast"),
    (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"), (9100, "Printer"), (9200, "Elasticsearch"), (27017, "MongoDB"),
    (49152, "UPnP"), (62078, "iOS sync"),
];
const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const PARALLEL: usize = 64;

/// Detect the local network (desktop; on Android the app passes it in).
pub fn local_net() -> Option<LocalNet> {
    #[cfg(not(target_os = "android"))]
    {
        let iface = netdev::get_default_interface().ok()?;
        let net = iface.ipv4.first()?;
        let gw = iface.gateway.as_ref();
        let mac = gw.map(|g| g.mac_addr.to_string()).filter(|m| m != "00:00:00:00:00:00");
        Some(LocalNet {
            interface: iface.friendly_name.clone().unwrap_or(iface.name.clone()),
            ip: Some(net.addr()),
            prefix: net.prefix_len(),
            gateway: gw.and_then(|g| g.ipv4.first().copied()),
            gateway_mac: mac.map(|m| m.to_lowercase()),
            dns: iface.dns_servers.clone(),
            wireless: matches!(iface.if_type, netdev::interface::types::InterfaceType::Wireless80211),
            blocked: false,
        })
    }
    #[cfg(target_os = "android")]
    None
}

/// Wi-Fi details of the current and nearby networks (desktop; Android via the app).
pub fn wifi_info() -> WifiInfo {
    #[cfg(windows)]
    return wifi_windows::info();
    #[cfg(target_os = "linux")]
    return wifi_linux::info();
    #[cfg(not(any(windows, target_os = "linux")))]
    WifiInfo::default()
}

/// Hosts to probe: the own /24 (or the smaller real subnet), without network/broadcast/self.
pub fn targets(lan: &LocalNet) -> Vec<Ipv4Addr> {
    let Some(ip) = lan.ip else { return Vec::new() };
    let prefix = lan.prefix.clamp(24, 30);
    let mask = u32::MAX << (32 - prefix);
    let base = u32::from(ip) & mask;
    let size = 1u32 << (32 - prefix);
    (1..size - 1).map(|i| Ipv4Addr::from(base + i)).filter(|a| *a != ip).collect()
}

/// TCP probe: `Some(true)` open, `Some(false)` refused (host exists), `None` no answer.
fn probe(ip: Ipv4Addr, port: u16) -> Option<bool> {
    match TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), CONNECT_TIMEOUT) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(false),
        Err(_) => None,
    }
}

/// Run `f` over `items` with a fixed number of threads.
fn parallel<T: Sync, R: Send>(items: &[T], control: &ScanControl, f: impl Fn(&T) -> R + Sync, on_done: impl Fn(usize) + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let out = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|s| {
        for _ in 0..PARALLEL.min(items.len().max(1)) {
            s.spawn(|| loop {
                if control.is_cancelled() {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else { return };
                let r = f(item);
                out.lock().unwrap().push(r);
                on_done(done.fetch_add(1, Ordering::Relaxed) + 1);
            });
        }
    });
    out.into_inner().unwrap()
}

/// Ping sweep with an unprivileged ICMP socket (Linux/Android "ping sockets", no root needed).
/// Returns an empty set where the system doesn't allow it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn icmp_sweep(hosts: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    use std::os::fd::FromRawFd;
    // SAFETY: a fresh socket descriptor is handed to UdpSocket, which owns and closes it.
    let sock = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::IPPROTO_ICMP);
        if fd < 0 {
            return Vec::new();
        }
        UdpSocket::from_raw_fd(fd)
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));
    let want: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
    let mut found = HashSet::new();
    let mut buf = [0u8; 256];
    let mut drain = |sock: &UdpSocket, found: &mut HashSet<Ipv4Addr>| {
        while let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) {
            // type 0 = echo reply (the kernel strips the IP header on ping sockets)
            if n >= 8 && buf[0] == 0 && want.contains(from.ip()) {
                found.insert(*from.ip());
            }
        }
    };
    for (i, ip) in hosts.iter().enumerate() {
        // echo request: type 8, code 0; the kernel sets the identifier and the checksum
        let seq = (i as u16).to_be_bytes();
        let pkt = [8u8, 0, 0, 0, 0, 0, seq[0], seq[1], b'L', b'T', b'S', 0];
        if sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(*ip), 0)).is_err() {
            continue;
        }
        // small pause so the network (and the router) isn't flooded
        if i % 32 == 31 {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end {
        drain(&sock, &mut found);
    }
    found.into_iter().collect()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn icmp_sweep(_hosts: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    Vec::new()
}

/// UPnP/SSDP discovery: who answers on the multicast group (routers with IGD, TVs, NAS …)?
fn ssdp() -> HashMap<Ipv4Addr, String> {
    let mut found = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return found };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
    let group: SocketAddr = "239.255.255.250:1900".parse().unwrap();
    for st in ["ssdp:all", "urn:schemas-upnp-org:device:InternetGatewayDevice:1"] {
        let msg = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {st}\r\n\r\n");
        let _ = sock.send_to(msg.as_bytes(), group);
    }
    let end = Instant::now() + Duration::from_millis(2200);
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if let Ok((n, SocketAddr::V4(from))) = sock.recv_from(&mut buf) {
            let text = String::from_utf8_lossy(&buf[..n]);
            let igd = text.contains("InternetGatewayDevice") || text.contains("WANIPConnection");
            let server = text.lines().find_map(|l| l.strip_prefix("SERVER:").or_else(|| l.strip_prefix("Server:"))).unwrap_or("").trim().to_owned();
            let entry = found.entry(*from.ip()).or_insert_with(String::new);
            if igd && !entry.contains("IGD") {
                *entry = format!("IGD {server}").trim().to_owned();
            } else if entry.is_empty() {
                *entry = server;
            }
        }
    }
    found
}

/// IPv4 → MAC from the system ARP table (Linux: /proc/net/arp, Windows: `arp -a`).
pub fn arp_table() -> HashMap<Ipv4Addr, String> {
    let mut m = HashMap::new();
    #[cfg(target_os = "linux")]
    if let Ok(t) = std::fs::read_to_string("/proc/net/arp") {
        for l in t.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            // flags 0x2 = complete entry
            if f.len() >= 4 && f[2] == "0x2" {
                if let Ok(ip) = f[0].parse() {
                    m.insert(ip, f[3].to_lowercase());
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("arp").arg("-a").creation_flags(CREATE_NO_WINDOW).output() {
            for l in String::from_utf8_lossy(&out.stdout).lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 2 && f[1].len() == 17 && f[1].matches('-').count() == 5 {
                    if let Ok(ip) = f[0].parse() {
                        m.insert(ip, f[1].replace('-', ":").to_lowercase());
                    }
                }
            }
        }
    }
    // ignore broadcast/multicast and incomplete entries
    m.retain(|ip: &Ipv4Addr, mac: &mut String| !ip.is_multicast() && !ip.is_broadcast() && mac != "ff:ff:ff:ff:ff:ff" && mac != "00:00:00:00:00:00");
    m
}

/// Run the complete network check.
pub fn scan(l: Lang, lan: Option<LocalNet>, wifi: WifiInfo, control: &ScanControl, progress: &(dyn Fn(NetProgress) + Sync)) -> NetReport {
    let started = Instant::now();
    let mut devices: BTreeMap<Ipv4Addr, Device> = BTreeMap::new();
    let mut probed = 0;

    if let Some(lan) = lan.as_ref().filter(|n| n.ip.is_some()) {
        // phase 1: discovery (TCP + SSDP in parallel)
        let hosts = targets(lan);
        probed = hosts.len();
        let jobs: Vec<(Ipv4Addr, u16)> = hosts.iter().flat_map(|h| DISCOVERY_PORTS.iter().map(move |p| (*h, *p))).collect();
        let total = jobs.len();
        let found = AtomicUsize::new(0);
        let (alive, upnp) = std::thread::scope(|s| {
            let upnp = s.spawn(ssdp);
            let pinged = s.spawn(|| icmp_sweep(&hosts));
            let alive: Vec<Ipv4Addr> = parallel(
                &jobs,
                control,
                |(ip, port)| probe(*ip, *port).map(|_| *ip),
                |done| {
                    if done % 64 == 0 || done == total {
                        progress(NetProgress { phase: "discover", done, total, devices: found.load(Ordering::Relaxed) });
                    }
                },
            )
            .into_iter()
            .flatten()
            .inspect(|_| {
                found.fetch_add(1, Ordering::Relaxed);
            })
            .collect();
            let mut alive = alive;
            alive.extend(pinged.join().unwrap_or_default());
            (alive, upnp.join().unwrap_or_default())
        });
        // the probes filled the ARP cache – it also reveals devices that block every port
        let arp = arp_table();
        let in_subnet: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
        let mut all: HashSet<Ipv4Addr> = alive.into_iter().collect();
        all.extend(arp.keys().filter(|ip| in_subnet.contains(ip)));
        all.extend(upnp.keys().filter(|ip| in_subnet.contains(ip)));
        if let Some(gw) = lan.gateway {
            all.insert(gw);
        }
        for ip in all {
            devices.insert(ip, Device {
                ip,
                hostname: None,
                mac: arp.get(&ip).cloned().or_else(|| (Some(ip) == lan.gateway).then(|| lan.gateway_mac.clone()).flatten()),
                services: Vec::new(),
                is_gateway: Some(ip) == lan.gateway,
                is_self: false,
                upnp: upnp.get(&ip).cloned().filter(|s| !s.is_empty()),
            });
        }
        if let Some(me) = lan.ip {
            devices.insert(me, Device { ip: me, hostname: None, mac: None, services: Vec::new(), is_gateway: false, is_self: true, upnp: None });
        }

        // phase 2: services of every device
        let jobs: Vec<(Ipv4Addr, u16, &'static str)> = devices
            .keys()
            .filter(|ip| Some(**ip) != lan.ip)
            .flat_map(|ip| SERVICES.iter().map(move |(p, n)| (*ip, *p, *n)))
            .collect();
        let total = jobs.len();
        let n_dev = devices.len();
        let open = parallel(
            &jobs,
            control,
            |(ip, port, name)| (probe(*ip, *port) == Some(true)).then_some((*ip, *port, *name)),
            |done| {
                if done % 32 == 0 || done == total {
                    progress(NetProgress { phase: "services", done, total, devices: n_dev });
                }
            },
        );
        for (ip, port, name) in open.into_iter().flatten() {
            if let Some(d) = devices.get_mut(&ip) {
                d.services.push(Service { port, name });
            }
        }
        for d in devices.values_mut() {
            d.services.sort_by_key(|s| s.port);
        }

        // phase 3: names (reverse DNS – the router usually knows its clients)
        let ips: Vec<Ipv4Addr> = devices.keys().copied().collect();
        let total = ips.len();
        let names = parallel(
            &ips,
            control,
            |ip| (*ip, dns_lookup::lookup_addr(&IpAddr::V4(*ip)).ok().filter(|n| n.parse::<IpAddr>().is_err())),
            |done| progress(NetProgress { phase: "names", done, total, devices: total }),
        );
        for (ip, name) in names {
            if let (Some(d), Some(n)) = (devices.get_mut(&ip), name) {
                d.hostname = Some(n);
            }
        }
    }

    let devices: Vec<Device> = devices.into_values().collect();
    let mut findings = wifi_findings(l, &wifi);
    findings.extend(lan_findings(l, lan.as_ref(), &devices));
    findings.sort_by(|a, b| status_rank(a).cmp(&status_rank(b)).then(b.severity.cmp(&a.severity)));
    NetReport {
        score: crate::audit::score(&findings),
        lan,
        wifi,
        devices,
        findings,
        hosts_probed: probed,
        duration_ms: started.elapsed().as_millis() as u64,
        timestamp_unix: crate::util::now_unix(),
    }
}

fn status_rank(f: &Finding) -> u8 {
    match f.status {
        Status::Fail => 0,
        Status::Warn => 1,
        Status::Info => 2,
        Status::Pass => 3,
    }
}

fn security_name(s: Security) -> &'static str {
    match s {
        Security::Open => "open",
        Security::Wep => "WEP",
        Security::Wpa => "WPA",
        Security::Wpa2 => "WPA2",
        Security::Wpa3 => "WPA3",
        Security::Owe => "OWE",
        Security::Enterprise => "Enterprise",
        Security::Unknown => "?",
    }
}

pub fn wifi_findings(l: Lang, w: &WifiInfo) -> Vec<Finding> {
    let cat = "Wi-Fi";
    let mut out = Vec::new();
    let Some(c) = &w.connected else {
        if let Some(note) = &w.note {
            out.push(Finding::new("wifi", cat, tr!(l, "Wi-Fi details unavailable", "WLAN-Details nicht verfügbar"), Status::Info, Severity::Info, note.clone()));
        }
        return out;
    };
    let name = &c.ssid;
    out.push(match c.security {
        Security::Open => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi is unencrypted", "WLAN ist unverschlüsselt"), Status::Fail, Severity::High,
            tr!(l, format!("\"{name}\" uses no encryption – anyone nearby can read the traffic."), format!("„{name}“ ist unverschlüsselt – jeder in der Nähe kann den Datenverkehr mitlesen.")))
            .fix(tr!(l, "In your own network: enable WPA2 or WPA3 in the router. In public networks: use a VPN.", "Im eigenen Netz: WPA2 oder WPA3 im Router aktivieren. In öffentlichen Netzen: VPN verwenden.")),
        Security::Wep => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi uses broken WEP encryption", "WLAN nutzt geknackte WEP-Verschlüsselung"), Status::Fail, Severity::Critical,
            tr!(l, format!("\"{name}\": WEP can be cracked within minutes."), format!("„{name}“: WEP lässt sich in Minuten knacken.")))
            .fix(tr!(l, "Switch the router to WPA2/WPA3 (replace it if it can't).", "Router auf WPA2/WPA3 umstellen (oder ersetzen, falls das nicht geht).")),
        Security::Wpa => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi uses outdated WPA (TKIP)", "WLAN nutzt veraltetes WPA (TKIP)"), Status::Fail, Severity::High,
            tr!(l, format!("\"{name}\": WPA/TKIP is considered insecure."), format!("„{name}“: WPA/TKIP gilt als unsicher.")))
            .fix(tr!(l, "Switch the router to WPA2 (AES) or WPA3.", "Router auf WPA2 (AES) oder WPA3 umstellen.")),
        Security::Wpa2 => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi encrypted with WPA2", "WLAN mit WPA2 verschlüsselt"), Status::Pass, Severity::High,
            tr!(l, format!("\"{name}\" is encrypted. WPA3 would be even better if all your devices support it."), format!("„{name}“ ist verschlüsselt. WPA3 wäre noch besser, wenn alle Geräte es unterstützen."))),
        Security::Wpa3 | Security::Enterprise | Security::Owe => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi strongly encrypted", "WLAN stark verschlüsselt"), Status::Pass, Severity::High,
            format!("\"{name}\": {}", security_name(c.security))),
        Security::Unknown => Finding::new("wifi-security", cat, tr!(l, "Wi-Fi encryption unknown", "WLAN-Verschlüsselung unbekannt"), Status::Info, Severity::Info, name.clone()),
    });

    // evil twin: same name, different (weaker) security
    let twins: Vec<&WifiNetwork> = w.nearby.iter().filter(|n| n.ssid == *name && n.security != c.security && n.security != Security::Unknown).collect();
    if !twins.is_empty() {
        let list = twins.iter().map(|t| format!("{} ({})", t.bssid.as_deref().unwrap_or("?"), security_name(t.security))).collect::<Vec<_>>().join(", ");
        out.push(Finding::new("evil-twin", cat, tr!(l, "Network with the same name but different encryption", "Netz mit gleichem Namen, aber anderer Verschlüsselung"), Status::Fail, Severity::High,
            tr!(l, format!("Next to \"{name}\" ({}) there is: {list}. This is typical for an \"evil twin\" that lures devices into a fake network.", security_name(c.security)),
                   format!("Neben „{name}“ ({}) gibt es: {list}. Typisch für einen „bösen Zwilling“, der Geräte in ein gefälschtes Netz lockt.", security_name(c.security))))
            .fix(tr!(l, "Don't connect to the duplicate. If it isn't your own repeater, change your Wi-Fi password and check the router.", "Nicht mit dem Duplikat verbinden. Ist es kein eigener Repeater: WLAN-Passwort ändern und Router prüfen.")));
    }
    let open: Vec<&str> = w.nearby.iter().filter(|n| n.security == Security::Open && !n.ssid.is_empty()).map(|n| n.ssid.as_str()).collect();
    if !open.is_empty() {
        out.push(Finding::new("open-nearby", cat, tr!(l, "Open Wi-Fi networks nearby", "Offene WLANs in der Nähe"), Status::Info, Severity::Low,
            tr!(l, format!("{} – avoid connecting to them without a VPN.", open.join(", ")), format!("{} – ohne VPN besser nicht verbinden.", open.join(", ")))));
    }
    if let Some(sig) = c.signal.filter(|s| *s < 35) {
        out.push(Finding::new("wifi-signal", cat, tr!(l, "Weak Wi-Fi signal", "Schwaches WLAN-Signal"), Status::Info, Severity::Info,
            tr!(l, format!("Signal quality {sig} %."), format!("Signalqualität {sig} %."))));
    }
    out
}

pub fn lan_findings(l: Lang, lan: Option<&LocalNet>, devices: &[Device]) -> Vec<Finding> {
    let cat = tr!(l, "Network", "Netzwerk");
    let mut out = Vec::new();
    let Some(lan) = lan else { return out };
    if lan.blocked {
        out.push(Finding::new("lan-blocked", cat, tr!(l, "Access to the local network not allowed", "Zugriff auf das lokale Netzwerk nicht erlaubt"), Status::Warn, Severity::Info,
            tr!(l, "Android blocks connections to devices in your network until you allow it – devices and services can't be checked.",
                   "Android blockiert Verbindungen zu Geräten im Netzwerk, bis du es erlaubst – Geräte und Dienste können nicht geprüft werden."))
            .fix(tr!(l, "Tap \"Allow\" on the network page (permission \"Nearby devices\").", "Auf der Netzwerk-Seite auf „Erlauben“ tippen (Berechtigung „Geräte in der Nähe“).")));
    }
    let label = |d: &Device| match &d.hostname {
        Some(h) => format!("{} ({})", h, d.ip),
        None => d.ip.to_string(),
    };
    let has = |d: &Device, port: u16| d.services.iter().any(|s| s.port == port);

    // ARP spoofing: the router's MAC also appears for another device
    if let Some(gw_mac) = devices.iter().find(|d| d.is_gateway).and_then(|d| d.mac.clone()) {
        let clones: Vec<String> = devices.iter().filter(|d| !d.is_gateway && d.mac.as_deref() == Some(gw_mac.as_str())).map(|d| d.ip.to_string()).collect();
        out.push(if clones.is_empty() {
            Finding::new("arp-spoof", cat, tr!(l, "No signs of ARP spoofing", "Keine Hinweise auf ARP-Spoofing"), Status::Pass, Severity::Critical,
                tr!(l, format!("The router's hardware address {gw_mac} belongs only to the router."), format!("Die Hardware-Adresse des Routers {gw_mac} gehört nur dem Router.")))
        } else {
            Finding::new("arp-spoof", cat, tr!(l, "Possible ARP spoofing (man in the middle)", "Mögliches ARP-Spoofing (Man-in-the-Middle)"), Status::Fail, Severity::Critical,
                tr!(l, format!("The router's hardware address {gw_mac} is also used by {}. Someone may be intercepting the traffic.", clones.join(", ")),
                       format!("Die Hardware-Adresse des Routers {gw_mac} wird auch von {} verwendet. Möglicherweise wird der Datenverkehr abgefangen.", clones.join(", "))))
                .fix(tr!(l, "Disconnect unknown devices, restart the router and change the Wi-Fi password. Mesh repeaters can cause false alarms.",
                            "Unbekannte Geräte trennen, Router neu starten und WLAN-Passwort ändern. Mesh-Repeater können Fehlalarme auslösen."))
        });
    }

    if let Some(gw) = devices.iter().find(|d| d.is_gateway) {
        if has(gw, 23) {
            out.push(Finding::new("router-telnet", cat, tr!(l, "Router offers Telnet", "Router bietet Telnet an"), Status::Fail, Severity::High,
                tr!(l, "Telnet sends passwords unencrypted and is a common entry point for botnets (Mirai).", "Telnet überträgt Passwörter unverschlüsselt und ist ein beliebtes Einfallstor für Botnetze (Mirai)."))
                .fix(tr!(l, "Disable Telnet in the router; update the firmware.", "Telnet im Router deaktivieren, Firmware aktualisieren.")));
        }
        if has(gw, 80) && !has(gw, 443) {
            out.push(Finding::new("router-http", cat, tr!(l, "Router admin page only via unencrypted HTTP", "Router-Oberfläche nur über unverschlüsseltes HTTP"), Status::Warn, Severity::Low,
                tr!(l, "The router password is sent in plain text when you log in.", "Das Router-Passwort wird beim Anmelden im Klartext übertragen."))
                .fix(tr!(l, "Enable HTTPS for the router's web interface if available; use a strong admin password.", "HTTPS für die Router-Oberfläche aktivieren, falls möglich; starkes Admin-Passwort verwenden.")));
        }
        if gw.upnp.as_deref().is_some_and(|u| u.starts_with("IGD")) {
            out.push(Finding::new("router-upnp", cat, tr!(l, "UPnP port forwarding enabled on the router", "UPnP-Portfreigaben am Router aktiv"), Status::Warn, Severity::Medium,
                tr!(l, "Every device in the network – including malware – can open ports to the internet without asking.", "Jedes Gerät im Netz – auch Schadsoftware – kann ungefragt Ports ins Internet öffnen."))
                .fix(tr!(l, "Disable UPnP/\"automatic port sharing\" in the router unless a game console or app really needs it.", "UPnP/„automatische Portfreigabe“ im Router deaktivieren, sofern keine Konsole oder App es wirklich braucht.")));
        }
    }

    let risky: &[(u16, Severity, &str, &str)] = &[
        (23, Severity::High, "Telnet (unencrypted remote login)", "Telnet (unverschlüsselter Fernzugang)"),
        (21, Severity::Medium, "FTP (unencrypted)", "FTP (unverschlüsselt)"),
        (6379, Severity::High, "Redis database", "Redis-Datenbank"),
        (27017, Severity::High, "MongoDB database", "MongoDB-Datenbank"),
        (9200, Severity::High, "Elasticsearch", "Elasticsearch"),
        (3306, Severity::Medium, "MySQL database", "MySQL-Datenbank"),
        (5432, Severity::Medium, "PostgreSQL database", "PostgreSQL-Datenbank"),
        (5900, Severity::Medium, "VNC remote desktop", "VNC-Fernsteuerung"),
        (3389, Severity::Low, "Remote Desktop (RDP)", "Remotedesktop (RDP)"),
        (1883, Severity::Low, "MQTT without TLS (smart home)", "MQTT ohne TLS (Smart Home)"),
        (554, Severity::Low, "Camera stream (RTSP)", "Kamera-Stream (RTSP)"),
    ];
    for (port, sev, en, de) in risky {
        let devs: Vec<String> = devices.iter().filter(|d| !d.is_self && !(d.is_gateway && *port == 23) && has(d, *port)).map(label).collect();
        if devs.is_empty() {
            continue;
        }
        let what = tr!(l, *en, *de);
        out.push(Finding::new(&format!("lan-{port}"), cat, &tr!(l, format!("{what} in the network"), format!("{what} im Netzwerk")), Status::Warn, *sev,
            tr!(l, format!("Reachable on port {port}: {}", devs.join(", ")), format!("Erreichbar auf Port {port}: {}", devs.join(", "))))
            .fix(tr!(l, "Disable the service if it isn't needed, otherwise protect it with a strong password/TLS and keep the device updated. Cameras: change the default password.",
                        "Dienst abschalten, wenn er nicht gebraucht wird, sonst mit starkem Passwort/TLS absichern und das Gerät aktuell halten. Kameras: Standardpasswort ändern.")));
    }

    let others = devices.iter().filter(|d| !d.is_self).count();
    out.push(Finding::new("lan-devices", cat, tr!(l, "Devices in the network", "Geräte im Netzwerk"), Status::Info, Severity::Info,
        tr!(l, format!("{others} device(s) found in {}/{} – check that you know all of them.", lan.ip.map(|i| i.to_string()).unwrap_or_default(), lan.prefix.max(24)),
               format!("{others} Gerät(e) in {}/{} gefunden – prüfe, ob du alle kennst.", lan.ip.map(|i| i.to_string()).unwrap_or_default(), lan.prefix.max(24)))));
    out
}

/// Parse an Android/Linux capability string such as `[WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS]`.
pub fn security_from_caps(caps: &str) -> Security {
    let c = caps.to_ascii_uppercase();
    if c.contains("EAP") || c.contains("802.1X") {
        Security::Enterprise
    } else if c.contains("SAE") || c.contains("WPA3") {
        Security::Wpa3
    } else if c.contains("OWE") {
        Security::Owe
    } else if c.contains("WPA2") || c.contains("RSN") {
        Security::Wpa2
    } else if c.contains("WPA") {
        Security::Wpa
    } else if c.contains("WEP") {
        Security::Wep
    } else if c.trim().is_empty() || c.contains("ESS") || c.contains("NONE") || c == "--" {
        Security::Open
    } else {
        Security::Unknown
    }
}

#[cfg(target_os = "linux")]
mod wifi_linux {
    use super::*;

    /// Via NetworkManager (`nmcli`), available on most desktop distributions.
    pub fn info() -> WifiInfo {
        let out = std::process::Command::new("nmcli")
            .args(["-t", "-f", "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN", "dev", "wifi", "list", "--rescan", "no"])
            .output();
        let Some(out) = out.ok().filter(|o| o.status.success()) else {
            return WifiInfo { note: Some("NetworkManager (nmcli) not available".into()), ..Default::default() };
        };
        let mut info = WifiInfo::default();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let f = split_escaped(line);
            if f.len() < 6 {
                continue;
            }
            let n = WifiNetwork {
                ssid: f[1].clone(),
                bssid: Some(f[2].to_lowercase()).filter(|b| !b.is_empty()),
                security: security_from_caps(&f[3]),
                signal: f[4].parse().ok(),
                channel: f[5].parse().ok(),
            };
            if f[0] == "*" {
                info.connected = Some(n.clone());
            }
            info.nearby.push(n);
        }
        info
    }

    /// `nmcli -t` separates with ':' and escapes ':' inside values as '\:'.
    pub(super) fn split_escaped(line: &str) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        out.last_mut().unwrap().push(n);
                    }
                }
                ':' => out.push(String::new()),
                _ => out.last_mut().unwrap().push(c),
            }
        }
        out
    }
}

#[cfg(windows)]
mod wifi_windows {
    use super::*;
    use windows_sys::Win32::NetworkManagement::WiFi::*;

    fn ssid(s: &DOT11_SSID) -> String {
        String::from_utf8_lossy(&s.ucSSID[..(s.uSSIDLength as usize).min(32)]).into_owned()
    }

    fn security(enabled: bool, auth: i32, cipher: i32) -> Security {
        if !enabled {
            return Security::Open;
        }
        match auth {
            DOT11_AUTH_ALGO_80211_SHARED_KEY => Security::Wep,
            DOT11_AUTH_ALGO_WPA | DOT11_AUTH_ALGO_WPA_PSK | DOT11_AUTH_ALGO_WPA_NONE => Security::Wpa,
            DOT11_AUTH_ALGO_RSNA => Security::Enterprise,
            DOT11_AUTH_ALGO_RSNA_PSK if cipher == DOT11_CIPHER_ALGO_TKIP => Security::Wpa,
            DOT11_AUTH_ALGO_RSNA_PSK => Security::Wpa2,
            DOT11_AUTH_ALGO_WPA3 | DOT11_AUTH_ALGO_WPA3_ENT => Security::Enterprise,
            DOT11_AUTH_ALGO_WPA3_SAE => Security::Wpa3,
            DOT11_AUTH_ALGO_OWE => Security::Owe,
            DOT11_AUTH_ALGO_80211_OPEN if cipher == DOT11_CIPHER_ALGO_WEP || cipher == DOT11_CIPHER_ALGO_WEP40 || cipher == DOT11_CIPHER_ALGO_WEP104 => Security::Wep,
            _ => Security::Unknown,
        }
    }

    /// Native Wi-Fi API (wlanapi.dll) – no `netsh` parsing, works in every language.
    pub fn info() -> WifiInfo {
        let mut info = WifiInfo::default();
        // SAFETY: every pointer returned by the WLAN API is checked and freed with WlanFreeMemory.
        unsafe {
            let mut version = 0u32;
            let mut handle = std::ptr::null_mut();
            if WlanOpenHandle(2, std::ptr::null(), &mut version, &mut handle) != 0 {
                info.note = Some("No Wi-Fi adapter / WLAN service not running".into());
                return info;
            }
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            if WlanEnumInterfaces(handle, std::ptr::null(), &mut list) == 0 && !list.is_null() {
                let n = (*list).dwNumberOfItems as usize;
                let first = (*list).InterfaceInfo.as_ptr();
                for i in 0..n {
                    let iface = &*first.add(i);
                    let guid = iface.InterfaceGuid;
                    // current connection
                    let mut size = 0u32;
                    let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                    if WlanQueryInterface(handle, &guid, wlan_intf_opcode_current_connection, std::ptr::null(), &mut size, &mut data, std::ptr::null_mut()) == 0 && !data.is_null() {
                        let c = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                        if c.isState == wlan_interface_state_connected {
                            let a = &c.wlanAssociationAttributes;
                            let s = &c.wlanSecurityAttributes;
                            let b = a.dot11Bssid;
                            info.connected = Some(WifiNetwork {
                                ssid: ssid(&a.dot11Ssid),
                                bssid: Some(b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")),
                                security: security(s.bSecurityEnabled != 0, s.dot11AuthAlgorithm, s.dot11CipherAlgorithm),
                                signal: Some(a.wlanSignalQuality.min(100) as u8),
                                channel: None,
                            });
                        }
                        WlanFreeMemory(data);
                    }
                    // nearby networks (Windows 11 needs location access for this)
                    let mut nets: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
                    let rc = WlanGetAvailableNetworkList(handle, &guid, 0, std::ptr::null(), &mut nets);
                    if rc == 0 && !nets.is_null() {
                        let m = (*nets).dwNumberOfItems as usize;
                        let firstn = (*nets).Network.as_ptr();
                        for j in 0..m {
                            let n = &*firstn.add(j);
                            info.nearby.push(WifiNetwork {
                                ssid: ssid(&n.dot11Ssid),
                                bssid: None,
                                security: security(n.bSecurityEnabled != 0, n.dot11DefaultAuthAlgorithm, n.dot11DefaultCipherAlgorithm),
                                signal: Some(n.wlanSignalQuality.min(100) as u8),
                                channel: None,
                            });
                        }
                        WlanFreeMemory(nets as *mut _);
                    } else if rc == 5 {
                        info.note = Some("Allow location access for apps (Settings → Privacy → Location) to see nearby Wi-Fi networks".into());
                    }
                }
                WlanFreeMemory(list as *mut _);
            }
            WlanCloseHandle(handle, std::ptr::null());
        }
        if info.connected.is_none() && info.note.is_none() {
            info.note = Some("Not connected to a Wi-Fi network".into());
        }
        info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_targets() {
        let lan = LocalNet { ip: Some("192.168.1.42".parse().unwrap()), prefix: 24, ..Default::default() };
        let t = targets(&lan);
        assert_eq!(t.len(), 253);
        assert!(!t.contains(&"192.168.1.42".parse().unwrap()));
        assert_eq!(t[0], "192.168.1.1".parse::<Ipv4Addr>().unwrap());
        // large networks are capped to the own /24
        let big = LocalNet { ip: Some("10.20.30.40".parse().unwrap()), prefix: 8, ..Default::default() };
        assert_eq!(targets(&big).len(), 253);
        assert!(targets(&big).iter().all(|a| a.octets()[2] == 30));
    }

    #[test]
    fn capabilities() {
        assert_eq!(security_from_caps("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"), Security::Wpa2);
        assert_eq!(security_from_caps("[RSN-SAE-CCMP][ESS]"), Security::Wpa3);
        assert_eq!(security_from_caps("[WPA2-EAP-CCMP][ESS]"), Security::Enterprise);
        assert_eq!(security_from_caps("[ESS]"), Security::Open);
        assert_eq!(security_from_caps("[WEP][ESS]"), Security::Wep);
        assert_eq!(security_from_caps("WPA1 WPA2"), Security::Wpa2);
        assert_eq!(security_from_caps(""), Security::Open);
    }

    #[test]
    fn wifi_rules() {
        let net = |ssid: &str, s| WifiNetwork { ssid: ssid.into(), bssid: Some("aa".into()), security: s, signal: Some(80), channel: None };
        let w = WifiInfo { connected: Some(net("Home", Security::Wpa2)), nearby: vec![net("Home", Security::Wpa2), net("Home", Security::Open), net("Cafe", Security::Open)], note: None };
        let f = wifi_findings(Lang::En, &w);
        let ids: Vec<_> = f.iter().map(|x| (x.id.as_str(), x.status)).collect();
        assert!(ids.contains(&("wifi-security", Status::Pass)));
        assert!(ids.contains(&("evil-twin", Status::Fail)));
        assert!(ids.contains(&("open-nearby", Status::Info)));
        let open = WifiInfo { connected: Some(net("Free", Security::Open)), ..Default::default() };
        assert_eq!(wifi_findings(Lang::De, &open)[0].status, Status::Fail);
    }

    #[test]
    fn lan_rules() {
        let dev = |ip: &str, mac: &str, ports: &[u16], gw: bool| Device {
            ip: ip.parse().unwrap(),
            hostname: None,
            mac: Some(mac.into()),
            services: ports.iter().map(|p| Service { port: *p, name: "x" }).collect(),
            is_gateway: gw,
            is_self: false,
            upnp: gw.then(|| "IGD FRITZ!Box".to_owned()),
        };
        let lan = LocalNet { ip: Some("192.168.1.42".parse().unwrap()), prefix: 24, gateway: Some("192.168.1.1".parse().unwrap()), ..Default::default() };
        let devices = vec![
            dev("192.168.1.1", "aa:bb:cc:00:00:01", &[23, 80], true),
            dev("192.168.1.66", "aa:bb:cc:00:00:01", &[], false),
            dev("192.168.1.20", "11:22:33:44:55:66", &[554, 6379], false),
        ];
        let f = lan_findings(Lang::En, Some(&lan), &devices);
        let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
        for id in ["arp-spoof", "router-telnet", "router-http", "router-upnp", "lan-554", "lan-6379", "lan-devices"] {
            assert!(ids.contains(&id), "{id} missing in {ids:?}");
        }
        assert_eq!(f.iter().find(|x| x.id == "arp-spoof").unwrap().status, Status::Fail);
    }

    #[test]
    fn local_scan_finds_listening_port() {
        // a listener on localhost is detected as open, a closed port as refused
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(probe(Ipv4Addr::LOCALHOST, port), Some(true));
        drop(l);
        // Windows retries a refused connect for ~2 s, so the short timeout may expire first
        // (devices are then still found through the ARP table)
        let closed = probe(Ipv4Addr::LOCALHOST, port);
        if cfg!(windows) {
            assert_ne!(closed, Some(true));
        } else {
            assert_eq!(closed, Some(false));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ping_sweep_localhost() {
        // only where unprivileged ping sockets are allowed (net.ipv4.ping_group_range)
        let r = icmp_sweep(&[Ipv4Addr::LOCALHOST]);
        assert!(r.is_empty() || r == [Ipv4Addr::LOCALHOST]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nmcli_escaping() {
        assert_eq!(wifi_linux::split_escaped(r"*:My\:Net:AA\:BB:WPA2:70:6"), ["*", "My:Net", "AA:BB", "WPA2", "70", "6"]);
    }
}
