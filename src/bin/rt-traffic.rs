//! Synthetic, bidirectional game and voice datagrams plus an optional verified
//! TCP download. Endpoints must share one kernel monotonic clock (e.g. netns).
//! UDP sequence schedules are generated locally and never replay captured traffic.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const NS: u64 = 1_000_000_000;
const HEADER: usize = 36;
const BLOCK: usize = 32 * 1024;
const MAX_BULK: u64 = 16u64 << 30;
const NAMES: [&str; 3] = ["action", "arena", "voice"];

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn fail(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn mono() -> u64 {
    let mut v = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC exists on both Linux and the macOS local smoke host.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut v) },
        0
    );
    v.tv_sec as u64 * NS + v.tv_nsec as u64
}
fn cpu() -> u64 {
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
    [usage.ru_utime, usage.ru_stime]
        .iter()
        .map(|t| t.tv_sec as u64 * NS + t.tv_usec as u64 * 1000)
        .sum()
}
fn clock_domain() -> Res<String> {
    #[cfg(target_os = "linux")]
    {
        Ok(format!(
            "{}/{}",
            fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
            fs::read_link("/proc/self/ns/time")?.display()
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok("nonlinux-loopback-only".into())
    }
}
fn wait(at: u64) {
    let now = mono();
    if at > now {
        thread::sleep(Duration::from_nanos(at - now));
    }
}
#[derive(Clone, Debug)]
struct Cfg {
    service: bool,
    bind: IpAddr,
    peer: IpAddr,
    id: u64,
    seconds: u32,
    bulk: bool,
    port: u16,
    out: PathBuf,
}
fn args() -> Res<Cfg> {
    let mut a = env::args().skip(1);
    let role=a.next().ok_or_else(||fail("usage: rt-traffic service|client --bind IP --peer IP --id N --duration 12 --bulk download|none --out FILE [--base-port 49010]"))?;
    if role != "service" && role != "client" {
        return Err(fail("unknown role").into());
    }
    let mut p = BTreeMap::new();
    while let Some(k) = a.next() {
        let v = a.next().ok_or_else(|| fail("argument lacks value"))?;
        if p.insert(k, v).is_some() {
            return Err(fail("duplicate option").into());
        }
    }
    let mut take = |s: &str| p.remove(s).ok_or_else(|| fail(&format!("missing {s}")));
    let bind: IpAddr = take("--bind")?.parse()?;
    let peer: IpAddr = take("--peer")?.parse()?;
    let id = take("--id")?.parse()?;
    let out = PathBuf::from(take("--out")?);
    let seconds = p.remove("--duration").as_deref().unwrap_or("12").parse()?;
    let bulk = match p.remove("--bulk").as_deref().unwrap_or("download") {
        "download" => true,
        "none" => false,
        _ => return Err(fail("bad --bulk").into()),
    };
    let port = p
        .remove("--base-port")
        .as_deref()
        .unwrap_or("49010")
        .parse()?;
    if !p.is_empty()
        || !(6..=60).contains(&seconds)
        || !(1024..=65528).contains(&port)
        || id == 0
        || (bind == peer && !bind.is_loopback())
        || bind.is_ipv4() != peer.is_ipv4()
    {
        return Err(fail("invalid options").into());
    }
    #[cfg(not(target_os = "linux"))]
    if !bind.is_loopback() || !peer.is_loopback() {
        return Err(fail("non-Linux smoke requires loopback addresses").into());
    }
    if out.exists() || out.with_extension("ready").exists() {
        return Err(fail("output/ready exists; choose a fresh path").into());
    }
    Ok(Cfg {
        service: role == "service",
        bind,
        peer,
        id,
        seconds,
        bulk,
        port,
        out,
    })
}
fn target(c: &Cfg, local: bool, off: u16) -> SocketAddr {
    // Single-address loopback smoke uses another three client UDP ports.
    // Separate netns or hosts bind the advertised ports at both ends.
    let is_client = if local { !c.service } else { c.service };
    let offset = if c.bind == c.peer && off < 3 && is_client {
        off + 5
    } else {
        off
    };
    SocketAddr::new(if local { c.bind } else { c.peer }, c.port + offset)
}
fn configure_tcp(s: &TcpStream) -> io::Result<()> {
    s.set_nonblocking(false)?; // accept may inherit the listener mode on BSD hosts
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))
}
fn accept(l: &TcpListener, peer: IpAddr) -> Res<TcpStream> {
    let until = Instant::now() + Duration::from_secs(12);
    l.set_nonblocking(true)?;
    loop {
        match l.accept() {
            Ok((s, a)) => {
                if a.ip() != peer {
                    return Err(fail("unexpected TCP peer").into());
                }
                configure_tcp(&s)?;
                return Ok(s);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e.into()),
        }
    }
}
fn connect(c: &Cfg, off: u16) -> Res<TcpStream> {
    let s = TcpStream::connect_timeout(&target(c, false, off), Duration::from_secs(4))?;
    #[cfg(target_os = "linux")]
    if s.local_addr()?.ip() != c.bind {
        return Err(fail("TCP socket source differs from bound benchmark address").into());
    }
    configure_tcp(&s)?;
    Ok(s)
}
fn write_msg<T: Serialize>(s: &mut TcpStream, v: &T) -> Res<()> {
    let b = serde_json::to_vec(v)?;
    if b.len() > 8 << 20 {
        return Err(fail("report exceeds 8MiB").into());
    }
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(&b)?;
    Ok(())
}
fn read_msg<T: for<'a> Deserialize<'a>>(s: &mut TcpStream) -> Res<T> {
    let mut h = [0; 4];
    s.read_exact(&mut h)?;
    let n = u32::from_be_bytes(h) as usize;
    if n > 8 << 20 {
        return Err(fail("oversized report").into());
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    Ok(serde_json::from_slice(&b)?)
}
#[derive(Clone, Copy, Debug)]
struct Slot {
    offset: u64,
    bytes: usize,
}
fn schedule(flow: usize, down: bool, seconds: u32) -> Vec<Slot> {
    let end = u64::from(seconds) * NS;
    let hz = match (flow, down) {
        (0, false) => 60,
        (0, true) => 30,
        (1, false) => 30,
        (1, true) => 20,
        _ => 50,
    };
    let mut slots = Vec::new();
    let mut tick = 0;
    while tick < u64::from(seconds) * hz {
        let t = tick * NS / hz;
        let (n, size) = match (flow, down) {
            (0, false) => (1, 96 + (tick as usize % 4) * 4),
            (0, true) => ((if tick % 5 == 0 { 3 } else { 1 }), 620),
            (1, false) => (1, 76),
            (1, true) => (
                (if tick % 8 == 0 { 2 } else { 1 }),
                if tick % 8 == 0 { 820 } else { 240 },
            ),
            _ => {
                let phase = (t + if down { 420_000_000 } else { 0 }) % NS;
                if phase >= 600_000_000 {
                    tick += 1;
                    continue;
                }
                (1, 172)
            }
        };
        for j in 0..n {
            let offset = t + j * 500_000;
            if offset < end {
                slots.push(Slot {
                    offset,
                    bytes: size - (j as usize) * 32,
                });
            }
        }
        tick += 1;
    }
    slots
}
fn udp(c: &Cfg, flow: usize) -> Res<UdpSocket> {
    let s = UdpSocket::bind(target(c, true, flow as u16))?;
    s.connect(target(c, false, flow as u16))?;
    let (class, option) = if c.bind.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_TOS)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    };
    let val: libc::c_int = if flow == 2 { 46 << 2 } else { 32 << 2 };
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            class,
            option,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of_val(&val) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    s.set_read_timeout(Some(Duration::from_millis(25)))?;
    s.set_write_timeout(Some(Duration::from_millis(50)))?;
    Ok(s)
}
fn fill(b: &mut [u8], id: u64, flow: usize, down: bool, seq: u32, scheduled: u64, actual: u64) {
    b[..4].copy_from_slice(b"RTG1");
    b[4..12].copy_from_slice(&id.to_be_bytes());
    b[12] = flow as u8;
    b[13] = down as u8;
    let len = b.len() as u16;
    b[14..16].copy_from_slice(&len.to_be_bytes());
    b[16..20].copy_from_slice(&seq.to_be_bytes());
    b[20..28].copy_from_slice(&scheduled.to_be_bytes());
    b[28..36].copy_from_slice(&actual.to_be_bytes());
    for (i, v) in b[HEADER..].iter_mut().enumerate() {
        *v = (i as u8)
            .wrapping_mul(23)
            .wrapping_add(seq as u8)
            .wrapping_add(id as u8);
    }
}
#[derive(Serialize, Deserialize, Debug, Default)]
struct Tx {
    sent: Vec<(u32, u64)>,
    late_skips: Vec<u32>,
    errors: Vec<(u32, String)>,
}
#[derive(Serialize, Deserialize, Debug, Default)]
struct Rx {
    records: Vec<(u32, u64, u64)>,
    invalid: u32,
}
fn send_loop(s: UdpSocket, c: Cfg, flow: usize, t0: u64) -> Res<Tx> {
    let mut result = Tx::default();
    let mut b = [0u8; 1200];
    for (i, slot) in schedule(flow, c.service, c.seconds).iter().enumerate() {
        let sched = t0 + slot.offset;
        wait(sched);
        let now = mono();
        if now > sched + 20_000_000 {
            result.late_skips.push(i as u32);
            continue;
        }
        fill(
            &mut b[..slot.bytes],
            c.id,
            flow,
            c.service,
            i as u32,
            sched,
            now,
        );
        match s.send(&b[..slot.bytes]) {
            Ok(n) if n == slot.bytes => result.sent.push((i as u32, now)),
            Ok(_) => return Err(fail("partial UDP send").into()),
            Err(e) => result.errors.push((i as u32, e.to_string())),
        }
    }
    Ok(result)
}
fn receive_loop(s: UdpSocket, c: Cfg, flow: usize, t0: u64) -> Res<Rx> {
    let planned = schedule(flow, !c.service, c.seconds);
    let until = t0 + u64::from(c.seconds) * NS + 500_000_000;
    let mut b = [0u8; 2048];
    let mut expected = [0u8; 1200];
    let mut result = Rx::default();
    while mono() < until {
        let n = match s.recv(&mut b) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        };
        let at = mono();
        if n < HEADER || n > expected.len() {
            result.invalid += 1;
            continue;
        }
        let seq = u32::from_be_bytes(b[16..20].try_into()?);
        let sent = u64::from_be_bytes(b[28..36].try_into()?);
        let Some(slot) = planned.get(seq as usize) else {
            result.invalid += 1;
            continue;
        };
        fill(
            &mut expected[..slot.bytes],
            c.id,
            flow,
            !c.service,
            seq,
            t0 + slot.offset,
            sent,
        );
        if sent < t0 + slot.offset || sent > at || n != slot.bytes || b[..n] != expected[..n] {
            result.invalid += 1;
            continue;
        }
        if result.records.len() > planned.len() * 3 {
            return Err(fail("excess duplicate traffic").into());
        }
        result.records.push((seq, sent, at));
    }
    Ok(result)
}

#[derive(Default, Debug, Serialize, Deserialize)]
struct Bulk {
    bytes: u64,
    blocks: u64,
    first_ns: u64,
    last_ns: u64,
    bytes_completed_in_main: u64,
    terminal: bool,
}
fn bulk_loop(mut sock: TcpStream, c: Cfg, t0: u64) -> Res<Bulk> {
    let begin = t0 + 2 * NS;
    let end = t0 + (u64::from(c.seconds) - 2) * NS;
    let expected: Vec<u8> = (0..BLOCK)
        .map(|i| {
            (i as u8)
                .wrapping_mul(17)
                .wrapping_add((i >> 8) as u8)
                .wrapping_add(c.id as u8)
        })
        .collect();
    let mut r = Bulk::default();
    wait(begin);
    if c.service {
        while mono() < end {
            if r.bytes + BLOCK as u64 > MAX_BULK {
                return Err(fail("bulk byte cap reached").into());
            }
            if r.first_ns == 0 {
                r.first_ns = mono()
            }
            sock.write_all(&(BLOCK as u32).to_be_bytes())?;
            sock.write_all(&r.blocks.to_be_bytes())?;
            sock.write_all(&expected)?;
            r.blocks += 1;
            r.bytes += BLOCK as u64;
            r.last_ns = mono();
            if r.last_ns < end {
                r.bytes_completed_in_main += BLOCK as u64
            }
        }
        sock.write_all(&0u32.to_be_bytes())?;
        sock.write_all(&r.bytes.to_be_bytes())?;
        sock.shutdown(std::net::Shutdown::Write)?;
        let mut ack = [0; 8];
        sock.read_exact(&mut ack)?;
        if u64::from_be_bytes(ack) != r.bytes {
            return Err(fail("bulk receiver acknowledgement differs").into());
        }
    } else {
        let mut h = [0; 12];
        let mut buf = vec![0; BLOCK];
        loop {
            sock.read_exact(&mut h)?;
            let len = u32::from_be_bytes(h[..4].try_into()?) as usize;
            let seq = u64::from_be_bytes(h[4..].try_into()?);
            if len == 0 {
                if seq != r.bytes {
                    return Err(fail("bulk declared terminal length differs").into());
                }
                break;
            }
            if len != BLOCK || seq != r.blocks || r.bytes + len as u64 > MAX_BULK {
                return Err(fail("bulk block order or size differs").into());
            }
            if r.first_ns == 0 {
                r.first_ns = mono()
            }
            sock.read_exact(&mut buf)?;
            if buf != expected {
                return Err(fail("bulk data mismatch").into());
            }
            r.last_ns = mono();
            r.bytes += len as u64;
            r.blocks += 1;
            if r.last_ns < end {
                r.bytes_completed_in_main += len as u64
            }
        }
        let mut tail = [0];
        if sock.read(&mut tail)? != 0 {
            return Err(fail("trailing bulk bytes").into());
        }
        sock.write_all(&r.bytes.to_be_bytes())?;
        sock.shutdown(std::net::Shutdown::Write)?;
    }
    if r.bytes == 0 {
        return Err(fail("empty bulk transfer").into());
    }
    r.terminal = true;
    Ok(r)
}
#[derive(Serialize, Deserialize)]
struct Local {
    service: bool,
    id: u64,
    t0: u64,
    seconds: u32,
    clock: String,
    tx: Vec<Tx>,
    rx: Vec<Rx>,
    bulk: Option<Bulk>,
    cpu_ns: u64,
}
fn joined<T>(h: thread::JoinHandle<Res<T>>) -> Res<T> {
    h.join().map_err(|_| fail("worker panicked"))?
}
fn percentile(mut a: Vec<u64>, pct: usize) -> Option<f64> {
    if a.is_empty() {
        return None;
    }
    a.sort_unstable();
    Some(a[(pct * a.len()).div_ceil(100) - 1] as f64 / 1e6)
}
fn metrics(c: &Cfg, tx: &Local, rx: &Local, flow: usize, start: u64, end: u64) -> Res<Value> {
    let sched = schedule(flow, tx.service, c.seconds);
    let sender = &tx.tx[flow];
    let receiver = &rx.rx[flow];
    let starts: BTreeMap<u32, u64> = sender.sent.iter().copied().collect();
    let mut slots = vec![false; sched.len()];
    for seq in sender
        .sent
        .iter()
        .map(|r| r.0)
        .chain(sender.late_skips.iter().copied())
        .chain(sender.errors.iter().map(|r| r.0))
    {
        let used = slots
            .get_mut(seq as usize)
            .ok_or_else(|| fail("sender sequence outside planned range"))?;
        if *used {
            return Err(fail("duplicate sender sequence").into());
        }
        *used = true;
    }
    if starts.len() != sender.sent.len()
        || starts.len() + sender.late_skips.len() + sender.errors.len() != sched.len()
    {
        return Err(fail("invalid sender denominator").into());
    }
    let in_phase =
        |seq: u32| sched[seq as usize].offset >= start && sched[seq as usize].offset < end;
    let mut first = BTreeMap::new();
    let mut duplicate = 0;
    let mut reordered = 0;
    let mut highest = None;
    for &(seq, stamp, arrived) in &receiver.records {
        if starts.get(&seq) != Some(&stamp) || arrived < stamp || stamp < c_slot(tx.t0, &sched, seq)
        {
            return Err(fail("echo joins a different send").into());
        }
        if !in_phase(seq) {
            continue;
        }
        if first.contains_key(&seq) {
            duplicate += 1;
            continue;
        }
        first.insert(seq, arrived);
        if highest.is_some_and(|h| seq < h) {
            reordered += 1
        };
        highest = Some(highest.map_or(seq, |h: u32| h.max(seq)));
    }
    let all: Vec<_> = sender.sent.iter().filter(|(i, _)| in_phase(*i)).collect();
    let missed: Vec<_> = all
        .iter()
        .filter_map(|(i, _)| (!first.contains_key(i)).then_some(*i))
        .collect();
    let mut delays = Vec::new();
    let mut jitter = Vec::new();
    let mut active_gaps = Vec::new();
    let mut last = None;
    let mut late = [0usize; 3];
    let mut bytes = 0_u64;
    for (&seq, &arrive) in &first {
        let actual = starts[&seq];
        let scheduled = c_slot(tx.t0, &sched, seq);
        let delay = arrive - actual;
        delays.push(delay);
        bytes += sched[seq as usize].bytes as u64;
        for (i, d) in [40, 60, 100].into_iter().enumerate() {
            late[i] += usize::from(arrive - scheduled > d * 1_000_000)
        }
        if let Some((prev_seq, prev_delay, prev_arrive)) = last {
            if seq == prev_seq + 1 && scheduled - c_slot(tx.t0, &sched, prev_seq) <= 200_000_000 {
                jitter.push(delay.abs_diff(prev_delay));
                active_gaps.push(arrive.abs_diff(prev_arrive));
            }
        }
        last = Some((seq, delay, arrive));
    }
    let mut arrivals: Vec<_> = first.values().copied().collect();
    arrivals.sort_unstable();
    let max_gap = arrivals.windows(2).map(|s| s[1] - s[0]).max();
    let lateness = all
        .iter()
        .map(|(seq, actual)| actual - c_slot(tx.t0, &sched, *seq))
        .collect();
    Ok(
        json!({"planned":sched.iter().filter(|s|s.offset>=start&&s.offset<end).count(),
        "accepted":all.len(),"local_send_errors":sender.errors.iter().filter(|(seq,_)|in_phase(*seq)).count(),
        "sender_schedule_skips":sender.late_skips.iter().filter(|seq|in_phase(**seq)).count(),
        "received_unique":first.len(),"received_bytes":bytes,"loss_after_accepted":missed.len(),"missing_seq":missed,
        "duplicates":duplicate,"reordered":reordered,"latency_p50_ms":percentile(delays.clone(),50),"latency_p99_ms":percentile(delays,99),
        "abs_delay_step_p99_ms":percentile(jitter,99),"active_interarrival_p99_ms":percentile(active_gaps,99),
        "max_arrival_gap_including_silence_ms":max_gap.map(|n|n as f64/1e6),"sender_lateness_p99_ms":percentile(lateness,99),
        "received_after_scheduled_deadline":{"40ms":late[0],"60ms":late[1],"100ms":late[2]}}),
    )
}
fn c_slot(t0: u64, slots: &[Slot], seq: u32) -> u64 {
    t0 + slots[seq as usize].offset
}
fn save(path: &Path, value: &Value) -> Res<()> {
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    serde_json::to_writer(f, value)?;
    Ok(())
}
fn run(c: Cfg) -> Res<()> {
    let domain = clock_domain()?;
    let u: Vec<UdpSocket> = (0..3).map(|i| udp(&c, i)).collect::<Res<_>>()?;
    let (mut ctl, bulk_stream) = if c.service {
        let lc = TcpListener::bind(target(&c, true, 3))?;
        let lb = if c.bulk {
            Some(TcpListener::bind(target(&c, true, 4))?)
        } else {
            None
        };
        save(
            &c.out.with_extension("ready"),
            &json!({"ready":true,"id":c.id,"clock_domain":domain}),
        )?;
        let ctl = accept(&lc, c.peer)?;
        let b = if let Some(lb) = lb {
            Some(accept(&lb, c.peer)?)
        } else {
            None
        };
        (ctl, b)
    } else {
        let ctl = connect(&c, 3)?;
        let b = if c.bulk { Some(connect(&c, 4)?) } else { None };
        (ctl, b)
    };
    let hello = json!({"version":1,"id":c.id,"duration":c.seconds,"bulk":c.bulk,"port":c.port,"clock":domain});
    let t0 = if c.service {
        let got: Value = read_msg(&mut ctl)?;
        if got != hello {
            return Err(fail("run metadata mismatch").into());
        }
        let t = mono() + 750_000_000;
        write_msg(&mut ctl, &t)?;
        t
    } else {
        write_msg(&mut ctl, &hello)?;
        let t: u64 = read_msg(&mut ctl)?;
        if t <= mono() || t > mono() + 2 * NS {
            return Err(fail("wrong monotonic start").into());
        }
        t
    };
    let began_cpu = cpu();
    let mut sends = Vec::new();
    let mut receives = Vec::new();
    for (i, sock) in u.into_iter().enumerate() {
        let s = sock.try_clone()?;
        let cfg = c.clone();
        sends.push(thread::spawn(move || send_loop(s, cfg, i, t0)));
        let cfg = c.clone();
        receives.push(thread::spawn(move || receive_loop(sock, cfg, i, t0)));
    }
    let bulk = bulk_stream.map(|s| {
        let cfg = c.clone();
        thread::spawn(move || bulk_loop(s, cfg, t0))
    });
    let tx = sends.into_iter().map(joined).collect::<Res<Vec<_>>>()?;
    let rx = receives.into_iter().map(joined).collect::<Res<Vec<_>>>()?;
    let bulk = bulk
        .map(joined)
        .transpose()
        .map_err(|e| fail(&format!("bulk transfer: {e}")))?;
    let local = Local {
        service: c.service,
        id: c.id,
        t0,
        seconds: c.seconds,
        clock: domain,
        tx,
        rx,
        bulk,
        cpu_ns: cpu() - began_cpu,
    };
    let other: Local = if c.service {
        let r = read_msg(&mut ctl)?;
        write_msg(&mut ctl, &local)?;
        r
    } else {
        write_msg(&mut ctl, &local)?;
        read_msg(&mut ctl)?
    };
    if other.service == local.service
        || other.id != local.id
        || other.clock != local.clock
        || other.t0 != local.t0
        || other.seconds != local.seconds
        || other.tx.len() != 3
        || other.rx.len() != 3
    {
        return Err(fail("endpoint summary mismatch").into());
    }
    let (client, service) = if c.service {
        (&other, &local)
    } else {
        (&local, &other)
    };
    let main_end = (u64::from(c.seconds) - 2) * NS;
    let mut phases = BTreeMap::new();
    for (phase, start, end) in [
        ("warmup", 0, 2 * NS),
        ("main", 2 * NS, main_end),
        ("recovery", main_end, u64::from(c.seconds) * NS),
        ("whole", 0, u64::from(c.seconds) * NS),
    ] {
        let mut m = BTreeMap::new();
        for (i, name) in NAMES.iter().enumerate() {
            m.insert(*name,json!({"up":metrics(&c,client,service,i,start,end)?,"down":metrics(&c,service,client,i,start,end)?}));
        }
        phases.insert(phase, m);
    }
    let matched = if c.bulk {
        match (&service.bulk, &client.bulk) {
            (Some(s), Some(r)) => {
                s.bytes == r.bytes && s.blocks == r.blocks && s.terminal && r.terminal
            }
            _ => false,
        }
    } else {
        client.bulk.is_none() && service.bulk.is_none()
    };
    let pass = matched
        && [client, service]
            .iter()
            .all(|l| l.rx.iter().all(|r| r.invalid == 0 && !r.records.is_empty()));
    let bulk_mbps = client
        .bulk
        .as_ref()
        .map(|r| r.bytes_completed_in_main as f64 * 8.0 / (c.seconds - 4) as f64 / 1e6);
    save(
        &c.out,
        &json!({"schema":1,"pass":pass,"synthetic":true,"clock_domain":local.clock,"t0_mono_ns":t0,
        "main_window_s":[2,c.seconds-2],"bulk_download_goodput_mbps":bulk_mbps,"phases":phases,"client":client,"service":service}),
    )?;
    println!(
        "{} verified={} report={}",
        if c.service { "service" } else { "client" },
        pass,
        c.out.display()
    );
    if pass {
        Ok(())
    } else {
        Err(fail("integrity validation failed").into())
    }
}
fn main() {
    if env::args().nth(1).as_deref() == Some("--help") {
        println!("rt-traffic service|client --bind IP --peer IP --id N --out FILE [--duration 12] [--bulk download|none] [--base-port 49010]
Start service first and wait for FILE with .ready extension. Three bidirectional UDP profiles use DSCP CS4/EF. The main window starts at 2s and ends 2s before the deadline. TCP download verifies every block, final count, EOF and ACK. Both endpoints must share Linux boot and monotonic clock domain.");
        return;
    }
    if let Err(err) = args().and_then(run) {
        eprintln!("rt-traffic: {err}");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_have_asymmetric_rates_sizes_and_real_voice_silences() {
        let action_up = schedule(0, false, 6);
        let down = schedule(0, true, 6);
        assert_eq!(action_up.len(), 360);
        assert!(action_up.len() > down.len());
        assert!(down.iter().all(|p| p.bytes > action_up[0].bytes));
        assert!(down
            .windows(2)
            .any(|w| w[1].offset - w[0].offset == 500_000));
        let arena = schedule(1, true, 6);
        assert!(arena.iter().any(|p| p.bytes == 820));
        let v = schedule(2, false, 6);
        assert_eq!(v.len(), 180);
        assert!(v
            .windows(2)
            .any(|w| w[1].offset - w[0].offset > 400_000_000));
        assert!(v
            .windows(2)
            .any(|w| w[1].offset - w[0].offset == 20_000_000));
    }
    #[test]
    fn receiver_loss_deadlines_reordering_and_local_skips_are_disjoint() {
        let t = 100 * NS;
        let cfg = Cfg {
            service: false,
            bind: "127.0.0.1".parse().unwrap(),
            peer: "127.0.0.2".parse().unwrap(),
            id: 2,
            seconds: 6,
            bulk: false,
            port: 49010,
            out: "/unused".into(),
        };
        let slots = schedule(0, false, 6);
        let local = |service| Local {
            service,
            id: 2,
            t0: t,
            seconds: 6,
            clock: "test".into(),
            tx: (0..3).map(|_| Tx::default()).collect(),
            rx: (0..3).map(|_| Rx::default()).collect(),
            bulk: None,
            cpu_ns: 0,
        };
        let (mut tx, mut rx) = (local(false), local(true));
        let s0 = t + slots[0].offset;
        let s1 = t + slots[1].offset;
        let s2 = t + slots[2].offset;
        tx.tx[0].sent = vec![(0, s0), (1, s1), (2, s2)];
        tx.tx[0].late_skips = (3..slots.len() as u32).collect();
        rx.rx[0].records = vec![
            (1, s1, s1 + 1_000_000),
            (0, s0, s0 + 65_000_000),
            (1, s1, s1 + 85_000_000),
        ];
        let x = metrics(&cfg, &tx, &rx, 0, 0, 6 * NS).unwrap();
        assert_eq!(x["loss_after_accepted"], 1);
        assert_eq!(x["missing_seq"], json!([2]));
        assert_eq!(x["duplicates"], 1);
        assert_eq!(x["reordered"], 1);
        assert_eq!(
            x["received_after_scheduled_deadline"],
            json!({"40ms":1,"60ms":1,"100ms":0})
        );
        assert_eq!(x["abs_delay_step_p99_ms"], 64.0);
        assert_eq!(x["sender_schedule_skips"], slots.len() - 3);
    }
}
