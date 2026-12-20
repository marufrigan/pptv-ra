//! Wide-area link emulation for a single-host testnet: a TCP proxy per peer link that adds one-way
//! delay (mean, jitter) and shapes each node's egress bandwidth with a token bucket shared by all of
//! that node's links. Used because the host kernel offers no netem.
//!
//! linkproxy --links "listen_port:target_port:src_node:dst_node,..." --delay-ms 40 --jitter-ms 10 --mbps 100
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct Bucket { rate: f64, tokens: f64, last: Instant }
impl Bucket {
    fn take(&mut self, n: usize) -> Duration {
        let now = Instant::now(); self.tokens = (self.tokens + (now - self.last).as_secs_f64() * self.rate).min(self.rate * 0.05); self.last = now;
        self.tokens -= n as f64;
        if self.tokens >= 0.0 { Duration::ZERO } else { Duration::from_secs_f64(-self.tokens / self.rate) }
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream, delay: f64, jitter: f64, bucket: Arc<Mutex<Bucket>>) {
    let q: Arc<(Mutex<VecDeque<(Instant, Vec<u8>)>>, Condvar)> = Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
    let q2 = q.clone();
    std::thread::spawn(move || loop {
        let (at, buf) = { let (m, c) = &*q2; let mut g = m.lock().unwrap(); while g.is_empty() { g = c.wait(g).unwrap(); } g.pop_front().unwrap() };
        if buf.is_empty() { let _ = to.shutdown(std::net::Shutdown::Write); return; }
        let now = Instant::now(); if at > now { std::thread::sleep(at - now); }
        if to.write_all(&buf).is_err() { return; }
    });
    let mut buf = vec![0u8; 16 * 1024];
    let mut last_due = Instant::now();
    loop {
        let n = match from.read(&mut buf) { Ok(0) | Err(_) => 0, Ok(n) => n };
        let wait = if n > 0 { bucket.lock().unwrap().take(n) } else { Duration::ZERO };
        let d = (delay + jitter * (rand::random::<f64>() * 2.0 - 1.0)).max(0.0);
        // Preserve order: a chunk never overtakes the one before it.
        let due = (Instant::now() + wait + Duration::from_secs_f64(d / 1e3)).max(last_due);
        last_due = due;
        { let (m, c) = &*q; m.lock().unwrap().push_back((due, buf[..n].to_vec())); c.notify_one(); }
        if n == 0 { return; }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let get = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned());
    let delay: f64 = get("--delay-ms").map(|s| s.parse().unwrap()).unwrap_or(0.0);
    let jitter: f64 = get("--jitter-ms").map(|s| s.parse().unwrap()).unwrap_or(0.0);
    let mbps: f64 = get("--mbps").map(|s| s.parse().unwrap()).unwrap_or(10000.0);
    let links: Vec<(u16, u16, usize, usize)> = get("--links").unwrap().split(',').map(|l| { let v: Vec<&str> = l.split(':').collect();
        (v[0].parse().unwrap(), v[1].parse().unwrap(), v[2].parse().unwrap(), v[3].parse().unwrap()) }).collect();
    let nnodes = links.iter().map(|l| l.2.max(l.3)).max().unwrap() + 1;
    let buckets: Vec<Arc<Mutex<Bucket>>> = (0..nnodes).map(|_| Arc::new(Mutex::new(Bucket { rate: mbps * 1e6 / 8.0, tokens: 0.0, last: Instant::now() }))).collect();
    let mut hs = vec![];
    for (lp, tp, src, dst) in links {
        let (bs, bd) = (buckets[src].clone(), buckets[dst].clone());
        hs.push(std::thread::spawn(move || {
            let l = TcpListener::bind(("127.0.0.1", lp)).expect("bind");
            for c in l.incoming().flatten() {
                let Ok(t) = TcpStream::connect(("127.0.0.1", tp)) else { continue };
                let _ = c.set_nodelay(true); let _ = t.set_nodelay(true);
                let (c2, t2) = (c.try_clone().unwrap(), t.try_clone().unwrap());
                let (b1, b2) = (bs.clone(), bd.clone());
                std::thread::spawn(move || pump(c, t, delay, jitter, b1));
                std::thread::spawn(move || pump(t2, c2, delay, jitter, b2));
            }
        }));
    }
    eprintln!("linkproxy: delay {delay}±{jitter} ms, {mbps} Mbit/s egress per node");
    for h in hs { let _ = h.join(); }
}
