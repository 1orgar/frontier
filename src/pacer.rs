use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const PACER_RING_CAP: usize = 256;
const MAX_PACED_PKT_LEN: usize = 1536;

#[derive(Clone, Copy)]
struct PacedMeta {
    active: bool,
    len: u16,
    due_ns: u64,
    dst_ip: IpAddr,
}

impl Default for PacedMeta {
    fn default() -> Self {
        Self {
            active: false,
            len: 0,
            due_ns: 0,
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        }
    }
}

/// Split metadata (`~6 KiB` L1d-resident) vs payload slab (`393 KiB`) so linear timing-wheel scans
/// never pull inactive packet buffers through L1/L2 CPU caches.
struct PacerQueue {
    metas: [PacedMeta; PACER_RING_CAP],
    payloads: Box<[[u8; MAX_PACED_PKT_LEN]; PACER_RING_CAP]>,
    pending: usize,
}

impl Default for PacerQueue {
    fn default() -> Self {
        Self {
            metas: [PacedMeta::default(); PACER_RING_CAP],
            payloads: Box::new([[0u8; MAX_PACED_PKT_LEN]; PACER_RING_CAP]),
            pending: 0,
        }
    }
}

/// Zero-allocation inter-slice Micro-Pacer (`0.8..2.2 ms` timing wheel) preventing hardware NIC `GRO/RSC`
/// coalescing and back-to-back packet burst timing correlation on transit middleboxes.
pub struct MicroPacer {
    boot: Instant,
    attached: AtomicBool,
    queue: Mutex<PacerQueue>,
    pub paced_packets_total: AtomicU64,
}

impl Default for MicroPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl MicroPacer {
    pub fn new() -> Self {
        Self {
            boot: Instant::now(),
            attached: AtomicBool::new(false),
            queue: Mutex::new(PacerQueue::default()),
            paced_packets_total: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_attached(&self) -> bool {
        self.attached.load(Ordering::Relaxed)
    }

    #[inline]
    fn now_ns(&self) -> u64 {
        self.boot.elapsed().as_nanos() as u64
    }

    /// Enqueues a crafted `SOCK_RAW` L3+L4 packet for delayed emission after `delay_us` microseconds (`0` heap allocs).
    /// Returns `false` if the pacer thread is not attached or the ring is temporarily full (caller sends immediately).
    #[inline]
    pub fn try_enqueue(&self, raw_pkt: &[u8], dst_ip: IpAddr, delay_us: u64) -> bool {
        if !self.is_attached() || raw_pkt.is_empty() || raw_pkt.len() > MAX_PACED_PKT_LEN {
            return false;
        }
        let due = self.now_ns().saturating_add(delay_us.saturating_mul(1_000));
        let Ok(mut q) = self.queue.lock() else {
            return false;
        };
        if q.pending >= PACER_RING_CAP {
            return false;
        }
        for (idx, meta) in q.metas.iter_mut().enumerate() {
            if !meta.active {
                meta.active = true;
                meta.due_ns = due;
                meta.dst_ip = dst_ip;
                meta.len = raw_pkt.len() as u16;
                q.payloads[idx][..raw_pkt.len()].copy_from_slice(raw_pkt);
                q.pending += 1;
                self.paced_packets_total.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Attaches live duplicated `SOCK_RAW` descriptors (IPv4 & optional IPv6) and spawns the timing-wheel worker.
    pub fn spawn_worker(
        self: &Arc<Self>,
        raw4_fd: RawFd,
        raw6_fd: Option<RawFd>,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        self.spawn_worker_with_sender(
            shutdown,
            move |pkt, dst_ip| send_raw_fd(raw4_fd, raw6_fd, pkt, dst_ip),
            move || unsafe {
                libc::close(raw4_fd);
                if let Some(fd6) = raw6_fd {
                    libc::close(fd6);
                }
            },
        )
    }

    /// Spawns the timing-wheel worker with a custom packet emission callback and shutdown cleanup hook.
    pub fn spawn_worker_with_sender<F, C>(
        self: &Arc<Self>,
        shutdown: Arc<AtomicBool>,
        mut send_fn: F,
        cleanup_fn: C,
    ) -> JoinHandle<()>
    where
        F: FnMut(&[u8], IpAddr) + Send + 'static,
        C: FnOnce() + Send + 'static,
    {
        self.attached.store(true, Ordering::Relaxed);
        let pacer = Arc::clone(self);

        thread::Builder::new()
            .name("frontier-micro-pacer".into())
            .spawn(move || {
                let mut local_pkt = [0u8; MAX_PACED_PKT_LEN];
                while !shutdown.load(Ordering::Relaxed) {
                    let now = pacer.now_ns();
                    let mut next_wait_us = 600u64;

                    loop {
                        let ready = {
                            let mut q = pacer.queue.lock().unwrap();
                            if q.pending == 0 {
                                next_wait_us = 800;
                                None
                            } else {
                                let mut found: Option<(IpAddr, usize)> = None;
                                let mut earliest_due = u64::MAX;
                                for idx in 0..PACER_RING_CAP {
                                    let meta = q.metas[idx];
                                    if !meta.active {
                                        continue;
                                    }
                                    if meta.due_ns <= now {
                                        let l = meta.len as usize;
                                        local_pkt[..l].copy_from_slice(&q.payloads[idx][..l]);
                                        let dst = meta.dst_ip;
                                        q.metas[idx].active = false;
                                        q.pending = q.pending.saturating_sub(1);
                                        found = Some((dst, l));
                                        break;
                                    }
                                    if meta.due_ns < earliest_due {
                                        earliest_due = meta.due_ns;
                                    }
                                }
                                if found.is_none() && earliest_due < u64::MAX {
                                    next_wait_us = ((earliest_due.saturating_sub(now)) / 1_000)
                                        .clamp(100, 800);
                                }
                                found
                            }
                        };

                        if let Some((dst_ip, len)) = ready {
                            send_fn(&local_pkt[..len], dst_ip);
                        } else {
                            break;
                        }
                    }

                    thread::sleep(Duration::from_micros(next_wait_us));
                }

                // Graceful drain of any remaining in-flight slices on shutdown
                loop {
                    let rem = {
                        let mut q = pacer.queue.lock().unwrap();
                        let mut found = None;
                        for idx in 0..PACER_RING_CAP {
                            let meta = q.metas[idx];
                            if meta.active {
                                let l = meta.len as usize;
                                local_pkt[..l].copy_from_slice(&q.payloads[idx][..l]);
                                let dst = meta.dst_ip;
                                q.metas[idx].active = false;
                                q.pending = q.pending.saturating_sub(1);
                                found = Some((dst, l));
                                break;
                            }
                        }
                        found
                    };
                    if let Some((dst_ip, len)) = rem {
                        send_fn(&local_pkt[..len], dst_ip);
                    } else {
                        break;
                    }
                }

                pacer.attached.store(false, Ordering::Relaxed);
                cleanup_fn();
            })
            .expect("spawn frontier-micro-pacer")
    }
}

fn send_raw_fd(raw4_fd: RawFd, raw6_fd: Option<RawFd>, pkt: &[u8], dst_ip: IpAddr) {
    match dst_ip {
        IpAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            unsafe {
                let _ = libc::sendto(
                    raw4_fd,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sin).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
            }
        }
        IpAddr::V6(v6) => {
            let Some(fd6) = raw6_fd else {
                return;
            };
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = 0;
            sin6.sin6_addr.s6_addr = v6.octets();
            unsafe {
                let _ = libc::sendto(
                    fd6,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sin6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
        }
    }
}
