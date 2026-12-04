use serde::Serialize;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize)]
pub struct PulsePoint {
    pub ts: String,
    pub in_mbps: f64,
    pub out_mbps: f64,
    pub cpu: f64,
    pub ram: f64,
    pub shm_mb: f64,
}

#[derive(Clone, Debug)]
pub struct SystemMetrics {
    pub cpu_percent: f64,
    pub ram_percent: f64,
    pub shm_used_mb: f64,
    pub dvr_disk_percent: f64,
    pub dvr_free_gb: f64,
    pub nic_in_mbps: f64,
    pub nic_out_mbps: f64,
    pub pulse_history: Vec<PulsePoint>,

    prev_cpu_total: u64,
    prev_cpu_idle: u64,
    prev_net_rx: u64,
    prev_net_tx: u64,
    prev_net_ts: Instant,
}

impl Default for SystemMetrics {
    fn default() -> Self {
        let (ct, ci) = read_proc_cpu();
        let (rx, tx) = read_proc_net();
        Self {
            cpu_percent: 0.0,
            ram_percent: read_proc_mem_percent(),
            shm_used_mb: 0.0,
            dvr_disk_percent: 0.0,
            dvr_free_gb: 0.0,
            nic_in_mbps: 0.0,
            nic_out_mbps: 0.0,
            pulse_history: Vec::with_capacity(64),
            prev_cpu_total: ct,
            prev_cpu_idle: ci,
            prev_net_rx: rx,
            prev_net_tx: tx,
            prev_net_ts: Instant::now(),
        }
    }
}

impl SystemMetrics {
    pub fn sample(&mut self, ram_root: &Path, dvr_root: &Path, extra_ram_bytes: u64) {
        // CPU %
        let (ct, ci) = read_proc_cpu();
        let dt_total = ct.saturating_sub(self.prev_cpu_total);
        let dt_idle = ci.saturating_sub(self.prev_cpu_idle);
        if dt_total > 0 {
            let busy = dt_total.saturating_sub(dt_idle) as f64;
            self.cpu_percent = ((busy / dt_total as f64) * 1000.0).round() / 10.0;
        }
        self.prev_cpu_total = ct;
        self.prev_cpu_idle = ci;

        // RAM %
        self.ram_percent = read_proc_mem_percent();

        // NIC RX / TX Mbps
        let now = Instant::now();
        let dt = now.duration_since(self.prev_net_ts).as_secs_f64().max(0.5);
        let (rx, tx) = read_proc_net();
        let drx = rx.saturating_sub(self.prev_net_rx);
        let dtx = tx.saturating_sub(self.prev_net_tx);
        self.nic_in_mbps = (((drx as f64) * 8.0 / dt / 1_000_000.0) * 100.0).round() / 100.0;
        self.nic_out_mbps = (((dtx as f64) * 8.0 / dt / 1_000_000.0) * 100.0).round() / 100.0;
        self.prev_net_rx = rx;
        self.prev_net_tx = tx;
        self.prev_net_ts = now;

        // External RAM buffer usage (/dev/shm/flustream — FFmpeg only; AstraG stays 0 MB)
        let shm_disk = dir_bytes_shallow(ram_root);
        self.shm_used_mb = (((shm_disk + extra_ram_bytes) as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;

        // DVR disk usage
        let (pct, free_gb) = read_disk_usage(dvr_root);
        self.dvr_disk_percent = pct;
        self.dvr_free_gb = free_gb;

        // Push to pulse history (last 60 points)
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hh = (secs / 3600) % 24;
        let mm = (secs / 60) % 60;
        let ss = secs % 60;
        self.pulse_history.push(PulsePoint {
            ts: format!("{:02}:{:02}:{:02}", hh, mm, ss),
            in_mbps: self.nic_in_mbps,
            out_mbps: self.nic_out_mbps,
            cpu: self.cpu_percent,
            ram: self.ram_percent,
            shm_mb: self.shm_used_mb,
        });
        if self.pulse_history.len() > 60 {
            let excess = self.pulse_history.len() - 60;
            self.pulse_history.drain(0..excess);
        }
    }
}

fn read_proc_cpu() -> (u64, u64) {
    let Ok(txt) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(first) = txt.lines().next() else {
        return (0, 0);
    };
    let nums: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return (0, 0);
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    (total, idle)
}

fn read_proc_mem_percent() -> f64 {
    let Ok(txt) = fs::read_to_string("/proc/meminfo") else {
        return 0.0;
    };
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    if total == 0 {
        return 0.0;
    }
    let used = total.saturating_sub(avail) as f64;
    ((used / total as f64) * 1000.0).round() / 10.0
}

fn read_proc_net() -> (u64, u64) {
    let Ok(txt) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in txt.lines().skip(2) {
        let Some((iface, stats)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = stats
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx_total = rx_total.saturating_add(cols[0]);
            tx_total = tx_total.saturating_add(cols[8]);
        }
    }
    (rx_total, tx_total)
}

fn dir_bytes_shallow(root: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(root) else {
        return 0;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            if let Ok(sub) = fs::read_dir(&p) {
                for f in sub.flatten() {
                    if let Ok(md) = f.metadata() {
                        if md.is_file() {
                            total = total.saturating_add(md.len());
                        }
                    }
                }
            }
        } else if let Ok(md) = ent.metadata() {
            if md.is_file() {
                total = total.saturating_add(md.len());
            }
        }
    }
    total
}

fn read_disk_usage(path: &Path) -> (f64, f64) {
    let target = if path.exists() { path } else { Path::new("/") };
    let Ok(cpath) = CString::new(target.to_string_lossy().as_bytes()) else {
        return (0.0, 0.0);
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 || st.f_blocks == 0 {
        return (0.0, 0.0);
    }
    let frsize = st.f_frsize as f64;
    let total = st.f_blocks as f64 * frsize;
    let avail = st.f_bavail as f64 * frsize;
    let used = (total - (st.f_bfree as f64 * frsize)).max(0.0);
    let pct = ((used / total) * 1000.0).round() / 10.0;
    let free_gb = ((avail / (1024.0 * 1024.0 * 1024.0)) * 100.0).round() / 100.0;
    (pct, free_gb)
}
