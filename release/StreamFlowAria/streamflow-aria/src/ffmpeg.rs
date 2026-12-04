use crate::config::{normalize_input_url, StreamConfig};
use crate::strivex::{drm_args_for_bin, is_dash_mpd_url, resolve_drm_ffmpeg_bin, DrmManager};
use dashmap::DashMap;
use parking_lot::Mutex;
use reqwest::Client;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use url::Url;

const DEFAULT_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn parse_seg_seq(name: &str) -> Option<u64> {
    let fname = Path::new(name).file_name()?.to_str()?;
    let stem = fname.strip_suffix(".ts")?;
    let digits = stem
        .strip_prefix("seg_")
        .or_else(|| stem.rsplit_once('_').map(|(_, d)| d))
        .unwrap_or(stem);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

pub fn clean_ram_dir(ram_dir: &Path) {
    let Ok(rd) = fs::read_dir(ram_dir) else {
        return;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with("seg_")
            || fname == "index.m3u8"
            || fname.ends_with(".tmp")
            || fname.ends_with(".ts")
            || fname.ends_with(".m3u8")
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

pub fn is_hls_url(input_url: &str) -> bool {
    let lower = input_url.trim().to_ascii_lowercase();
    if is_dash_mpd_url(&lower) {
        return false;
    }
    let path_only = lower.split(['?', '#']).next().unwrap_or(&lower);
    path_only.ends_with(".m3u8") || lower.contains(".m3u8?") || lower.contains("format=m3u8")
}

/// Parses `#EXT-X-STREAM-INF` variants from a master M3U8 playlist and returns the best URL for `quality` (`best`, `1080p`, `720p`, `480p`, `360p`, `low`).
pub fn resolve_best_variant_from_text(
    master_url: &str,
    m3u8_text: &str,
    quality: &str,
) -> Option<String> {
    if !m3u8_text.contains("#EXT-X-STREAM-INF") {
        return None;
    }
    let mut variants: Vec<(u64, u64, String)> = Vec::new();
    let lines: Vec<&str> = m3u8_text.lines().collect();
    let base = Url::parse(master_url).ok();

    for i in 0..lines.len() {
        let line = lines[i].trim();
        if !line.starts_with("#EXT-X-STREAM-INF:") {
            continue;
        }
        let mut bandwidth: u64 = 0;
        let mut height: u64 = 0;
        for part in line.split(',') {
            let p = part.trim();
            if let Some(bw) = p.strip_prefix("BANDWIDTH=").or_else(|| p.strip_prefix("AVERAGE-BANDWIDTH=")) {
                if let Ok(v) = bw.trim().parse::<u64>() {
                    bandwidth = bandwidth.max(v);
                }
            } else if let Some(res) = p.strip_prefix("RESOLUTION=") {
                if let Some((_, h_str)) = res.split_once('x') {
                    if let Ok(h) = h_str.trim().parse::<u64>() {
                        height = h;
                    }
                }
            }
        }
        // Find next non-empty, non-comment URI line
        let mut j = i + 1;
        while j < lines.len() {
            let candidate = lines[j].trim();
            if candidate.is_empty() || candidate.starts_with('#') {
                j += 1;
                continue;
            }
            let resolved = if candidate.starts_with("http://") || candidate.starts_with("https://") {
                candidate.to_string()
            } else if let Some(ref bu) = base {
                bu.join(candidate)
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| candidate.to_string())
            } else {
                candidate.to_string()
            };
            variants.push((height, bandwidth, resolved));
            break;
        }
    }

    if variants.is_empty() {
        return None;
    }

    let q = quality.trim().to_ascii_lowercase();
    let target_h: Option<u64> = match q.as_str() {
        "1080p" | "1080" | "fhd" => Some(1080),
        "720p" | "720" | "hd" => Some(720),
        "480p" | "480" | "sd" => Some(480),
        "360p" | "360" => Some(360),
        "low" | "worst" => Some(1),
        _ => None,
    };

    if let Some(th) = target_h {
        if th == 1 {
            variants.sort_by_key(|v| (v.0, v.1));
            return variants.first().map(|v| v.2.clone());
        }
        // Prefer closest height <= target_h, otherwise closest overall
        let mut under: Vec<_> = variants
            .iter()
            .filter(|v| v.0 > 0 && v.0 <= th)
            .cloned()
            .collect();
        if !under.is_empty() {
            under.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
            return under.first().map(|v| v.2.clone());
        }
    }

    variants.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    variants.first().map(|v| v.2.clone())
}

pub async fn resolve_best_variant_url(
    client: &Client,
    input_url: &str,
    quality: &str,
    ua: &str,
) -> String {
    if !is_hls_url(input_url) {
        return input_url.to_string();
    }
    let effective_ua = if ua.trim().is_empty() { DEFAULT_UA } else { ua.trim() };
    let Ok(resp) = client
        .get(input_url)
        .header("User-Agent", effective_ua)
        .timeout(Duration::from_secs(6))
        .send()
        .await
    else {
        return input_url.to_string();
    };
    if !resp.status().is_success() {
        return input_url.to_string();
    }
    let final_url = resp.url().to_string();
    let Ok(txt) = resp.text().await else {
        return input_url.to_string();
    };
    resolve_best_variant_from_text(&final_url, &txt, quality).unwrap_or(final_url)
}

#[derive(Clone, Debug, Default)]
pub struct M3u8Stats {
    pub segments: Vec<String>,
    pub max_seq: Option<u64>,
    pub total_duration_sec: f64,
    pub total_bytes: u64,
}

pub fn inspect_ram_m3u8(ram_dir: &Path) -> M3u8Stats {
    let mut stats = M3u8Stats::default();
    let m3u8 = ram_dir.join("index.m3u8");
    let Ok(txt) = fs::read_to_string(&m3u8) else {
        return stats;
    };
    let mut pending_dur = 4.0f64;
    for raw in txt.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            if let Some(dur_s) = rest.split(',').next() {
                if let Ok(d) = dur_s.trim().parse::<f64>() {
                    if d > 0.0 {
                        pending_dur = d;
                    }
                }
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let seg_name = Path::new(line)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(line)
            .to_string();
        if let Some(seq) = parse_seg_seq(&seg_name) {
            stats.max_seq = Some(stats.max_seq.map_or(seq, |m| m.max(seq)));
        }
        if let Ok(md) = fs::metadata(ram_dir.join(&seg_name)) {
            stats.total_bytes = stats.total_bytes.saturating_add(md.len());
            stats.total_duration_sec += pending_dur;
            stats.segments.push(seg_name);
        }
        pending_dur = 4.0;
    }
    stats
}

/// Builds deterministic FFmpeg arguments matching proven anti-stall/anti-loop settings across DASH CENC, HLS CBCS/FairPlay, and MPEG-TS.
pub fn build_ffmpeg_cmd_args(
    cfg: &StreamConfig,
    input_url: &str,
    drm_flags: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-hide_banner".to_string(),
        "-loglevel".to_string(),
        "warning".to_string(),
        "-nostdin".to_string(),
        "-y".to_string(),
        "-threads".to_string(),
        "1".to_string(),
        "-probesize".to_string(),
        "5000000".to_string(),
        "-analyzeduration".to_string(),
        "5000000".to_string(),
        "-fflags".to_string(),
        "+genpts+discardcorrupt+igndts".to_string(),
    ];

    let is_http = input_url.starts_with("http://") || input_url.starts_with("https://");
    let is_dash_bridge = input_url.contains("/__dash_pull/");
    let is_mpd = !is_dash_bridge && is_dash_mpd_url(input_url);
    let is_hls = !is_dash_bridge && is_hls_url(input_url);

    if let Some(v4l_dev) = input_url.strip_prefix("v4l2://") {
        args.extend(["-f".into(), "v4l2".into(), "-i".into(), v4l_dev.into()]);
    } else if let Some(dl_dev) = input_url.strip_prefix("decklink://") {
        args.extend(["-f".into(), "decklink".into(), "-i".into(), dl_dev.into()]);
    } else if let Some(dvb_dev) = input_url.strip_prefix("dvb://") {
        args.extend(["-f".into(), "mpegts".into(), "-i".into(), dvb_dev.into()]);
    } else {
        if is_dash_bridge {
            // Strivex-grade loopback MPEG-TS bridge from native live DASH puller
            args.extend([
                "-reconnect".into(),
                "1".into(),
                "-reconnect_at_eof".into(),
                "1".into(),
                "-reconnect_streamed".into(),
                "1".into(),
                "-reconnect_on_network_error".into(),
                "1".into(),
                "-reconnect_delay_max".into(),
                "5".into(),
                "-rw_timeout".into(),
                "120000000".into(),
            ]);
        } else if is_http {
            let ua = if cfg.user_agent.trim().is_empty() {
                DEFAULT_UA
            } else {
                cfg.user_agent.trim()
            };
            args.extend([
                "-user_agent".into(),
                ua.into(),
                "-rw_timeout".into(),
                "15000000".into(),
            ]);
            if is_hls {
                args.extend([
                    "-f".into(),
                    "hls".into(),
                    "-live_start_index".into(),
                    "-2".into(),
                ]);
            } else if !is_mpd {
                // Continuous single-connection HTTP stream (5a9989f + Strivex reconnect flags)
                args.extend([
                    "-reconnect".into(),
                    "1".into(),
                    "-reconnect_at_eof".into(),
                    "1".into(),
                    "-reconnect_streamed".into(),
                    "1".into(),
                    "-reconnect_delay_max".into(),
                    "5".into(),
                ]);
            }
        } else if input_url.starts_with("udp://") {
            let timeout_us = (cfg.source_timeout.max(10) as u64) * 1_000_000;
            args.extend(["-timeout".into(), timeout_us.to_string()]);
        }
        if is_mpd || is_hls {
            args.extend([
                "-allowed_extensions".into(),
                "ALL".into(),
                "-protocol_whitelist".into(),
                "file,http,https,tcp,tls,crypto,data".into(),
            ]);
        }
        for flag in drm_flags {
            args.push(flag.clone());
        }
        args.extend(["-i".into(), input_url.to_string()]);
    }

    // Video + selected audio track
    args.extend(["-map".into(), "0:v:0?".into()]);
    if cfg.audio_track == "all" {
        args.extend(["-map".into(), "0:a?".into()]);
    } else if cfg.audio_track != "none" {
        let aidx = cfg.audio_track.parse::<usize>().unwrap_or(0);
        args.extend(["-map".into(), format!("0:a:{}?", aidx)]);
    }

    let is_capture = input_url.starts_with("v4l2://") || input_url.starts_with("decklink://");
    if is_capture {
        args.extend([
            "-c:v".into(),
            "libx264".into(),
            "-preset".into(),
            "veryfast".into(),
            "-tune".into(),
            "zerolatency".into(),
            "-c:a".into(),
            "aac".into(),
        ]);
    } else {
        args.extend(["-c".into(), "copy".into()]);
    }

    args.extend([
        "-sn".into(),
        "-dn".into(),
        "-map_metadata".into(),
        "-1".into(),
        "-map_chapters".into(),
        "-1".into(),
        "-mpegts_flags".into(),
        "resend_headers+initial_discontinuity".into(),
        "-max_muxing_queue_size".into(),
        "4096".into(),
        "-muxdelay".into(),
        "0".into(),
    ]);

    let list_size = if cfg.buffer_mode == "normal" {
        "6"
    } else {
        "10"
    };
    args.extend([
        "-f".into(),
        "hls".into(),
        "-hls_time".into(),
        "4".into(),
        "-hls_list_size".into(),
        list_size.into(),
        "-hls_delete_threshold".into(),
        "4".into(),
        "-hls_flags".into(),
        "delete_segments+temp_file+independent_segments".into(),
        "-hls_segment_filename".into(),
        "seg_%06d.ts".into(),
        "index.m3u8".into(),
    ]);
    args
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct FfmpegRuntimeSnapshot {
    pub status: String,
    pub bitrate_kbps: i64,
    pub active_input_index: usize,
    pub active_input: String,
    pub codecs: String,
    pub audio_tracks: Vec<String>,
    pub uptime: i64,
    pub buffer_sec: f64,
    pub engine_error: bool,
    pub engine_error_msg: String,
    pub pushes_running: usize,
}

#[allow(dead_code)]
pub struct FfmpegRunner {
    pub name: String,
    pub cfg: Mutex<StreamConfig>,
    pub ram_dir: PathBuf,
    pub dvr_root: Option<PathBuf>,
    pub drm: Arc<DrmManager>,
    pub http_client: Client,
    pub http_port: u16,
    pub internal_secret: String,
    pub alive: AtomicBool,
    pub started_unix: AtomicI64,
    pub last_client_unix: AtomicI64,
    pub restart_seq: AtomicU64,
    pub active_input_idx: AtomicUsize,
    pub active_input_url: Mutex<String>,
    pub probed_codecs: Mutex<String>,
    pub probed_audio_tracks: Mutex<Vec<String>>,
    pub last_error: Mutex<String>,
    pub wake_notify: Arc<Notify>,
    pub task: Mutex<Option<JoinHandle<()>>>,
    pub push_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl FfmpegRunner {
    pub fn start(
        cfg: StreamConfig,
        ram_root: &Path,
        dvr_root: Option<PathBuf>,
        drm: Arc<DrmManager>,
        http_client: Client,
        http_port: u16,
        internal_secret: String,
    ) -> Arc<Self> {
        let ram_dir = ram_root.join(&cfg.name);
        let _ = fs::create_dir_all(&ram_dir);
        clean_ram_dir(&ram_dir);
        let first_url = cfg.inputs.first().cloned().unwrap_or_default();
        let runner = Arc::new(Self {
            name: cfg.name.clone(),
            cfg: Mutex::new(cfg),
            ram_dir,
            dvr_root,
            drm,
            http_client,
            http_port,
            internal_secret,
            alive: AtomicBool::new(true),
            started_unix: AtomicI64::new(0),
            last_client_unix: AtomicI64::new(now_unix()),
            restart_seq: AtomicU64::new(0),
            active_input_idx: AtomicUsize::new(0),
            active_input_url: Mutex::new(first_url),
            probed_codecs: Mutex::new(String::new()),
            probed_audio_tracks: Mutex::new(Vec::new()),
            last_error: Mutex::new(String::new()),
            wake_notify: Arc::new(Notify::new()),
            task: Mutex::new(None),
            push_tasks: Mutex::new(Vec::new()),
        });
        let r_clone = Arc::clone(&runner);
        let h = tokio::spawn(async move {
            run_ffmpeg_loop(r_clone).await;
        });
        *runner.task.lock() = Some(h);
        runner
    }

    pub fn stop(&self) {
        self.alive.store(false, Ordering::Release);
        self.wake_notify.notify_waiters();
        if let Some(h) = self.task.lock().take() {
            h.abort();
        }
        let mut pts = self.push_tasks.lock();
        for h in pts.drain(..) {
            h.abort();
        }
        clean_ram_dir(&self.ram_dir);
    }

    pub fn touch_client(&self) {
        self.last_client_unix.store(now_unix(), Ordering::Release);
        self.wake_notify.notify_waiters();
    }

    pub fn switch_input(&self, idx: usize) {
        let len = self.cfg.lock().inputs.len();
        if len > 0 {
            self.active_input_idx.store(idx % len, Ordering::Release);
            self.restart_seq.fetch_add(1, Ordering::Release);
            self.wake_notify.notify_waiters();
        }
    }

    pub fn restart(&self) {
        self.restart_seq.fetch_add(1, Ordering::Release);
        self.wake_notify.notify_waiters();
    }

    pub fn snapshot(&self) -> FfmpegRuntimeSnapshot {
        let cfg = self.cfg.lock().clone();
        let idx = self.active_input_idx.load(Ordering::Relaxed);
        let active_input = {
            let cur = self.active_input_url.lock().clone();
            if !cur.is_empty() {
                cur
            } else {
                cfg.inputs.get(idx).cloned().unwrap_or_default()
            }
        };
        let m3u8 = self.ram_dir.join("index.m3u8");
        let err = self.last_error.lock().clone();
        let has_drm = cfg.has_incoming_drm();
        let mut online = false;
        if let Ok(md) = fs::metadata(&m3u8) {
            if let Ok(mod_t) = md.modified() {
                if mod_t.elapsed().unwrap_or(Duration::from_secs(99)) < Duration::from_secs(20) {
                    online = true;
                }
            }
        }
        let mstats = inspect_ram_m3u8(&self.ram_dir);
        if online && mstats.segments.is_empty() {
            online = false;
        }
        let bitrate_kbps = if online && mstats.total_duration_sec > 0.5 {
            ((mstats.total_bytes as f64 * 8.0) / mstats.total_duration_sec / 1000.0) as i64
        } else {
            0
        };
        let idle_sleeping = cfg.mode == "ondemand"
            && !online
            && (now_unix() - self.last_client_unix.load(Ordering::Relaxed))
                > (cfg.clients_timeout.max(10) as i64);

        let status = if online {
            "Online".to_string()
        } else if !err.is_empty() && !idle_sleeping {
            "Error".to_string()
        } else {
            "Waiting".to_string()
        };
        let started = self.started_unix.load(Ordering::Relaxed);
        let uptime = if online && started > 0 {
            (now_unix() - started).max(0)
        } else {
            0
        };
        let probed_c = self.probed_codecs.lock().clone();
        let audio_tracks = self.probed_audio_tracks.lock().clone();
        let codecs = if online {
            if !probed_c.is_empty() {
                if has_drm && !cfg.drm_type.trim().is_empty() {
                    format!("{} [DRM: {}]", probed_c, cfg.drm_type.trim().to_ascii_uppercase())
                } else {
                    probed_c
                }
            } else if has_drm {
                format!(
                    "FFmpeg DRM ({})",
                    if cfg.drm_type.trim().is_empty() {
                        "KEY"
                    } else {
                        cfg.drm_type.trim()
                    }
                )
            } else {
                "FFmpeg Remux (Copy)".to_string()
            }
        } else if idle_sleeping {
            "Idle (On-Demand 0% CPU)".to_string()
        } else if !err.is_empty() {
            format!("ERR: {}", err)
        } else if has_drm {
            "Starting FFmpeg DRM...".to_string()
        } else {
            "Starting FFmpeg...".to_string()
        };

        FfmpegRuntimeSnapshot {
            status,
            bitrate_kbps,
            active_input_index: idx,
            active_input,
            codecs,
            audio_tracks,
            uptime,
            buffer_sec: (mstats.total_duration_sec * 10.0).round() / 10.0,
            engine_error: !online && !idle_sleeping && !err.is_empty(),
            engine_error_msg: if idle_sleeping { String::new() } else { err },
            pushes_running: self.push_tasks.lock().len(),
        }
    }
}

fn probe_segment_codecs(ffprobe_bin: &str, seg_path: &Path) -> (String, Vec<String>) {
    let Ok(out) = std::process::Command::new(ffprobe_bin)
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=codec_name,codec_type,width,height,channels:stream_tags=language",
            "-of",
            "json",
        ])
        .arg(seg_path)
        .output()
    else {
        return (String::new(), Vec::new());
    };
    if !out.status.success() {
        return (String::new(), Vec::new());
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return (String::new(), Vec::new());
    };
    let Some(streams) = val.get("streams").and_then(|s| s.as_array()) else {
        return (String::new(), Vec::new());
    };
    let mut parts = Vec::new();
    let mut tracks = Vec::new();
    let mut audio_idx = 0usize;
    for st in streams {
        let ctype = st.get("codec_type").and_then(|v| v.as_str()).unwrap_or("");
        let cname = st.get("codec_name").and_then(|v| v.as_str()).unwrap_or("");
        if ctype == "video" && !cname.is_empty() {
            let w = st.get("width").and_then(|v| v.as_u64()).unwrap_or(0);
            let h = st.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
            if w > 0 && h > 0 {
                parts.push(format!("{} {}x{}", cname.to_ascii_uppercase(), w, h));
            } else {
                parts.push(cname.to_ascii_uppercase());
            }
        } else if ctype == "audio" && !cname.is_empty() {
            let lang = st
                .get("tags")
                .and_then(|t| t.get("language"))
                .and_then(|v| v.as_str())
                .unwrap_or("und");
            let ch = st.get("channels").and_then(|v| v.as_u64()).unwrap_or(2);
            let label = format!("Audio {} ({}, {}ch, {})", audio_idx, cname, ch, lang);
            tracks.push(label);
            if audio_idx == 0 {
                parts.push(cname.to_ascii_uppercase());
            }
            audio_idx += 1;
        }
    }
    (parts.join(" / "), tracks)
}

fn sync_ram_segments_to_dvr(
    dvr_root: &Path,
    stream_name: &str,
    ram_dir: &Path,
    synced: &mut HashSet<String>,
    _seq_times: &mut BTreeMap<String, i64>,
) {
    let stats = inspect_ram_m3u8(ram_dir);
    if stats.segments.len() <= 1 {
        return;
    }
    // Skip the very latest segment which might still be flushing or updated.
    let limit = stats.segments.len().saturating_sub(1);
    for seg in stats.segments.into_iter().take(limit) {
        if synced.contains(&seg) {
            continue;
        }
        let src = ram_dir.join(&seg);
        let Ok(data) = fs::read(&src) else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let seq = parse_seg_seq(&seg).unwrap_or(0) as i64;
        crate::dvr::write_dvr_segment_async(
            dvr_root.to_path_buf(),
            stream_name.to_string(),
            seq,
            Arc::new(bytes::Bytes::from(data)),
        );
        synced.insert(seg);
    }
    if synced.len() > 256 {
        synced.clear();
    }
}

async fn run_ffmpeg_loop(runner: Arc<FfmpegRunner>) {
    let mut synced_dvr: HashSet<String> = HashSet::new();
    let mut seq_times: BTreeMap<String, i64> = BTreeMap::new();

    loop {
        if !runner.alive.load(Ordering::Acquire) {
            return;
        }
        let cfg = runner.cfg.lock().clone();
        if cfg.inputs.is_empty() {
            *runner.last_error.lock() = "No input URLs".to_string();
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }

        // On-demand sleep when no clients are watching
        if cfg.mode == "ondemand" {
            let timeout_s = cfg.clients_timeout.max(10) as i64;
            let now = now_unix();
            let last_c = runner.last_client_unix.load(Ordering::Acquire);
            if now - last_c > timeout_s {
                clean_ram_dir(&runner.ram_dir);
                runner.started_unix.store(0, Ordering::Release);
                *runner.probed_codecs.lock() = String::new();
                tokio::select! {
                    _ = runner.wake_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                continue;
            }
        }

        let idx = runner.active_input_idx.load(Ordering::Acquire) % cfg.inputs.len();
        let raw_url = cfg.inputs[idx].clone();
        let clean_url = normalize_input_url(raw_url.split('#').next().unwrap_or(&raw_url));
        *runner.active_input_url.lock() = clean_url.clone();
        let _ = fs::create_dir_all(&runner.ram_dir);
        clean_ram_dir(&runner.ram_dir);
        *runner.probed_codecs.lock() = String::new();
        *runner.probed_audio_tracks.lock() = Vec::new();

        // Resolve HLS master variant when quality preference matches
        let resolved_input =
            resolve_best_variant_url(&runner.http_client, &clean_url, &cfg.quality, &cfg.user_agent)
                .await;

        let is_mpd_input = is_dash_mpd_url(&resolved_input);
        let effective_input: String;
        let ff_bin: String;
        let mut incoming_drm_flags: Vec<String> = Vec::new();

        if is_mpd_input && runner.http_port > 0 {
            // Route live DASH (.mpd) through our native Strivex-grade loopback puller so FFmpeg
            // receives continuous decrypted MPEG-TS without HTTP 412 / 1-segment EOF stalls!
            effective_input = format!(
                "http://127.0.0.1:{}/__dash_pull/{}?secret={}&idx={}",
                runner.http_port, cfg.name, runner.internal_secret, idx
            );
            ff_bin = "ffmpeg".to_string();
        } else {
            effective_input = resolved_input.clone();
            ff_bin = if cfg.has_incoming_drm() {
                resolve_drm_ffmpeg_bin(&runner.drm.drm_dir)
            } else {
                "ffmpeg".to_string()
            };
            if cfg.has_incoming_drm() {
                match runner
                    .drm
                    .resolve_incoming_clearkey(&runner.http_client, &cfg, &resolved_input, &cfg.user_agent)
                    .await
                {
                    Ok(key_hex) => {
                        if !key_hex.is_empty() {
                            incoming_drm_flags = drm_args_for_bin(&ff_bin, &resolved_input, &key_hex);
                        }
                    }
                    Err(e) => {
                        *runner.last_error.lock() = format!("DRM: {}", e);
                        let next = (idx + 1) % cfg.inputs.len();
                        runner.active_input_idx.store(next, Ordering::Release);
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    }
                }
            }
        }

        let ffprobe_bin = if ff_bin != "ffmpeg" {
            Path::new(&ff_bin)
                .parent()
                .map(|p| p.join("ffprobe"))
                .filter(|p| p.is_file())
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "ffprobe".to_string())
        } else {
            "ffprobe".to_string()
        };

        let cmd_args = build_ffmpeg_cmd_args(&cfg, &effective_input, &incoming_drm_flags);
        let mut cmd = Command::new(&ff_bin);
        cmd.current_dir(&runner.ram_dir)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .args(&cmd_args);

        let spawn_restart_seq = runner.restart_seq.load(Ordering::Acquire);
        *runner.last_error.lock() = String::new();
        runner.started_unix.store(now_unix(), Ordering::Release);

        let mut should_failover = true;
        match cmd.spawn() {
            Ok(mut child) => {
                let last_stderr = Arc::new(Mutex::new(String::new()));
                let stderr_task = child.stderr.take().map(|stderr| {
                    let err_buf = Arc::clone(&last_stderr);
                    tokio::spawn(async move {
                        let mut lines = BufReader::new(stderr).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            let t = line.trim();
                            if !t.is_empty() {
                                *err_buf.lock() = t.chars().take(200).collect();
                            }
                        }
                    })
                });

                let mut last_seq: Option<u64> = None;
                let mut last_progress = now_unix();
                let mut saw_online = false;
                let mut probed_once = false;
                let mut primary_ok_hits = 0u32;
                let mut last_probe_ts = now_unix();
                let startup_stall = (cfg.source_timeout.max(12)) as i64;
                let online_stall = (cfg.source_timeout.max(25)) as i64;

                loop {
                    if !runner.alive.load(Ordering::Acquire) {
                        let _ = child.kill().await;
                        should_failover = false;
                        break;
                    }
                    if runner.restart_seq.load(Ordering::Acquire) != spawn_restart_seq {
                        let _ = child.kill().await;
                        should_failover = false;
                        break;
                    }

                    // On-demand idle shutoff while running
                    if cfg.mode == "ondemand" {
                        let idle_limit = cfg.clients_timeout.max(10) as i64;
                        let idle_for = now_unix() - runner.last_client_unix.load(Ordering::Acquire);
                        if idle_for > idle_limit {
                            let _ = child.kill().await;
                            should_failover = false;
                            break;
                        }
                    }

                    match child.try_wait() {
                        Ok(Some(status)) => {
                            if !status.success() {
                                let msg = last_stderr.lock().clone();
                                *runner.last_error.lock() = if msg.is_empty() {
                                    format!("ffmpeg exited ({})", status)
                                } else {
                                    msg
                                };
                            }
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            *runner.last_error.lock() = format!("ffmpeg wait error: {}", e);
                            break;
                        }
                    }

                    // Watch segment progress to detect silent hangs / freezes early
                    let mstats = inspect_ram_m3u8(&runner.ram_dir);
                    if let Some(seq) = mstats.max_seq {
                        if last_seq.map_or(true, |prev| seq > prev) {
                            last_seq = Some(seq);
                            last_progress = now_unix();
                            saw_online = true;
                        }
                    }

                    // One-shot non-blocking codec & audio track detection
                    if saw_online && !probed_once {
                        if let Some(first_seg) = mstats.segments.first().cloned() {
                            probed_once = true;
                            let seg_p = runner.ram_dir.join(first_seg);
                            let fp_bin = ffprobe_bin.clone();
                            let r_c = Arc::clone(&runner);
                            tokio::spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    probe_segment_codecs(&fp_bin, &seg_p)
                                })
                                .await;
                                if let Ok((codecs, tracks)) = res {
                                    if !codecs.is_empty() {
                                        *r_c.probed_codecs.lock() = codecs;
                                    }
                                    if !tracks.is_empty() {
                                        *r_c.probed_audio_tracks.lock() = tracks;
                                    }
                                }
                            });
                        }
                    }

                    // Sync completed RAM segments to DVR if enabled
                    if cfg.dvr_hours > 0 {
                        if let Some(ref droot) = runner.dvr_root {
                            sync_ram_segments_to_dvr(
                                droot,
                                &cfg.name,
                                &runner.ram_dir,
                                &mut synced_dvr,
                                &mut seq_times,
                            );
                        }
                    }

                    // Background primary recovery check when on backup input
                    let now_ts = now_unix();
                    if idx > 0 && cfg.inputs.len() > 1 && now_ts - last_probe_ts >= 20 {
                        last_probe_ts = now_ts;
                        let primary_raw = cfg.inputs[0].clone();
                        let primary_url =
                            normalize_input_url(primary_raw.split('#').next().unwrap_or(&primary_raw));
                        if primary_url.starts_with("http://") || primary_url.starts_with("https://") {
                            let ok = runner
                                .http_client
                                .head(&primary_url)
                                .timeout(Duration::from_secs(4))
                                .send()
                                .await
                                .is_ok_and(|r| r.status().is_success() || r.status().as_u16() == 405);
                            if ok {
                                primary_ok_hits += 1;
                                if primary_ok_hits >= 2 {
                                    runner.active_input_idx.store(0, Ordering::Release);
                                    let _ = child.kill().await;
                                    should_failover = false;
                                    break;
                                }
                            } else {
                                primary_ok_hits = 0;
                            }
                        }
                    }

                    // Stall watchdog check
                    let stall_for = now_ts - last_progress;
                    let limit = if saw_online { online_stall } else { startup_stall };
                    if stall_for > limit {
                        *runner.last_error.lock() = format!(
                            "Input stalled ({}s without new HLS segment)",
                            stall_for
                        );
                        let _ = child.kill().await;
                        break;
                    }

                    tokio::select! {
                        _ = runner.wake_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(800)) => {}
                    }
                }

                if let Some(st_task) = stderr_task {
                    st_task.abort();
                }
            }
            Err(e) => {
                *runner.last_error.lock() = format!("ffmpeg spawn error ({}): {}", ff_bin, e);
            }
        }

        if !runner.alive.load(Ordering::Acquire) {
            return;
        }
        if should_failover && cfg.inputs.len() > 1 {
            let next = (idx + 1) % cfg.inputs.len();
            runner.active_input_idx.store(next, Ordering::Release);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Manages optional RTMP/SRT push subprocesses for any stream (including Rust AstraG streams).
pub struct PushRunner {
    pub handles: Mutex<Vec<JoinHandle<()>>>,
}

impl PushRunner {
    pub fn spawn(local_ts_url: String, targets: Vec<String>) -> Arc<Self> {
        let mut hs = Vec::new();
        for tgt in targets {
            let trimmed = tgt.trim().to_string();
            let lo = trimmed.to_ascii_lowercase();
            // UDP/RTP pushes are handled natively in pure Rust inside Channel::udp_outs!
            if trimmed.is_empty() || lo.starts_with("udp://") || lo.starts_with("rtp://") {
                continue;
            }
            let src = local_ts_url.clone();
            hs.push(tokio::spawn(async move {
                loop {
                    let fmt = if lo.starts_with("rtmp://") || lo.starts_with("rtmps://") {
                        "flv"
                    } else {
                        "mpegts"
                    };
                    let mut cmd = Command::new("ffmpeg");
                    cmd.kill_on_drop(true)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .args(["-hide_banner", "-loglevel", "error", "-re", "-i", &src, "-c", "copy", "-f", fmt, &trimmed]);
                    if let Ok(mut ch) = cmd.spawn() {
                        let _ = ch.wait().await;
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }));
        }
        Arc::new(Self {
            handles: Mutex::new(hs),
        })
    }

    pub fn count(&self) -> usize {
        self.handles.lock().len()
    }

    pub fn stop(&self) {
        let mut hs = self.handles.lock();
        for h in hs.drain(..) {
            h.abort();
        }
    }
}

pub type FfmpegMap = Arc<DashMap<String, Arc<FfmpegRunner>>>;
pub type PushMap = Arc<DashMap<String, Arc<PushRunner>>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_segment_sequences_and_hls_flags() {
        assert_eq!(parse_seg_seq("seg_000042.ts"), Some(42));
        assert_eq!(parse_seg_seq("/dev/shm/ch1/seg_000007.ts"), Some(7));
        assert_eq!(parse_seg_seq("index.m3u8"), None);

        let mut cfg = StreamConfig::default();
        cfg.name = "drm_test".into();
        cfg.drm_type = "widevine".into();
        cfg.buffer_mode = "30s".into();
        let flags = vec!["-decryption_key".into(), "00112233445566778899aabbccddeeff".into()];
        let args = build_ffmpeg_cmd_args(&cfg, "https://cdn.example.com/live/master.m3u8?t=1", &flags);
        let joined = args.join(" ");
        assert!(joined.contains("-fflags +genpts+discardcorrupt+igndts"));
        assert!(joined.contains("-rw_timeout 15000000"));
        assert!(joined.contains("-allowed_extensions ALL"));
        assert!(joined.contains("-live_start_index -2"));
        assert!(!args.contains(&"-reconnect_at_eof".to_string()));
        assert!(!args.contains(&"-reconnect".to_string()));
        assert!(joined.contains("-decryption_key 00112233445566778899aabbccddeeff"));
        assert!(joined.contains("-hls_flags delete_segments+temp_file+independent_segments"));
        assert!(!joined.contains("append_list"));
        assert!(joined.contains("-mpegts_flags resend_headers+initial_discontinuity"));

        // Non-HLS raw MPEG-TS HTTP input must NOT pass -allowed_extensions (would fail in ffmpeg)
        let ts_args = build_ffmpeg_cmd_args(&cfg, "http://10.0.0.1:8080/ch1/mpegts", &[]);
        assert!(!ts_args.contains(&"-allowed_extensions".to_string()));
        assert!(ts_args.contains(&"-reconnect".to_string()));
    }

    #[test]
    fn resolves_master_m3u8_variant_by_quality() {
        let master = r#"#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=854x480
480p/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=3500000,RESOLUTION=1280x720
720p/index.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=6000000,RESOLUTION=1920x1080
https://cdn.example.com/1080p/index.m3u8
"#;
        assert_eq!(
            resolve_best_variant_from_text("https://cdn.example.com/master.m3u8", master, "best").as_deref(),
            Some("https://cdn.example.com/1080p/index.m3u8")
        );
        assert_eq!(
            resolve_best_variant_from_text("https://cdn.example.com/master.m3u8", master, "720p").as_deref(),
            Some("https://cdn.example.com/720p/index.m3u8")
        );
        assert_eq!(
            resolve_best_variant_from_text("https://cdn.example.com/master.m3u8", master, "low").as_deref(),
            Some("https://cdn.example.com/480p/index.m3u8")
        );
    }
}
