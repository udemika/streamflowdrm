use crate::channel::{
    next_session_id, now_unix_secs, ActiveSession, AstragDrmSpec, Channel, ChannelMap, InputMode,
    SessionMap,
};
use crate::cluster::{
    apply_cluster_cache, fetch_remote_node_config, now_ts, ClusterNodeStatus, ClusterStreamMeta,
};
use crate::config::{
    generate_flustream_conf, parse_flustream_conf, sanitize_stream_id, AppConfig, ClusterServer,
    ClusterSource, ConfigPaths, StreamConfig, VERSION_STR,
};
use crate::dns::DnsCache;
use crate::dvr::{
    build_dvr_catchup_m3u8, build_timeshift_m3u8, cleanup_dvr_sync, find_dvr_segments_in_range,
};
use crate::embed::{index_html_template, login_html_template, render_with_prefs};
use crate::ffmpeg::{parse_seg_seq, FfmpegMap, FfmpegRunner, PushMap, PushRunner};
use crate::hls_in::AesKeyCache;
use crate::metrics::SystemMetrics;
use crate::strivex::{
    build_capture_input_uri, build_ffmpeg_drm_args, drm_args_for_bin, drm_key_hex,
    format_ext_x_key_tag, is_dash_mpd_url, parse_iso8601_or_unix, resolve_drm_ffmpeg_bin,
    CaptureManager, DrmManager, EpgManager,
};
use crate::ts::TS;
use base64::Engine as _;
use bytes::Bytes;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, SET_COOKIE, USER_AGENT,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use parking_lot::{Mutex, RwLock};
use reqwest::Client;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type BoxBody = http_body_util::combinators::UnsyncBoxBody<Bytes, Infallible>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct SessionTracker {
    info: ActiveSession,
    proto: String,
    bytes_sent: Arc<AtomicU64>,
}

pub struct AppState {
    pub paths: ConfigPaths,
    pub cfg: RwLock<AppConfig>,
    pub raw_conf: RwLock<String>,
    pub channels: ChannelMap,
    pub ffmpegs: FfmpegMap,
    pub pushes: PushMap,
    pub sessions: SessionMap,
    pub session_meta: DashMap<u64, SessionTracker>,
    pub cluster_cache: RwLock<HashMap<String, Value>>,
    pub cluster_status: RwLock<HashMap<String, ClusterNodeStatus>>,
    pub cluster_aliases: RwLock<HashMap<String, String>>,
    pub cluster_meta: RwLock<HashMap<String, ClusterStreamMeta>>,
    pub cluster_overrides: RwLock<HashMap<String, (Option<String>, Option<bool>)>>,
    pub metrics: Mutex<SystemMetrics>,
    pub epg: EpgManager,
    pub drm: Arc<DrmManager>,
    pub capture: CaptureManager,
    pub http_client: Client,
    pub key_cache: AesKeyCache,
    pub epoch: Instant,
    pub started_unix: i64,
    pub secret_key: [u8; 32],
}

impl AppState {
    pub fn new(paths: ConfigPaths, port_override: Option<u16>) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&paths.dvr_root);
        let _ = std::fs::create_dir_all(&paths.ram_root);
        let _ = std::fs::create_dir_all(&paths.epg_root);
        let _ = std::fs::create_dir_all(&paths.drm_dir);
        let epg = EpgManager::new(paths.epg_root.clone());
        let drm = Arc::new(DrmManager::new(paths.drm_dir.clone()));
        let capture = CaptureManager::new();
        let cfg = paths.load(port_override);
        let raw_conf = generate_flustream_conf(&cfg);

        let dns = Arc::new(DnsCache::new());
        let http_client = Client::builder()
            .dns_resolver(dns)
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(45))
            .tcp_nodelay(true)
            .http1_title_case_headers()
            .connect_timeout(Duration::from_secs(6))
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap_or_else(|_| Client::new());

        let mut secret = [0u8; 32];
        for b in &mut secret {
            *b = rand::random();
        }

        let state = Arc::new(Self {
            paths,
            cfg: RwLock::new(cfg),
            raw_conf: RwLock::new(raw_conf),
            channels: Arc::new(DashMap::new()),
            ffmpegs: Arc::new(DashMap::new()),
            pushes: Arc::new(DashMap::new()),
            sessions: Arc::new(DashMap::new()),
            session_meta: DashMap::new(),
            cluster_cache: RwLock::new(HashMap::new()),
            cluster_status: RwLock::new(HashMap::new()),
            cluster_aliases: RwLock::new(HashMap::new()),
            cluster_meta: RwLock::new(HashMap::new()),
            cluster_overrides: RwLock::new(HashMap::new()),
            metrics: Mutex::new(SystemMetrics::default()),
            epg,
            drm,
            capture,
            http_client,
            key_cache: AesKeyCache::new(),
            epoch: Instant::now(),
            started_unix: now_unix_secs(),
            secret_key: secret,
        });

        state.persist_config();
        state.reconcile_streams();
        state
    }

    pub fn persist_config(&self) {
        let cfg_clone = self.cfg.read().clone();
        let raw = self.paths.save(&cfg_clone);
        *self.raw_conf.write() = raw;
    }

    pub fn make_session_token(&self, user: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret_key).expect("HMAC can take key of any size");
        mac.update(user.as_bytes());
        mac.update(b":");
        let pass = self.cfg.read().admin_pass.clone();
        mac.update(pass.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        format!("{}:{}", user, sig)
    }

    pub fn verify_session_token(&self, tok: &str) -> bool {
        let Some((user, _sig)) = tok.split_once(':') else {
            return false;
        };
        let expected_user = self.cfg.read().admin_user.clone();
        if user != expected_user {
            return false;
        }
        let expected = self.make_session_token(user);
        tok.as_bytes().ct_eq(expected.as_bytes()).into()
    }

    pub fn resolve_stream_name(&self, raw: &str) -> Option<String> {
        let clean = raw
            .trim()
            .trim_start_matches('/')
            .trim_end_matches(".ts")
            .trim_end_matches(".m3u8");
        if clean.is_empty() {
            return None;
        }
        {
            let cfg = self.cfg.read();
            if cfg.streams.iter().any(|s| s.name == clean) {
                return Some(clean.to_string());
            }
        }
        if let Some(mapped) = self.cluster_aliases.read().get(clean) {
            return Some(mapped.clone());
        }
        let lower = clean.to_ascii_lowercase();
        let cfg = self.cfg.read();
        cfg.streams
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&lower))
            .map(|s| s.name.clone())
    }

    pub fn get_stream_cfg(&self, name: &str) -> Option<StreamConfig> {
        self.cfg
            .read()
            .streams
            .iter()
            .find(|s| s.name == name)
            .cloned()
    }

    /// Reconciles active Rust `Channel` instances and optional `FfmpegRunner` / `PushRunner` tasks
    /// against `self.cfg.streams`, without restarting unchanged active streams!
    pub fn reconcile_streams(&self) {
        let cfg = self.cfg.read().clone();
        let dvr_root = PathBuf::from(&cfg.dvr_root);
        let http_port = cfg.http_port;

        let mut want_astrag: HashSet<String> = HashSet::new();
        let mut want_ffmpeg: HashSet<String> = HashSet::new();
        let mut want_push: HashSet<String> = HashSet::new();

        for s in &cfg.streams {
            if !s.enabled || s.inputs.is_empty() {
                continue;
            }
            if s.uses_ffmpeg() {
                want_ffmpeg.insert(s.name.clone());
                let needs_start = match self.ffmpegs.get(&s.name) {
                    Some(existing) => {
                        let old = existing.cfg.lock().clone();
                        old.inputs != s.inputs
                            || old.mode != s.mode
                            || old.quality != s.quality
                            || old.audio_track != s.audio_track
                            || old.buffer_mode != s.buffer_mode
                            || old.user_agent != s.user_agent
                            || old.source_timeout != s.source_timeout
                            || old.clients_timeout != s.clients_timeout
                            || old.dvr_hours != s.dvr_hours
                            || old.drm_type != s.drm_type
                            || old.drm_mode != s.drm_mode
                            || old.drm_keys != s.drm_keys
                            || old.drm_kid != s.drm_kid
                            || old.drm_key != s.drm_key
                            || old.drm_url != s.drm_url
                    }
                    None => true,
                };
                if needs_start {
                    if let Some((_, old)) = self.ffmpegs.remove(&s.name) {
                        old.stop();
                    }
                    let runner = FfmpegRunner::start(
                        s.clone(),
                        &self.paths.ram_root,
                        if s.dvr_hours > 0 {
                            Some(dvr_root.clone())
                        } else {
                            None
                        },
                        Arc::clone(&self.drm),
                        self.http_client.clone(),
                        http_port,
                        hex::encode(self.secret_key),
                    );
                    self.ffmpegs.insert(s.name.clone(), runner);
                }
            } else {
                want_astrag.insert(s.name.clone());
                let keep_active = s.mode != "ondemand";
                let idle_delay = (s.clients_timeout.max(10)) as f64;
                let seg_target = 3.0f64;
                // 5a9989f-grade Direct RAM HLS window (8 segments = ~24s in RAM, 0 MB /dev/shm)
                let seg_keep = 8usize;
                let static_aes_key: Option<[u8; 16]> = {
                    let raw_k = if !s.drm_key.trim().is_empty() {
                        s.drm_key.trim()
                    } else {
                        s.drm_keys.trim()
                    };
                    let hk = drm_key_hex(raw_k);
                    if hk.len() == 32 {
                        hex::decode(&hk).ok().and_then(|v| v.try_into().ok())
                    } else {
                        None
                    }
                };
                let udp_outs: Vec<String> = s
                    .pushes
                    .iter()
                    .filter(|p| {
                        let lo = p.trim().to_ascii_lowercase();
                        lo.starts_with("udp://") || lo.starts_with("rtp://")
                    })
                    .cloned()
                    .collect();

                let needs_replace = match self.channels.get(&s.name) {
                    Some(existing) => {
                        !existing.matches_spec(
                            if s.title.is_empty() { &s.name } else { &s.title },
                            &s.inputs,
                            keep_active,
                            idle_delay,
                            &udp_outs,
                            &s.audio_track,
                            &s.user_agent,
                            s.dvr_hours,
                            seg_keep,
                            static_aes_key,
                        ) || !existing.matches_drm_cfg(s)
                    }
                    None => true,
                };

                if needs_replace {
                    if let Some((_, old_ch)) = self.channels.remove(&s.name) {
                        old_ch.shutdown();
                    }
                    let is_cluster = s._cluster_host.is_some();
                    let drm_spec = if s.has_incoming_drm()
                        || s.inputs.iter().any(|u| {
                            let lo = u.to_ascii_lowercase();
                            is_dash_mpd_url(u)
                                || lo.starts_with("dvb://")
                                || lo.starts_with("v4l2://")
                                || lo.starts_with("decklink://")
                        })
                    {
                        Some(AstragDrmSpec {
                            stream_cfg: s.clone(),
                            drm_mgr: Arc::clone(&self.drm),
                        })
                    } else {
                        None
                    };
                    let ch = Channel::new_with_drm(
                        s.name.clone(),
                        if s.title.is_empty() {
                            s.name.clone()
                        } else {
                            s.title.clone()
                        },
                        s.inputs.clone(),
                        udp_outs,
                        seg_target,
                        seg_keep,
                        keep_active,
                        idle_delay,
                        is_cluster,
                        s._cluster_host.clone().unwrap_or_default(),
                        s._cluster_orig_id.clone().unwrap_or_default(),
                        None,
                        s.audio_track.clone(),
                        s.user_agent.clone(),
                        s.dvr_hours,
                        if s.dvr_hours > 0 {
                            Some(dvr_root.clone())
                        } else {
                            None
                        },
                        static_aes_key,
                        drm_spec,
                        self.http_client.clone(),
                        self.key_cache.clone(),
                        self.epoch,
                    );
                    self.channels.insert(s.name.clone(), ch);
                }
            }

            // Non-UDP pushes (RTMP/SRT) via lightweight PushRunner
            let non_udp_pushes: Vec<String> = s
                .pushes
                .iter()
                .filter(|p| {
                    let lo = p.trim().to_ascii_lowercase();
                    !lo.is_empty() && !lo.starts_with("udp://") && !lo.starts_with("rtp://")
                })
                .cloned()
                .collect();
            if !non_udp_pushes.is_empty() {
                want_push.insert(s.name.clone());
                if !self.pushes.contains_key(&s.name) {
                    let local_src = format!("http://127.0.0.1:{}/{}/mpegts", http_port, s.name);
                    let pr = PushRunner::spawn(local_src, non_udp_pushes);
                    self.pushes.insert(s.name.clone(), pr);
                }
            }
        }

        // Clean up removed or disabled channels
        let rm_astrag: Vec<String> = self
            .channels
            .iter()
            .filter(|e| !want_astrag.contains(e.key()))
            .map(|e| e.key().clone())
            .collect();
        for k in rm_astrag {
            if let Some((_, ch)) = self.channels.remove(&k) {
                ch.shutdown();
            }
        }

        let rm_ff: Vec<String> = self
            .ffmpegs
            .iter()
            .filter(|e| !want_ffmpeg.contains(e.key()))
            .map(|e| e.key().clone())
            .collect();
        for k in rm_ff {
            if let Some((_, ff)) = self.ffmpegs.remove(&k) {
                ff.stop();
            }
        }

        // Sweep any orphaned/stale directories in /dev/shm/flustream not belonging to an active FFmpeg stream.
        // AstraG streams run strictly in internal memory and NEVER use /dev/shm/flustream.
        if let Ok(rd) = std::fs::read_dir(&self.paths.ram_root) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !want_ffmpeg.contains(&name) {
                    let p = ent.path();
                    if p.is_dir() {
                        let _ = std::fs::remove_dir_all(&p);
                    } else {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }

        let rm_push: Vec<String> = self
            .pushes
            .iter()
            .filter(|e| !want_push.contains(e.key()))
            .map(|e| e.key().clone())
            .collect();
        for k in rm_push {
            if let Some((_, pr)) = self.pushes.remove(&k) {
                pr.stop();
            }
        }
    }

    pub async fn sync_cluster_servers(&self) -> usize {
        let (servers, cluster_key) = {
            let cfg = self.cfg.read();
            (cfg.servers.clone(), cfg.cluster_key.clone())
        };

        let mut status_map = self.cluster_status.read().clone();
        let mut active_keys: HashSet<String> = HashSet::new();

        for srv in &servers {
            let host = srv.host.trim();
            let port = if srv.port == 0 { 8000 } else { srv.port };
            if host.is_empty() {
                continue;
            }
            let hp = format!("{}:{}", host, port);
            active_keys.insert(hp.clone());
            if !srv.enabled {
                status_map.insert(
                    hp,
                    ClusterNodeStatus {
                        online: false,
                        streams: 0,
                        last_sync: now_ts(),
                        error: "disabled".to_string(),
                        detected_type: srv.srv_type.clone(),
                    },
                );
                continue;
            }
            match fetch_remote_node_config(&self.http_client, srv, &cluster_key).await {
                Ok((rcfg, detected)) => {
                    let count = rcfg
                        .get("make_stream")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    self.cluster_cache.write().insert(hp.clone(), rcfg);
                    status_map.insert(
                        hp,
                        ClusterNodeStatus {
                            online: true,
                            streams: count,
                            last_sync: now_ts(),
                            error: String::new(),
                            detected_type: detected,
                        },
                    );
                }
                Err(err) => {
                    let cached_cnt = self
                        .cluster_cache
                        .read()
                        .get(&hp)
                        .and_then(|v| v.get("make_stream"))
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    status_map.insert(
                        hp,
                        ClusterNodeStatus {
                            online: false,
                            streams: cached_cnt,
                            last_sync: now_ts(),
                            error: err,
                            detected_type: srv.srv_type.clone(),
                        },
                    );
                }
            }
        }

        status_map.retain(|k, _| active_keys.contains(k));
        *self.cluster_status.write() = status_map;

        let applied = {
            let existing = self.cfg.read().streams.clone();
            let cache = self.cluster_cache.read();
            let overrides = self.cluster_overrides.read();
            apply_cluster_cache(&existing, &servers, &cache, &overrides)
        };

        let imported_cnt = applied
            .streams
            .iter()
            .filter(|s| s._cluster_host.is_some())
            .count();

        {
            let mut cfg = self.cfg.write();
            cfg.streams = applied.streams;
        }
        *self.cluster_aliases.write() = applied.aliases;
        *self.cluster_meta.write() = applied.cluster_meta;

        self.reconcile_streams();
        imported_cnt
    }
}

/* ----------------------------------------------------------- Response helpers */

fn full_body(b: impl Into<Bytes>) -> BoxBody {
    Full::new(b.into()).boxed_unsync()
}

fn resp_with_status(status: StatusCode, ct: &str, body: impl Into<Bytes>) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ct)
        .header("Access-Control-Allow-Origin", "*")
        .header("Access-Control-Allow-Headers", "*")
        .header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        .body(full_body(body))
        .unwrap()
}

fn resp_json(status: StatusCode, v: &Value) -> Response<BoxBody> {
    let bytes = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
    resp_with_status(status, "application/json; charset=utf-8", bytes)
}

fn resp_html(html: String) -> Response<BoxBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(full_body(html))
        .unwrap()
}

/* ----------------------------------------------------------- Auth helpers */

fn parse_query(q: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(qs) = q else {
        return map;
    };
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let dk = url_decode(k);
        let dv = url_decode(v);
        map.insert(dk, dv);
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn get_cookie(req: &Request<Incoming>, name: &str) -> Option<String> {
    let raw = req.headers().get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn check_basic_auth(req: &Request<Incoming>, want_user: &str, want_pass: &str) -> bool {
    let Some(h) = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic ")) else {
        return false;
    };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(creds) = String::from_utf8(raw) else {
        return false;
    };
    let Some((u, p)) = creds.split_once(':') else {
        return false;
    };
    let u_ok: bool = u.as_bytes().ct_eq(want_user.as_bytes()).into();
    let p_ok: bool = p.as_bytes().ct_eq(want_pass.as_bytes()).into();
    u_ok && p_ok
}

fn is_admin_authed(state: &AppState, req: &Request<Incoming>) -> bool {
    if let Some(tok) = get_cookie(req, "sf_session") {
        if state.verify_session_token(&tok) {
            return true;
        }
    }
    let (u, p) = {
        let cfg = state.cfg.read();
        (cfg.admin_user.clone(), cfg.admin_pass.clone())
    };
    check_basic_auth(req, &u, &p)
}

async fn check_client_auth(
    state: &AppState,
    stream: &StreamConfig,
    req: &Request<Incoming>,
    query: &HashMap<String, String>,
    remote_ip: &str,
) -> bool {
    // Allow internal/admin authenticated playback unconditionally
    if is_admin_authed(state, req) {
        return true;
    }
    // Check `?auth=user:pass` matching admin credentials
    if let Some(auth_q) = query.get("auth") {
        if let Some((u, p)) = auth_q.split_once(':') {
            let cfg = state.cfg.read();
            if u == cfg.admin_user && p == cfg.admin_pass {
                return true;
            }
        }
    }
    // Per-stream static token
    if !stream.token.trim().is_empty() {
        let qtok = query.get("token").map(|s| s.as_str()).unwrap_or("");
        if qtok != stream.token.trim() {
            return false;
        }
    }
    // External auth webhook (`on_play` or `global_auth_url`)
    let hook = if !stream.on_play.trim().is_empty() {
        stream.on_play.trim().to_string()
    } else {
        state.cfg.read().global_auth_url.trim().to_string()
    };
    if !hook.is_empty() && (hook.starts_with("http://") || hook.starts_with("https://")) {
        let tok = query.get("token").cloned().unwrap_or_default();
        let sep = if hook.contains('?') { '&' } else { '?' };
        let url = format!(
            "{}{}name={}&ip={}&token={}",
            hook, sep, stream.name, remote_ip, tok
        );
        match state
            .http_client
            .get(&url)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            Ok(resp) => return resp.status().is_success(),
            Err(_) => return false,
        }
    }
    true
}

/* ----------------------------------------------------------- Status JSON builder */

fn build_status_json(state: &AppState) -> Value {
    let cfg = state.cfg.read().clone();
    let raw_conf = state.raw_conf.read().clone();
    let cluster_status = state.cluster_status.read().clone();
    let metrics = state.metrics.lock().clone();

    let mut total_in_kbps = 0i64;
    let mut streams_json = Vec::with_capacity(cfg.streams.len());

    // Count active sessions per stream
    let mut clients_per_stream: HashMap<String, usize> = HashMap::new();
    let mut sessions_json = Vec::new();
    let now_u = now_unix_secs();
    for ent in state.session_meta.iter() {
        let tr = ent.value();
        *clients_per_stream
            .entry(tr.info.channel_id.clone())
            .or_insert(0) += 1;
        let dur = (now_u - tr.info.start_wall).max(1);
        let bytes = tr.bytes_sent.load(Ordering::Relaxed);
        let mbits = (((bytes as f64) * 8.0 / (dur as f64) / 1_000_000.0) * 100.0).round() / 100.0;
        sessions_json.push(json!({
            "id": tr.info.id.to_string(),
            "stream": tr.info.channel_id,
            "ip": tr.info.addr,
            "proto": tr.proto,
            "user_agent": tr.info.ua,
            "duration": dur,
            "bytes_sent": bytes,
            "mbits": mbits,
        }));
    }

    for s in &cfg.streams {
        let mut val = serde_json::to_value(s).unwrap_or_else(|_| json!({}));
        let active_clients = *clients_per_stream.get(&s.name).unwrap_or(&0);
        let push_cnt = state
            .pushes
            .get(&s.name)
            .map(|p| p.count())
            .unwrap_or(0)
            + s.pushes
                .iter()
                .filter(|u| {
                    let lo = u.trim().to_ascii_lowercase();
                    lo.starts_with("udp://") || lo.starts_with("rtp://")
                })
                .count();

        let first_input = s.inputs.first().cloned().unwrap_or_default();
        let runtime = if !s.enabled {
            let is_ff = s.uses_ffmpeg();
            json!({
                "status": "Disabled",
                "bitrate_kbps": 0,
                "clients": 0,
                "pushes_running": 0,
                "active_input_index": 0,
                "active_input": first_input,
                "uptime": 0,
                "codecs": "",
                "audio_tracks": [],
                "audio_track": s.audio_track,
                "buffer_sec": 0.0,
                "target_buffer_sec": if !is_ff { 0 } else if s.buffer_mode == "normal" { 10 } else { 30 },
                "buffer_mode": if is_ff { s.buffer_mode.as_str() } else { "direct" },
                "engine": if is_ff { "ffmpeg" } else { "astrag" },
                "engine_error": false,
                "engine_error_msg": ""
            })
        } else if s.uses_ffmpeg() {
            if let Some(ff) = state.ffmpegs.get(&s.name) {
                let snap = ff.snapshot();
                if snap.status == "Online" {
                    total_in_kbps += snap.bitrate_kbps;
                }
                let active_inp = if !snap.active_input.is_empty() {
                    snap.active_input
                } else {
                    s.inputs
                        .get(snap.active_input_index)
                        .cloned()
                        .unwrap_or_else(|| first_input.clone())
                };
                json!({
                    "status": snap.status,
                    "bitrate_kbps": snap.bitrate_kbps,
                    "clients": active_clients,
                    "pushes_running": push_cnt,
                    "active_input_index": snap.active_input_index,
                    "active_input": active_inp,
                    "uptime": snap.uptime,
                    "codecs": snap.codecs,
                    "audio_tracks": snap.audio_tracks,
                    "audio_track": s.audio_track,
                    "buffer_sec": snap.buffer_sec,
                    "target_buffer_sec": if s.buffer_mode == "normal" { 10 } else { 30 },
                    "buffer_mode": s.buffer_mode,
                    "engine": "ffmpeg",
                    "engine_error": snap.engine_error,
                    "engine_error_msg": snap.engine_error_msg
                })
            } else {
                json!({
                    "status": "Waiting",
                    "bitrate_kbps": 0,
                    "clients": active_clients,
                    "pushes_running": push_cnt,
                    "active_input_index": 0,
                    "active_input": first_input,
                    "uptime": 0,
                    "codecs": "Starting FFmpeg...",
                    "audio_tracks": [],
                    "audio_track": s.audio_track,
                    "buffer_sec": 0.0,
                    "target_buffer_sec": if s.buffer_mode == "normal" { 10 } else { 30 },
                    "buffer_mode": s.buffer_mode,
                    "engine": "ffmpeg",
                    "engine_error": false,
                    "engine_error_msg": ""
                })
            }
        } else if let Some(ch) = state.channels.get(&s.name) {
            let snap = ch.runtime_snapshot();
            let ui_status = match snap.status.as_str() {
                "online" => "Online",
                "error" => "Error",
                _ => "Waiting",
            };
            if ui_status == "Online" {
                total_in_kbps += snap.bitrate_kbps;
            }
            let has_err = ui_status == "Error" && !snap.engine_error.is_empty();
            let active_inp = s
                .inputs
                .get(snap.active_input_index)
                .cloned()
                .unwrap_or_else(|| first_input.clone());
            json!({
                "status": ui_status,
                "bitrate_kbps": snap.bitrate_kbps,
                "clients": active_clients.max(snap.subscribers),
                "pushes_running": push_cnt,
                "active_input_index": snap.active_input_index,
                "active_input": active_inp,
                "uptime": snap.uptime,
                "codecs": if has_err { format!("ERR: {}", snap.engine_error) } else { snap.codecs },
                "audio_tracks": snap.audio_tracks,
                "audio_track": s.audio_track,
                "buffer_sec": 0.0,
                "target_buffer_sec": 0,
                "buffer_mode": "direct",
                "engine": "astrag",
                "engine_error": has_err,
                "engine_error_msg": snap.engine_error
            })
        } else {
            json!({
                "status": if s.inputs.is_empty() { "Error" } else { "Waiting" },
                "bitrate_kbps": 0,
                "clients": active_clients,
                "pushes_running": push_cnt,
                "active_input_index": 0,
                "active_input": first_input,
                "uptime": 0,
                "codecs": if s.inputs.is_empty() { "ERR: No inputs" } else { "Idle (0% CPU)" },
                "audio_tracks": [],
                "audio_track": s.audio_track,
                "buffer_sec": 0.0,
                "target_buffer_sec": 0,
                "buffer_mode": "direct",
                "engine": "astrag",
                "engine_error": s.inputs.is_empty(),
                "engine_error_msg": if s.inputs.is_empty() { "No inputs" } else { "" }
            })
        };

        if let Some(obj) = val.as_object_mut() {
            obj.insert("runtime".to_string(), runtime);
        }
        streams_json.push(val);
    }

    let total_in_mbps = if metrics.nic_in_mbps > 0.0 {
        metrics.nic_in_mbps
    } else {
        ((total_in_kbps as f64 / 1000.0) * 100.0).round() / 100.0
    };

    let mut cluster_node_status = serde_json::Map::new();
    for (k, v) in &cluster_status {
        cluster_node_status.insert(
            k.clone(),
            json!({
                "online": v.online,
                "streams": v.streams,
                "streams_count": v.streams,
                "cached": false,
                "last_sync": v.last_sync,
                "error": v.error,
                "detected_type": v.detected_type,
            }),
        );
    }

    json!({
        "version": VERSION_STR,
        "engine_arch": "rust-astrika",
        "http_port": cfg.http_port,
        "admin_user": cfg.admin_user,
        "ui_theme": cfg.ui_theme,
        "ui_lang": cfg.ui_lang,
        "dvr_root": cfg.dvr_root,
        "dvr_disk_limit": cfg.dvr_disk_limit,
        "global_auth_url": cfg.global_auth_url,
        "cluster_key": cfg.cluster_key,
        "peers": cfg.peers,
        "servers": cfg.servers,
        "cluster_sources": cfg.cluster_sources,
        "cluster_status": cluster_status,
        "cluster_node_status": Value::Object(cluster_node_status),
        "raw_conf": raw_conf,
        "uptime_sec": (now_unix_secs() - state.started_unix).max(0),
        "cpu_percent": metrics.cpu_percent,
        "ram_percent": metrics.ram_percent,
        "shm_used_mb": metrics.shm_used_mb,
        "dvr_disk_percent": metrics.dvr_disk_percent,
        "dvr_free_gb": metrics.dvr_free_gb,
        "total_in_mbps": total_in_mbps,
        "total_out_mbps": metrics.nic_out_mbps,
        "total_clients": sessions_json.len(),
        "pulse_history": metrics.pulse_history,
        "sessions": sessions_json,
        "streams": streams_json
    })
}

/* ----------------------------------------------------------- Streaming handlers */

async fn serve_mpegts(
    state: Arc<AppState>,
    stream_cfg: StreamConfig,
    req: Request<Incoming>,
    remote_ip: String,
) -> Response<BoxBody> {
    let ua = req
        .headers()
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("IPTV Player")
        .to_string();

    // If stream uses FFmpeg engine (or incoming DRM), wait for first segment then smoothly pace
    // RAM HLS segments in monotonic sequence order (exact 5a9989f server.py pacing, no burst/silence stalls).
    if stream_cfg.uses_ffmpeg() {
        let Some(ff) = state.ffmpegs.get(&stream_cfg.name).map(|e| Arc::clone(e.value())) else {
            return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "FFmpeg stream not running");
        };
        ff.touch_client();
        let ram_dir = ff.ram_dir.clone();
        let m3u8_wait = ram_dir.join("index.m3u8");
        let ready_deadline = Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        loop {
            ff.touch_client();
            if let Ok(txt) = tokio::fs::read_to_string(&m3u8_wait).await {
                if txt.lines().any(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#')
                }) {
                    ready = true;
                    break;
                }
            }
            if Instant::now() >= ready_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if !ready {
            return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "Stream warming up");
        }
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
        let sid = next_session_id();
        let cancel = Arc::new(tokio::sync::Notify::new());
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let info = ActiveSession {
            id: sid,
            channel_id: stream_cfg.name.clone(),
            channel_name: stream_cfg.title.clone(),
            addr: remote_ip,
            login: String::new(),
            ua,
            start_wall: now_unix_secs(),
            sdate_ms: now_unix_secs() * 1000,
            cancel: Arc::clone(&cancel),
        };
        state.sessions.insert(sid, info.clone());
        state.session_meta.insert(
            sid,
            SessionTracker {
                info,
                proto: "MPEG-TS".to_string(),
                bytes_sent: Arc::clone(&bytes_sent),
            },
        );
        let st_clone = Arc::clone(&state);
        tokio::spawn(async move {
            let mut last_sent_seq: Option<u64> = None;
            let mut first_seg_burst = true;
            loop {
                ff.touch_client();
                let m3u8 = ram_dir.join("index.m3u8");
                let Ok(txt) = tokio::fs::read_to_string(&m3u8).await else {
                    tokio::select! {
                        _ = cancel.notified() => break,
                        _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
                    }
                };
                let mut cur_dur = 4.0f64;
                let mut segs: Vec<(Option<u64>, String, f64)> = Vec::new();
                for raw in txt.lines() {
                    let l = raw.trim();
                    if l.is_empty() {
                        continue;
                    }
                    if let Some(rest) = l.strip_prefix("#EXTINF:") {
                        if let Some(d_str) = rest.split(',').next() {
                            if let Ok(d) = d_str.trim().parse::<f64>() {
                                if d > 0.2 {
                                    cur_dur = d;
                                }
                            }
                        }
                        continue;
                    }
                    if l.starts_with('#') {
                        continue;
                    }
                    let fname = std::path::Path::new(l)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(l)
                        .to_string();
                    segs.push((parse_seg_seq(&fname), fname, cur_dur));
                    cur_dur = 4.0;
                }
                if segs.is_empty() {
                    tokio::select! {
                        _ = cancel.notified() => break,
                        _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
                    }
                }
                let max_seq = segs.iter().filter_map(|(sq, _, _)| *sq).max();
                // Detect clean FFmpeg restart where seg_000000 restarts below last_sent_seq
                if let (Some(prev), Some(mx)) = (last_sent_seq, max_seq) {
                    if mx.saturating_add(4) < prev {
                        last_sent_seq = None;
                    }
                }
                let start_from = if last_sent_seq.is_none() && segs.len() > 2 {
                    segs.len() - 2
                } else {
                    0
                };
                let pending: Vec<(Option<u64>, String, f64)> = segs
                    .into_iter()
                    .skip(start_from)
                    .filter(|(seq_opt, _, _)| match (last_sent_seq, seq_opt) {
                        (Some(prev), Some(seq)) => *seq > prev,
                        _ => true,
                    })
                    .collect();
                let mut sent_any = false;
                let pending_len = pending.len();
                for (idx_s, (seq_opt, seg, seg_dur)) in pending.into_iter().enumerate() {
                    let Ok(data) = tokio::fs::read(ram_dir.join(&seg)).await else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    if let Some(seq) = seq_opt {
                        last_sent_seq = Some(seq);
                    }
                    let is_latest = idx_s + 1 == pending_len;
                    let seg_bps = (data.len() as f64) / seg_dur.clamp(0.5, 15.0);
                    let mut seg_clock = Instant::now();
                    let mut off = 0usize;
                    while off < data.len() {
                        ff.touch_client();
                        let chunk_sz = if first_seg_burst { 261_696 } else { 65_424 };
                        let end = (off + chunk_sz).min(data.len());
                        let chunk = Bytes::copy_from_slice(&data[off..end]);
                        let clen = chunk.len();
                        off = end;
                        bytes_sent.fetch_add(clen as u64, Ordering::Relaxed);
                        if tokio::time::timeout(
                            Duration::from_secs(30),
                            tx.send(Ok(Frame::data(chunk))),
                        )
                        .await
                        .is_err()
                        {
                            st_clone.sessions.remove(&sid);
                            st_clone.session_meta.remove(&sid);
                            return;
                        }
                        if first_seg_burst {
                            first_seg_burst = false;
                            continue;
                        }
                        if is_latest && seg_bps > 0.0 {
                            let slice_dur = (clen as f64 / seg_bps) * 0.92;
                            seg_clock += Duration::from_secs_f64(slice_dur);
                            let now = Instant::now();
                            if seg_clock > now {
                                let wait = (seg_clock - now).min(Duration::from_millis(80));
                                if wait >= Duration::from_millis(5) {
                                    tokio::select! {
                                        _ = cancel.notified() => {
                                            st_clone.sessions.remove(&sid);
                                            st_clone.session_meta.remove(&sid);
                                            return;
                                        }
                                        _ = tokio::time::sleep(wait) => {}
                                    }
                                }
                            }
                        }
                    }
                    sent_any = true;
                }
                let poll_ms = if sent_any { 20 } else { 100 };
                tokio::select! {
                    _ = cancel.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                }
            }
            st_clone.sessions.remove(&sid);
            st_clone.session_meta.remove(&sid);
        });
        let stream = tokio_stream_from_rx(rx);
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "video/mp2t")
            .header(CACHE_CONTROL, "no-store, no-cache, must-revalidate")
            .header("Pragma", "no-cache")
            .header("Accept-Ranges", "none")
            .header("X-Content-Type-Options", "nosniff")
            .header("Access-Control-Allow-Origin", "*")
            .body(BoxBody::new(StreamBody::new(stream)))
            .unwrap();
    }

    let Some(ch) = state.channels.get(&stream_cfg.name).map(|e| Arc::clone(e.value())) else {
        return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "Channel unavailable");
    };

    let was_idle = ch.wake();

    let sid = next_session_id();
    let cancel = Arc::new(tokio::sync::Notify::new());
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let info = ActiveSession {
        id: sid,
        channel_id: stream_cfg.name.clone(),
        channel_name: stream_cfg.title.clone(),
        addr: remote_ip,
        login: String::new(),
        ua,
        start_wall: now_unix_secs(),
        sdate_ms: now_unix_secs() * 1000,
        cancel: Arc::clone(&cancel),
    };
    state.sessions.insert(sid, info.clone());
    state.session_meta.insert(
        sid,
        SessionTracker {
            info,
            proto: "MPEG-TS".to_string(),
            bytes_sent: Arc::clone(&bytes_sent),
        },
    );

    ch.nclients.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    let st_clone = Arc::clone(&state);

    tokio::spawn(async move {
        struct ClientGuard {
            ch: Arc<Channel>,
            st: Arc<AppState>,
            sid: u64,
        }
        impl Drop for ClientGuard {
            fn drop(&mut self) {
                self.ch.nclients.fetch_sub(1, Ordering::Relaxed);
                self.st.sessions.remove(&self.sid);
                self.st.session_meta.remove(&self.sid);
            }
        }
        let _guard = ClientGuard {
            ch: Arc::clone(&ch),
            st: st_clone,
            sid,
        };

        // 1. Wait for first keyframe + PAT/PMT (exact astrika behavior: instant Notify wake-up!)
        let wait_start = Instant::now();
        let kf_wait_ms = if ch.is_cluster {
            2000
        } else if was_idle {
            10_000
        } else {
            3500
        };
        let kf_deadline = wait_start + Duration::from_millis(kf_wait_ms);
        loop {
            let ready = {
                let st = ch.inner.lock();
                if st.ts.kf_cnt > 0 && st.ts.has_psi() {
                    true
                } else if ch.is_cluster {
                    let el = wait_start.elapsed();
                    (st.ts.has_psi() && st.ts.wpos > 0 && el >= Duration::from_millis(150))
                        || (st.ts.wpos >= (TS * 8) as u64 && el >= Duration::from_millis(350))
                } else {
                    false
                }
            };
            if ready || Instant::now() >= kf_deadline || !ch.alive.load(Ordering::Acquire) {
                break;
            }
            let rem = kf_deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                _ = ch.data_notify.notified() => {},
                _ = cancel.notified() => return,
                _ = tokio::time::sleep(rem.min(Duration::from_millis(120))) => {},
            }
        }

        // 2. Pick keyframe-aligned start position & emit CC-aligned PAT/PMT prefix first
        let mut pos: u64;
        let prefix: Vec<u8>;
        {
            let mut st = ch.inner.lock();
            let now_s = ch.now_s();
            st.last_client_act = now_s;
            if ch.is_cluster && st.ts.wpos > 0 && st.ts.wpos - st.ts.ring_low() <= 256 * 1024 {
                pos = st.ts.ring_low();
            } else {
                pos = st.ts.pick_start(now_s);
            }
            prefix = st.ts.client_prefix(pos);
        }
        if !prefix.is_empty() {
            bytes_sent.fetch_add(prefix.len() as u64, Ordering::Relaxed);
            if tx.send(Ok(Frame::data(Bytes::from(prefix)))).await.is_err() {
                return;
            }
        }

        // 3. Stream TS bytes continuously in clean 128 KB chunks with 30s backpressure timeout (exact astrika!)
        loop {
            if !ch.alive.load(Ordering::Acquire) {
                return;
            }
            let (chunk, jump_prefix) = {
                let mut st = ch.inner.lock();
                if st.mode == InputMode::Idle || st.ts.rcap() == 0 {
                    return;
                }
                let now_s = ch.now_s();
                st.last_client_act = now_s;
                let lo = st.ts.ring_low();
                let mut jp = None;
                if pos < lo {
                    pos = st.ts.pick_start(now_s);
                    jp = Some(st.ts.client_prefix(pos));
                }
                let c = st.ts.ring_read_chunk(pos, 128 * 1024);
                pos += c.len() as u64;
                (c, jp)
            };
            if let Some(pre) = jump_prefix {
                if !pre.is_empty() {
                    bytes_sent.fetch_add(pre.len() as u64, Ordering::Relaxed);
                    if tokio::time::timeout(
                        Duration::from_secs(30),
                        tx.send(Ok(Frame::data(Bytes::from(pre)))),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
            }
            if !chunk.is_empty() {
                bytes_sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    tx.send(Ok(Frame::data(Bytes::from(chunk)))),
                )
                .await
                {
                    Ok(Ok(())) => continue,
                    _ => return,
                }
            }
            tokio::select! {
                _ = ch.data_notify.notified() => {},
                _ = cancel.notified() => return,
                _ = tokio::time::sleep(Duration::from_millis(80)) => {},
            }
        }
    });

    let stream = tokio_stream_from_rx(rx);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "video/mp2t")
        .header(CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header("Pragma", "no-cache")
        .header("Accept-Ranges", "none")
        .header("X-Content-Type-Options", "nosniff")
        .header("Access-Control-Allow-Origin", "*")
        .body(BoxBody::new(StreamBody::new(stream)))
        .unwrap()
}

fn tokio_stream_from_rx(
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
) -> Pin<Box<dyn futures_util::Stream<Item = Result<Frame<Bytes>, Infallible>> + Send>> {
    Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
        let item = rx.recv().await?;
        Some((item, rx))
    }))
}

async fn serve_hls_playlist(
    state: Arc<AppState>,
    stream_cfg: StreamConfig,
    _req: &Request<Incoming>,
    seg_prefix: &str,
    query_suffix: &str,
) -> Response<BoxBody> {
    if stream_cfg.uses_ffmpeg() {
        let Some(ff) = state.ffmpegs.get(&stream_cfg.name).map(|e| Arc::clone(e.value())) else {
            return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "FFmpeg stream not running");
        };
        ff.touch_client();
        let m3u8_path = ff.ram_dir.join("index.m3u8");
        // Match 5a9989f ensure_ondemand_ready(for_hls=True): wait for >= 2 segments so players
        // never stall right after segment 1 on on-demand FFmpeg / DRM streams.
        let wait_deadline = Instant::now() + Duration::from_secs(12);
        let mut loaded_txt: Option<String> = None;
        loop {
            ff.touch_client();
            if let Ok(txt) = tokio::fs::read_to_string(&m3u8_path).await {
                let seg_count = txt
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty() && !t.starts_with('#')
                    })
                    .count();
                let now = Instant::now();
                if seg_count >= 2
                    || (seg_count >= 1 && now + Duration::from_millis(1500) >= wait_deadline)
                {
                    loaded_txt = Some(txt);
                    break;
                }
            }
            if Instant::now() >= wait_deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        match loaded_txt {
            Some(txt) => {
                let mut out = String::with_capacity(txt.len() + 64);
                for line in txt.lines() {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        out.push_str(seg_prefix);
                        out.push_str(t);
                        out.push_str(query_suffix);
                        out.push('\n');
                    } else {
                        out.push_str(line);
                        out.push('\n');
                    }
                }
                let out = state.drm.maybe_inject_hls_key(&stream_cfg.name, out, query_suffix);
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/vnd.apple.mpegurl")
                    .header(CACHE_CONTROL, "no-store, no-cache, must-revalidate")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(full_body(out))
                    .unwrap();
            }
            None => {
                return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "Stream warming up");
            }
        }
    }

    let Some(ch) = state.channels.get(&stream_cfg.name).map(|e| Arc::clone(e.value())) else {
        return resp_with_status(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "Channel unavailable");
    };

    let was_idle = ch.wake();
    let now_s = ch.now_s();
    {
        let mut st = ch.inner.lock();
        st.hls_last_req = now_s;
        st.last_client_act = now_s;
        if !st.hls_on {
            crate::channel::hls_out_activate(&mut st, ch.seg_target, ch.seg_keep, now_s);
        }
    }

    // Exact 5a9989f readiness: require >= 3 segments on normal streams (or >= 2 full segments on
    // >=5s long-GOP 4K streams like BOXRemast) so TiviMate / ExoPlayer / VLC never stall or reload.
    let target_segs = 3usize;
    let wait_secs = if was_idle {
        (ch.seg_target * 4.0 + 7.0).max(18.0)
    } else {
        ch.seg_target * 2.5 + 4.0
    };
    let wait_start = Instant::now();
    let deadline = wait_start + Duration::from_secs_f64(wait_secs);
    ch.nwaiters.fetch_add(1, Ordering::Relaxed);
    loop {
        let (nsegs, first_dur) = {
            let st = ch.inner.lock();
            (st.segs.len(), st.segs.front().map(|s| s.dur).unwrap_or(0.0))
        };
        let now = Instant::now();
        if nsegs >= target_segs
            || (nsegs >= 2 && first_dur >= 5.0)
            || (nsegs >= 1 && now + Duration::from_millis(1500) >= deadline)
        {
            break;
        }
        if now >= deadline || !ch.alive.load(Ordering::Acquire) {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        tokio::select! {
            _ = ch.seg_notify.notified() => {},
            _ = tokio::time::sleep(rem.min(Duration::from_millis(200))) => {},
        }
    }
    ch.nwaiters.fetch_sub(1, Ordering::Relaxed);

    let Some((pl, _etag)) = ch.render_hls_playlist(seg_prefix, query_suffix) else {
        return resp_with_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            "Stream warming up — waiting for first keyframe",
        );
    };

    // Match 5a9989f: never emit ETag / 304 Not Modified on live HLS playlists — ExoPlayer / TiviMate
    // expect a fresh 200 OK #EXTM3U manifest on every poll.
    let pl = state.drm.maybe_inject_hls_key(&stream_cfg.name, pl, query_suffix);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/vnd.apple.mpegurl")
        .header(CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header("Access-Control-Allow-Origin", "*")
        .body(full_body(pl))
        .unwrap()
}

async fn serve_hls_segment(
    state: Arc<AppState>,
    stream_cfg: StreamConfig,
    seg_name: &str,
) -> Response<BoxBody> {
    if seg_name.contains("..") || seg_name.contains('/') || seg_name.contains('\\') {
        return resp_with_status(StatusCode::BAD_REQUEST, "text/plain", "Bad segment name");
    }

    if stream_cfg.uses_ffmpeg() {
        let Some(ff) = state.ffmpegs.get(&stream_cfg.name) else {
            return resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Not found");
        };
        ff.touch_client();
        let p = ff.ram_dir.join(seg_name);
        return match tokio::fs::read(&p).await {
            Ok(data) => {
                let body_bytes = state
                    .drm
                    .maybe_encrypt_hls_segment(&stream_cfg.name, &data)
                    .unwrap_or(data);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "video/mp2t")
                    .header(CACHE_CONTROL, "public, max-age=15")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(full_body(body_bytes))
                    .unwrap()
            }
            Err(_) => resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Segment not found"),
        };
    }

    let Some(ch) = state.channels.get(&stream_cfg.name).map(|e| Arc::clone(e.value())) else {
        return resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Channel unavailable");
    };
    ch.wake();
    if let Some(seg) = ch.get_segment(seg_name) {
        let body_bytes = state
            .drm
            .maybe_encrypt_hls_segment(&stream_cfg.name, seg.as_ref())
            .map(Bytes::from)
            .unwrap_or_else(|| (*seg).clone());
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "video/mp2t")
            .header(CACHE_CONTROL, "public, max-age=60")
            .header("Access-Control-Allow-Origin", "*")
            .body(full_body(body_bytes))
            .unwrap();
    }
    resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Segment expired")
}

fn serve_embed_html(stream_name: &str, title: &str, token_q: &str) -> Response<BoxBody> {
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<script src="https://cdn.jsdelivr.net/npm/hls.js@1.5.15/dist/hls.min.js"></script>
<style>html,body{{margin:0;height:100%;background:#000;overflow:hidden}}video{{width:100%;height:100%;object-fit:contain}}</style>
</head>
<body>
<video id="v" controls autoplay playsinline></video>
<script>
const v=document.getElementById('v');
const src='/{stream_name}/index.m3u8{token_q}';
if(window.Hls&&Hls.isSupported()){{
  const h=new Hls({{lowLatencyMode:false,liveSyncDurationCount:3,enableWorker:true}});
  h.loadSource(src);h.attachMedia(v);
  h.on(Hls.Events.MANIFEST_PARSED,()=>v.play().catch(()=>{{}}));
  h.on(Hls.Events.ERROR,(_,d)=>{{if(d.fatal){{if(d.type===Hls.ErrorTypes.NETWORK_ERROR)h.startLoad();else if(d.type===Hls.ErrorTypes.MEDIA_ERROR)h.recoverMediaError();}}}});
}}else{{v.src=src;v.play().catch(()=>{{}});}}
</script>
</body>
</html>"#,
        title = title.replace('<', "&lt;"),
        stream_name = stream_name,
        token_q = token_q
    );
    resp_html(html)
}

fn serve_playlist_m3u(
    state: &AppState,
    req: &Request<Incoming>,
    query: &HashMap<String, String>,
) -> Response<BoxBody> {
    let host_hdr = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("127.0.0.1:{}", state.cfg.read().http_port));
    let base = format!("http://{}", host_hdr);
    let cfg = state.cfg.read();
    let is_hls = !query
        .get("format")
        .map(|f| f.eq_ignore_ascii_case("mpegts") || f.eq_ignore_ascii_case("ts"))
        .unwrap_or(false);

    let mut out = format!("#EXTM3U x-tvg-url=\"{}/epg.xml\"\n", base);
    for s in &cfg.streams {
        if !s.enabled {
            continue;
        }
        let title = if s.title.trim().is_empty() {
            &s.name
        } else {
            s.title.trim()
        };
        let group = s
            ._cluster_srv_name
            .as_deref()
            .unwrap_or("StreamFlow Aria");
        let tok_q = if s.token.trim().is_empty() {
            String::new()
        } else {
            format!("?token={}", s.token.trim())
        };
        out.push_str(&format!(
            "#EXTINF:-1 tvg-id=\"{}\" group-title=\"{}\",{}\n",
            s.name, group, title
        ));
        if is_hls {
            out.push_str(&format!("{}/{}/index.m3u8{}\n", base, s.name, tok_q));
        } else {
            out.push_str(&format!("{}/play/{}{}\n", base, s.name, tok_q));
        }
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-mpegurl; charset=utf-8")
        .header(CACHE_CONTROL, "no-cache")
        .header("Access-Control-Allow-Origin", "*")
        .body(full_body(out))
        .unwrap()
}

/* ----------------------------------------------------------- M3U bulk import */

fn parse_m3u_entries(text: &str) -> Vec<(String, String)> {
    let mut res = Vec::new();
    let mut cur_title = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("#EXTINF") {
            if let Some((_, t)) = line.rsplit_once(',') {
                cur_title = t.trim().to_string();
            }
        } else if !line.starts_with('#') {
            res.push((cur_title.clone(), line.to_string()));
            cur_title.clear();
        }
    }
    res
}

/* ----------------------------------------------------------- Body reader */

async fn read_json_body(req: Request<Incoming>) -> Result<Value, StatusCode> {
    let collected = req
        .into_body()
        .collect()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let bytes = collected.to_bytes();
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(&bytes).map_err(|_| StatusCode::BAD_REQUEST)
}

/* ----------------------------------------------------------- Main HTTP router */

async fn handle_request(
    state: Arc<AppState>,
    req: Request<Incoming>,
    peer: SocketAddr,
) -> Result<Response<BoxBody>, Infallible> {
    if req.method() == Method::OPTIONS {
        return Ok(resp_with_status(StatusCode::NO_CONTENT, "text/plain", ""));
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query_str = req.uri().query().map(|s| s.to_string());
    let query = parse_query(query_str.as_deref());
    let remote_ip = peer.ip().to_string();

    // 1. Dashboard & Login page
    if method == Method::GET && (path == "/" || path == "/index.html") {
        let (theme, lang) = {
            let c = state.cfg.read();
            (c.ui_theme.clone(), c.ui_lang.clone())
        };
        if is_admin_authed(&state, &req) {
            return Ok(resp_html(render_with_prefs(
                index_html_template(),
                &theme,
                &lang,
            )));
        } else {
            return Ok(resp_html(render_with_prefs(
                login_html_template(),
                &theme,
                &lang,
            )));
        }
    }

    if method == Method::GET && path == "/health" {
        return Ok(resp_json(
            StatusCode::OK,
            &json!({"ok": true, "version": VERSION_STR, "engine": "rust-astrika"}),
        ));
    }

    // Internal loopback-only live DASH puller MPEG-TS bridge for FFmpeg engine
    if method == Method::GET && path.starts_with("/__dash_pull/") {
        let expected_secret = hex::encode(state.secret_key);
        let got_secret = query.get("secret").map(|s| s.as_str()).unwrap_or("");
        let sec_ok: bool = got_secret.as_bytes().ct_eq(expected_secret.as_bytes()).into();
        if !peer.ip().is_loopback() || !sec_ok {
            return Ok(resp_with_status(StatusCode::FORBIDDEN, "text/plain", "Forbidden"));
        }
        let sname_raw = path.trim_start_matches("/__dash_pull/");
        let Some(sname) = state.resolve_stream_name(sname_raw) else {
            return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Stream not found"));
        };
        let Some(scfg) = state.get_stream_cfg(&sname) else {
            return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Stream config not found"));
        };
        let idx = query
            .get("idx")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let raw_url = scfg
            .inputs
            .get(idx % scfg.inputs.len().max(1))
            .cloned()
            .unwrap_or_default();
        let clean_url = crate::config::normalize_input_url(raw_url.split('#').next().unwrap_or(&raw_url));
        if clean_url.is_empty() {
            return Ok(resp_with_status(StatusCode::BAD_REQUEST, "text/plain", "Empty input URL"));
        }
        let ua = scfg.user_agent.clone();
        let (tx, mut rx) = mpsc::channel::<Bytes>(512);
        let client = state.http_client.clone();
        let drm = Arc::clone(&state.drm);
        tokio::spawn(async move {
            crate::dash_pull::stream_dash_pull_to_tx(client, drm, scfg, clean_url, ua, tx).await;
        });
        let stream = futures_util::stream::poll_fn(move |cx| {
            rx.poll_recv(cx).map(|opt| opt.map(|b| Ok::<Frame<Bytes>, Infallible>(Frame::data(b))))
        });
        let body = BodyExt::boxed_unsync(StreamBody::new(stream));
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "video/mp2t")
            .header(CACHE_CONTROL, "no-cache, no-store")
            .body(body)
            .unwrap());
    }

    // 2. Auth endpoints
    if method == Method::POST && path == "/api/v3/login" {
        let body = match read_json_body(req).await {
            Ok(v) => v,
            Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
        };
        let u = body
            .get("username")
            .or_else(|| body.get("user"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let p = body
            .get("password")
            .or_else(|| body.get("pass"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (want_u, want_p) = {
            let c = state.cfg.read();
            (c.admin_user.clone(), c.admin_pass.clone())
        };
        let u_ok: bool = u.as_bytes().ct_eq(want_u.as_bytes()).into();
        let p_ok: bool = p.as_bytes().ct_eq(want_p.as_bytes()).into();
        if u_ok && p_ok {
            let tok = state.make_session_token(&want_u);
            let cookie = format!("sf_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800", tok);
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .header(SET_COOKIE, cookie)
                .body(full_body(r#"{"ok":true}"#))
                .unwrap());
        }
        return Ok(resp_json(
            StatusCode::UNAUTHORIZED,
            &json!({"ok": false, "error": "Invalid credentials"}),
        ));
    }

    if method == Method::POST && path == "/api/v3/logout" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .header(SET_COOKIE, "sf_session=; Path=/; Max-Age=0")
            .body(full_body(r#"{"ok":true}"#))
            .unwrap());
    }

    if method == Method::POST && path == "/api/v3/ui_prefs" {
        let body = match read_json_body(req).await {
            Ok(v) => v,
            Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
        };
        {
            let mut c = state.cfg.write();
            if let Some(t) = body.get("theme").or_else(|| body.get("ui_theme")).and_then(|v| v.as_str()) {
                c.ui_theme = t.to_string();
            }
            if let Some(l) = body.get("lang").or_else(|| body.get("ui_lang")).and_then(|v| v.as_str()) {
                c.ui_lang = l.to_string();
            }
            c.normalize_prefs();
        }
        state.persist_config();
        return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
    }

    // 3. Astra / Cluster /control/ API & Flussonic cluster stream API
    if method == Method::POST && (path == "/control/" || path == "/control") {
        let key_ok = req
            .headers()
            .get("X-Cluster-Key")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|k| !k.is_empty() && k == state.cfg.read().cluster_key);
        if !key_ok && !is_admin_authed(&state, &req) {
            return Ok(resp_json(
                StatusCode::UNAUTHORIZED,
                &json!({"error": "unauthorized"}),
            ));
        }
        let body = match read_json_body(req).await {
            Ok(v) => v,
            Err(sc) => return Ok(resp_json(sc, &json!({"error": "bad json"}))),
        };
        let cmd = body.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
        match cmd {
            "version" => {
                return Ok(resp_json(
                    StatusCode::OK,
                    &json!({"version": VERSION_STR, "engine": "rust-astrika"}),
                ));
            }
            "load" => {
                let cfg = state.cfg.read().clone();
                let make_stream: Vec<Value> = cfg
                    .streams
                    .iter()
                    .filter(|s| s._cluster_host.is_none())
                    .map(|s| {
                        json!({
                            "id": s.name,
                            "name": if s.title.is_empty() { &s.name } else { &s.title },
                            "enable": s.enabled,
                            "type": "spts",
                            "input": s.inputs,
                            "output": s.pushes,
                            "audio_track": s.audio_track
                        })
                    })
                    .collect();
                return Ok(resp_json(
                    StatusCode::OK,
                    &json!({
                        "version": VERSION_STR,
                        "settings": {
                            "http_play_port": cfg.http_port,
                            "http_play_stream": true,
                            "http_play_hls": true
                        },
                        "make_stream": make_stream
                    }),
                ));
            }
            "restart-stream" => {
                if let Some(id) = body.get("id").and_then(|v| v.as_str()) {
                    if let Some(ch) = state.channels.get(id).map(|e| Arc::clone(e.value())) {
                        ch.switch_input(0);
                    }
                }
                return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
            }
            "kill-session" => {
                if let Some(id_s) = body.get("id").and_then(|v| v.as_str()) {
                    if let Ok(id_n) = id_s.parse::<u64>() {
                        if let Some((_, sess)) = state.sessions.remove(&id_n) {
                            sess.cancel.notify_waiters();
                        }
                    }
                }
                return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
            }
            _ => {
                return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
            }
        }
    }

    if method == Method::GET
        && (path == "/api/v3/cluster/streams" || path == "/streamer/api/v3/streams")
    {
        let key_ok = req
            .headers()
            .get("X-Cluster-Key")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|k| !k.is_empty() && k == state.cfg.read().cluster_key);
        if !key_ok && !is_admin_authed(&state, &req) {
            return Ok(resp_json(
                StatusCode::UNAUTHORIZED,
                &json!({"error": "unauthorized"}),
            ));
        }
        let cfg = state.cfg.read();
        let list: Vec<Value> = cfg
            .streams
            .iter()
            .filter(|s| s._cluster_host.is_none())
            .map(|s| {
                json!({
                    "name": s.name,
                    "title": if s.title.is_empty() { &s.name } else { &s.title },
                    "disabled": !s.enabled,
                    "inputs": s.inputs,
                    "output": s.pushes
                })
            })
            .collect();
        return Ok(resp_json(StatusCode::OK, &json!({"streams": list})));
    }

    // 4. Admin REST API v3
    if path.starts_with("/api/v3/") {
        if !is_admin_authed(&state, &req) {
            return Ok(resp_json(
                StatusCode::UNAUTHORIZED,
                &json!({"error": "unauthorized"}),
            ));
        }

        if method == Method::GET && path == "/api/v3/status" {
            return Ok(resp_json(StatusCode::OK, &build_status_json(&state)));
        }

        if method == Method::GET && path == "/api/v3/streams" {
            let st = build_status_json(&state);
            return Ok(resp_json(
                StatusCode::OK,
                &json!({"streams": st["streams"]}),
            ));
        }

        if method == Method::POST && path == "/api/v3/streams/audio_track" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
            };
            let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            let track = body
                .get("audio_track")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .trim()
                .to_string();
            let mut is_cluster = false;
            {
                let mut cfg = state.cfg.write();
                if let Some(s) = cfg.streams.iter_mut().find(|s| s.name == name) {
                    s.audio_track = track.clone();
                    is_cluster = s._cluster_host.is_some();
                }
            }
            if is_cluster {
                let mut ov = state.cluster_overrides.write();
                let entry = ov.entry(name.to_string()).or_insert((None, None));
                entry.0 = Some(track.clone());
            } else {
                state.persist_config();
            }
            if let Some(ch) = state.channels.get(name) {
                ch.set_audio_track(&track);
            } else {
                state.reconcile_streams();
            }
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "audio_track": track})));
        }

        if method == Method::POST && path == "/api/v3/streams/buffer_mode" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
            };
            let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            let mode = body
                .get("buffer_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("30s")
                .trim()
                .to_string();
            {
                let mut cfg = state.cfg.write();
                if name == "__all__" || name == "*" {
                    for s in &mut cfg.streams {
                        if s.uses_ffmpeg() {
                            s.buffer_mode = mode.clone();
                        }
                    }
                } else if let Some(s) = cfg.streams.iter_mut().find(|s| s.name == name) {
                    if s.uses_ffmpeg() {
                        s.buffer_mode = mode.clone();
                    }
                }
            }
            state.persist_config();
            state.reconcile_streams();
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "buffer_mode": mode})));
        }

        if method == Method::POST && path == "/api/v3/streams/engine" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
            };
            let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            let eng = body
                .get("engine")
                .and_then(|v| v.as_str())
                .unwrap_or("astrag")
                .trim()
                .to_string();
            {
                let mut cfg = state.cfg.write();
                if let Some(s) = cfg.streams.iter_mut().find(|s| s.name == name) {
                    s.engine = eng.clone();
                    if let Some(at) = body.get("audio_track").and_then(|v| v.as_str()) {
                        s.audio_track = at.trim().to_string();
                    }
                    if let Some(arr) = body.get("inputs").and_then(|v| v.as_array()) {
                        let ins: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(|x| x.trim().to_string()))
                            .filter(|x| !x.is_empty())
                            .collect();
                        if !ins.is_empty() {
                            s.inputs = ins;
                        }
                    }
                    if let Some(en) = body.get("enabled").and_then(|v| v.as_bool()) {
                        s.enabled = en;
                    }
                }
            }
            state.persist_config();
            state.reconcile_streams();
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "engine": eng})));
        }

        if method == Method::POST && path == "/api/v3/streams" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let raw_name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let name = sanitize_stream_id(raw_name);
            if name.is_empty() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "Stream name required"}),
                ));
            }
            let new_st = parse_stream_payload(&name, &body);
            {
                let mut cfg = state.cfg.write();
                if let Some(pos) = cfg.streams.iter().position(|s| s.name == name) {
                    let old_cluster = cfg.streams[pos]._cluster_host.clone();
                    let mut merged = new_st;
                    merged._cluster_host = old_cluster;
                    cfg.streams[pos] = merged;
                } else {
                    cfg.streams.push(new_st);
                }
            }
            state.persist_config();
            // Re-apply cluster backups in case the new/updated stream title matches a cluster channel
            {
                let servers = state.cfg.read().servers.clone();
                if !servers.is_empty() {
                    let existing = state.cfg.read().streams.clone();
                    let cache = state.cluster_cache.read();
                    let overrides = state.cluster_overrides.read();
                    let applied = apply_cluster_cache(&existing, &servers, &cache, &overrides);
                    state.cfg.write().streams = applied.streams;
                    *state.cluster_aliases.write() = applied.aliases;
                    *state.cluster_meta.write() = applied.cluster_meta;
                }
            }
            state.reconcile_streams();
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "name": name})));
        }

        if method == Method::POST && path == "/api/v3/streams/batch" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("").trim();
            let names: Vec<String> = body
                .get("names")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if names.is_empty() {
                return Ok(resp_json(StatusCode::BAD_REQUEST, &json!({"ok": false, "error": "names required"})));
            }
            let name_set: HashSet<String> = names.iter().cloned().collect();
            let mut affected = 0usize;
            match action {
                "enable" | "disable" => {
                    let en = action == "enable";
                    {
                        let mut cfg = state.cfg.write();
                        let mut ov = state.cluster_overrides.write();
                        for s in &mut cfg.streams {
                            if name_set.contains(&s.name) {
                                s.enabled = en;
                                affected += 1;
                                if s._cluster_host.is_some() {
                                    let entry = ov.entry(s.name.clone()).or_insert((None, None));
                                    entry.1 = Some(en);
                                }
                            }
                        }
                    }
                    state.persist_config();
                    state.reconcile_streams();
                }
                "restart" => {
                    for n in &names {
                        if let Some(ch) = state.channels.get(n).map(|e| Arc::clone(e.value())) {
                            ch.switch_input(0);
                            affected += 1;
                        } else if let Some(ff) = state.ffmpegs.get(n) {
                            ff.touch_client();
                            ff.restart();
                            affected += 1;
                        }
                    }
                }
                "delete" => {
                    {
                        let mut cfg = state.cfg.write();
                        let mut ov = state.cluster_overrides.write();
                        for s in &cfg.streams {
                            if name_set.contains(&s.name) {
                                affected += 1;
                                if s._cluster_host.is_some() {
                                    let entry = ov.entry(s.name.clone()).or_insert((None, None));
                                    entry.1 = Some(false);
                                }
                            }
                        }
                        cfg.streams.retain(|s| !name_set.contains(&s.name));
                    }
                    state.persist_config();
                    state.reconcile_streams();
                }
                _ => {
                    return Ok(resp_json(StatusCode::BAD_REQUEST, &json!({"ok": false, "error": "unknown batch action"})));
                }
            }
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "affected": affected})));
        }

        if let Some(rest) = path.strip_prefix("/api/v3/streams/") {
            if let Some(name) = rest.strip_suffix("/toggle") {
                if method == Method::POST {
                    let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
                    let enabled = body.get("enabled").and_then(|v| v.as_bool());
                    let mut is_cluster = false;
                    let mut final_en = true;
                    {
                        let mut cfg = state.cfg.write();
                        if let Some(s) = cfg.streams.iter_mut().find(|s| s.name == name) {
                            s.enabled = enabled.unwrap_or(!s.enabled);
                            final_en = s.enabled;
                            is_cluster = s._cluster_host.is_some();
                        }
                    }
                    if is_cluster {
                        let mut ov = state.cluster_overrides.write();
                        let entry = ov.entry(name.to_string()).or_insert((None, None));
                        entry.1 = Some(final_en);
                    } else {
                        state.persist_config();
                    }
                    state.reconcile_streams();
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "enabled": final_en})));
                }
            }
            if let Some(name) = rest.strip_suffix("/restart") {
                if method == Method::POST {
                    if let Some(ch) = state.channels.get(name).map(|e| Arc::clone(e.value())) {
                        ch.switch_input(0);
                    } else if let Some(ff) = state.ffmpegs.get(name) {
                        ff.touch_client();
                        ff.restart();
                    }
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
                }
            }
            if let Some(name) = rest.strip_suffix("/switch_input") {
                if method == Method::POST {
                    let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
                    let idx = body.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    if let Some(ch) = state.channels.get(name).map(|e| Arc::clone(e.value())) {
                        ch.switch_input(idx);
                    } else if let Some(ff) = state.ffmpegs.get(name) {
                        ff.touch_client();
                        ff.switch_input(idx);
                    }
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "index": idx})));
                }
            }
            // PUT / DELETE /api/v3/streams/{name}
            let target_name = rest.trim_end_matches('/');
            if !target_name.contains('/') {
                if method == Method::PUT {
                    let body = match read_json_body(req).await {
                        Ok(v) => v,
                        Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
                    };
                    let new_name = body
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(sanitize_stream_id)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| target_name.to_string());
                    let updated = parse_stream_payload(&new_name, &body);
                    {
                        let mut cfg = state.cfg.write();
                        if let Some(pos) = cfg.streams.iter().position(|s| s.name == target_name) {
                            cfg.streams[pos] = updated;
                        } else {
                            cfg.streams.push(updated);
                        }
                    }
                    state.persist_config();
                    state.reconcile_streams();
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "name": new_name})));
                }
                if method == Method::DELETE {
                    let mut was_cluster = false;
                    {
                        let mut cfg = state.cfg.write();
                        if let Some(s) = cfg.streams.iter().find(|s| s.name == target_name) {
                            was_cluster = s._cluster_host.is_some();
                        }
                        cfg.streams.retain(|s| s.name != target_name);
                    }
                    if was_cluster {
                        let mut ov = state.cluster_overrides.write();
                        let entry = ov.entry(target_name.to_string()).or_insert((None, None));
                        entry.1 = Some(false);
                    } else {
                        state.persist_config();
                    }
                    state.reconcile_streams();
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
                }
            }
        }

        if method == Method::POST && path == "/api/v3/sessions/kick" {
            let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
            if let Some(id_s) = body.get("id").and_then(|v| v.as_str()) {
                if let Ok(id_n) = id_s.parse::<u64>() {
                    if let Some((_, sess)) = state.sessions.remove(&id_n) {
                        sess.cancel.notify_waiters();
                    }
                    state.session_meta.remove(&id_n);
                }
            }
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
        }

        if method == Method::POST && path == "/api/v3/config/raw" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
            };
            let raw_text = body.get("raw_conf").and_then(|v| v.as_str()).unwrap_or("");
            let parsed = {
                let cur = state.cfg.read();
                parse_flustream_conf(raw_text, &cur)
            };
            *state.cfg.write() = parsed;
            state.persist_config();
            state.reconcile_streams();
            return Ok(resp_json(StatusCode::OK, &json!({"ok": true})));
        }

        if method == Method::POST && path == "/api/v3/cluster/save" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false}))),
            };
            {
                let mut cfg = state.cfg.write();
                if let Some(ck) = body.get("cluster_key").and_then(|v| v.as_str()) {
                    cfg.cluster_key = ck.trim().to_string();
                }
                if let Some(arr) = body.get("peers").and_then(|v| v.as_array()) {
                    cfg.peers = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                if let Some(arr) = body.get("cluster_sources") {
                    if let Ok(parsed) = serde_json::from_value::<Vec<ClusterSource>>(arr.clone()) {
                        cfg.cluster_sources = parsed;
                    }
                }
                if let Some(arr) = body.get("servers") {
                    if let Ok(parsed) = serde_json::from_value::<Vec<ClusterServer>>(arr.clone()) {
                        cfg.servers = parsed;
                    }
                }
            }
            state.persist_config();
            let imported = state.sync_cluster_servers().await;
            let status = state.cluster_status.read().clone();
            let mut cluster_node_status = serde_json::Map::new();
            for (k, v) in &status {
                cluster_node_status.insert(
                    k.clone(),
                    json!({
                        "online": v.online,
                        "streams": v.streams,
                        "streams_count": v.streams,
                        "cached": false,
                        "last_sync": v.last_sync,
                        "error": v.error,
                        "detected_type": v.detected_type,
                    }),
                );
            }
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "imported": imported,
                    "cluster_status": status,
                    "cluster_node_status": Value::Object(cluster_node_status),
                }),
            ));
        }

        if method == Method::POST && path == "/api/v3/cluster/import_m3u" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let m3u_url = body.get("m3u_url").and_then(|v| v.as_str()).unwrap_or("").trim();
            let mut text = body
                .get("m3u_text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mode = body
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("ondemand")
                .to_string();

            if text.trim().is_empty() && !m3u_url.is_empty() {
                match state
                    .http_client
                    .get(m3u_url)
                    .timeout(Duration::from_secs(12))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        text = resp.text().await.unwrap_or_default();
                    }
                    Ok(resp) => {
                        return Ok(resp_json(
                            StatusCode::OK,
                            &json!({"ok": false, "error": format!("HTTP {}", resp.status().as_u16())}),
                        ));
                    }
                    Err(e) => {
                        return Ok(resp_json(
                            StatusCode::OK,
                            &json!({"ok": false, "error": e.to_string()}),
                        ));
                    }
                }
            }

            let entries = parse_m3u_entries(&text);
            let mut imported = 0usize;
            {
                let mut cfg = state.cfg.write();
                let mut used: HashSet<String> =
                    cfg.streams.iter().map(|s| s.name.clone()).collect();
                for (i, (title, url)) in entries.into_iter().enumerate() {
                    let base_id = sanitize_stream_id(&title);
                    let mut cid = if base_id.len() >= 2 {
                        base_id
                    } else {
                        format!("ch_{}", used.len() + i + 1)
                    };
                    let mut n = 2usize;
                    while used.contains(&cid) {
                        cid = format!("{}_{}", cid, n);
                        n += 1;
                    }
                    used.insert(cid.clone());
                    cfg.streams.push(StreamConfig {
                        name: cid.clone(),
                        title: if title.is_empty() { cid } else { title },
                        mode: if mode == "stream" {
                            "stream".to_string()
                        } else {
                            "ondemand".to_string()
                        },
                        engine: "astrag".to_string(),
                        inputs: vec![url],
                        ..StreamConfig::default()
                    });
                    imported += 1;
                }
            }
            state.persist_config();
            state.reconcile_streams();
            return Ok(resp_json(
                StatusCode::OK,
                &json!({"ok": true, "imported": imported}),
            ));
        }

        // ---------- Strivex EPG / XMLTV API ----------
        if method == Method::GET && path == "/api/v3/epg/channels" {
            let channels = state.epg.get_all_channels();
            let last_update = *state.epg.last_update.read();
            let source_url = state.epg.source_url.read().clone();
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "channels": channels,
                    "total": channels.len(),
                    "last_update": last_update,
                    "source_url": source_url,
                }),
            ));
        }

        if method == Method::GET && path.starts_with("/api/v3/epg/programme/") {
            let ch_raw = path.trim_start_matches("/api/v3/epg/programme/");
            let ch_id = url_decode(ch_raw);
            let from_ts = query.get("from").and_then(|s| parse_iso8601_or_unix(s));
            let to_ts = query.get("to").and_then(|s| parse_iso8601_or_unix(s));
            let all = state.epg.get_programmes_for_channel(&ch_id, from_ts, to_ts);
            let current = state.epg.get_current_programme(&ch_id);
            let upcoming = state.epg.get_upcoming(&ch_id, 10);
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "channel": ch_id,
                    "current": current,
                    "upcoming": upcoming,
                    "all": all,
                    "count": all.len(),
                }),
            ));
        }

        if method == Method::GET && path == "/api/v3/epg/export" {
            if query.get("download").map(|s| s.as_str()) == Some("1") {
                let xml = state.epg.export_xmltv_string();
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .header("Content-Disposition", "attachment; filename=\"epg.xmltv\"")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(full_body(xml))
                    .unwrap());
            }
            let out_path = query
                .get("output")
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| state.paths.epg_root.join("epg.xmltv"));
            match state.epg.export_xmltv_to_path(&out_path) {
                Ok(saved) => {
                    return Ok(resp_json(
                        StatusCode::OK,
                        &json!({
                            "ok": true,
                            "path": saved,
                            "channels": state.epg.channels.read().len(),
                            "public_url": "/epg.xml",
                        }),
                    ));
                }
                Err(e) => {
                    return Ok(resp_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({"ok": false, "error": e}),
                    ));
                }
            }
        }

        if method == Method::POST && path == "/api/v3/epg/import" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            if body.get("sample").and_then(|v| v.as_bool()).unwrap_or(false) {
                let stream_list: Vec<(String, String)> = state
                    .cfg
                    .read()
                    .streams
                    .iter()
                    .map(|s| {
                        (
                            s.name.clone(),
                            if s.title.is_empty() {
                                s.name.clone()
                            } else {
                                s.title.clone()
                            },
                        )
                    })
                    .collect();
                let count = state.epg.generate_sample_xmltv(&stream_list);
                return Ok(resp_json(
                    StatusCode::OK,
                    &json!({
                        "ok": true,
                        "channels": count,
                        "last_update": *state.epg.last_update.read(),
                    }),
                ));
            }
            if let Some(xml_text) = body.get("xml").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                match state.epg.load_from_xmltv_str(xml_text) {
                    Ok(cnt) => {
                        let _ = state.epg.export_xmltv_to_path(&state.paths.epg_root.join("epg.xmltv"));
                        return Ok(resp_json(
                            StatusCode::OK,
                            &json!({"ok": true, "channels": cnt, "last_update": *state.epg.last_update.read()}),
                        ));
                    }
                    Err(e) => return Ok(resp_json(StatusCode::BAD_REQUEST, &json!({"ok": false, "error": e}))),
                }
            }
            if let Some(epg_url) = body.get("url").and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                match state
                    .http_client
                    .get(epg_url)
                    .timeout(Duration::from_secs(20))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(raw) => match state.epg.load_from_bytes(&raw) {
                            Ok(cnt) => {
                                *state.epg.source_url.write() = epg_url.to_string();
                                let _ = state.epg.export_xmltv_to_path(&state.paths.epg_root.join("epg.xmltv"));
                                return Ok(resp_json(
                                    StatusCode::OK,
                                    &json!({"ok": true, "channels": cnt, "last_update": *state.epg.last_update.read()}),
                                ));
                            }
                            Err(e) => return Ok(resp_json(StatusCode::BAD_REQUEST, &json!({"ok": false, "error": e}))),
                        },
                        Err(e) => return Ok(resp_json(StatusCode::BAD_GATEWAY, &json!({"ok": false, "error": e.to_string()}))),
                    },
                    Ok(resp) => {
                        return Ok(resp_json(
                            StatusCode::BAD_GATEWAY,
                            &json!({"ok": false, "error": format!("HTTP {}", resp.status().as_u16())}),
                        ));
                    }
                    Err(e) => {
                        return Ok(resp_json(
                            StatusCode::BAD_GATEWAY,
                            &json!({"ok": false, "error": e.to_string()}),
                        ));
                    }
                }
            }
            let file_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("").trim();
            if file_path.is_empty() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "Provide url, path, xml, or sample:true"}),
                ));
            }
            let p = PathBuf::from(file_path);
            if !p.is_file() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "XMLTV file not found"}),
                ));
            }
            match state.epg.load_from_file(&p) {
                Ok(cnt) => {
                    let _ = state.epg.export_xmltv_to_path(&state.paths.epg_root.join("epg.xmltv"));
                    return Ok(resp_json(
                        StatusCode::OK,
                        &json!({"ok": true, "channels": cnt, "last_update": *state.epg.last_update.read()}),
                    ));
                }
                Err(e) => {
                    return Ok(resp_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({"ok": false, "error": e}),
                    ));
                }
            }
        }

        // ---------- Strivex DRM (ClearKey / HLS AES-128 / FFmpeg DRM) API ----------
        if method == Method::GET && path == "/api/v3/drm/clearkey/keys" {
            let keys = state.drm.get_clearkey_manifest_keys();
            return Ok(resp_json(
                StatusCode::OK,
                &json!({"keys": keys, "total": keys.len()}),
            ));
        }

        if method == Method::POST && path == "/api/v3/drm/clearkey/generate" {
            let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
            let kid = body
                .get("kid")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let entry = state.drm.generate_clearkey(kid);
            let license = state.drm.get_clearkey_license(&entry.kid).unwrap_or_else(|| json!({}));
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "kid": entry.kid,
                    "key_hex": entry.key_hex,
                    "license_url": format!("/drm/clearkey/{}", entry.kid),
                    "license": license,
                }),
            ));
        }

        if method == Method::DELETE && path.starts_with("/api/v3/drm/clearkey/keys/") {
            let kid = url_decode(path.trim_start_matches("/api/v3/drm/clearkey/keys/"));
            let removed = state.drm.delete_clearkey(&kid);
            return Ok(resp_json(StatusCode::OK, &json!({"ok": removed})));
        }

        if method == Method::GET && path == "/api/v3/drm/hlsaes/sessions" {
            let sessions = state.drm.get_all_hlsaes_sessions();
            return Ok(resp_json(
                StatusCode::OK,
                &json!({"sessions": sessions, "total": sessions.len()}),
            ));
        }

        if method == Method::POST && path == "/api/v3/drm/hlsaes/session" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let stream_name = body
                .get("stream_name")
                .and_then(|v| v.as_str())
                .map(sanitize_stream_id)
                .unwrap_or_default();
            if stream_name.is_empty() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "stream_name required"}),
                ));
            }
            let sess = state.drm.generate_hlsaes_session(&stream_name);
            let ext_tag = format_ext_x_key_tag(&sess, "");
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "stream_name": sess.stream_name,
                    "key_hex": sess.key_hex,
                    "iv_hex": sess.iv_hex,
                    "key_url": sess.key_url,
                    "method": "AES-128",
                    "ext_x_key": ext_tag,
                }),
            ));
        }

        if method == Method::DELETE && path.starts_with("/api/v3/drm/hlsaes/session/") {
            let stream_name = url_decode(path.trim_start_matches("/api/v3/drm/hlsaes/session/"));
            let removed = state.drm.delete_hlsaes_session(&stream_name);
            return Ok(resp_json(StatusCode::OK, &json!({"ok": removed})));
        }

        if method == Method::GET && path.starts_with("/api/v3/drm/hlsaes/key/") {
            let stream_name = url_decode(path.trim_start_matches("/api/v3/drm/hlsaes/key/"));
            if let Some(sess) = state.drm.get_hlsaes_session(&stream_name) {
                return Ok(resp_json(
                    StatusCode::OK,
                    &json!({
                        "stream_name": sess.stream_name,
                        "key_hex": sess.key_hex,
                        "iv_hex": sess.iv_hex,
                        "key_url": sess.key_url,
                        "ext_x_key": format_ext_x_key_tag(&sess, ""),
                        "method": "AES-128",
                    }),
                ));
            }
            return Ok(resp_json(
                StatusCode::NOT_FOUND,
                &json!({"ok": false, "error": "No session for stream"}),
            ));
        }

        if method == Method::GET && path == "/api/v3/drm/ffmpeg/status" {
            let st = tokio::task::spawn_blocking({
                let st_arc = Arc::clone(&state);
                move || st_arc.drm.check_ffmpeg_drm_support()
            })
            .await
            .unwrap_or_else(|_| json!({"ffmpeg_available": false}));
            return Ok(resp_json(StatusCode::OK, &st));
        }

        if method == Method::POST && path == "/api/v3/drm/ffmpeg/args" {
            let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
            let drm_type = body.get("drm_type").and_then(|v| v.as_str()).unwrap_or("hlsaes");
            let stream_name = sanitize_stream_id(
                body.get("stream_name").and_then(|v| v.as_str()).unwrap_or("channel"),
            );
            let input_url = body
                .get("input_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("http://127.0.0.1:{}/play/{}", state.cfg.read().http_port, stream_name));
            let output_url = body
                .get("output_url")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{}/{}/index.m3u8", state.paths.ram_root.display(), stream_name));
            let mut key_hex = body.get("key_hex").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut kid = body.get("kid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut key_info_file: Option<String> = None;

            if drm_type.eq_ignore_ascii_case("clearkey") && key_hex.trim().is_empty() {
                if !kid.trim().is_empty() {
                    if let Some(lic) = state.drm.get_clearkey_license(kid.trim()) {
                        if let Some(k) = lic["keys"][0]["k"].as_str() {
                            key_hex = k.to_string();
                        }
                    }
                } else if let Some(first) = state.drm.get_clearkey_manifest_keys().first() {
                    kid = first["kid"].as_str().unwrap_or("").to_string();
                    key_hex = first["key_hex"].as_str().unwrap_or("").to_string();
                }
            } else if drm_type.eq_ignore_ascii_case("hlsaes") {
                if let Some(sess) = state.drm.get_hlsaes_session(&stream_name) {
                    key_hex = sess.key_hex.clone();
                    kid = sess.iv_hex.clone();
                    key_info_file = Some(
                        state
                            .drm
                            .drm_dir
                            .join("hlsaes")
                            .join(format!("{}.keyinfo", stream_name))
                            .display()
                            .to_string(),
                    );
                }
            }

            let args = build_ffmpeg_drm_args(
                &input_url,
                &output_url,
                drm_type,
                &key_hex,
                &kid,
                key_info_file.as_deref(),
            );
            let command = args.join(" ");
            return Ok(resp_json(
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "drm_type": drm_type,
                    "args": args,
                    "command": command,
                }),
            ));
        }

        if method == Method::POST
            && (path == "/api/v3/drm/clearkey/resolve" || path == "/api/v3/drm/resolve")
        {
            let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
            let tmp_cfg = parse_stream_payload("probe", &body);
            let input_url = body
                .get("input_url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| tmp_cfg.inputs.first().cloned())
                .unwrap_or_default();
            let ua = body
                .get("user_agent")
                .and_then(|v| v.as_str())
                .unwrap_or(&tmp_cfg.user_agent)
                .trim()
                .to_string();
            let ff_bin = resolve_drm_ffmpeg_bin(&state.drm.drm_dir);
            match state
                .drm
                .resolve_incoming_clearkey(&state.http_client, &tmp_cfg, &input_url, &ua)
                .await
            {
                Ok(key_hex) => {
                    let flags = drm_args_for_bin(&ff_bin, &input_url, &key_hex);
                    return Ok(resp_json(
                        StatusCode::OK,
                        &json!({
                            "ok": true,
                            "drm_type": tmp_cfg.drm_type,
                            "resolved_key": key_hex,
                            "drm_args": flags,
                            "ffmpeg_bin": ff_bin,
                            "is_mpd": is_dash_mpd_url(&input_url),
                        }),
                    ));
                }
                Err(e) => {
                    return Ok(resp_json(
                        StatusCode::BAD_REQUEST,
                        &json!({"ok": false, "error": e}),
                    ));
                }
            }
        }

        if method == Method::POST && path == "/api/v3/drm/ffmpeg/install" {
            match state.drm.install_pinned_drm_ffmpeg(&state.http_client).await {
                Ok(st) => {
                    return Ok(resp_json(StatusCode::OK, &json!({"ok": true, "status": st})));
                }
                Err(e) => {
                    return Ok(resp_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({"ok": false, "error": e}),
                    ));
                }
            }
        }

        // ---------- Strivex Capture Devices (DVB / V4L2 / DeckLink) API ----------
        if method == Method::POST && path == "/api/v3/capture/scan" {
            let st_arc = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || st_arc.capture.scan_devices())
                .await
                .unwrap_or_else(|_| json!({"dvb": [], "v4l2": [], "decklink": [], "total": 0}));
            return Ok(resp_json(StatusCode::OK, &res));
        }

        if method == Method::GET && path == "/api/v3/capture/devices" {
            let devs = state.capture.get_all_devices();
            return Ok(resp_json(
                StatusCode::OK,
                &json!({"devices": devs, "total": devs.len()}),
            ));
        }

        if method == Method::GET && path.starts_with("/api/v3/capture/status/") {
            let dev_path = url_decode(path.trim_start_matches("/api/v3/capture/status/"));
            let status = state.capture.get_device_status(&dev_path);
            return Ok(resp_json(StatusCode::OK, &status));
        }

        if method == Method::POST && path == "/api/v3/capture/start" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let device_path = body.get("device_path").and_then(|v| v.as_str()).unwrap_or("").trim();
            let stream_name = sanitize_stream_id(
                body.get("stream_name").and_then(|v| v.as_str()).unwrap_or(""),
            );
            let options = body.get("options").cloned().unwrap_or_else(|| json!({}));
            let create_stream = body
                .get("create_stream")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if device_path.is_empty() || stream_name.is_empty() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "device_path and stream_name required"}),
                ));
            }
            match state.capture.start_capture(device_path, &stream_name, options) {
                Ok(dev) => {
                    if create_stream {
                        let input_uri = build_capture_input_uri(&dev.dev_type, &dev.path);
                        {
                            let mut cfg = state.cfg.write();
                            if let Some(existing) =
                                cfg.streams.iter_mut().find(|s| s.name == stream_name)
                            {
                                existing.engine = "ffmpeg".to_string();
                                existing.enabled = true;
                                if !existing.inputs.contains(&input_uri) {
                                    existing.inputs.insert(0, input_uri.clone());
                                }
                            } else {
                                cfg.streams.push(StreamConfig {
                                    name: stream_name.clone(),
                                    title: format!("Capture: {}", dev.name),
                                    mode: "stream".to_string(),
                                    engine: "ffmpeg".to_string(),
                                    inputs: vec![input_uri.clone()],
                                    ..StreamConfig::default()
                                });
                            }
                        }
                        state.persist_config();
                        state.reconcile_streams();
                    }
                    return Ok(resp_json(
                        StatusCode::OK,
                        &json!({"ok": true, "device": dev, "stream_name": stream_name}),
                    ));
                }
                Err(e) => {
                    return Ok(resp_json(
                        StatusCode::BAD_REQUEST,
                        &json!({"ok": false, "error": e}),
                    ));
                }
            }
        }

        if method == Method::POST && path == "/api/v3/capture/stop" {
            let body = match read_json_body(req).await {
                Ok(v) => v,
                Err(sc) => return Ok(resp_json(sc, &json!({"ok": false, "error": "invalid json"}))),
            };
            let device_path = body.get("device_path").and_then(|v| v.as_str()).unwrap_or("").trim();
            if device_path.is_empty() {
                return Ok(resp_json(
                    StatusCode::BAD_REQUEST,
                    &json!({"ok": false, "error": "device_path required"}),
                ));
            }
            let linked_stream = state
                .capture
                .get_all_devices()
                .into_iter()
                .find(|d| d.path == device_path || d.name == device_path)
                .and_then(|d| d.stream);
            let ok = state.capture.stop_capture(device_path);
            if ok {
                if let Some(sname) = linked_stream {
                    {
                        let mut cfg = state.cfg.write();
                        if let Some(st) = cfg.streams.iter_mut().find(|s| s.name == sname) {
                            st.enabled = false;
                        }
                    }
                    state.persist_config();
                    state.reconcile_streams();
                }
            }
            return Ok(resp_json(StatusCode::OK, &json!({"ok": ok})));
        }

        return Ok(resp_json(
            StatusCode::NOT_FOUND,
            &json!({"error": "unknown api route"}),
        ));
    }

    // 5. Public M3U Playlist, Public XMLTV EPG & Public DRM Key/License routes
    if method == Method::GET && (path == "/playlist.m3u" || path == "/playlist.m3u8") {
        return Ok(serve_playlist_m3u(&state, &req, &query));
    }

    if method == Method::GET && (path == "/epg.xml" || path == "/epg.xmltv") {
        let xml = state.epg.export_xmltv_string();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .header(CACHE_CONTROL, "public, max-age=60")
            .header("Access-Control-Allow-Origin", "*")
            .body(full_body(xml))
            .unwrap());
    }

    if method == Method::GET && path.starts_with("/drm/hls_key/") {
        let raw_stream = path.trim_start_matches("/drm/hls_key/");
        let decoded = url_decode(raw_stream);
        let stream_name = decoded.strip_suffix(".key").unwrap_or(&decoded).to_string();
        if let Some(scfg) = state.get_stream_cfg(&stream_name) {
            if !check_client_auth(&state, &scfg, &req, &query, &remote_ip).await {
                return Ok(resp_with_status(StatusCode::FORBIDDEN, "text/plain", "Forbidden"));
            }
        }
        if let Some(raw_key) = state.drm.get_hlsaes_raw_key(&stream_name) {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CACHE_CONTROL, "no-store")
                .header("Access-Control-Allow-Origin", "*")
                .body(full_body(raw_key.to_vec()))
                .unwrap());
        }
        return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Key not found"));
    }

    if (method == Method::GET || method == Method::POST) && (path == "/drm/clearkey" || path == "/drm/clearkey/") {
        let body = read_json_body(req).await.unwrap_or_else(|_| json!({}));
        let kids: Vec<String> = body
            .get("kids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if !kids.is_empty() {
            let lic = state.drm.match_clearkey_license_by_kids(&kids);
            return Ok(resp_json(StatusCode::OK, &lic));
        }
        return Ok(resp_json(
            StatusCode::OK,
            &json!({"keys": state.drm.get_clearkey_manifest_keys(), "type": "temporary"}),
        ));
    }

    if (method == Method::GET || method == Method::POST) && path.starts_with("/drm/clearkey/") {
        let kid = url_decode(path.trim_start_matches("/drm/clearkey/"));
        let eme_fmt = query.get("format").is_some_and(|v| v.eq_ignore_ascii_case("eme"));
        if method == Method::POST {
            if let Ok(body) = read_json_body(req).await {
                if let Some(kids_arr) = body.get("kids").and_then(|v| v.as_array()) {
                    let kids: Vec<String> = kids_arr
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect();
                    if !kids.is_empty() {
                        let matched = state.drm.match_clearkey_license_by_kids(&kids);
                        if !matched["keys"].as_array().is_some_and(|a| a.is_empty()) {
                            return Ok(resp_json(StatusCode::OK, &matched));
                        }
                    }
                }
            }
        }
        let lic = if eme_fmt {
            state.drm.get_clearkey_license_eme(&kid)
        } else {
            state.drm.get_clearkey_license(&kid)
        };
        if let Some(lic) = lic {
            return Ok(resp_json(StatusCode::OK, &lic));
        }
        return Ok(resp_json(StatusCode::NOT_FOUND, &json!({"error": "Key not found"})));
    }

    // 6. DVR file route: /dvr_file/{name}/{day}/{file}
    if method == Method::GET && path.starts_with("/dvr_file/") {
        let parts: Vec<&str> = path.trim_start_matches("/dvr_file/").split('/').collect();
        if parts.len() == 3
            && !parts.iter().any(|p| p.contains("..") || p.is_empty())
            && parts[2].ends_with(".ts")
        {
            let dvr_root = PathBuf::from(&state.cfg.read().dvr_root);
            let fp = dvr_root.join(parts[0]).join(parts[1]).join(parts[2]);
            if let Ok(data) = tokio::fs::read(&fp).await {
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "video/mp2t")
                    .header(CACHE_CONTROL, "public, max-age=3600")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(full_body(data))
                    .unwrap());
            }
        }
        return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "DVR file not found"));
    }

    // 7. Cluster explicit routes: /play/cluster/{server_key}/{stream_id}[.m3u8|.ts|/...]
    if method == Method::GET && path.starts_with("/play/cluster/") {
        let rest = path.trim_start_matches("/play/cluster/");
        let segs: Vec<&str> = rest.split('/').collect();
        if segs.len() >= 2 {
            let srv_key = segs[0];
            let raw_id = segs[1];
            let is_hls = raw_id.ends_with(".m3u8")
                || segs.get(2).is_some_and(|s| *s == "index.m3u8" || *s == "video.m3u8");
            let clean_id = raw_id.trim_end_matches(".m3u8").trim_end_matches(".ts");
            let alias_key = format!("cluster/{}/{}", srv_key, clean_id);
            let resolved = state
                .cluster_aliases
                .read()
                .get(&alias_key)
                .cloned()
                .or_else(|| state.resolve_stream_name(clean_id));
            if let Some(sname) = resolved {
                if let Some(scfg) = state.get_stream_cfg(&sname) {
                    if !check_client_auth(&state, &scfg, &req, &query, &remote_ip).await {
                        return Ok(resp_with_status(StatusCode::FORBIDDEN, "text/plain", "Forbidden"));
                    }
                    if segs.len() >= 4 && segs[2] == "segment" {
                        return Ok(serve_hls_segment(state, scfg, segs[3]).await);
                    }
                    if is_hls {
                        let q_suf = query_str
                            .as_deref()
                            .map(|q| format!("?{}", q))
                            .unwrap_or_default();
                        let pre = format!("/play/{}/segment/", sname);
                        return Ok(serve_hls_playlist(state, scfg, &req, &pre, &q_suf).await);
                    }
                    return Ok(serve_mpegts(state, scfg, req, remote_ip).await);
                }
            }
        }
        return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Cluster stream not found"));
    }

    // 8. Astra /play/{name}... routes
    if method == Method::GET && path.starts_with("/play/") {
        let rest = path.trim_start_matches("/play/");
        let parts: Vec<&str> = rest.split('/').collect();
        let raw_first = parts[0];
        let is_m3u8_ext = raw_first.ends_with(".m3u8");
        let clean_name = raw_first.trim_end_matches(".m3u8").trim_end_matches(".ts");
        if let Some(sname) = state.resolve_stream_name(clean_name) {
            if let Some(scfg) = state.get_stream_cfg(&sname) {
                if !check_client_auth(&state, &scfg, &req, &query, &remote_ip).await {
                    return Ok(resp_with_status(StatusCode::FORBIDDEN, "text/plain", "Forbidden"));
                }
                if parts.len() == 1 {
                    if is_m3u8_ext {
                        let q_suf = query_str
                            .as_deref()
                            .map(|q| format!("?{}", q))
                            .unwrap_or_default();
                        let pre = format!("/play/{}/segment/", sname);
                        return Ok(serve_hls_playlist(state, scfg, &req, &pre, &q_suf).await);
                    }
                    return Ok(serve_mpegts(state, scfg, req, remote_ip).await);
                }
                if parts.len() == 2 && (parts[1] == "index.m3u8" || parts[1] == "video.m3u8") {
                    let q_suf = query_str
                        .as_deref()
                        .map(|q| format!("?{}", q))
                        .unwrap_or_default();
                    let pre = format!("/play/{}/segment/", sname);
                    return Ok(serve_hls_playlist(state, scfg, &req, &pre, &q_suf).await);
                }
                if parts.len() == 3 && parts[1] == "segment" {
                    return Ok(serve_hls_segment(state, scfg, parts[2]).await);
                }
                if parts.len() == 2 && parts[1].ends_with(".ts") {
                    return Ok(serve_hls_segment(state, scfg, parts[1]).await);
                }
            }
        }
        return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Stream not found"));
    }

    // 9. Flussonic-style /{name}/... routes (HLS, MPEG-TS, embed, DVR catchup/timeshift)
    if method == Method::GET {
        let trimmed = path.trim_start_matches('/');
        if let Some((raw_name, sub)) = trimmed.split_once('/') {
            if let Some(sname) = state.resolve_stream_name(raw_name) {
                if let Some(scfg) = state.get_stream_cfg(&sname) {
                    if sub == "embed.html" {
                        let tok_q = query_str
                            .as_deref()
                            .map(|q| format!("?{}", q))
                            .unwrap_or_default();
                        let title = if scfg.title.is_empty() {
                            &scfg.name
                        } else {
                            &scfg.title
                        };
                        return Ok(serve_embed_html(&scfg.name, title, &tok_q));
                    }
                    if !check_client_auth(&state, &scfg, &req, &query, &remote_ip).await {
                        return Ok(resp_with_status(StatusCode::FORBIDDEN, "text/plain", "Forbidden"));
                    }
                    if sub == "mpegts" {
                        return Ok(serve_mpegts(state, scfg, req, remote_ip).await);
                    }
                    if matches!(sub, "index.m3u8" | "video.m3u8" | "index.ll.m3u8" | "mono.m3u8") {
                        let q_suf = query_str
                            .as_deref()
                            .map(|q| format!("?{}", q))
                            .unwrap_or_default();
                        let pre = format!("/{}/", sname);
                        return Ok(serve_hls_playlist(state, scfg, &req, &pre, &q_suf).await);
                    }
                    // DVR Catchup: archive-{from}-{dur}.m3u8 or index-{from}-{dur}.m3u8
                    if (sub.starts_with("archive-") || sub.starts_with("index-"))
                        && sub.ends_with(".m3u8")
                    {
                        let inner = sub
                            .trim_start_matches("archive-")
                            .trim_start_matches("index-")
                            .trim_end_matches(".m3u8");
                        if let Some((from_s, dur_s)) = inner.split_once('-') {
                            if let Ok(start_ts) = from_s.parse::<i64>() {
                                let is_now = dur_s == "now";
                                let end_ts = if is_now {
                                    now_unix_secs()
                                } else {
                                    start_ts + dur_s.parse::<i64>().unwrap_or(3600)
                                };
                                let dvr_root = PathBuf::from(&state.cfg.read().dvr_root);
                                let segs = find_dvr_segments_in_range(&dvr_root, &sname, start_ts, end_ts);
                                if segs.is_empty() {
                                    return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "No DVR segments"));
                                }
                                let pl = build_dvr_catchup_m3u8(&sname, &segs, is_now);
                                return Ok(resp_with_status(
                                    StatusCode::OK,
                                    "application/vnd.apple.mpegurl",
                                    pl,
                                ));
                            }
                        }
                    }
                    // DVR Timeshift: timeshift_abs-{ts}.m3u8 or timeshift_rel-{offset}.m3u8
                    if (sub.starts_with("timeshift_abs-") || sub.starts_with("timeshift_rel-"))
                        && sub.ends_with(".m3u8")
                    {
                        let now = now_unix_secs();
                        let target_ts = if let Some(rest) = sub.strip_prefix("timeshift_abs-") {
                            rest.trim_end_matches(".m3u8").parse::<i64>().unwrap_or(now - 60)
                        } else {
                            let off = sub
                                .trim_start_matches("timeshift_rel-")
                                .trim_end_matches(".m3u8")
                                .parse::<i64>()
                                .unwrap_or(60);
                            now - off
                        };
                        let dvr_root = PathBuf::from(&state.cfg.read().dvr_root);
                        let segs = find_dvr_segments_in_range(&dvr_root, &sname, target_ts - 60, target_ts + 120);
                        if segs.is_empty() {
                            return Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "No DVR timeshift"));
                        }
                        let pl = build_timeshift_m3u8(&sname, &segs);
                        return Ok(resp_with_status(
                            StatusCode::OK,
                            "application/vnd.apple.mpegurl",
                            pl,
                        ));
                    }
                    if sub.ends_with(".ts") && !sub.contains('/') {
                        return Ok(serve_hls_segment(state, scfg, sub).await);
                    }
                }
            }
        }
    }

    Ok(resp_with_status(StatusCode::NOT_FOUND, "text/plain", "Not Found"))
}

fn parse_stream_payload(name: &str, body: &Value) -> StreamConfig {
    let str_field = |k: &str, def: &str| -> String {
        body.get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| def.to_string())
    };
    let inputs: Vec<String> = body
        .get("inputs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let pushes: Vec<String> = body
        .get("pushes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let u32_field = |k: &str, def: u32| -> u32 {
        body.get(k)
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .map(|n| n as u32)
            .unwrap_or(def)
    };

    let drm_obj = body
        .get("drm")
        .or_else(|| body.get("input").and_then(|v| v.get("drm")));
    let drm_str = |flat: &str, nested: &str| -> String {
        if let Some(s) = body.get(flat).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        if let Some(obj) = drm_obj {
            if let Some(s) = obj.get(nested).and_then(|v| v.as_str()) {
                return s.trim().to_string();
            }
        }
        String::new()
    };

    StreamConfig {
        name: name.to_string(),
        title: body
            .get("title")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| name.to_string()),
        description: body
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        mode: str_field("mode", "stream"),
        quality: str_field("quality", "best"),
        engine: str_field("engine", "astrag"),
        audio_track: str_field("audio_track", "0"),
        buffer_mode: str_field("buffer_mode", "30s"),
        user_agent: body
            .get("user_agent")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        enabled: body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        inputs,
        source_timeout: u32_field("source_timeout", 30),
        clients_timeout: u32_field("clients_timeout", 45),
        dvr_hours: u32_field("dvr_hours", 0),
        pushes,
        token: body
            .get("token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        on_play: body
            .get("on_play")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        drm_type: drm_str("drm_type", "type"),
        drm_mode: drm_str("drm_mode", "mode"),
        drm_keys: drm_str("drm_keys", "keys"),
        drm_kid: drm_str("drm_kid", "kid"),
        drm_key: drm_str("drm_key", "key"),
        drm_url: drm_str("drm_url", "url"),
        _cluster_host: None,
        _cluster_srv_name: None,
        _cluster_orig_id: None,
        _cluster_type: None,
        _cluster_auto_inputs: Vec::new(),
        _cluster_backups: Vec::new(),
    }
}

/* ----------------------------------------------------------- Server runner */

pub async fn run_server(
    paths: ConfigPaths,
    port_override: Option<u16>,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState::new(paths, port_override);
    let port = state.cfg.read().http_port;
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(addr).await?;
    println!(
        "[streamflow-aria] v{} (Rust + Astrika Engine) listening on http://0.0.0.0:{}",
        VERSION_STR, port
    );

    // Background 1s channel tick loop
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(1));
            loop {
                iv.tick().await;
                let chs: Vec<Arc<Channel>> = st.channels.iter().map(|e| Arc::clone(e.value())).collect();
                for ch in chs {
                    let _ = ch.tick_1s();
                }
            }
        });
    }

    // Background 2s system metrics pulse loop
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            loop {
                iv.tick().await;
                // shm_used_mb strictly reflects FFmpeg's external /dev/shm/flustream buffer.
                // AstraG channels run strictly in internal memory with zero external buffer.
                let dvr_root = PathBuf::from(&st.cfg.read().dvr_root);
                let ram_root = st.paths.ram_root.clone();
                st.metrics.lock().sample(&ram_root, &dvr_root, 0);
            }
        });
    }

    // Background 45s cluster sync loop (initial sync after 1s)
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            loop {
                if !st.cfg.read().servers.is_empty() {
                    let _ = st.sync_cluster_servers().await;
                }
                tokio::time::sleep(Duration::from_secs(45)).await;
            }
        });
    }

    // Background 60s DVR retention cleanup loop
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(60));
            loop {
                iv.tick().await;
                let (dvr_root, rets) = {
                    let c = st.cfg.read();
                    let r: Vec<(String, u32)> = c
                        .streams
                        .iter()
                        .filter(|s| s.dvr_hours > 0)
                        .map(|s| (s.name.clone(), s.dvr_hours))
                        .collect();
                    (PathBuf::from(&c.dvr_root), r)
                };
                if !rets.is_empty() {
                    let _ = tokio::task::spawn_blocking(move || {
                        cleanup_dvr_sync(&dvr_root, &rets);
                    })
                    .await;
                }
            }
        });
    }

    // Graceful shutdown handler (SIGINT / SIGTERM)
    let shutdown_sig = async {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let term = async {
            if let Ok(mut s) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                s.recv().await;
            }
        };
        #[cfg(not(unix))]
        let term = std::future::pending::<()>();
        tokio::select! {
            _ = ctrl_c => {},
            _ = term => {},
        }
    };

    tokio::pin!(shutdown_sig);

    loop {
        tokio::select! {
            _ = &mut shutdown_sig => {
                println!("[streamflow-aria] shutting down gracefully...");
                for e in state.channels.iter() {
                    e.value().shutdown();
                }
                for e in state.ffmpegs.iter() {
                    e.value().stop();
                }
                for e in state.pushes.iter() {
                    e.value().stop();
                }
                break;
            }
            res = listener.accept() => {
                let Ok((stream, peer)) = res else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let st_in = Arc::clone(&st);
                        async move { handle_request(st_in, req, peer).await }
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }

    Ok(())
}
