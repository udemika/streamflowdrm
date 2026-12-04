use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const VERSION_STR: &str = "5.0.0-rust";
pub const DEFAULT_CONFIG_DIR: &str = "/etc/flustream";
pub const DEFAULT_DVR_ROOT: &str = "/var/lib/flustream/dvr";
pub const DEFAULT_RAM_ROOT: &str = "/dev/shm/flustream";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ClusterBackupRef {
    pub server: String,
    pub host_port: String,
    pub remote_id: String,
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ClusterServer {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default = "default_auto")]
    pub srv_type: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_cluster_port")]
    pub port: u16,
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_ondemand")]
    pub import_mode: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_port: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ClusterSource {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_hls")]
    pub proto: String,
    #[serde(default)]
    pub only: String,
    #[serde(default)]
    pub except: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StreamConfig {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_stream_mode")]
    pub mode: String,
    #[serde(default = "default_best")]
    pub quality: String,
    #[serde(default = "default_astrag")]
    pub engine: String,
    #[serde(default = "default_audio_track")]
    pub audio_track: String,
    #[serde(default = "default_buffer_mode")]
    pub buffer_mode: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default = "default_source_timeout")]
    pub source_timeout: u32,
    #[serde(default = "default_clients_timeout")]
    pub clients_timeout: u32,
    #[serde(default)]
    pub dvr_hours: u32,
    #[serde(default)]
    pub pushes: Vec<String>,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub on_play: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_keys: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_kid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drm_url: String,

    // Dynamic cluster runtime metadata (stripped before persisting to disk)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _cluster_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _cluster_srv_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _cluster_orig_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub _cluster_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub _cluster_auto_inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub _cluster_backups: Vec<ClusterBackupRef>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            title: String::new(),
            description: String::new(),
            mode: "stream".to_string(),
            quality: "best".to_string(),
            engine: "astrag".to_string(),
            audio_track: "0".to_string(),
            buffer_mode: "30s".to_string(),
            user_agent: String::new(),
            enabled: true,
            inputs: Vec::new(),
            source_timeout: 30,
            clients_timeout: 45,
            dvr_hours: 0,
            pushes: Vec::new(),
            token: String::new(),
            on_play: String::new(),
            drm_type: String::new(),
            drm_mode: String::new(),
            drm_keys: String::new(),
            drm_kid: String::new(),
            drm_key: String::new(),
            drm_url: String::new(),
            _cluster_host: None,
            _cluster_srv_name: None,
            _cluster_orig_id: None,
            _cluster_type: None,
            _cluster_auto_inputs: Vec::new(),
            _cluster_backups: Vec::new(),
        }
    }
}

impl StreamConfig {
    /// Returns true if this stream has incoming DRM decryption configured
    /// (ClearKey, Widevine, PlayReady, FairPlay, CENC, CBCS, SAMPLE-AES, or HLS AES-128 with external KID:KEY / drm_url).
    pub fn has_incoming_drm(&self) -> bool {
        let dt = self.drm_type.trim().to_ascii_lowercase();
        let has_drm_scheme = matches!(
            dt.as_str(),
            "clearkey"
                | "widevine"
                | "playready"
                | "fairplay"
                | "cenc"
                | "cbcs"
                | "sample-aes"
                | "sample_aes"
                | "aes-128"
                | "hlsaes"
                | "drm"
        );
        if dt == "none" || dt == "off" {
            return false;
        }
        has_drm_scheme
            || !self.drm_key.trim().is_empty()
            || !self.drm_keys.trim().is_empty()
            || !self.drm_url.trim().is_empty()
    }

    /// Returns true if any input is an MPEG-DASH `.mpd` manifest or requires CENC/CBCS container decryption via FFmpeg.
    pub fn requires_ffmpeg_drm(&self) -> bool {
        if !self.has_incoming_drm() {
            return false;
        }
        let dt = self.drm_type.trim().to_ascii_lowercase();
        if matches!(
            dt.as_str(),
            "widevine" | "playready" | "fairplay" | "cenc" | "cbcs" | "sample-aes" | "sample_aes"
        ) {
            return true;
        }
        let has_mpd = self.inputs.iter().any(|u| {
            let lo = u.trim().to_ascii_lowercase();
            lo.contains(".mpd") || lo.contains("__dash/")
        });
        if has_mpd {
            return true;
        }
        // If drm_type is explicitly aes-128 / hlsaes on an HLS/TS stream, AstraG can decrypt natively in Rust!
        if matches!(dt.as_str(), "aes-128" | "hlsaes") {
            return false;
        }
        // For clearkey with HLS/MPEG-TS when engine=astrag and static key is provided, allow AstraG native AES-128 override if user explicitly selected astrag + aes-128; default clearkey/cenc uses FFmpeg CENC demuxer.
        true
    }

    /// Returns true if the stream is configured to run via the standalone FFmpeg HLS runner (`engine == "ffmpeg"`).
    /// When `engine == "astrag"`, AstraG handles both native Rust HLS AES-128 decryption and CENC/DASH DRM pipe into its 2x RAM buffer.
    pub fn uses_ffmpeg(&self) -> bool {
        self.engine.eq_ignore_ascii_case("ffmpeg")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_admin")]
    pub admin_user: String,
    #[serde(default = "default_admin")]
    pub admin_pass: String,
    #[serde(default = "default_theme")]
    pub ui_theme: String,
    #[serde(default = "default_lang")]
    pub ui_lang: String,
    #[serde(default = "default_dvr_root")]
    pub dvr_root: String,
    #[serde(default = "default_disk_limit")]
    pub dvr_disk_limit: u32,
    #[serde(default)]
    pub global_auth_url: String,
    #[serde(default = "default_cluster_key")]
    pub cluster_key: String,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub servers: Vec<ClusterServer>,
    #[serde(default)]
    pub cluster_sources: Vec<ClusterSource>,
    #[serde(default)]
    pub streams: Vec<StreamConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            http_port: 8080,
            admin_user: "admin".to_string(),
            admin_pass: "admin".to_string(),
            ui_theme: "2".to_string(),
            ui_lang: "ru".to_string(),
            dvr_root: DEFAULT_DVR_ROOT.to_string(),
            dvr_disk_limit: 85,
            global_auth_url: String::new(),
            cluster_key: "flustream_secret".to_string(),
            peers: Vec::new(),
            servers: Vec::new(),
            cluster_sources: Vec::new(),
            streams: Vec::new(),
        }
    }
}

fn default_http_port() -> u16 { 8080 }
fn default_admin() -> String { "admin".to_string() }
fn default_theme() -> String { "2".to_string() }
fn default_lang() -> String { "ru".to_string() }
fn default_dvr_root() -> String { DEFAULT_DVR_ROOT.to_string() }
fn default_disk_limit() -> u32 { 85 }
fn default_cluster_key() -> String { "flustream_secret".to_string() }
fn default_auto() -> String { "auto".to_string() }
fn default_cluster_port() -> u16 { 8000 }
fn default_ondemand() -> String { "ondemand".to_string() }
fn default_hls() -> String { "hls".to_string() }
fn default_stream_mode() -> String { "stream".to_string() }
fn default_best() -> String { "best".to_string() }
fn default_astrag() -> String { "astrag".to_string() }
fn default_audio_track() -> String { "0".to_string() }
fn default_buffer_mode() -> String { "30s".to_string() }
fn default_source_timeout() -> u32 { 30 }
fn default_clients_timeout() -> u32 { 45 }
fn default_true() -> bool { true }

pub fn sanitize_stream_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

pub fn sanitize_stream_id_underscore(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Normalizes Flussonic / Astra URL schemes to standard http:// / https:// for the Rust streaming engine.
pub fn normalize_input_url(raw_url: &str) -> String {
    let u = raw_url.trim();
    if let Some(rest) = u.strip_prefix("hlss://") {
        return format!("https://{}", rest);
    }
    if let Some(rest) = u.strip_prefix("hls://") {
        return format!("http://{}", rest);
    }
    if let Some(rest) = u.strip_prefix("tshttps://") {
        return format!("https://{}", rest);
    }
    if let Some(rest) = u.strip_prefix("tshttp://") {
        return format!("http://{}", rest);
    }
    if let Some(rest) = u.strip_prefix("m4fs://").or_else(|| u.strip_prefix("m4ss://")) {
        let trimmed = rest.trim_end_matches('/');
        if trimmed.ends_with("/mpegts") || trimmed.ends_with(".m3u8") {
            return format!("https://{}", trimmed);
        }
        return format!("https://{}/mpegts", trimmed);
    }
    if let Some(rest) = u.strip_prefix("m4f://").or_else(|| u.strip_prefix("m4s://")) {
        let trimmed = rest.trim_end_matches('/');
        if trimmed.ends_with("/mpegts") || trimmed.ends_with(".m3u8") {
            return format!("http://{}", trimmed);
        }
        return format!("http://{}/mpegts", trimmed);
    }
    if let Some(rest) = u.strip_prefix("dashs://").or_else(|| u.strip_prefix("mpds://")) {
        return format!("https://{}", rest);
    }
    if let Some(rest) = u.strip_prefix("dash://").or_else(|| u.strip_prefix("mpd://")) {
        return format!("http://{}", rest);
    }
    u.to_string()
}

impl AppConfig {
    /// Returns a clean copy with runtime cluster streams and auto-injected backup inputs removed for disk storage.
    pub fn stripped_for_persistence(&self) -> AppConfig {
        let mut copy = self.clone();
        let mut clean_streams = Vec::new();
        for s in &self.streams {
            if s._cluster_host.is_some() {
                continue;
            }
            let mut sc = s.clone();
            if !sc._cluster_auto_inputs.is_empty() {
                let auto_set = &sc._cluster_auto_inputs;
                sc.inputs.retain(|u| !auto_set.contains(u));
            }
            sc._cluster_auto_inputs.clear();
            sc._cluster_backups.clear();
            sc._cluster_host = None;
            sc._cluster_srv_name = None;
            sc._cluster_orig_id = None;
            sc._cluster_type = None;
            clean_streams.push(sc);
        }
        copy.streams = clean_streams;
        copy
    }

    pub fn normalize_prefs(&mut self) {
        if self.ui_theme != "2" && self.ui_theme != "4" {
            self.ui_theme = "2".to_string();
        }
        if self.ui_lang != "ru" && self.ui_lang != "en" {
            self.ui_lang = "ru".to_string();
        }
    }
}

pub fn generate_flustream_conf(cfg: &AppConfig) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(64);
    lines.push("# StreamFlow Aria Configuration (Rust Engine Edition)".to_string());
    lines.push(format!("http {};", cfg.http_port));
    lines.push(format!("edit_auth {} {};", cfg.admin_user, cfg.admin_pass));
    lines.push(format!("dvr_root {} {}%;", cfg.dvr_root, cfg.dvr_disk_limit));
    if !cfg.global_auth_url.trim().is_empty() {
        lines.push(format!("auth_backend {};", cfg.global_auth_url.trim()));
    }
    if !cfg.cluster_key.trim().is_empty() {
        lines.push(format!("cluster_key {};", cfg.cluster_key.trim()));
    }
    for p in &cfg.peers {
        if !p.trim().is_empty() {
            lines.push(format!("peer {};", p.trim()));
        }
    }
    for srv in &cfg.servers {
        if !srv.host.trim().is_empty() {
            if let Ok(raw_json) = serde_json::to_vec(srv) {
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw_json);
                lines.push(format!("cluster_server {};", b64));
            }
        }
    }
    for src in &cfg.cluster_sources {
        let host = src.host.trim();
        if !host.is_empty() {
            lines.push(format!("source {} {{", host));
            if !src.only.trim().is_empty() {
                lines.push(format!("  only {};", src.only.trim()));
            }
            if !src.except.trim().is_empty() {
                lines.push(format!("  except {};", src.except.trim()));
            }
            lines.push(format!(
                "  proto {};",
                if src.proto.trim().is_empty() { "hls" } else { src.proto.trim() }
            ));
            lines.push("}".to_string());
        }
    }
    lines.push(String::new());

    for s in &cfg.streams {
        if s._cluster_host.is_some() {
            continue;
        }
        let directive = if s.mode == "ondemand" { "ondemand" } else { "stream" };
        lines.push(format!("{} {} {{", directive, s.name));
        if !s.title.is_empty() {
            lines.push(format!("  title \"{}\";", s.title.replace('"', "")));
        }
        for inp in &s.inputs {
            let trimmed = inp.trim();
            if !trimmed.is_empty() && !s._cluster_auto_inputs.iter().any(|a| a == trimmed) {
                lines.push(format!("  input {};", trimmed));
            }
        }
        lines.push(format!("  source_timeout {};", s.source_timeout));
        lines.push(format!("  buffer_mode {};", s.buffer_mode));
        lines.push(format!("  quality {};", s.quality));
        lines.push(format!("  engine {};", s.engine));
        lines.push(format!("  audio_track {};", s.audio_track));
        if !s.user_agent.is_empty() {
            lines.push(format!("  user_agent \"{}\";", s.user_agent.replace('"', "")));
        }
        if s.mode == "ondemand" {
            lines.push(format!("  clients_timeout {};", s.clients_timeout));
        }
        if s.dvr_hours > 0 {
            lines.push(format!("  dvr {} {}h;", cfg.dvr_root, s.dvr_hours));
        }
        for p in &s.pushes {
            if !p.trim().is_empty() {
                lines.push(format!("  push {};", p.trim()));
            }
        }
        if !s.token.is_empty() {
            lines.push(format!("  token {};", s.token));
        }
        if !s.on_play.is_empty() {
            lines.push(format!("  on_play {};", s.on_play));
        }
        if !s.drm_type.trim().is_empty() {
            lines.push(format!("  drm_type {};", s.drm_type.trim()));
        }
        if !s.drm_mode.trim().is_empty() {
            lines.push(format!("  drm_mode {};", s.drm_mode.trim()));
        }
        if !s.drm_keys.trim().is_empty() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(s.drm_keys.as_bytes());
            lines.push(format!("  drm_keys_b64 {};", b64));
        }
        if !s.drm_kid.trim().is_empty() {
            lines.push(format!("  drm_kid {};", s.drm_kid.trim()));
        }
        if !s.drm_key.trim().is_empty() {
            lines.push(format!("  drm_key {};", s.drm_key.trim()));
        }
        if !s.drm_url.trim().is_empty() {
            lines.push(format!("  drm_url {};", s.drm_url.trim()));
        }
        if !s.enabled {
            lines.push("  disabled;".to_string());
        }
        lines.push("}".to_string());
        lines.push(String::new());
    }

    lines.join("\n")
}

pub fn parse_flustream_conf(text: &str, current: &AppConfig) -> AppConfig {
    let mut data = AppConfig {
        http_port: current.http_port,
        admin_user: current.admin_user.clone(),
        admin_pass: current.admin_pass.clone(),
        ui_theme: current.ui_theme.clone(),
        ui_lang: current.ui_lang.clone(),
        dvr_root: current.dvr_root.clone(),
        dvr_disk_limit: current.dvr_disk_limit,
        global_auth_url: String::new(),
        cluster_key: current.cluster_key.clone(),
        peers: Vec::new(),
        servers: Vec::new(),
        cluster_sources: Vec::new(),
        streams: Vec::new(),
    };

    let mut chars = text.chars().peekable();
    let mut top_lines = Vec::new();
    let mut blocks: Vec<(String, String, String)> = Vec::new();

    // Tokenize top-level directives and `{ ... }` blocks
    let mut cur = String::new();
    let mut in_block = false;
    let mut block_header = String::new();
    let mut block_body = String::new();

    while let Some(c) = chars.next() {
        if !in_block {
            if c == '{' {
                block_header = cur.trim().to_string();
                cur.clear();
                block_body.clear();
                in_block = true;
            } else if c == '\n' {
                let l = cur.trim().to_string();
                if !l.is_empty() && !l.starts_with('#') {
                    top_lines.push(l);
                }
                cur.clear();
            } else {
                cur.push(c);
            }
        } else if c == '}' {
            let mut parts = block_header.split_whitespace();
            if let (Some(kind), Some(name)) = (parts.next(), parts.next()) {
                blocks.push((kind.to_string(), name.to_string(), block_body.clone()));
            }
            block_header.clear();
            block_body.clear();
            in_block = false;
        } else {
            block_body.push(c);
        }
    }
    let rem = cur.trim().to_string();
    if !rem.is_empty() && !rem.starts_with('#') {
        top_lines.push(rem);
    }

    for raw in top_lines {
        let line = raw.trim().trim_end_matches(';').trim();
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "http" if parts.len() >= 2 => {
                if let Ok(p) = parts[1].parse::<u16>() {
                    data.http_port = p;
                }
            }
            "edit_auth" if parts.len() >= 3 => {
                data.admin_user = parts[1].to_string();
                data.admin_pass = parts[2].to_string();
            }
            "dvr_root" if parts.len() >= 3 => {
                data.dvr_root = parts[1].to_string();
                if let Ok(lim) = parts[2].trim_end_matches('%').parse::<u32>() {
                    data.dvr_disk_limit = lim;
                }
            }
            "auth_backend" if parts.len() >= 2 => {
                data.global_auth_url = parts[1].to_string();
            }
            "cluster_key" if parts.len() >= 2 => {
                data.cluster_key = parts[1].to_string();
            }
            "peer" if parts.len() >= 2 => {
                data.peers.push(parts[1..].join(" "));
            }
            "cluster_server" if parts.len() >= 2 => {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(parts[1]) {
                    if let Ok(srv) = serde_json::from_slice::<ClusterServer>(&bytes) {
                        if !srv.host.trim().is_empty() {
                            data.servers.push(srv);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if data.servers.is_empty() && !current.servers.is_empty() {
        data.servers = current.servers.clone();
    }

    for (kind, name, body) in blocks {
        if kind == "source" {
            let mut src = ClusterSource {
                host: name,
                proto: "hls".to_string(),
                only: String::new(),
                except: String::new(),
            };
            for raw_line in body.lines() {
                let sl = raw_line.trim().trim_end_matches(';').trim();
                if let Some(v) = sl.strip_prefix("only ") {
                    src.only = v.trim().to_string();
                } else if let Some(v) = sl.strip_prefix("except ") {
                    src.except = v.trim().to_string();
                } else if let Some(v) = sl.strip_prefix("proto ") {
                    src.proto = v.trim().to_string();
                }
            }
            data.cluster_sources.push(src);
        } else if kind == "stream" || kind == "ondemand" {
            let clean_name = sanitize_stream_id(&name);
            if clean_name.is_empty() {
                continue;
            }
            let mut st = StreamConfig {
                name: clean_name.clone(),
                title: clean_name,
                mode: kind,
                engine: "astrag".to_string(),
                ..StreamConfig::default()
            };
            for raw_line in body.lines() {
                let line = raw_line.trim().trim_end_matches(';').trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(v) = line.strip_prefix("buffer_mode ") {
                    st.buffer_mode = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("title ") {
                    st.title = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                } else if let Some(v) = line.strip_prefix("input ") {
                    st.inputs.push(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("quality ") {
                    st.quality = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("engine ") {
                    st.engine = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("audio_track ") {
                    st.audio_track = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("user_agent ") {
                    st.user_agent = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                } else if let Some(v) = line.strip_prefix("source_timeout ") {
                    if let Ok(n) = v.trim().parse::<u32>() {
                        st.source_timeout = n;
                    }
                } else if let Some(v) = line.strip_prefix("clients_timeout ") {
                    if let Ok(n) = v.trim().parse::<u32>() {
                        st.clients_timeout = n;
                    }
                } else if let Some(v) = line.strip_prefix("dvr ") {
                    for p in v.split_whitespace() {
                        if let Some(h) = p.strip_suffix('h') {
                            if let Ok(n) = h.parse::<u32>() {
                                st.dvr_hours = n;
                            }
                        } else if let Some(d) = p.strip_suffix('d') {
                            if let Ok(n) = d.parse::<u32>() {
                                st.dvr_hours = n * 24;
                            }
                        }
                    }
                } else if let Some(v) = line.strip_prefix("push ") {
                    st.pushes.push(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("token ") {
                    st.token = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("on_play ") {
                    st.on_play = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("drm_type ") {
                    st.drm_type = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("drm_mode ") {
                    st.drm_mode = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("drm_keys_b64 ") {
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(v.trim()) {
                        st.drm_keys = String::from_utf8_lossy(&bytes).into_owned();
                    }
                } else if let Some(v) = line.strip_prefix("drm_kid ") {
                    st.drm_kid = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("drm_key ") {
                    st.drm_key = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("drm_url ") {
                    st.drm_url = v.trim().to_string();
                } else if line == "disabled" {
                    st.enabled = false;
                }
            }
            data.streams.push(st);
        }
    }

    data.normalize_prefs();
    data
}

pub fn atomic_write_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, path)
}

#[derive(Clone, Debug)]
pub struct ConfigPaths {
    pub state_json: PathBuf,
    pub conf_file: PathBuf,
    pub dvr_root: PathBuf,
    pub ram_root: PathBuf,
    pub epg_root: PathBuf,
    pub drm_dir: PathBuf,
}

impl ConfigPaths {
    pub fn from_dir(config_dir: &Path, dvr_root: &Path, ram_root: &Path) -> Self {
        let epg_root = std::env::var("FLUSTREAM_EPG_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dvr_root
                    .parent()
                    .map(|p| p.join("epg"))
                    .unwrap_or_else(|| PathBuf::from("/var/lib/flustream/epg"))
            });
        let drm_dir = config_dir.join("drm");
        Self {
            state_json: config_dir.join("streams.json"),
            conf_file: config_dir.join("flustream.conf"),
            dvr_root: dvr_root.to_path_buf(),
            ram_root: ram_root.to_path_buf(),
            epg_root,
            drm_dir,
        }
    }

    pub fn load(&self, port_override: Option<u16>) -> AppConfig {
        let mut cfg = AppConfig::default();
        if self.state_json.exists() {
            if let Ok(txt) = fs::read_to_string(&self.state_json) {
                if let Ok(parsed) = serde_json::from_str::<AppConfig>(&txt) {
                    cfg = parsed;
                }
            }
        } else if self.conf_file.exists() {
            if let Ok(txt) = fs::read_to_string(&self.conf_file) {
                cfg = parse_flustream_conf(&txt, &cfg);
            }
        }
        if let Some(p) = port_override {
            cfg.http_port = p;
        }
        cfg.normalize_prefs();

        // Strip any stale runtime cluster entries or empty legacy cluster entries saved previously
        let cluster_hosts: Vec<String> = cfg
            .servers
            .iter()
            .map(|s| s.host.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        cfg.streams.retain(|s| {
            if s._cluster_host.is_some() {
                return false;
            }
            // Drop stale saved cluster stubs (e.g. "[Node-1] ..." with empty or only dvb:// / cluster host inputs)
            if s.title.starts_with('[') && s.title.contains("] ") {
                let has_real_local = s.inputs.iter().any(|u| {
                    let lo = u.trim().to_ascii_lowercase();
                    if lo.is_empty() || lo.starts_with("dvb://") {
                        return false;
                    }
                    if let Ok(parsed) = url::Url::parse(u.split('#').next().unwrap_or(u)) {
                        if let Some(h) = parsed.host_str() {
                            if cluster_hosts.iter().any(|ch| ch == &h.to_ascii_lowercase()) {
                                return false;
                            }
                        }
                    }
                    true
                });
                if !has_real_local {
                    return false;
                }
            }
            true
        });
        for s in &mut cfg.streams {
            if !s._cluster_auto_inputs.is_empty() {
                let auto = s._cluster_auto_inputs.clone();
                s.inputs.retain(|u| !auto.contains(u));
                s._cluster_auto_inputs.clear();
                s._cluster_backups.clear();
            }
        }
        cfg
    }

    pub fn save(&self, cfg: &AppConfig) -> String {
        let clean = cfg.stripped_for_persistence();
        if let Ok(json_bytes) = serde_json::to_vec_pretty(&clean) {
            let _ = atomic_write_file(&self.state_json, &json_bytes);
        }
        let raw_conf = generate_flustream_conf(&clean);
        let _ = atomic_write_file(&self.conf_file, raw_conf.as_bytes());
        raw_conf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_flussonic_and_hls_urls() {
        assert_eq!(normalize_input_url("hls://example.com/a/index.m3u8"), "http://example.com/a/index.m3u8");
        assert_eq!(normalize_input_url("hlss://example.com/a/index.m3u8"), "https://example.com/a/index.m3u8");
        assert_eq!(normalize_input_url("tshttp://1.2.3.4:8000/play/ch1"), "http://1.2.3.4:8000/play/ch1");
        assert_eq!(normalize_input_url("m4f://1.2.3.4:8080/ch1/"), "http://1.2.3.4:8080/ch1/mpegts");
    }

    #[test]
    fn roundtrips_flustream_conf() {
        let mut cfg = AppConfig::default();
        cfg.http_port = 54322;
        cfg.admin_user = "rootadmin".to_string();
        cfg.admin_pass = "s3cr3t".to_string();
        cfg.servers.push(ClusterServer {
            name: "Node-1".to_string(),
            srv_type: "astra".to_string(),
            host: "195.189.62.152".to_string(),
            port: 8002,
            login: "admin".to_string(),
            password: "pass".to_string(),
            import_mode: "ondemand".to_string(),
            enabled: true,
            play_port: None,
        });
        cfg.streams.push(StreamConfig {
            name: "boec".to_string(),
            title: "Матч Боец".to_string(),
            mode: "stream".to_string(),
            engine: "astrag".to_string(),
            audio_track: "1".to_string(),
            inputs: vec!["http://src.test/boec/index.m3u8".to_string()],
            dvr_hours: 24,
            drm_type: "clearkey".to_string(),
            drm_mode: "key".to_string(),
            drm_keys: "0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210".to_string(),
            ..StreamConfig::default()
        });

        let conf = generate_flustream_conf(&cfg);
        let parsed = parse_flustream_conf(&conf, &AppConfig::default());
        assert_eq!(parsed.http_port, 54322);
        assert_eq!(parsed.admin_user, "rootadmin");
        assert_eq!(parsed.admin_pass, "s3cr3t");
        assert_eq!(parsed.servers.len(), 1);
        assert_eq!(parsed.servers[0].host, "195.189.62.152");
        assert_eq!(parsed.streams.len(), 1);
        assert_eq!(parsed.streams[0].name, "boec");
        assert_eq!(parsed.streams[0].title, "Матч Боец");
        assert_eq!(parsed.streams[0].audio_track, "1");
        assert_eq!(parsed.streams[0].dvr_hours, 24);
        assert_eq!(parsed.streams[0].drm_type, "clearkey");
        assert_eq!(parsed.streams[0].drm_keys, "0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210");
    }

    #[test]
    fn detects_multi_drm_and_preserves_astrag_for_non_drm() {
        let plain = StreamConfig::default();
        assert!(!plain.has_incoming_drm());
        assert!(!plain.uses_ffmpeg());

        for scheme in ["clearkey", "widevine", "playready", "fairplay", "cenc", "cbcs", "sample-aes"] {
            let mut s = StreamConfig::default();
            s.engine = "astrag".to_string();
            s.drm_type = scheme.to_string();
            s.drm_keys = "0123456789abcdef0123456789abcdef:fedcba9876543210fedcba9876543210".to_string();
            assert!(s.has_incoming_drm(), "scheme {}", scheme);
            assert!(s.requires_ffmpeg_drm(), "scheme {}", scheme);
            assert!(!s.uses_ffmpeg(), "AstraG must handle DRM natively for scheme {}", scheme);
        }

        let mut none_drm = StreamConfig::default();
        none_drm.drm_type = "none".to_string();
        none_drm.drm_key = "0123456789abcdef0123456789abcdef".to_string();
        assert!(!none_drm.has_incoming_drm());
        assert!(!none_drm.uses_ffmpeg());
    }
}
