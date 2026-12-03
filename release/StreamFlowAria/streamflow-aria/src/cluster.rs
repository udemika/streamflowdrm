use crate::config::{
    sanitize_stream_id_underscore, ClusterBackupRef, ClusterServer, StreamConfig,
};
use base64::Engine as _;
use reqwest::Client;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;
use url::Url;

#[derive(Clone, Debug, Serialize)]
pub struct ClusterNodeStatus {
    pub online: bool,
    pub streams: usize,
    pub last_sync: i64,
    pub error: String,
    pub detected_type: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ClusterStreamMeta {
    pub host_port: String,
    pub remote_host: String,
    pub play_port: u16,
    pub orig_id: String,
    pub auth_query: Option<String>,
    pub remote_hls_enabled: bool,
}

fn map_lat_to_cyr(c: char) -> char {
    match c {
        'a' => 'а',
        'b' => 'в',
        'c' => 'с',
        'e' => 'е',
        'h' => 'н',
        'k' => 'к',
        'm' => 'м',
        'o' => 'о',
        'p' => 'р',
        't' => 'т',
        'x' => 'х',
        'y' => 'у',
        other => other,
    }
}

/// Case-insensitive and font/homoglyph-insensitive channel name normalizer
/// (e.g. "Боец", "боец", "БОЕЦ", "𝐁𝐨𝐞𝐜").
pub fn normalize_channel_match_key(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    let lowered: String = raw
        .nfkc()
        .flat_map(|c| c.to_lowercase())
        .map(|c| if c == 'ё' { 'е' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || ('а'..='я').contains(c))
        .collect();
    if lowered.is_empty() {
        return String::new();
    }
    let has_cyr = lowered.chars().any(|c| ('а'..='я').contains(&c));
    if has_cyr {
        lowered.chars().map(map_lat_to_cyr).collect()
    } else {
        lowered
    }
}

/// Returns primary normalized key plus quality-suffix-stripped alias so local "Матч Боец"
/// matches remote "МАТЧ! БОЕЦ HD" / "МАТЧ! БОЕЦ FHD" / "МАТЧ! БОЕЦ 4K".
pub fn channel_match_keys(raw: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let k = normalize_channel_match_key(raw);
    if !k.is_empty() {
        keys.push(k.clone());
    }
    let trimmed = raw
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || c == '!' || c == '.');
    let upper = trimmed.to_uppercase();
    for suffix in [" ULTRA HD", " UHD", " FHD", " HD", " 4K", " SD"] {
        if upper.ends_with(suffix) {
            let cut = trimmed.len().saturating_sub(suffix.len());
            if let Some(prefix) = trimmed.get(..cut) {
                let k2 = normalize_channel_match_key(prefix);
                if k2.len() >= 3 && !keys.contains(&k2) {
                    keys.push(k2);
                }
            }
            break;
        }
    }
    keys
}

pub fn strip_node_prefix(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(pos) = rest.find(']') {
            let after = rest[pos + 1..].trim();
            if !after.is_empty() {
                return after.to_string();
            }
        }
    }
    s.to_string()
}

fn rewrite_remote_url_host(url_str: &str, remote_host: &str) -> String {
    let base = url_str.split('#').next().unwrap_or(url_str);
    let frag = url_str.split_once('#').map(|(_, f)| f);
    if let Ok(mut parsed) = Url::parse(base) {
        if let Some(h) = parsed.host_str() {
            if matches!(h, "0.0.0.0" | "127.0.0.1" | "localhost" | "::" | "") {
                let _ = parsed.set_host(Some(remote_host));
                let mut out = parsed.to_string();
                if let Some(f) = frag {
                    out.push('#');
                    out.push_str(f);
                }
                return out;
            }
        }
    }
    url_str.to_string()
}

fn encode_auth_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn is_dvb_transponder_scanner(raw_s: &Value) -> bool {
    let stype = raw_s
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let raw_inputs: Vec<String> = match raw_s.get("input") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    };
    let raw_outputs: Vec<String> = match raw_s.get("output") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    };

    let has_http_out = raw_outputs.iter().any(|u| {
        let lo = u.to_ascii_lowercase();
        lo.starts_with("http://") || lo.starts_with("https://")
    });

    if stype == "mpts" && !has_http_out {
        return true;
    }

    if !raw_inputs.is_empty() {
        let all_dvb_no_pnr = raw_inputs.iter().all(|u| {
            let lo = u.to_ascii_lowercase();
            lo.starts_with("dvb://") && !lo.contains("pnr=")
        });
        if all_dvb_no_pnr && !has_http_out {
            return true;
        }
    }
    false
}

/// Builds cascading failover inputs for a remote cluster stream, mirroring astrika / astrag_backend.py:
/// 1. Direct HTTP play URL on remote node with `?token=...` or `?auth=user:pass` when remote auth is enabled
/// 2. Optional fallback play URL with token/auth
/// 3. External HTTP/HTTPS outputs on remote stream (rewriting 127.0.0.1 / 0.0.0.0 -> remote host)
/// 4. Deep fallback: original HTTP/HTTPS/UDP/RTP inputs of the remote stream (never `dvb://`!)
pub fn build_cluster_stream_inputs(
    raw_s: &Value,
    rhost: &str,
    play_port: u16,
    rlogin: &str,
    rpass: &str,
    srv_type: &str,
    remote_cfg: &Value,
) -> (Vec<String>, Option<String>) {
    if is_dvb_transponder_scanner(raw_s) {
        return (Vec::new(), None);
    }

    let sid = raw_s
        .get("id")
        .or_else(|| raw_s.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if sid.is_empty() {
        return (Vec::new(), None);
    }

    let rsettings = remote_cfg.get("settings");
    let rauth = remote_cfg.get("auth");
    let rusers = remote_cfg.get("users").and_then(|v| v.as_object());

    let http_play_stream = rsettings
        .and_then(|s| s.get("http_play_stream"))
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => !matches!(s.to_ascii_lowercase().as_str(), "false" | "0" | "no"),
            Value::Number(n) => n.as_i64().unwrap_or(1) != 0,
            _ => true,
        })
        .unwrap_or(true);

    let auth_enabled = rauth
        .and_then(|a| a.get("enable"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || rsettings
            .and_then(|s| s.get("http_play_users"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || rusers.map(|u| !u.is_empty()).unwrap_or(false);

    // Build auth query matching astrika & astrag_backend.py
    let mut primary_auth_q: Option<String> = None;
    let mut fallback_auth_q: Option<String> = None;

    if auth_enabled {
        let mut user_tok: Option<String> = None;
        let mut any_tok: Option<String> = None;
        if let Some(umap) = rusers {
            if !rlogin.is_empty() {
                if let Some(uobj) = umap.get(rlogin).and_then(|v| v.as_object()) {
                    if let Some(t) = uobj.get("token").and_then(|v| v.as_str()) {
                        if !t.trim().is_empty() {
                            user_tok = Some(t.trim().to_string());
                        }
                    }
                }
            }
            for (_uname, uval) in umap {
                if let Some(uobj) = uval.as_object() {
                    let enabled = uobj.get("enable").and_then(|v| v.as_bool()).unwrap_or(true);
                    if enabled {
                        if let Some(t) = uobj.get("token").and_then(|v| v.as_str()) {
                            if !t.trim().is_empty() {
                                any_tok = Some(t.trim().to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let Some(tok) = user_tok {
            primary_auth_q = Some(format!("?token={}", encode_auth_component(&tok)));
        } else if !rlogin.is_empty() && !rpass.is_empty() {
            primary_auth_q = Some(format!(
                "?auth={}:{}",
                encode_auth_component(rlogin),
                encode_auth_component(rpass)
            ));
            if let Some(tok) = any_tok {
                fallback_auth_q = Some(format!("?token={}", encode_auth_component(&tok)));
            }
        } else if let Some(tok) = any_tok {
            primary_auth_q = Some(format!("?token={}", encode_auth_component(&tok)));
        }
    }

    let mut urls: Vec<String> = Vec::new();
    let mut push_unique = |u: String| {
        if !u.is_empty() && !urls.contains(&u) {
            urls.push(u);
        }
    };

    let is_streamflow = srv_type == "streamflow" || srv_type == "flussonic";
    if is_streamflow {
        let q = primary_auth_q.as_deref().unwrap_or("");
        push_unique(format!("http://{}:{}/{}/mpegts{}", rhost, play_port, sid, q));
        push_unique(format!("http://{}:{}/{}/index.m3u8{}", rhost, play_port, sid, q));
    } else if http_play_stream {
        let q = primary_auth_q.as_deref().unwrap_or("");
        push_unique(format!("http://{}:{}/play/{}{}", rhost, play_port, sid, q));
        if let Some(ref fq) = fallback_auth_q {
            push_unique(format!("http://{}:{}/play/{}{}", rhost, play_port, sid, fq));
        }
    }

    // External HTTP/HTTPS outputs on remote stream
    if let Some(outs) = raw_s.get("output").and_then(|v| v.as_array()) {
        for o in outs {
            if let Some(os) = o.as_str() {
                let trimmed = os.trim();
                let lo = trimmed.to_ascii_lowercase();
                if lo.starts_with("http://") || lo.starts_with("https://") {
                    push_unique(rewrite_remote_url_host(trimmed, rhost));
                }
            }
        }
    }

    // Deep fallback: original HTTP/HTTPS/HLS/UDP/RTP inputs of the remote stream (skip dvb://, file://, etc.)
    if let Some(ins) = raw_s.get("input").and_then(|v| v.as_array()) {
        for inp in ins {
            if let Some(is) = inp.as_str() {
                let trimmed = is.trim();
                let lo = trimmed.to_ascii_lowercase();
                if lo.starts_with("http://")
                    || lo.starts_with("https://")
                    || lo.starts_with("hls://")
                    || lo.starts_with("hlss://")
                    || lo.starts_with("udp://")
                    || lo.starts_with("rtp://")
                {
                    push_unique(rewrite_remote_url_host(trimmed, rhost));
                }
            }
        }
    }

    (urls, primary_auth_q)
}

pub fn detect_remote_hls_enabled(rcfg: &Value) -> bool {
    rcfg.get("settings")
        .and_then(|s| s.get("http_play_hls"))
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
            _ => false,
        })
        .unwrap_or(false)
}

/// Fetches remote cluster node configuration from Astra Cesbo, AstraG, Astrika, or StreamFlow Aria.
pub async fn fetch_remote_node_config(
    client: &Client,
    srv: &ClusterServer,
    cluster_key: &str,
) -> Result<(Value, String), String> {
    let host = srv.host.trim();
    let port = if srv.port == 0 { 8000 } else { srv.port };
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static("StreamFlowAria-Rust/5.0"),
    );
    if !srv.login.trim().is_empty() {
        let creds = format!("{}:{}", srv.login.trim(), srv.password);
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        if let Ok(hv) = reqwest::header::HeaderValue::from_str(&format!("Basic {}", b64)) {
            headers.insert(reqwest::header::AUTHORIZATION, hv);
        }
    }
    if !cluster_key.trim().is_empty() {
        if let Ok(hv) = reqwest::header::HeaderValue::from_str(cluster_key.trim()) {
            headers.insert("X-Cluster-Key", hv);
        }
    }

    let prefer_sf = matches!(
        srv.srv_type.to_ascii_lowercase().as_str(),
        "streamflow" | "flussonic"
    );
    let mut last_err = "Unreachable".to_string();

    // 1. Try Astra Cesbo / AstraG / Astrika POST /control/ {"cmd":"load"}
    if !prefer_sf {
        let ctl_url = format!("http://{}:{}/control/", host, port);
        match client
            .post(&ctl_url)
            .headers(headers.clone())
            .timeout(Duration::from_secs(6))
            .json(&json!({"cmd": "load"}))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(v) = resp.json::<Value>().await {
                    if v.get("make_stream").is_some() {
                        let detected = if v.get("settings").and_then(|s| s.get("http_play_hls")).is_some() {
                            "astrika/astrag".to_string()
                        } else {
                            "astra".to_string()
                        };
                        return Ok((v, detected));
                    }
                }
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }

    // 2. Try StreamFlow Aria / Flussonic API v3
    for path in ["/api/v3/cluster/streams", "/streamer/api/v3/streams"] {
        let url = format!("http://{}:{}{}", host, port, path);
        match client
            .get(&url)
            .headers(headers.clone())
            .timeout(Duration::from_secs(6))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v.get("streams").and_then(|x| x.as_array()) {
                        let mut make_stream = Vec::with_capacity(arr.len());
                        for item in arr {
                            let Some(name) = item.get("name").and_then(|x| x.as_str()) else {
                                continue;
                            };
                            let title = item
                                .get("title")
                                .and_then(|x| x.as_str())
                                .unwrap_or(name);
                            let disabled = item
                                .get("disabled")
                                .and_then(|x| x.as_bool())
                                .unwrap_or(false);
                            let inputs = item
                                .get("inputs")
                                .cloned()
                                .unwrap_or_else(|| json!([]));
                            let outputs = item
                                .get("output")
                                .cloned()
                                .unwrap_or_else(|| json!([]));
                            make_stream.push(json!({
                                "id": name,
                                "name": title,
                                "enable": !disabled,
                                "input": inputs,
                                "output": outputs
                            }));
                        }
                        let synthetic = json!({
                            "settings": { "http_play_port": port, "http_play_stream": true, "http_play_hls": true },
                            "make_stream": make_stream
                        });
                        return Ok((synthetic, "streamflow".to_string()));
                    }
                }
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }

    // 3. Fallback if prefer_sf failed: try /control/ anyway
    if prefer_sf {
        let ctl_url = format!("http://{}:{}/control/", host, port);
        if let Ok(resp) = client
            .post(&ctl_url)
            .headers(headers)
            .timeout(Duration::from_secs(6))
            .json(&json!({"cmd": "load"}))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if v.get("make_stream").is_some() {
                        return Ok((v, "astra".to_string()));
                    }
                }
            }
        }
    }

    Err(last_err)
}

pub struct ClusterApplyOutput {
    pub streams: Vec<StreamConfig>,
    pub aliases: HashMap<String, String>,
    pub cluster_meta: HashMap<String, ClusterStreamMeta>,
}

/// Merges cached remote cluster node configs into local streams:
/// - Attaches matching remote channels as automatic backup inputs to local channels (case/font/homoglyph insensitive)
/// - Creates clean standalone cluster relay streams (On-Demand Relay by default, no `[Node-1]` prefix in title)
/// - Preserves any runtime user overrides (e.g. `audio_track`, `enabled`) on cluster streams across 45s syncs
pub fn apply_cluster_cache(
    existing_streams: &[StreamConfig],
    servers: &[ClusterServer],
    cluster_cache: &HashMap<String, Value>,
    cluster_overrides: &HashMap<String, (Option<String>, Option<bool>)>,
) -> ClusterApplyOutput {
    let cluster_hosts: HashSet<String> = servers
        .iter()
        .map(|s| s.host.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    let mut local_streams: Vec<StreamConfig> = Vec::new();
    for s in existing_streams {
        if s._cluster_host.is_some() {
            continue;
        }
        let mut sc = s.clone();
        let auto_set: HashSet<&str> = sc._cluster_auto_inputs.iter().map(|x| x.as_str()).collect();
        let orig_inputs: Vec<String> = sc
            .inputs
            .iter()
            .filter(|u| {
                let t = u.trim();
                !t.is_empty()
                    && !auto_set.contains(t)
                    && !t.to_ascii_lowercase().starts_with("dvb://")
            })
            .cloned()
            .collect();

        // Remove stale previously auto-attached URLs pointing to cluster hosts so fresh auth URLs attach cleanly
        let cleaned_inputs: Vec<String> = orig_inputs
            .into_iter()
            .filter(|u| {
                if let Ok(parsed) = Url::parse(u.split('#').next().unwrap_or(u)) {
                    if let Some(h) = parsed.host_str() {
                        if cluster_hosts.contains(&h.to_ascii_lowercase()) {
                            return false;
                        }
                    }
                }
                true
            })
            .collect();

        sc.inputs = cleaned_inputs;
        sc._cluster_auto_inputs.clear();
        sc._cluster_backups.clear();
        local_streams.push(sc);
    }

    let mut used_ids: HashSet<String> = local_streams.iter().map(|s| s.name.clone()).collect();

    // Index local channels by normalized match keys (ID + Title + suffix-stripped aliases)
    let mut local_by_key: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, s) in local_streams.iter().enumerate() {
        for cand in [&s.name, &s.title] {
            for nk in channel_match_keys(cand) {
                let entry = local_by_key.entry(nk).or_default();
                if !entry.contains(&idx) {
                    entry.push(idx);
                }
            }
        }
    }

    let mut cluster_streams: Vec<StreamConfig> = Vec::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut cluster_meta: HashMap<String, ClusterStreamMeta> = HashMap::new();

    for (idx, srv) in servers.iter().enumerate() {
        if !srv.enabled || srv.host.trim().is_empty() {
            continue;
        }
        let rhost = srv.host.trim();
        let rport = if srv.port == 0 { 8000 } else { srv.port };
        let host_port = format!("{}:{}", rhost, rport);
        let Some(rcfg) = cluster_cache.get(&host_port) else {
            continue;
        };

        let srv_name = if srv.name.trim().is_empty() {
            rhost.to_string()
        } else {
            srv.name.trim().to_string()
        };
        let srv_mode = srv.import_mode.trim();
        let srv_type = srv.srv_type.trim().to_ascii_lowercase();

        let play_port = rcfg
            .get("settings")
            .and_then(|s| s.get("http_play_port"))
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .map(|v| v as u16)
            .or(srv.play_port)
            .unwrap_or(rport);

        let remote_hls = detect_remote_hls_enabled(rcfg);

        let Some(arr) = rcfg.get("make_stream").and_then(|v| v.as_array()) else {
            continue;
        };
        for raw_s in arr {
            if !raw_s.get("enable").and_then(|v| v.as_bool()).unwrap_or(true) {
                continue;
            }
            let orig_id = raw_s
                .get("id")
                .or_else(|| raw_s.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let orig_id_clean = sanitize_stream_id_underscore(orig_id);
            if orig_id_clean.is_empty() {
                continue;
            }
            let raw_title = raw_s
                .get("name")
                .or_else(|| raw_s.get("title"))
                .and_then(|v| v.as_str())
                .unwrap_or(orig_id);
            let display_title = {
                let clean = strip_node_prefix(raw_title);
                if clean.is_empty() {
                    orig_id.to_string()
                } else {
                    clean
                }
            };

            let (c_inputs, auth_q) = build_cluster_stream_inputs(
                raw_s,
                rhost,
                play_port,
                srv.login.trim(),
                &srv.password,
                &srv_type,
                rcfg,
            );
            if c_inputs.is_empty() {
                continue;
            }

            // Attach primary cluster URL as automatic failover backup to any name-matching local channel
            let mut matched_local_indices: Vec<usize> = Vec::new();
            for cand in [orig_id, &orig_id_clean, &display_title] {
                for nk in channel_match_keys(cand) {
                    if let Some(list) = local_by_key.get(&nk) {
                        for &li in list {
                            if !matched_local_indices.contains(&li) {
                                matched_local_indices.push(li);
                            }
                        }
                    }
                }
            }

            let primary_url = c_inputs[0].clone();
            for li in matched_local_indices {
                let ls = &mut local_streams[li];
                if !ls.inputs.contains(&primary_url) {
                    ls.inputs.push(primary_url.clone());
                    ls._cluster_auto_inputs.push(primary_url.clone());
                }
                ls._cluster_backups.push(ClusterBackupRef {
                    server: srv_name.clone(),
                    host_port: host_port.clone(),
                    remote_id: orig_id.to_string(),
                    url: primary_url.clone(),
                });
            }

            // Conflict-free ID assignment
            let cid = if !used_ids.contains(&orig_id_clean) {
                orig_id_clean.clone()
            } else {
                let mut cand = format!("c{}_{}", idx + 1, orig_id_clean);
                let mut suffix = 2usize;
                while used_ids.contains(&cand) {
                    cand = format!("c{}_{}_{}", idx + 1, orig_id_clean, suffix);
                    suffix += 1;
                }
                cand
            };
            used_ids.insert(cid.clone());

            aliases.entry(orig_id_clean.clone()).or_insert_with(|| cid.clone());
            aliases.entry(orig_id.to_string()).or_insert_with(|| cid.clone());
            aliases.insert(format!("c{}_{}", idx + 1, orig_id_clean), cid.clone());
            aliases.insert(format!("cluster/{}/{}", host_port, orig_id), cid.clone());
            aliases.insert(format!("cluster/{}/{}", rhost, orig_id), cid.clone());
            aliases.insert(format!("cluster/{}/{}", srv_name, orig_id), cid.clone());
            aliases.insert(format!("cluster/c{}/{}", idx + 1, orig_id), cid.clone());

            cluster_meta.insert(
                cid.clone(),
                ClusterStreamMeta {
                    host_port: host_port.clone(),
                    remote_host: rhost.to_string(),
                    play_port,
                    orig_id: orig_id.to_string(),
                    auth_query: auth_q,
                    remote_hls_enabled: remote_hls,
                },
            );

            let (ov_audio, ov_enabled) = cluster_overrides
                .get(&cid)
                .cloned()
                .unwrap_or((None, None));

            let audio_track = ov_audio.unwrap_or_else(|| {
                raw_s
                    .get("audio_track")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0")
                    .to_string()
            });
            let enabled = ov_enabled.unwrap_or(true);

            cluster_streams.push(StreamConfig {
                name: cid,
                title: display_title,
                description: String::new(),
                mode: if srv_mode == "stream" {
                    "stream".to_string()
                } else {
                    "ondemand".to_string()
                },
                quality: "best".to_string(),
                engine: "astrag".to_string(),
                audio_track,
                buffer_mode: "30s".to_string(),
                user_agent: raw_s
                    .get("user_agent")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                enabled,
                inputs: c_inputs,
                source_timeout: 20,
                clients_timeout: 25,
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
                _cluster_host: Some(host_port.clone()),
                _cluster_srv_name: Some(srv_name.clone()),
                _cluster_orig_id: Some(orig_id.to_string()),
                _cluster_type: Some(if srv_type.is_empty() {
                    "astrag".to_string()
                } else {
                    srv_type.clone()
                }),
                _cluster_auto_inputs: Vec::new(),
                _cluster_backups: Vec::new(),
            });
        }
    }

    local_streams.extend(cluster_streams);
    ClusterApplyOutput {
        streams: local_streams,
        aliases,
        cluster_meta,
    }
}

pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_dvb_scanner_and_builds_auth_query() {
        let rcfg = json!({
            "settings": { "http_play_stream": true },
            "auth": { "enable": true },
            "users": {
                "testuser": { "enable": true, "token": "temporarytest" }
            }
        });
        let scanner = json!({
            "id": "11823RH",
            "name": "11823RH",
            "enable": true,
            "input": ["dvb://a001#cas"],
            "output": ["srt://eno1.60@:18002"]
        });
        let (in_scan, _) = build_cluster_stream_inputs(&scanner, "195.189.62.152", 8002, "admin", "12dbpbn90", "auto", &rcfg);
        assert!(in_scan.is_empty(), "DVB transponder scanner without pnr= must be ignored");

        let real_ch = json!({
            "id": "a00s",
            "name": "МАТЧ! ФУТБОЛ 2 HD",
            "enable": true,
            "input": ["dvb://a001#pnr=1401&cam=NTV02"]
        });
        let (in_ch, auth_q) = build_cluster_stream_inputs(&real_ch, "195.189.62.152", 8002, "admin", "12dbpbn90", "auto", &rcfg);
        assert_eq!(in_ch.len(), 2);
        assert_eq!(in_ch[0], "http://195.189.62.152:8002/play/a00s?auth=admin:12dbpbn90");
        assert_eq!(in_ch[1], "http://195.189.62.152:8002/play/a00s?token=temporarytest");
        assert_eq!(auth_q.as_deref(), Some("?auth=admin:12dbpbn90"));
        assert!(!in_ch.iter().any(|u| u.starts_with("dvb://")));
    }

    #[test]
    fn matches_channel_names_across_case_and_hd_suffix() {
        assert_eq!(normalize_channel_match_key("Боец"), normalize_channel_match_key("БОЕЦ"));
        let remote_keys = channel_match_keys("МАТЧ! БОЕЦ HD");
        let local_keys = channel_match_keys("матч боец");
        assert!(remote_keys.iter().any(|k| local_keys.contains(k)));
        assert_eq!(strip_node_prefix("[Node-1] МАТЧ! ФУТБОЛ 2 HD"), "МАТЧ! ФУТБОЛ 2 HD");
    }
}
