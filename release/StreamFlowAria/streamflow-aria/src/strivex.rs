//! Strivex 1.4.27 Integration Module for StreamFlow Aria (Rust Edition)
//!
//! Provides native, zero-Python implementations of:
//! 1. EPG — Electronic Program Guide (XMLTV import/export, HTTP/gzip fetch, live/upcoming queries)
//! 2. DRM / Encryption — ClearKey (JWK license), HLS AES-128 (real AES-128-CBC segment encryption + key delivery), FFmpeg DRM status & args
//! 3. Capture Devices — Linux DVB (`/dev/dvb/adapter*`), V4L2 (`/dev/video*`), and Blackmagic DeckLink scanner & capture lifecycle

use crate::config::StreamConfig;
use aes::Aes128;
use base64::Engine as _;
use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

pub const BTBN_PIN_VERSION: &str = "8.1.3";
pub const BTBN_PIN_AMD64_URL: &str = "https://github.com/BtbN/FFmpeg-Builds/releases/download/autobuild-2026-09-30-13-08/ffmpeg-n8.1.3-9-g29e619e767-linux64-gpl-8.1.tar.xz";
pub const BTBN_PIN_AMD64_SHA256: &str = "97ce978979194b5cf7e06a5e68020dbdaa7a4f3294c5452b6a1bc347100dbb79";
pub const BTBN_PIN_ARM64_URL: &str = "https://github.com/BtbN/FFmpeg-Builds/releases/download/autobuild-2026-09-30-13-08/ffmpeg-n8.1.3-9-g29e619e767-linuxarm64-gpl-8.1.tar.xz";
pub const BTBN_PIN_ARM64_SHA256: &str = "10523d1e0be6b3ce62a9708cc50815c4b5eb5f36ae147fbe2afeecda6f2d6845";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex_16() -> String {
    let mut buf = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/* ============================================================================
 * 1. EPG — Electronic Program Guide (XMLTV Import, Query & Export)
 * ============================================================================ */

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EpgProgramme {
    pub start_ts: i64,
    pub stop_ts: i64,
    pub title: String,
    pub desc: String,
    pub category: String,
    pub lang: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EpgChannel {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub programmes: Vec<EpgProgramme>,
}

pub struct EpgManager {
    pub epg_dir: PathBuf,
    pub channels: RwLock<BTreeMap<String, EpgChannel>>,
    pub last_update: RwLock<Option<i64>>,
    pub source_url: RwLock<String>,
}

impl EpgManager {
    pub fn new(epg_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&epg_dir);
        let mgr = Self {
            epg_dir: epg_dir.clone(),
            channels: RwLock::new(BTreeMap::new()),
            last_update: RwLock::new(None),
            source_url: RwLock::new(String::new()),
        };
        let default_xml = epg_dir.join("epg.xmltv");
        if default_xml.is_file() {
            let _ = mgr.load_from_file(&default_xml);
        }
        mgr
    }

    #[allow(dead_code)]
    pub fn add_channel(&self, channel_id: &str, name: &str, icon: &str) {
        if channel_id.trim().is_empty() {
            return;
        }
        let mut chs = self.channels.write();
        let entry = chs
            .entry(channel_id.to_string())
            .or_insert_with(|| EpgChannel {
                id: channel_id.to_string(),
                name: if name.trim().is_empty() {
                    channel_id.to_string()
                } else {
                    name.to_string()
                },
                icon: icon.to_string(),
                programmes: Vec::new(),
            });
        if !name.trim().is_empty() && entry.name == entry.id {
            entry.name = name.to_string();
        }
        if !icon.trim().is_empty() && entry.icon.is_empty() {
            entry.icon = icon.to_string();
        }
    }

    pub fn load_from_file(&self, path: &Path) -> Result<usize, String> {
        let raw = fs::read(path).map_err(|e| format!("Failed to read EPG file: {}", e))?;
        self.load_from_bytes(&raw)
    }

    pub fn load_from_bytes(&self, raw: &[u8]) -> Result<usize, String> {
        // Transparently decompress gzipped XMLTV (.xml.gz)
        let xml_str = if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
            let mut dec = GzDecoder::new(raw);
            let mut s = String::new();
            dec.read_to_string(&mut s)
                .map_err(|e| format!("Failed to gunzip XMLTV: {}", e))?;
            s
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        self.load_from_xmltv_str(&xml_str)
    }

    pub fn load_from_xmltv_str(&self, xml: &str) -> Result<usize, String> {
        let parsed = parse_xmltv(xml)?;
        let count = parsed.len();
        *self.channels.write() = parsed;
        *self.last_update.write() = Some(now_unix());
        Ok(count)
    }

    /// Generates a ready-to-test XMLTV schedule for existing streams (or sample channels if none exist).
    pub fn generate_sample_xmltv(&self, stream_list: &[(String, String)]) -> usize {
        let now = now_unix();
        let hour_floor = now - (now % 3600);
        let items: Vec<(String, String)> = if stream_list.is_empty() {
            vec![
                ("first_hd".to_string(), "Первый канал HD".to_string()),
                ("match_hd".to_string(), "Матч ТВ HD".to_string()),
                ("news_24".to_string(), "Новости 24".to_string()),
            ]
        } else {
            stream_list.iter().take(30).cloned().collect()
        };

        let sample_titles = [
            ("Утренний эфир", "Новости, аналитика и прямой эфир студии", "Новости"),
            ("Документальный цикл", "Специальный выпуск и интервью экспертов", "Документальное"),
            ("Дневной выпуск новостей", "Главные события дня в прямом эфире", "Новости"),
            ("Прямая трансляция", "Спортивные и культурные события в HD качестве", "Спорт"),
            ("Вечернее кино", "Художественный фильм в высоком разрешении", "Кино"),
            ("Итоги дня", "Подробный разбор ключевых событий", "Аналитика"),
        ];

        let mut map = BTreeMap::new();
        for (id, title) in items {
            let mut progs = Vec::new();
            for h in 0..12i64 {
                let (pt, pd, pc) = sample_titles[(h as usize) % sample_titles.len()];
                progs.push(EpgProgramme {
                    start_ts: hour_floor + (h - 1) * 3600,
                    stop_ts: hour_floor + h * 3600,
                    title: format!("{} — {}", pt, title),
                    desc: pd.to_string(),
                    category: pc.to_string(),
                    lang: "ru".to_string(),
                });
            }
            map.insert(
                id.clone(),
                EpgChannel {
                    id,
                    name: title,
                    icon: String::new(),
                    programmes: progs,
                },
            );
        }
        let count = map.len();
        *self.channels.write() = map;
        *self.last_update.write() = Some(now);
        let _ = self.export_xmltv_to_path(&self.epg_dir.join("epg.xmltv"));
        count
    }

    pub fn get_all_channels(&self) -> Vec<Value> {
        let now = now_unix();
        self.channels
            .read()
            .values()
            .map(|ch| {
                let cur = ch
                    .programmes
                    .iter()
                    .find(|p| p.start_ts <= now && p.stop_ts >= now)
                    .map(|p| p.title.clone())
                    .unwrap_or_default();
                json!({
                    "id": ch.id,
                    "name": ch.name,
                    "icon": ch.icon,
                    "programmes_count": ch.programmes.len(),
                    "current_title": cur,
                })
            })
            .collect()
    }

    pub fn get_programmes_for_channel(
        &self,
        channel_id: &str,
        from_ts: Option<i64>,
        to_ts: Option<i64>,
    ) -> Vec<Value> {
        let chs = self.channels.read();
        let Some(ch) = chs.get(channel_id) else {
            return Vec::new();
        };
        let now = from_ts.unwrap_or_else(now_unix);
        let end = to_ts.unwrap_or(now + 7 * 86400);
        let mut list: Vec<&EpgProgramme> = ch
            .programmes
            .iter()
            .filter(|p| p.start_ts <= end && p.stop_ts >= now)
            .collect();
        list.sort_by_key(|p| p.start_ts);
        list.into_iter().map(programme_to_json).collect()
    }

    pub fn get_current_programme(&self, channel_id: &str) -> Option<Value> {
        let now = now_unix();
        let chs = self.channels.read();
        let ch = chs.get(channel_id)?;
        ch.programmes
            .iter()
            .find(|p| p.start_ts <= now && p.stop_ts >= now)
            .map(programme_to_json)
    }

    pub fn get_upcoming(&self, channel_id: &str, limit: usize) -> Vec<Value> {
        let now = now_unix();
        let chs = self.channels.read();
        let Some(ch) = chs.get(channel_id) else {
            return Vec::new();
        };
        let mut list: Vec<&EpgProgramme> = ch
            .programmes
            .iter()
            .filter(|p| p.stop_ts >= now)
            .collect();
        list.sort_by_key(|p| p.start_ts);
        list.into_iter().take(limit).map(programme_to_json).collect()
    }

    pub fn export_xmltv_string(&self) -> String {
        let chs = self.channels.read();
        let mut out = String::with_capacity(4096);
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.push_str("<tv source-info-name=\"StreamFlow Aria EPG\" generator-info-name=\"StreamFlow Aria\">\n");

        for ch in chs.values() {
            out.push_str(&format!("  <channel id=\"{}\">\n", xml_escape(&ch.id)));
            out.push_str(&format!(
                "    <display-name lang=\"ru\">{}</display-name>\n",
                xml_escape(&ch.name)
            ));
            if !ch.icon.is_empty() {
                out.push_str(&format!("    <icon src=\"{}\" />\n", xml_escape(&ch.icon)));
            }
            out.push_str("  </channel>\n");
        }

        for ch in chs.values() {
            for p in &ch.programmes {
                let lang = if p.lang.is_empty() { "ru" } else { &p.lang };
                out.push_str(&format!(
                    "  <programme channel=\"{}\" start=\"{}\" stop=\"{}\">\n",
                    xml_escape(&ch.id),
                    format_xmltv_time(p.start_ts),
                    format_xmltv_time(p.stop_ts),
                ));
                out.push_str(&format!(
                    "    <title lang=\"{}\">{}</title>\n",
                    xml_escape(lang),
                    xml_escape(&p.title)
                ));
                if !p.desc.is_empty() {
                    out.push_str(&format!(
                        "    <desc lang=\"{}\">{}</desc>\n",
                        xml_escape(lang),
                        xml_escape(&p.desc)
                    ));
                }
                if !p.category.is_empty() {
                    out.push_str(&format!(
                        "    <category lang=\"{}\">{}</category>\n",
                        xml_escape(lang),
                        xml_escape(&p.category)
                    ));
                }
                out.push_str("  </programme>\n");
            }
        }

        out.push_str("</tv>\n");
        out
    }

    pub fn export_xmltv_to_path(&self, output_path: &Path) -> Result<String, String> {
        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let xml = self.export_xmltv_string();
        fs::write(output_path, xml.as_bytes()).map_err(|e| e.to_string())?;
        Ok(output_path.to_string_lossy().into_owned())
    }
}

fn programme_to_json(p: &EpgProgramme) -> Value {
    json!({
        "start": format_iso8601_utc(p.start_ts),
        "stop": format_iso8601_utc(p.stop_ts),
        "start_ts": p.start_ts,
        "stop_ts": p.stop_ts,
        "title": p.title,
        "desc": p.desc,
        "category": p.category,
        "lang": p.lang,
    })
}

/* ---------------- Civil calendar / XMLTV time utilities (zero-dep) ---------------- */

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m64 = m as u64;
    let d64 = d as u64;
    let doy = (153 * (if m64 > 2 { m64 - 3 } else { m64 + 9 }) + 2) / 5 + d64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

pub fn parse_xmltv_time(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 14 {
        return None;
    }
    let digits = &s[..14];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = digits[0..4].parse().ok()?;
    let month: u32 = digits[4..6].parse().ok()?;
    let day: u32 = digits[6..8].parse().ok()?;
    let hour: i64 = digits[8..10].parse().ok()?;
    let min: i64 = digits[10..12].parse().ok()?;
    let sec: i64 = digits[12..14].parse().ok()?;
    let days = days_from_civil(year, month.clamp(1, 12), day.clamp(1, 31));
    let mut ts = days * 86400 + hour * 3600 + min * 60 + sec;

    let rest = s[14..].trim();
    if rest.len() >= 5 {
        let sign = match rest.as_bytes()[0] {
            b'+' => Some(1i64),
            b'-' => Some(-1i64),
            _ => None,
        };
        if let Some(sgn) = sign {
            if let (Ok(oh), Ok(om)) = (rest[1..3].parse::<i64>(), rest[3..5].parse::<i64>()) {
                ts -= sgn * (oh * 3600 + om * 60);
            }
        }
    }
    Some(ts)
}

pub fn parse_iso8601_or_unix(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    // Accept YYYY-MM-DDTHH:MM:SS...
    if s.len() >= 19 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' {
        let year: i64 = s[0..4].parse().ok()?;
        let month: u32 = s[5..7].parse().ok()?;
        let day: u32 = s[8..10].parse().ok()?;
        let hour: i64 = s[11..13].parse().ok()?;
        let min: i64 = s[14..16].parse().ok()?;
        let sec: i64 = s[17..19].parse().ok()?;
        return Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec);
    }
    parse_xmltv_time(s)
}

pub fn format_xmltv_time(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let rem = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{:04}{:02}{:02}{:02}{:02}{:02} +0000", y, m, d, h, mi, s)
}

pub fn format_iso8601_utc(ts: i64) -> String {
    let days = ts.div_euclid(86400);
    let rem = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, mi, s)
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    let mut t = s.trim().to_string();
    if let Some(inner) = t.strip_prefix("<![CDATA[").and_then(|x| x.strip_suffix("]]>")) {
        return inner.to_string();
    }
    if !t.contains('&') {
        return t;
    }
    t = t
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    t
}

fn extract_attr(tag_head: &str, attr: &str) -> Option<String> {
    let bytes = tag_head.as_bytes();
    let needle = format!("{}=", attr);
    let mut pos = 0;
    while let Some(idx) = tag_head[pos..].find(&needle) {
        let abs = pos + idx;
        if abs > 0 {
            let prev = bytes[abs - 1];
            if !prev.is_ascii_whitespace() {
                pos = abs + 1;
                continue;
            }
        }
        let val_start = abs + needle.len();
        if val_start >= bytes.len() {
            return None;
        }
        let q = bytes[val_start];
        if q == b'"' || q == b'\'' {
            if let Some(end_rel) = tag_head[val_start + 1..].find(q as char) {
                return Some(xml_unescape(&tag_head[val_start + 1..val_start + 1 + end_rel]));
            }
        }
        pos = abs + 1;
    }
    None
}

fn extract_child_text(block: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{}", tag);
    let close_tag = format!("</{}>", tag);
    let mut pos = 0;
    while let Some(idx) = block[pos..].find(&open_prefix) {
        let abs = pos + idx;
        let after = abs + open_prefix.len();
        if after < block.len() {
            let next_b = block.as_bytes()[after];
            if next_b != b'>' && !next_b.is_ascii_whitespace() && next_b != b'/' {
                pos = after;
                continue;
            }
        }
        let Some(gt_rel) = block[after..].find('>') else {
            return None;
        };
        if gt_rel > 0 && block.as_bytes()[after + gt_rel - 1] == b'/' {
            pos = after + gt_rel + 1;
            continue;
        }
        let content_start = after + gt_rel + 1;
        let Some(end_rel) = block[content_start..].find(&close_tag) else {
            return None;
        };
        return Some(xml_unescape(&block[content_start..content_start + end_rel]));
    }
    None
}

fn extract_child_attr(block: &str, tag: &str, attr: &str) -> Option<String> {
    let open_prefix = format!("<{}", tag);
    let mut pos = 0;
    while let Some(idx) = block[pos..].find(&open_prefix) {
        let abs = pos + idx;
        let after = abs + open_prefix.len();
        if after < block.len() {
            let next_b = block.as_bytes()[after];
            if next_b != b'>' && !next_b.is_ascii_whitespace() && next_b != b'/' {
                pos = after;
                continue;
            }
        }
        let Some(gt_rel) = block[after..].find('>') else {
            return None;
        };
        let head = &block[after..after + gt_rel];
        if let Some(v) = extract_attr(head, attr) {
            return Some(v);
        }
        pos = after + gt_rel + 1;
    }
    None
}

pub fn parse_xmltv(xml: &str) -> Result<BTreeMap<String, EpgChannel>, String> {
    if !xml.contains("<tv") && !xml.contains("<channel") && !xml.contains("<programme") {
        return Err("Not a valid XMLTV document".to_string());
    }
    let mut channels: BTreeMap<String, EpgChannel> = BTreeMap::new();

    // Parse <channel id="...">...</channel>
    let mut pos = 0;
    while let Some(idx) = xml[pos..].find("<channel") {
        let abs = pos + idx;
        let after = abs + "<channel".len();
        if after < xml.len() && !xml.as_bytes()[after].is_ascii_whitespace() && xml.as_bytes()[after] != b'>' {
            pos = after;
            continue;
        }
        let Some(gt_rel) = xml[after..].find('>') else {
            break;
        };
        let head = &xml[after..after + gt_rel];
        let body_start = after + gt_rel + 1;
        let Some(close_rel) = xml[body_start..].find("</channel>") else {
            pos = body_start;
            continue;
        };
        let body = &xml[body_start..body_start + close_rel];
        if let Some(ch_id) = extract_attr(head, "id") {
            let name = extract_child_text(body, "display-name").unwrap_or_else(|| ch_id.clone());
            let icon = extract_child_attr(body, "icon", "src").unwrap_or_default();
            channels.insert(
                ch_id.clone(),
                EpgChannel {
                    id: ch_id,
                    name,
                    icon,
                    programmes: Vec::new(),
                },
            );
        }
        pos = body_start + close_rel + "</channel>".len();
    }

    // Parse <programme channel="..." start="..." stop="...">...</programme>
    pos = 0;
    while let Some(idx) = xml[pos..].find("<programme") {
        let abs = pos + idx;
        let after = abs + "<programme".len();
        if after < xml.len() && !xml.as_bytes()[after].is_ascii_whitespace() && xml.as_bytes()[after] != b'>' {
            pos = after;
            continue;
        }
        let Some(gt_rel) = xml[after..].find('>') else {
            break;
        };
        let head = &xml[after..after + gt_rel];
        let body_start = after + gt_rel + 1;
        let Some(close_rel) = xml[body_start..].find("</programme>") else {
            pos = body_start;
            continue;
        };
        let body = &xml[body_start..body_start + close_rel];

        if let (Some(ch_id), Some(start_s), Some(stop_s)) = (
            extract_attr(head, "channel"),
            extract_attr(head, "start"),
            extract_attr(head, "stop"),
        ) {
            if let (Some(start_ts), Some(stop_ts)) =
                (parse_xmltv_time(&start_s), parse_xmltv_time(&stop_s))
            {
                let title = extract_child_text(body, "title").unwrap_or_default();
                let desc = extract_child_text(body, "desc").unwrap_or_default();
                let category = extract_child_text(body, "category").unwrap_or_default();
                let lang = extract_attr(head, "lang")
                    .or_else(|| extract_child_attr(body, "title", "lang"))
                    .unwrap_or_else(|| "ru".to_string());

                let entry = channels.entry(ch_id.clone()).or_insert_with(|| EpgChannel {
                    id: ch_id.clone(),
                    name: ch_id,
                    icon: String::new(),
                    programmes: Vec::new(),
                });
                entry.programmes.push(EpgProgramme {
                    start_ts,
                    stop_ts,
                    title,
                    desc,
                    category,
                    lang,
                });
            }
        }
        pos = body_start + close_rel + "</programme>".len();
    }

    for ch in channels.values_mut() {
        ch.programmes.sort_by_key(|p| p.start_ts);
    }
    Ok(channels)
}

/* ============================================================================
 * 2. DRM / Encryption — ClearKey, HLS AES-128, FFmpeg DRM Integration
 * ============================================================================ */

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClearKeyEntry {
    pub kid: String,
    pub key_hex: String,
    pub created: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HlsAesSession {
    pub stream_name: String,
    pub key_hex: String,
    pub iv_hex: String,
    pub key_url: String,
    pub created: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedDrmState {
    clearkey: BTreeMap<String, ClearKeyEntry>,
    hlsaes: BTreeMap<String, HlsAesSession>,
}

pub struct DrmManager {
    pub drm_dir: PathBuf,
    pub clearkey: RwLock<BTreeMap<String, ClearKeyEntry>>,
    pub hlsaes: RwLock<BTreeMap<String, HlsAesSession>>,
    pub incoming_cache: RwLock<BTreeMap<String, (i64, String)>>,
}

impl DrmManager {
    pub fn new(drm_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(drm_dir.join("clearkey"));
        let _ = fs::create_dir_all(drm_dir.join("hlsaes"));
        let mut persisted = PersistedDrmState::default();
        let state_file = drm_dir.join("drm_state.json");
        if let Ok(txt) = fs::read_to_string(&state_file) {
            if let Ok(parsed) = serde_json::from_str::<PersistedDrmState>(&txt) {
                persisted = parsed;
            }
        }
        Self {
            drm_dir,
            clearkey: RwLock::new(persisted.clearkey),
            hlsaes: RwLock::new(persisted.hlsaes),
            incoming_cache: RwLock::new(BTreeMap::new()),
        }
    }

    fn persist(&self) {
        let state = PersistedDrmState {
            clearkey: self.clearkey.read().clone(),
            hlsaes: self.hlsaes.read().clone(),
        };
        let _ = fs::create_dir_all(&self.drm_dir);
        if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
            let _ = fs::write(self.drm_dir.join("drm_state.json"), bytes);
        }
    }

    pub fn generate_clearkey(&self, kid: Option<String>) -> ClearKeyEntry {
        let clean_kid = kid
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(random_hex_16);
        let entry = ClearKeyEntry {
            kid: clean_kid.clone(),
            key_hex: random_hex_16(),
            created: now_unix(),
        };
        self.clearkey.write().insert(clean_kid.clone(), entry.clone());
        let ck_file = self.drm_dir.join("clearkey").join(format!("{}.json", sanitize_filename(&clean_kid)));
        if let Ok(bytes) = serde_json::to_vec_pretty(&entry) {
            let _ = fs::write(ck_file, bytes);
        }
        self.persist();
        entry
    }

    pub fn delete_clearkey(&self, kid: &str) -> bool {
        let removed = self.clearkey.write().remove(kid).is_some();
        if removed {
            let ck_file = self.drm_dir.join("clearkey").join(format!("{}.json", sanitize_filename(kid)));
            let _ = fs::remove_file(ck_file);
            self.persist();
        }
        removed
    }

    pub fn get_clearkey_manifest_keys(&self) -> Vec<Value> {
        self.clearkey
            .read()
            .values()
            .map(|e| {
                let kid_b64 = hex::decode(&e.kid)
                    .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
                    .unwrap_or_else(|_| e.kid.clone());
                let key_b64 = hex::decode(&e.key_hex)
                    .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
                    .unwrap_or_else(|_| e.key_hex.clone());
                json!({
                    "kid": e.kid,
                    "key_hex": e.key_hex,
                    "kid_b64url": kid_b64,
                    "k_b64url": key_b64,
                    "created": e.created,
                    "license_url": format!("/drm/clearkey/{}", e.kid),
                })
            })
            .collect()
    }

    pub fn get_clearkey_license(&self, kid: &str) -> Option<Value> {
        let map = self.clearkey.read();
        let entry = map.get(kid)?;
        let kid_b64 = hex::decode(&entry.kid)
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            .unwrap_or_else(|_| entry.kid.clone());
        let key_b64 = hex::decode(&entry.key_hex)
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            .unwrap_or_else(|_| entry.key_hex.clone());
        Some(json!({
            "keys": [
                {
                    "kty": "oct",
                    "alg": "A128KW",
                    "kid": entry.kid,
                    "k": entry.key_hex,
                    "kid_b64url": kid_b64,
                    "k_b64url": key_b64,
                }
            ],
            "type": "temporary"
        }))
    }

    pub fn get_clearkey_license_eme(&self, kid: &str) -> Option<Value> {
        let map = self.clearkey.read();
        let entry = find_clearkey_entry(&map, kid)?;
        let kid_b64 = hex::decode(&entry.kid)
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            .unwrap_or_else(|_| entry.kid.clone());
        let key_b64 = hex::decode(&entry.key_hex)
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            .unwrap_or_else(|_| entry.key_hex.clone());
        Some(json!({
            "keys": [
                {
                    "kty": "oct",
                    "alg": "A128KW",
                    "kid": kid_b64,
                    "k": key_b64,
                }
            ],
            "type": "temporary"
        }))
    }

    pub fn match_clearkey_license_by_kids(&self, kids: &[String]) -> Value {
        let map = self.clearkey.read();
        let mut keys_out = Vec::new();
        for req_kid in kids {
            if let Some(entry) = find_clearkey_entry(&map, req_kid) {
                let kid_b64 = hex::decode(&entry.kid)
                    .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
                    .unwrap_or_else(|_| entry.kid.clone());
                let key_b64 = hex::decode(&entry.key_hex)
                    .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
                    .unwrap_or_else(|_| entry.key_hex.clone());
                keys_out.push(json!({
                    "kty": "oct",
                    "alg": "A128KW",
                    "kid": kid_b64,
                    "k": key_b64,
                }));
            }
        }
        json!({
            "keys": keys_out,
            "type": "temporary"
        })
    }

    pub fn generate_hlsaes_session(&self, stream_name: &str) -> HlsAesSession {
        let key_hex = random_hex_16();
        let iv_hex = random_hex_16();
        let key_url = format!("/drm/hls_key/{}", stream_name);
        let sess = HlsAesSession {
            stream_name: stream_name.to_string(),
            key_hex: key_hex.clone(),
            iv_hex: iv_hex.clone(),
            key_url: key_url.clone(),
            created: now_unix(),
        };
        let safe = sanitize_filename(stream_name);
        let hls_dir = self.drm_dir.join("hlsaes");
        let _ = fs::create_dir_all(&hls_dir);
        let key_path = hls_dir.join(format!("{}.key", safe));
        let keyinfo_path = hls_dir.join(format!("{}.keyinfo", safe));
        if let Ok(raw_key) = hex::decode(&key_hex) {
            let _ = fs::write(&key_path, raw_key);
        }
        let keyinfo_txt = format!("{}\n{}\n{}\n", key_url, key_path.display(), iv_hex);
        let _ = fs::write(keyinfo_path, keyinfo_txt);

        self.hlsaes
            .write()
            .insert(stream_name.to_string(), sess.clone());
        self.persist();
        sess
    }

    pub fn delete_hlsaes_session(&self, stream_name: &str) -> bool {
        let removed = self.hlsaes.write().remove(stream_name).is_some();
        if removed {
            let safe = sanitize_filename(stream_name);
            let hls_dir = self.drm_dir.join("hlsaes");
            let _ = fs::remove_file(hls_dir.join(format!("{}.key", safe)));
            let _ = fs::remove_file(hls_dir.join(format!("{}.keyinfo", safe)));
            self.persist();
        }
        removed
    }

    pub fn get_hlsaes_session(&self, stream_name: &str) -> Option<HlsAesSession> {
        self.hlsaes.read().get(stream_name).cloned()
    }

    pub fn get_all_hlsaes_sessions(&self) -> Vec<Value> {
        self.hlsaes
            .read()
            .values()
            .map(|s| {
                let safe = sanitize_filename(&s.stream_name);
                let keyinfo_path = self.drm_dir.join("hlsaes").join(format!("{}.keyinfo", safe));
                json!({
                    "stream_name": s.stream_name,
                    "key_hex": s.key_hex,
                    "iv_hex": s.iv_hex,
                    "key_url": s.key_url,
                    "keyinfo_path": keyinfo_path.display().to_string(),
                    "method": "AES-128",
                    "ext_x_key": format_ext_x_key_tag(s, ""),
                    "created": s.created,
                })
            })
            .collect()
    }

    pub fn get_hlsaes_raw_key(&self, stream_name: &str) -> Option<[u8; 16]> {
        let sess = self.get_hlsaes_session(stream_name)?;
        let raw = hex::decode(&sess.key_hex).ok()?;
        raw.try_into().ok()
    }

    /// Injects `#EXT-X-KEY:METHOD=AES-128,...` into a rendered HLS media playlist if HLS AES-128 is active for `stream_name`.
    pub fn maybe_inject_hls_key(&self, stream_name: &str, playlist: String, query_suffix: &str) -> String {
        let Some(sess) = self.get_hlsaes_session(stream_name) else {
            return playlist;
        };
        if playlist.contains("#EXT-X-KEY:") {
            return playlist;
        }
        let key_tag = format_ext_x_key_tag(&sess, query_suffix);
        let mut out = String::with_capacity(playlist.len() + key_tag.len() + 2);
        let mut inserted = false;
        for line in playlist.lines() {
            if !inserted && line.starts_with("#EXTINF:") {
                out.push_str(&key_tag);
                out.push('\n');
                inserted = true;
            }
            out.push_str(line);
            out.push('\n');
        }
        if !inserted {
            out.push_str(&key_tag);
            out.push('\n');
        }
        out
    }

    /// Encrypts an HLS `.ts` segment using AES-128-CBC with PKCS#7 padding if HLS AES-128 is enabled for `stream_name`.
    pub fn maybe_encrypt_hls_segment(&self, stream_name: &str, data: &[u8]) -> Option<Vec<u8>> {
        let sess = self.get_hlsaes_session(stream_name)?;
        encrypt_aes128_cbc(data, &sess.key_hex, &sess.iv_hex)
    }

    pub fn check_ffmpeg_drm_support(&self) -> Value {
        let ck_count = self.clearkey.read().len();
        let hls_count = self.hlsaes.read().len();
        let ff_bin = resolve_drm_ffmpeg_bin(&self.drm_dir);
        match Command::new(&ff_bin).arg("-version").output() {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let ver_line = stdout.lines().next().unwrap_or("unknown").trim().to_string();
                let lower = stdout.to_ascii_lowercase();
                let has_enc = lower.contains("encryption")
                    || lower.contains("--enable-openssl")
                    || lower.contains("--enable-gnutls")
                    || lower.contains("lib");
                let has_cenc = out.status.success() && check_ffmpeg_cenc_support(&ff_bin);
                json!({
                    "ffmpeg_available": out.status.success(),
                    "ffmpeg_bin": ff_bin,
                    "pinned_version": BTBN_PIN_VERSION,
                    "version": ver_line,
                    "drm_support": has_enc,
                    "cenc_decryption_support": has_cenc,
                    "native_rust_hls_aes128": true,
                    "clearkey_count": ck_count,
                    "hls_aes_active": hls_count,
                    "supported_types": ["clearkey", "widevine", "playready", "fairplay", "cenc", "cbcs", "sample-aes", "hlsaes"],
                })
            }
            Err(e) => json!({
                "ffmpeg_available": false,
                "ffmpeg_bin": ff_bin,
                "pinned_version": BTBN_PIN_VERSION,
                "version": "not installed",
                "drm_support": false,
                "cenc_decryption_support": false,
                "native_rust_hls_aes128": true,
                "clearkey_count": ck_count,
                "hls_aes_active": hls_count,
                "error": e.to_string(),
                "supported_types": ["clearkey", "widevine", "playready", "fairplay", "cenc", "cbcs", "sample-aes", "hlsaes"],
            }),
        }
    }

    /// Resolves the incoming decryption hex key for Widevine / PlayReady / FairPlay / ClearKey / CENC / CBCS / SAMPLE-AES
    /// using static keys, multi-key KID matching (DASH MPD + HLS M3U8), or HTTP/EME license URL with 600s cache.
    pub async fn resolve_incoming_clearkey(
        &self,
        client: &reqwest::Client,
        cfg: &StreamConfig,
        input_url: &str,
        ua: &str,
    ) -> Result<String, String> {
        let dtype = cfg.drm_type.trim().to_ascii_lowercase();
        if !is_supported_incoming_drm_type(&dtype) {
            return Err(format!("Unsupported incoming drm_type: {}", cfg.drm_type));
        }

        // Standard HLS AES-128 manifests carry their own key URI in #EXT-X-KEY when no external key is specified.
        if (dtype == "aes-128" || dtype == "hlsaes")
            && cfg.drm_key.trim().is_empty()
            && cfg.drm_keys.trim().is_empty()
            && cfg.drm_url.trim().is_empty()
        {
            return Ok(String::new());
        }

        if !cfg.drm_key.trim().is_empty() {
            let candidate = if !cfg.drm_kid.trim().is_empty() {
                format!("{}:{}", cfg.drm_kid.trim(), cfg.drm_key.trim())
            } else {
                cfg.drm_key.trim().to_string()
            };
            let hex_key = drm_key_hex(&candidate);
            if !hex_key.is_empty() {
                return Ok(hex_key);
            }
        }

        if !cfg.drm_keys.trim().is_empty() {
            let pairs = keys_in(&cfg.drm_keys);
            if !pairs.is_empty() {
                let mut kids = Vec::new();
                if !cfg.drm_kid.trim().is_empty() {
                    let hk = hex_of(cfg.drm_kid.trim());
                    if !hk.is_empty() {
                        kids.push(hk);
                    }
                }
                if pairs.len() > 1 || kids.is_empty() {
                    let manifest_kids = fetch_manifest_kids(client, input_url, ua).await;
                    for k in manifest_kids {
                        if !kids.contains(&k) {
                            kids.push(k);
                        }
                    }
                }
                let chosen = ordered_clearkey_key(&pairs, &kids);
                if !chosen.is_empty() {
                    return Ok(chosen);
                }
            }
        }

        if !cfg.drm_url.trim().is_empty() {
            let drm_url = cfg.drm_url.trim();
            if !drm_url.starts_with("http://") && !drm_url.starts_with("https://") {
                return Err("drm_url must start with http:// or https://".to_string());
            }
            let cache_key = format!("{}|{}|{}", dtype, drm_url, input_url);
            let now = now_unix();
            if let Some((ts, cached)) = self.incoming_cache.read().get(&cache_key) {
                if now - *ts < 600 && !cached.is_empty() {
                    return Ok(cached.clone());
                }
            }

            let mut kids = Vec::new();
            if !cfg.drm_kid.trim().is_empty() {
                let hk = hex_of(cfg.drm_kid.trim());
                if !hk.is_empty() {
                    kids.push(hk);
                }
            }
            for k in fetch_manifest_kids(client, input_url, ua).await {
                if !kids.contains(&k) {
                    kids.push(k);
                }
            }

            let mut resolved = String::new();

            // 1. Try GET license/key endpoint (ClearKey JWK, JSON key map, or KID:KEY text)
            let mut get_req = client.get(drm_url).timeout(std::time::Duration::from_secs(8));
            if !ua.trim().is_empty() {
                get_req = get_req.header("User-Agent", ua.trim());
            }
            if let Ok(resp) = get_req.send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        let pairs = keys_in(&text);
                        if !pairs.is_empty() {
                            resolved = ordered_clearkey_key(&pairs, &kids);
                        }
                    }
                }
            }

            // 2. Fallback to POST EME JSON request: {"kids": [...b64url], "type": "temporary", "drm": dtype}
            if resolved.is_empty() && !kids.is_empty() {
                let kids_b64: Vec<String> = kids
                    .iter()
                    .filter_map(|hk| hex::decode(hk).ok())
                    .map(|raw| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
                    .collect();
                if !kids_b64.is_empty() {
                    let payload = json!({
                        "kids": kids_b64,
                        "kids_hex": kids,
                        "type": "temporary",
                        "drm": dtype,
                    });
                    let mut post_req = client
                        .post(drm_url)
                        .json(&payload)
                        .timeout(std::time::Duration::from_secs(8));
                    if !ua.trim().is_empty() {
                        post_req = post_req.header("User-Agent", ua.trim());
                    }
                    if let Ok(resp) = post_req.send().await {
                        if resp.status().is_success() {
                            if let Ok(text) = resp.text().await {
                                let pairs = keys_in(&text);
                                if !pairs.is_empty() {
                                    resolved = ordered_clearkey_key(&pairs, &kids);
                                }
                            }
                        }
                    }
                }
            }

            if !resolved.is_empty() {
                self.incoming_cache.write().insert(cache_key, (now, resolved.clone()));
                return Ok(resolved);
            }
            return Err(format!("Failed to resolve DRM key from {}", drm_url));
        }

        if !cfg.drm_kid.trim().is_empty() {
            let map = self.clearkey.read();
            if let Some(entry) = find_clearkey_entry(&map, cfg.drm_kid.trim()) {
                return Ok(entry.key_hex.clone());
            }
        }

        Err("No DRM KID:KEY or drm_url provided (Widevine/PlayReady/FairPlay require external KID:KEY or key URL)".to_string())
    }

    /// Downloads and verifies the pinned BtbN FFmpeg 8.1.3 static GPL build (with DASH -cenc_decryption_key support) into `drm_dir/ffmpeg-drm/8.1.3`.
    pub async fn install_pinned_drm_ffmpeg(&self, client: &reqwest::Client) -> Result<Value, String> {
        let (url, expected_sha) = match std::env::consts::ARCH {
            "x86_64" => (BTBN_PIN_AMD64_URL, BTBN_PIN_AMD64_SHA256),
            "aarch64" => (BTBN_PIN_ARM64_URL, BTBN_PIN_ARM64_SHA256),
            other => {
                return Err(format!("Unsupported CPU architecture for pinned BtbN build: {}", other));
            }
        };

        let resp = client
            .get(url)
            .timeout(std::time::Duration::from_secs(180))
            .send()
            .await
            .map_err(|e| format!("Download failed: {}", e))?;
        if !resp.status().is_success() {
            return Err(format!("Download HTTP status {}", resp.status()));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading archive body: {}", e))?;

        let got_sha = hex::encode(Sha256::digest(&bytes));
        if got_sha != expected_sha {
            return Err(format!(
                "SHA-256 mismatch: expected {}, got {}",
                expected_sha, got_sha
            ));
        }

        let install_dir = self.drm_dir.join("ffmpeg-drm").join(BTBN_PIN_VERSION);
        let stage_dir = self.drm_dir.join("ffmpeg-drm").join("_stage");
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&install_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

        let archive_path = stage_dir.join("ffmpeg.tar.xz");
        fs::write(&archive_path, &bytes).map_err(|e| e.to_string())?;

        let out = tokio::process::Command::new("tar")
            .arg("-xJf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&stage_dir)
            .output()
            .await
            .map_err(|e| format!("Failed executing tar (ensure xz-utils & tar are installed): {}", e))?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr);
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(format!("tar extraction failed: {}", err_s));
        }

        let mut copied_ffmpeg = false;
        if let Ok(entries) = fs::read_dir(&stage_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    let src_ff = p.join("bin").join("ffmpeg");
                    let src_fp = p.join("bin").join("ffprobe");
                    if src_ff.is_file() {
                        let dst_ff = install_dir.join("ffmpeg");
                        fs::copy(&src_ff, &dst_ff).map_err(|e| e.to_string())?;
                        let _ = fs::set_permissions(&dst_ff, fs::Permissions::from_mode(0o755));
                        copied_ffmpeg = true;
                    }
                    if src_fp.is_file() {
                        let dst_fp = install_dir.join("ffprobe");
                        let _ = fs::copy(&src_fp, &dst_fp);
                        let _ = fs::set_permissions(&dst_fp, fs::Permissions::from_mode(0o755));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&stage_dir);

        if !copied_ffmpeg {
            return Err("Extracted archive did not contain bin/ffmpeg".to_string());
        }
        Ok(self.check_ffmpeg_drm_support())
    }
}

/* ---------------- Strivex ClearKey / DASH CENC / BtbN FFmpeg Helpers ---------------- */

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearKeyPair {
    pub kid: String,
    pub key: String,
}

pub fn is_supported_incoming_drm_type(dtype: &str) -> bool {
    matches!(
        dtype.trim().to_ascii_lowercase().as_str(),
        "" | "none"
            | "off"
            | "clearkey"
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
    )
}

/// Normalizes a 128-bit key or KID from 32-hex (`0x` optional), dashed UUID (`8-4-4-4-12`), or 22-char base64url into lowercase 32-char hex.
pub fn hex_of(val: &str) -> String {
    let mut s = val.trim().trim_matches(|c| c == '"' || c == '\'');
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }
    if s.is_empty() {
        return String::new();
    }
    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return s.to_ascii_lowercase();
    }
    // Dashed UUID 8-4-4-4-12
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
    {
        let joined = parts.concat();
        if joined.bytes().all(|b| b.is_ascii_hexdigit()) {
            return joined.to_ascii_lowercase();
        }
    }
    // Base64 / Base64URL (16 bytes -> 22..24 chars)
    let b64u = s.replace('+', "-").replace('/', "_");
    let stripped = b64u.trim_end_matches('=');
    if (21..=24).contains(&stripped.len()) {
        if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(stripped) {
            if raw.len() == 16 {
                return hex::encode(raw);
            }
        }
    }
    String::new()
}

/// Port of Strivex `drmKeyHex.js`: takes the first valid key line/token, strips optional `kid:` prefix, and normalizes to 32-char hex.
pub fn drm_key_hex(key_str: &str) -> String {
    for raw in key_str.split(['\r', '\n', ',', ';']) {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let cleaned = line
            .strip_prefix("--key")
            .or_else(|| line.strip_prefix("key="))
            .unwrap_or(line)
            .trim();
        let part = cleaned
            .rsplit_once(':')
            .map(|(_, right)| right.trim())
            .unwrap_or(cleaned);
        let h = hex_of(part);
        if !h.is_empty() {
            return h;
        }
    }
    String::new()
}

fn parse_clearkey_part(raw: &str) -> Option<ClearKeyPair> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("--key") {
        s = rest.trim();
    } else if let Some(rest) = s.strip_prefix("key=") {
        s = rest.trim();
    }
    if let Some((left, right)) = s.split_once(':') {
        let hk_left = hex_of(left);
        let hk_right = hex_of(right);
        if !hk_right.is_empty() {
            return Some(ClearKeyPair {
                kid: hk_left,
                key: hk_right,
            });
        }
        return None;
    }
    if let Some((left, right)) = s.split_once('=') {
        let hk_left = hex_of(left);
        let hk_right = hex_of(right);
        if !hk_right.is_empty() {
            return Some(ClearKeyPair {
                kid: hk_left,
                key: hk_right,
            });
        }
    }
    let hk = hex_of(s);
    if !hk.is_empty() {
        return Some(ClearKeyPair {
            kid: String::new(),
            key: hk,
        });
    }
    None
}

fn extract_pairs_from_json_value(val: &Value) -> Vec<ClearKeyPair> {
    let mut out = Vec::new();
    if let Some(arr) = val.get("keys").and_then(|v| v.as_array()) {
        for item in arr {
            let k_raw = item
                .get("k")
                .or_else(|| item.get("key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let kid_raw = item.get("kid").and_then(|v| v.as_str()).unwrap_or("");
            let k = hex_of(k_raw);
            let kid = hex_of(kid_raw);
            if !k.is_empty() {
                out.push(ClearKeyPair { kid, key: k });
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(data_val) = val.get("data") {
        let nested = extract_pairs_from_json_value(data_val);
        if !nested.is_empty() {
            return nested;
        }
    }
    if let Some(keys_obj) = val.get("keys").and_then(|v| v.as_object()) {
        for (k_raw, v_val) in keys_obj {
            if let Some(v_str) = v_val.as_str() {
                let kid = hex_of(k_raw);
                let key = hex_of(v_str);
                if !key.is_empty() {
                    out.push(ClearKeyPair { kid, key });
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(key_s) = val.get("key").or_else(|| val.get("k")).and_then(|v| v.as_str()) {
        let k = hex_of(key_s);
        let kid = val
            .get("kid")
            .and_then(|v| v.as_str())
            .map(hex_of)
            .unwrap_or_default();
        if !k.is_empty() {
            return vec![ClearKeyPair { kid, key: k }];
        }
    }
    if let Some(obj) = val.as_object() {
        for (k_raw, v_val) in obj {
            if let Some(v_str) = v_val.as_str() {
                let kid = hex_of(k_raw);
                let key = hex_of(v_str);
                if !kid.is_empty() && !key.is_empty() {
                    out.push(ClearKeyPair { kid, key });
                }
            }
        }
    }
    out
}

/// Port of Strivex `clearkey.js` `keysIn`: extracts ClearKey/Widevine/PlayReady/FairPlay key pairs from JSON EME responses, JSON key maps, or newline/comma/semicolon `kid:key` lists.
pub fn keys_in(text: &str) -> Vec<ClearKeyPair> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let out = extract_pairs_from_json_value(&val);
        if !out.is_empty() {
            return out;
        }
    }

    trimmed
        .split(['\r', '\n', ',', ';'])
        .filter_map(parse_clearkey_part)
        .collect()
}

/// Port of Strivex `clearkey.js` `orderedKey`: matches MPD `default_KID` values and swaps accidental `key:kid` order when detected.
pub fn ordered_clearkey_key(pairs: &[ClearKeyPair], kids: &[String]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let normalized: Vec<ClearKeyPair> = pairs
        .iter()
        .map(|p| {
            if !kids.is_empty()
                && !p.kid.is_empty()
                && !kids.contains(&p.kid)
                && kids.contains(&p.key)
            {
                ClearKeyPair {
                    kid: p.key.clone(),
                    key: p.kid.clone(),
                }
            } else {
                p.clone()
            }
        })
        .collect();

    for target_kid in kids {
        if let Some(hit) = normalized.iter().find(|p| !p.kid.is_empty() && &p.kid == target_kid) {
            return hit.key.clone();
        }
    }
    normalized.first().map(|p| p.key.clone()).unwrap_or_default()
}

/// Extracts `default_KID` (or `cenc:default_KID`) attributes from an MPEG-DASH `.mpd` manifest as lowercase 32-hex strings.
pub fn extract_default_kids_from_mpd(mpd_text: &str) -> Vec<String> {
    let lower = mpd_text.to_ascii_lowercase();
    let needle = "default_kid";
    let mut kids = Vec::new();
    let mut pos = 0;
    while let Some(idx) = lower[pos..].find(needle) {
        let abs = pos + idx;
        if abs > 0 {
            let prev = lower.as_bytes()[abs - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                pos = abs + needle.len();
                continue;
            }
        }
        let mut cursor = abs + needle.len();
        let bytes = mpd_text.as_bytes();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'=' {
            pos = abs + needle.len();
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }
        let q = bytes[cursor];
        if q == b'"' || q == b'\'' {
            let start = cursor + 1;
            if let Some(rel_end) = mpd_text[start..].find(q as char) {
                let raw_val = &mpd_text[start..start + rel_end];
                let hk = hex_of(raw_val);
                if !hk.is_empty() && !kids.contains(&hk) {
                    kids.push(hk);
                }
                pos = start + rel_end + 1;
                continue;
            }
        }
        pos = abs + needle.len();
    }
    kids
}

/// Extracts `KEYID=0x...` or `skd://<kid>` from HLS `#EXT-X-KEY` tags as lowercase 32-hex strings.
pub fn extract_kids_from_hls_m3u8(m3u8_text: &str) -> Vec<String> {
    let mut kids = Vec::new();
    for raw in m3u8_text.lines() {
        let line = raw.trim();
        if !line.starts_with("#EXT-X-KEY") && !line.starts_with("#EXT-X-SESSION-KEY") {
            continue;
        }
        for needle in ["KEYID=", "keyid="] {
            if let Some(idx) = line.find(needle) {
                let rest = &line[idx + needle.len()..];
                let val = rest.split(',').next().unwrap_or(rest).trim();
                let hk = hex_of(val);
                if !hk.is_empty() && !kids.contains(&hk) {
                    kids.push(hk);
                }
            }
        }
        if let Some(idx) = line.find("skd://") {
            let rest = &line[idx + 6..];
            let val = rest.split(['"', '\'', ',', '/', '?']).next().unwrap_or(rest);
            let hk = hex_of(val);
            if !hk.is_empty() && !kids.contains(&hk) {
                kids.push(hk);
            }
        }
    }
    kids
}

async fn fetch_manifest_kids(client: &reqwest::Client, input_url: &str, ua: &str) -> Vec<String> {
    if !input_url.starts_with("http://") && !input_url.starts_with("https://") {
        return Vec::new();
    }
    let mut req = client
        .get(input_url)
        .timeout(std::time::Duration::from_secs(6));
    if !ua.trim().is_empty() {
        req = req.header("User-Agent", ua.trim());
    }
    let Ok(resp) = req.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(text) = resp.text().await else {
        return Vec::new();
    };
    if is_dash_mpd_url(input_url) || text.contains("<MPD") {
        extract_default_kids_from_mpd(&text)
    } else {
        extract_kids_from_hls_m3u8(&text)
    }
}

pub fn is_dash_mpd_url(input_url: &str) -> bool {
    let lower = input_url.trim().to_ascii_lowercase();
    if lower.contains("__dash/source.mpd") {
        return true;
    }
    let base = lower
        .split(['?', '#'])
        .next()
        .unwrap_or(&lower);
    base.ends_with(".mpd")
}

/// Port of Strivex `drmArgs.js`: chooses `-cenc_decryption_key` for `.mpd` DASH inputs or `-decryption_key` otherwise.
pub fn drm_args(input_url: &str, key_str: &str) -> Vec<String> {
    let key_hex = drm_key_hex(key_str);
    if key_hex.is_empty() {
        return Vec::new();
    }
    let flag = if is_dash_mpd_url(input_url) {
        "-cenc_decryption_key"
    } else {
        "-decryption_key"
    };
    vec![flag.to_string(), key_hex]
}

/// Chooses the right FFmpeg decryption option based on input format AND the installed FFmpeg binary's capabilities.
/// On modern FFmpeg (6/7/8+, BtbN 8.1.3), DASH `.mpd` uses `-cenc_decryption_key`; on older FFmpeg 4.x/5.x or HLS fMP4/FairPlay/CBCS, `-decryption_key` is passed down to `mov`.
pub fn drm_args_for_bin(bin: &str, input_url: &str, key_str: &str) -> Vec<String> {
    let key_hex = drm_key_hex(key_str);
    if key_hex.is_empty() {
        return Vec::new();
    }
    let use_cenc_flag = is_dash_mpd_url(input_url) && check_ffmpeg_cenc_support(bin);
    let flag = if use_cenc_flag {
        "-cenc_decryption_key"
    } else {
        "-decryption_key"
    };
    vec![flag.to_string(), key_hex]
}

/// Port of Strivex `hlsaes.js` `hmacIv`: derives deterministic 16-byte IV from `HMAC-SHA256(key, segment_basename)`.
pub fn hmac_iv_for_segment(key_bytes: &[u8; 16], seg_name_or_url: &str) -> [u8; 16] {
    let no_q = seg_name_or_url
        .split(['?', '#'])
        .next()
        .unwrap_or(seg_name_or_url);
    let base = no_q.rsplit('/').next().unwrap_or(no_q);
    let mut mac = HmacSha256::new_from_slice(key_bytes).expect("HMAC can take key of any size");
    mac.update(base.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&digest[..16]);
    iv
}

/// Returns the preferred FFmpeg binary path for DRM streams (pinned BtbN 8.1.3 under `drm_dir` if present, else `ffmpeg` in PATH).
pub fn resolve_drm_ffmpeg_bin(drm_dir: &Path) -> String {
    let pinned = drm_dir
        .join("ffmpeg-drm")
        .join(BTBN_PIN_VERSION)
        .join("ffmpeg");
    if pinned.is_file() {
        return pinned.to_string_lossy().into_owned();
    }
    "ffmpeg".to_string()
}

/// Verifies whether `bin` supports `-cenc_decryption_key` on the DASH demuxer (port of Strivex `drmffmpeg.js`).
pub fn check_ffmpeg_cenc_support(bin: &str) -> bool {
    let Ok(out) = Command::new(bin)
        .args(["-hide_banner", "-h", "demuxer=dash"])
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    stdout.contains("cenc_decryption_key") || stderr.contains("cenc_decryption_key")
}


fn sanitize_filename(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn find_clearkey_entry<'a>(
    map: &'a BTreeMap<String, ClearKeyEntry>,
    kid: &str,
) -> Option<&'a ClearKeyEntry> {
    if let Some(e) = map.get(kid) {
        return Some(e);
    }
    if let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(kid.trim_end_matches('=')) {
        let hex_kid = hex::encode(decoded);
        if let Some(e) = map.get(&hex_kid) {
            return Some(e);
        }
        let lower_hex = hex_kid.to_ascii_lowercase();
        return map.values().find(|e| e.kid.eq_ignore_ascii_case(&lower_hex));
    }
    None
}

/// Exact Strivex `FfmpegDrmIntegration.build_drm_args` port
pub fn build_ffmpeg_drm_args(
    input_url: &str,
    output_url: &str,
    drm_type: &str,
    key_hex: &str,
    kid: &str,
    key_info_file: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "ffmpeg",
        "-nostdin",
        "-y",
        "-hide_banner",
        "-loglevel",
        "error",
        "-i",
        input_url,
        "-c",
        "copy",
        "-f",
        "hls",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();

    let key_info = key_info_file.unwrap_or("/dev/stdin");
    let dtype = drm_type.trim().to_ascii_lowercase();
    if dtype == "clearkey" && !key_hex.trim().is_empty() {
        let iv = if kid.trim().is_empty() {
            "00000000000000000000000000000000"
        } else {
            kid.trim()
        };
        args.extend(
            [
                "-hls_key_info_file",
                key_info,
                "-hls_enc",
                "1",
                "-hls_enc_key",
                key_hex.trim(),
                "-hls_enc_iv",
                iv,
            ]
            .into_iter()
            .map(String::from),
        );
    } else if dtype == "hlsaes" {
        args.extend(["-hls_key_info_file", key_info, "-hls_enc", "1"].into_iter().map(String::from));
    }

    args.extend(
        [
            "-hls_time",
            "4",
            "-hls_list_size",
            "6",
            "-hls_flags",
            "delete_segments",
            output_url,
        ]
        .into_iter()
        .map(String::from),
    );
    args
}

pub fn format_ext_x_key_tag(sess: &HlsAesSession, query_suffix: &str) -> String {
    format!(
        "#EXT-X-KEY:METHOD=AES-128,URI=\"{}{}\",IV=0x{}",
        sess.key_url, query_suffix, sess.iv_hex
    )
}

pub fn encrypt_aes128_cbc(plain: &[u8], key_hex: &str, iv_hex: &str) -> Option<Vec<u8>> {
    let key_vec = hex::decode(key_hex).ok()?;
    let iv_vec = hex::decode(iv_hex).ok()?;
    let key: [u8; 16] = key_vec.try_into().ok()?;
    let iv: [u8; 16] = iv_vec.try_into().ok()?;
    let enc = Aes128CbcEnc::new(&key.into(), &iv.into());
    let mut buf = vec![0u8; plain.len() + 16];
    buf[..plain.len()].copy_from_slice(plain);
    let out_len = enc
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plain.len())
        .ok()?
        .len();
    buf.truncate(out_len);
    Some(buf)
}

/* ============================================================================
 * 3. Capture Devices — DVB, V4L2, Blackmagic DeckLink (Strivex cards.js/capture.js)
 * ============================================================================ */

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaptureDevice {
    #[serde(rename = "type")]
    pub dev_type: String,
    pub path: String,
    pub name: String,
    pub adapter: String,
    pub capabilities: Vec<String>,
    pub active: bool,
    pub stream: Option<String>,
    pub options: Value,
}

pub struct CaptureManager {
    pub devices: RwLock<Vec<CaptureDevice>>,
}

impl CaptureManager {
    pub fn new() -> Self {
        Self {
            devices: RwLock::new(Vec::new()),
        }
    }

    pub fn scan_devices(&self) -> Value {
        let prev_active: BTreeMap<String, (bool, Option<String>, Value)> = self
            .devices
            .read()
            .iter()
            .map(|d| (d.path.clone(), (d.active, d.stream.clone(), d.options.clone())))
            .collect();

        let mut found: Vec<CaptureDevice> = Vec::new();
        let mut dvb_json: Vec<Value> = Vec::new();
        let mut v4l2_json: Vec<Value> = Vec::new();
        let mut decklink_json: Vec<Value> = Vec::new();

        // 1. Scan Linux DVB adapters (/dev/dvb/adapter*)
        let dvb_root = Path::new("/dev/dvb");
        if dvb_root.is_dir() {
            if let Ok(mut adapters) = fs::read_dir(dvb_root)
                .map(|rd| rd.flatten().collect::<Vec<_>>())
            {
                adapters.sort_by_key(|e| e.file_name());
                for ad in adapters {
                    let ad_name = ad.file_name().to_string_lossy().to_string();
                    if !ad_name.starts_with("adapter") || !ad.path().is_dir() {
                        continue;
                    }
                    if let Ok(mut nodes) = fs::read_dir(ad.path())
                        .map(|rd| rd.flatten().collect::<Vec<_>>())
                    {
                        nodes.sort_by_key(|e| e.file_name());
                        for node in nodes {
                            let n_name = node.file_name().to_string_lossy().to_string();
                            let is_dvb_node = n_name.starts_with("frontend")
                                || n_name.starts_with("dvr")
                                || n_name.starts_with("demux")
                                || n_name.starts_with("ca")
                                || n_name.starts_with("net")
                                || n_name.starts_with("dvb");
                            if !is_dvb_node {
                                continue;
                            }
                            let dev_path = node.path().to_string_lossy().to_string();
                            let caps = detect_dvb_caps(&n_name);
                            let label = format!("DVB {}/{}", ad_name, n_name);
                            let (active, stream, options) = prev_active
                                .get(&dev_path)
                                .cloned()
                                .unwrap_or((false, None, json!({})));
                            dvb_json.push(json!({
                                "type": "dvb",
                                "path": dev_path,
                                "name": label,
                                "adapter": ad_name,
                                "capabilities": caps,
                                "active": active,
                                "stream": stream,
                            }));
                            found.push(CaptureDevice {
                                dev_type: "dvb".to_string(),
                                path: dev_path,
                                name: label,
                                adapter: ad_name.clone(),
                                capabilities: caps,
                                active,
                                stream,
                                options,
                            });
                        }
                    }
                }
            }
        }

        // 2. Scan V4L2 video capture devices (/dev/video*)
        if let Ok(rd) = fs::read_dir("/dev") {
            let mut vnodes: Vec<_> = rd
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("video"))
                .collect();
            vnodes.sort_by_key(|e| e.file_name());
            for ent in vnodes {
                let Ok(md) = ent.metadata() else {
                    continue;
                };
                if !md.file_type().is_char_device() {
                    continue;
                }
                let node_name = ent.file_name().to_string_lossy().to_string();
                let dev_path = ent.path().to_string_lossy().to_string();
                let sys_name = fs::read_to_string(format!("/sys/class/video4linux/{}/name", node_name))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let label = match sys_name {
                    Some(sn) => format!("{} ({})", sn, node_name),
                    None => format!("V4L2 {}", node_name),
                };
                let caps = vec!["video_capture".to_string(), "v4l2".to_string()];
                let (active, stream, options) = prev_active
                    .get(&dev_path)
                    .cloned()
                    .unwrap_or((false, None, json!({})));
                v4l2_json.push(json!({
                    "type": "v4l2",
                    "path": dev_path,
                    "name": label,
                    "capabilities": caps,
                    "active": active,
                    "stream": stream,
                }));
                found.push(CaptureDevice {
                    dev_type: "v4l2".to_string(),
                    path: dev_path,
                    name: label,
                    adapter: node_name,
                    capabilities: caps,
                    active,
                    stream,
                    options,
                });
            }
        }

        // 3. Scan Blackmagic DeckLink devices via ffmpeg
        for (idx, name) in scan_decklink_devices() {
            let path_key = format!("decklink://{}", name);
            let caps = vec![
                "decklink_capture".to_string(),
                "sdi".to_string(),
                "hdmi".to_string(),
            ];
            let (active, stream, options) = prev_active
                .get(&path_key)
                .or_else(|| prev_active.get(&name))
                .cloned()
                .unwrap_or((false, None, json!({})));
            decklink_json.push(json!({
                "type": "decklink",
                "index": idx,
                "path": path_key,
                "name": name,
                "capabilities": caps,
                "active": active,
                "stream": stream,
            }));
            found.push(CaptureDevice {
                dev_type: "decklink".to_string(),
                path: path_key,
                name,
                adapter: idx,
                capabilities: caps,
                active,
                stream,
                options,
            });
        }

        let total = found.len();
        *self.devices.write() = found;
        json!({
            "dvb": dvb_json,
            "v4l2": v4l2_json,
            "decklink": decklink_json,
            "total": total,
        })
    }

    pub fn get_all_devices(&self) -> Vec<CaptureDevice> {
        self.devices.read().clone()
    }

    pub fn get_device_status(&self, device_path: &str) -> Value {
        let devs = self.devices.read();
        if let Some(d) = devs
            .iter()
            .find(|d| d.path == device_path || d.name == device_path)
        {
            serde_json::to_value(d).unwrap_or_else(|_| json!({}))
        } else {
            json!({"error": "Device not found"})
        }
    }

    pub fn start_capture(&self, device_path: &str, stream_name: &str, options: Value) -> Result<CaptureDevice, String> {
        let mut devs = self.devices.write();
        if let Some(d) = devs
            .iter_mut()
            .find(|d| d.path == device_path || d.name == device_path)
        {
            d.active = true;
            d.stream = Some(stream_name.to_string());
            d.options = options;
            return Ok(d.clone());
        }
        // Allow manual registration of a capture path (e.g. /dev/video0 or decklink://Card)
        let dev_type = if device_path.contains("dvb") {
            "dvb"
        } else if device_path.starts_with("decklink") {
            "decklink"
        } else {
            "v4l2"
        };
        let created = CaptureDevice {
            dev_type: dev_type.to_string(),
            path: device_path.to_string(),
            name: device_path.to_string(),
            adapter: String::new(),
            capabilities: vec![format!("{}_capture", dev_type)],
            active: true,
            stream: Some(stream_name.to_string()),
            options,
        };
        devs.push(created.clone());
        Ok(created)
    }

    pub fn stop_capture(&self, device_path: &str) -> bool {
        let mut devs = self.devices.write();
        if let Some(d) = devs
            .iter_mut()
            .find(|d| d.path == device_path || d.name == device_path)
        {
            d.active = false;
            d.stream = None;
            return true;
        }
        false
    }
}

fn detect_dvb_caps(dev_name: &str) -> Vec<String> {
    let mut caps = Vec::new();
    if dev_name.contains("frontend") {
        caps.push("dvb_frontend".to_string());
    }
    if dev_name.contains("dvr") {
        caps.push("dvb_dvr".to_string());
    }
    if dev_name.contains("demux") {
        caps.push("dvb_demux".to_string());
    }
    if dev_name.contains("net") {
        caps.push("dvb_net".to_string());
    }
    if dev_name.contains("ca") {
        caps.push("dvb_ca".to_string());
    }
    if caps.is_empty() {
        caps.push("dvb_device".to_string());
    }
    caps
}

pub fn parse_decklink_output(output: &str) -> Vec<(String, String)> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        // Matches lines like: [decklink @ 0x...]   'DeckLink Duo (1)' or [0] DeckLink SDI
        if let Some(lb) = trimmed.find('[') {
            if let Some(rb) = trimmed[lb + 1..].find(']') {
                let inner = &trimmed[lb + 1..lb + 1 + rb];
                if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                    let rest = trimmed[lb + 1 + rb + 1..].trim().trim_matches('\'').trim();
                    if !rest.is_empty() {
                        devices.push((inner.to_string(), rest.to_string()));
                        continue;
                    }
                }
            }
        }
        if trimmed.contains("decklink") && trimmed.contains('\'') {
            if let Some(s) = trimmed.find('\'') {
                if let Some(e) = trimmed[s + 1..].find('\'') {
                    let name = trimmed[s + 1..s + 1 + e].trim();
                    if !name.is_empty() {
                        devices.push((devices.len().to_string(), name.to_string()));
                    }
                }
            }
        }
    }
    devices
}

fn scan_decklink_devices() -> Vec<(String, String)> {
    let Ok(out) = Command::new("ffmpeg")
        .args(["-hide_banner", "-f", "decklink", "-list_devices", "true", "-i", "dummy"])
        .output()
    else {
        return Vec::new();
    };
    let mut combined = String::from_utf8_lossy(&out.stderr).into_owned();
    combined.push('\n');
    combined.push_str(&String::from_utf8_lossy(&out.stdout));
    parse_decklink_output(&combined)
}

/// Maps a capture device path to an input URI usable by `FfmpegRunner` (`v4l2://`, `decklink://`, `dvb://`).
pub fn build_capture_input_uri(device_type: &str, device_path: &str) -> String {
    match device_type {
        "v4l2" => {
            if device_path.starts_with("v4l2://") {
                device_path.to_string()
            } else {
                format!("v4l2://{}", device_path)
            }
        }
        "decklink" => {
            if device_path.starts_with("decklink://") {
                device_path.to_string()
            } else {
                format!("decklink://{}", device_path)
            }
        }
        "dvb" => {
            if device_path.starts_with("dvb://") {
                device_path.to_string()
            } else {
                format!("dvb://{}", device_path)
            }
        }
        _ => device_path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockDecryptMut;

    type Aes128CbcDec = cbc::Decryptor<Aes128>;

    #[test]
    fn xmltv_parse_query_and_export_roundtrip() {
        let now = now_unix();
        let start1 = format_xmltv_time(now - 600);
        let stop1 = format_xmltv_time(now + 1800);
        let start2 = format_xmltv_time(now + 1800);
        let stop2 = format_xmltv_time(now + 5400);

        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<tv>
  <channel id="ch1">
    <display-name lang="ru">Первый &amp; HD</display-name>
    <icon src="https://example.com/ch1.png" />
  </channel>
  <programme channel="ch1" start="{start1}" stop="{stop1}">
    <title lang="ru">Новости</title>
    <desc lang="ru">Прямой эфир</desc>
    <category lang="ru">News</category>
  </programme>
  <programme channel="ch1" start="{start2}" stop="{stop2}">
    <title lang="ru">Кино</title>
  </programme>
</tv>"#
        );

        let tmp = std::env::temp_dir().join(format!("sf_epg_test_{}", rand::random::<u32>()));
        let mgr = EpgManager::new(tmp.clone());
        let cnt = mgr.load_from_xmltv_str(&xml).expect("parse xmltv");
        assert_eq!(cnt, 1);

        let chs = mgr.get_all_channels();
        assert_eq!(chs.len(), 1);
        assert_eq!(chs[0]["name"], "Первый & HD");
        assert_eq!(chs[0]["programmes_count"], 2);

        let cur = mgr.get_current_programme("ch1").expect("current programme");
        assert_eq!(cur["title"], "Новости");

        let upcoming = mgr.get_upcoming("ch1", 5);
        assert_eq!(upcoming.len(), 2);

        let exported = mgr.export_xmltv_string();
        assert!(exported.contains("Первый &amp; HD"));
        assert!(exported.contains("Новости"));
        let reparsed = parse_xmltv(&exported).expect("reparse exported");
        assert_eq!(reparsed["ch1"].programmes.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn drm_clearkey_and_hls_aes128_encrypt_decrypt_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("sf_drm_test_{}", rand::random::<u32>()));
        let drm = DrmManager::new(tmp.clone());

        let ck = drm.generate_clearkey(None);
        assert_eq!(ck.kid.len(), 32);
        assert_eq!(ck.key_hex.len(), 32);
        assert!(tmp.join("clearkey").join(format!("{}.json", ck.kid)).exists());

        let lic = drm.get_clearkey_license(&ck.kid).expect("license");
        assert_eq!(lic["keys"][0]["kty"], "oct");
        assert_eq!(lic["keys"][0]["k"], ck.key_hex);
        let eme_lic = drm.get_clearkey_license_eme(&ck.kid).expect("eme license");
        let kid_b64 = eme_lic["keys"][0]["kid"].as_str().unwrap().to_string();
        let matched = drm.match_clearkey_license_by_kids(&[kid_b64.clone()]);
        assert_eq!(matched["keys"][0]["kid"], kid_b64);

        let sess = drm.generate_hlsaes_session("match_hd");
        assert_eq!(sess.key_url, "/drm/hls_key/match_hd");
        assert!(tmp.join("hlsaes/match_hd.key").exists());
        assert!(tmp.join("hlsaes/match_hd.keyinfo").exists());

        let ff_args = build_ffmpeg_drm_args(
            "http://127.0.0.1:8080/play/match_hd",
            "/dev/shm/match_hd/index.m3u8",
            "clearkey",
            &ck.key_hex,
            &ck.kid,
            None,
        );
        assert!(ff_args.contains(&"-hls_enc".to_string()));
        assert!(ff_args.contains(&ck.key_hex));

        let pl = "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.000,\nseg_1.ts\n".to_string();
        let injected = drm.maybe_inject_hls_key("match_hd", pl, "?token=abc");
        assert!(injected.contains("#EXT-X-KEY:METHOD=AES-128,URI=\"/drm/hls_key/match_hd?token=abc\",IV=0x"));

        let plain = b"MPEG-TS-188-BYTE-PAYLOAD-TEST-STREAMFLOW-ARIA";
        let encrypted = drm
            .maybe_encrypt_hls_segment("match_hd", plain)
            .expect("encrypt");
        assert_ne!(encrypted.as_slice(), plain.as_slice());

        let key: [u8; 16] = hex::decode(&sess.key_hex).unwrap().try_into().unwrap();
        let iv: [u8; 16] = hex::decode(&sess.iv_hex).unwrap().try_into().unwrap();
        let dec = Aes128CbcDec::new(&key.into(), &iv.into());
        let mut dec_buf = encrypted.clone();
        let decrypted = dec.decrypt_padded_mut::<Pkcs7>(&mut dec_buf).unwrap();
        assert_eq!(decrypted, plain);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_decklink_and_capture_lifecycle() {
        let sample = "[decklink @ 0x55a] Blackmagic DeckLink input devices:\n[0] DeckLink Duo (1)\n[decklink @ 0x55a] \t'DeckLink Quad HDMI Recorder'\n";
        let parsed = parse_decklink_output(sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].1, "DeckLink Duo (1)");
        assert_eq!(parsed[1].1, "DeckLink Quad HDMI Recorder");

        let cap = CaptureManager::new();
        let dev = cap
            .start_capture("/dev/video0", "cam_live", json!({"fps": 25}))
            .expect("start capture");
        assert!(dev.active);
        assert_eq!(dev.stream.as_deref(), Some("cam_live"));
        assert_eq!(cap.get_device_status("/dev/video0")["active"], true);
        assert!(cap.stop_capture("/dev/video0"));
        assert_eq!(cap.get_device_status("/dev/video0")["active"], false);
        assert_eq!(build_capture_input_uri("v4l2", "/dev/video0"), "v4l2:///dev/video0");
    }

    #[test]
    fn incoming_clearkey_hex_args_mpd_kids_and_hmac_iv() {
        // hex_of handles 32-hex, dashed UUID, and 22-char base64url
        assert_eq!(
            hex_of("0123456789ABCDEF0123456789abcdef"),
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            hex_of("01234567-89ab-cdef-0123-456789abcdef"),
            "0123456789abcdef0123456789abcdef"
        );
        let raw_bytes = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw_bytes);
        assert_eq!(hex_of(&b64), "00112233445566778899aabbccddeeff");

        // drm_key_hex strips kid: and parses multi-line input
        assert_eq!(
            drm_key_hex("11111111-1111-1111-1111-111111111111:00112233445566778899aabbccddeeff\n"),
            "00112233445566778899aabbccddeeff"
        );

        // drm_args chooses -cenc_decryption_key for .mpd and -decryption_key for non-mpd
        assert_eq!(
            drm_args("https://cdn.example.com/live/manifest.mpd?token=1", "aaaa:00112233445566778899aabbccddeeff"),
            vec!["-cenc_decryption_key", "00112233445566778899aabbccddeeff"]
        );
        assert_eq!(
            drm_args("https://cdn.example.com/live/stream.m3u8", "00112233445566778899aabbccddeeff"),
            vec!["-decryption_key", "00112233445566778899aabbccddeeff"]
        );

        // MPD default_KID extraction + JSON JWK keys_in + ordered_clearkey_key swap handling
        let mpd = r#"<MPD><AdaptationSet><ContentProtection cenc:default_KID="AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"/></AdaptationSet></MPD>"#;
        let kids = extract_default_kids_from_mpd(mpd);
        assert_eq!(kids, vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);

        let jwk = r#"{"keys":[{"kty":"oct","kid":"qqqqqqqqqqqqqqqqqqqqqg","k":"EiNEVWZ3iJmqu8zd7v8AAA"}]}"#;
        let parsed_jwk = keys_in(jwk);
        assert_eq!(parsed_jwk.len(), 1);
        assert_eq!(parsed_jwk[0].kid, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(ordered_clearkey_key(&parsed_jwk, &kids), parsed_jwk[0].key);

        // Swapped key:kid detection
        let swapped = keys_in("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(ordered_clearkey_key(&swapped, &kids), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        // HMAC-SHA256 deterministic IV ignores query string
        let k: [u8; 16] = [0x42; 16];
        let iv1 = hmac_iv_for_segment(&k, "https://cdn.test/seg_0001.ts?token=xyz");
        let iv2 = hmac_iv_for_segment(&k, "/ram/seg_0001.ts");
        assert_eq!(iv1, iv2);
    }

    #[tokio::test]
    async fn multi_drm_widevine_playready_fairplay_kid_key_resolution() {
        let tmp = std::env::temp_dir().join(format!("sf_multi_drm_{}", rand::random::<u32>()));
        let drm = DrmManager::new(tmp.clone());
        let client = reqwest::Client::new();

        // HLS #EXT-X-KEY FairPlay/CBCS KEYID extraction
        let m3u8 = "#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://11111111222233334444555555555555\",KEYFORMAT=\"com.apple.streamingkeydelivery\",KEYID=0x11111111222233334444555555555555\n#EXTINF:4,\nseg1.mp4\n";
        let hls_kids = extract_kids_from_hls_m3u8(m3u8);
        assert_eq!(hls_kids, vec!["11111111222233334444555555555555"]);

        // Widevine / PlayReady / FairPlay external KID:KEY lists
        for scheme in ["widevine", "playready", "fairplay", "cenc", "cbcs", "sample-aes"] {
            let mut sc = StreamConfig::default();
            sc.drm_type = scheme.to_string();
            sc.drm_kid = "11111111-2222-3333-4444-555555555555".to_string();
            sc.drm_keys = "aaaa:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n11111111222233334444555555555555:00112233445566778899aabbccddeeff".to_string();
            let resolved = drm
                .resolve_incoming_clearkey(&client, &sc, "https://cdn.test/live.m3u8", "")
                .await
                .expect("should resolve external KID:KEY");
            assert_eq!(resolved, "00112233445566778899aabbccddeeff", "scheme {}", scheme);
        }

        // JSON key wrapper (nested data.keys + key field)
        let data_json = r#"{"data":{"keys":[{"kid":"11111111-2222-3333-4444-555555555555","key":"ffeeddccbbaa99887766554433221100"}]}}"#;
        let parsed = keys_in(data_json);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].key, "ffeeddccbbaa99887766554433221100");

        let _ = fs::remove_dir_all(&tmp);
    }
}
