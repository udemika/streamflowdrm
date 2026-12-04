//! Native Rust Live MPEG-DASH Puller + CENC ClearKey Decryptor (Strivex-grade anti-stall engine)
//!
//! Solves FFmpeg's native DASH demuxer race-ahead bug (`HTTP 412 Precondition Failed` / 1-segment EOF freeze)
//! on live dynamic MPDs (e.g. MTS/Kion, Widevine/PlayReady/ClearKey CENC):
//! - Follows 302 redirects and tracks server HTTP `Date` clock offset
//! - Parses both duration-based `<SegmentTemplate duration= startNumber=>` AND `<SegmentTimeline>` `<S t= d= r=/>`
//! - Starts 5 segments behind live edge (`START_BEHIND = 5`) and paces segment delivery to real-time (`LEAD_MS = 1500`)
//! - Extracts MP4 `mdhd` timescale & `tfdt` baseMediaDecodeTime for exact `-itsoffset` A/V sync
//! - Resolves per-track `default_KID` decryption keys (supports separate video/audio KID:KEY pairs)
//! - Streams decrypted fMP4 init+segments via loopback TCP into a lightweight `ffmpeg -c copy -f mpegts pipe:1`
//! - Rewrites MPEG-TS Continuity Counters continuously across restarts/Period switches for seamless VLC playback

use crate::channel::{AstragDrmSpec, Channel, InputMode};
use crate::config::StreamConfig;
use crate::strivex::{drm_key_hex, hex_of, keys_in, ordered_clearkey_key, resolve_drm_ffmpeg_bin, DrmManager};
use crate::ts::TS;
use bytes::Bytes;
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use url::Url;

const START_BEHIND_SEGS: i64 = 5;
const LIVE_SAFETY_EDGE_SEGS: i64 = 2;
const LEAD_SEC: f64 = 1.5;
const DEFAULT_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

fn now_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/* ============================================================================
 * 1. Date / ISO-8601 / XML helpers (zero external deps)
 * ============================================================================ */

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

/// Parses RFC 2822 / IMF-fixdate HTTP `Date` header, e.g. `Fri, 04 Dec 2026 04:20:00 GMT`
pub fn parse_http_date_unix(raw: &str) -> Option<f64> {
    let s = raw.trim();
    let after_comma = s.split_once(',').map(|(_, r)| r.trim()).unwrap_or(s);
    let parts: Vec<&str> = after_comma.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let hms: Vec<&str> = parts[3].split(':').collect();
    if hms.len() < 3 {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;
    let days = days_from_civil(year, month, day);
    Some((days * 86400 + hour * 3600 + min * 60 + sec) as f64)
}

/// Parses ISO-8601 UTC timestamp like `2025-10-23T12:36:13Z` or `2025-10-23T12:36:13.500+03:00`
pub fn parse_iso8601_utc_f64(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.len() < 19 || s.as_bytes()[4] != b'-' || s.as_bytes()[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    let mut frac = 0.0f64;
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if end > 0 {
            if let Ok(v) = format!("0.{}", &after_dot[..end]).parse::<f64>() {
                frac = v;
            }
        }
        rest = &after_dot[end..];
    }

    let mut tz_off = 0i64;
    if let Some(sign_c) = rest.chars().next() {
        if sign_c == '+' || sign_c == '-' {
            let sgn = if sign_c == '+' { 1i64 } else { -1i64 };
            let tz_digits: String = rest[1..].chars().filter(|c| c.is_ascii_digit()).collect();
            if tz_digits.len() >= 4 {
                if let (Ok(th), Ok(tm)) = (
                    tz_digits[0..2].parse::<i64>(),
                    tz_digits[2..4].parse::<i64>(),
                ) {
                    tz_off = sgn * (th * 3600 + tm * 60);
                }
            }
        }
    }

    let base = (days_from_civil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec - tz_off) as f64;
    Some(base + frac)
}

/// Parses ISO-8601 duration such as `PT2S`, `PT4.5S`, `PT1H30M`, `P1DT2H` -> seconds
pub fn parse_iso_duration(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if !s.starts_with('P') && !s.starts_with('p') {
        return None;
    }
    let mut total = 0.0f64;
    let mut in_time = false;
    let mut num = String::new();
    for ch in s[1..].chars() {
        if ch == 'T' || ch == 't' {
            in_time = true;
            num.clear();
            continue;
        }
        if ch.is_ascii_digit() || ch == '.' {
            num.push(ch);
            continue;
        }
        if let Ok(v) = num.parse::<f64>() {
            match (in_time, ch.to_ascii_uppercase()) {
                (false, 'Y') => total += v * 31536000.0,
                (false, 'M') => total += v * 2592000.0,
                (false, 'W') => total += v * 604800.0,
                (false, 'D') => total += v * 86400.0,
                (true, 'H') => total += v * 3600.0,
                (true, 'M') => total += v * 60.0,
                (true, 'S') => total += v,
                _ => {}
            }
        }
        num.clear();
    }
    Some(total)
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn find_attr(tag_head: &str, name: &str) -> Option<String> {
    let bytes = tag_head.as_bytes();
    let needle = format!("{}=", name);
    let mut pos = 0;
    while let Some(idx) = tag_head[pos..].find(&needle) {
        let abs = pos + idx;
        if abs > 0 {
            let prev = bytes[abs - 1];
            if !prev.is_ascii_whitespace() && prev != b':' {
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

/// Finds all top-level occurrences of `<Tag ...>...</Tag>` or `<Tag .../>` inside `src`.
/// Returns `(tag_head_attrs, inner_body)`.
fn find_elements<'a>(src: &'a str, tag: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let open_plain = format!("<{}", tag);
    let close_plain = format!("</{}>", tag);
    let bytes = src.as_bytes();
    let mut pos = 0;

    while let Some(rel) = src[pos..].find(&open_plain) {
        let start = pos + rel;
        let after_name = start + open_plain.len();
        if after_name < bytes.len() {
            let nb = bytes[after_name];
            if nb != b'>' && nb != b'/' && !nb.is_ascii_whitespace() {
                pos = after_name;
                continue;
            }
        }
        let Some(gt_rel) = src[after_name..].find('>') else {
            break;
        };
        let gt_abs = after_name + gt_rel;
        let head = &src[after_name..gt_abs];
        let self_closing = head.trim_end().ends_with('/');
        if self_closing {
            let clean_head = head.trim_end().trim_end_matches('/');
            out.push((clean_head, ""));
            pos = gt_abs + 1;
            continue;
        }
        let body_start = gt_abs + 1;
        if let Some(close_rel) = src[body_start..].find(&close_plain) {
            let body_end = body_start + close_rel;
            out.push((head, &src[body_start..body_end]));
            pos = body_end + close_plain.len();
        } else {
            pos = body_start;
        }
    }
    out
}

fn find_first_base_url(block: &str) -> Option<String> {
    // Only take a <BaseURL> that appears before any nested <Period>/<AdaptationSet>/<Representation>
    let cutoff = block
        .find("<Period")
        .or_else(|| block.find("<AdaptationSet"))
        .or_else(|| block.find("<Representation"))
        .unwrap_or(block.len());
    let prefix = &block[..cutoff];
    let elems = find_elements(prefix, "BaseURL");
    elems
        .first()
        .map(|(_, body)| xml_unescape(body.trim()))
        .filter(|s| !s.is_empty())
}

fn extract_default_kid(block: &str) -> Option<String> {
    for (head, _) in find_elements(block, "ContentProtection") {
        if let Some(kid) = find_attr(head, "default_KID")
            .or_else(|| find_attr(head, "cenc:default_KID"))
        {
            let hk = hex_of(&kid);
            if hk.len() == 32 {
                return Some(hk);
            }
        }
    }
    None
}

/* ============================================================================
 * 2. MPD Data Model & Parser
 * ============================================================================ */

#[derive(Clone, Debug, Default)]
pub struct TimelineEntry {
    pub t: u64,
    pub d: u64,
    pub num: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SegmentTemplate {
    pub timescale: u64,
    pub duration: u64,
    pub start_number: i64,
    pub presentation_time_offset: u64,
    pub initialization: String,
    pub media: String,
    pub timeline: Vec<TimelineEntry>,
}

impl SegmentTemplate {
    fn merge_with(&self, child: &SegmentTemplate) -> SegmentTemplate {
        SegmentTemplate {
            timescale: if child.timescale > 0 { child.timescale } else { self.timescale },
            duration: if child.duration > 0 { child.duration } else { self.duration },
            start_number: if child.start_number > 0 {
                child.start_number
            } else {
                self.start_number
            },
            presentation_time_offset: if child.presentation_time_offset > 0 {
                child.presentation_time_offset
            } else {
                self.presentation_time_offset
            },
            initialization: if !child.initialization.is_empty() {
                child.initialization.clone()
            } else {
                self.initialization.clone()
            },
            media: if !child.media.is_empty() {
                child.media.clone()
            } else {
                self.media.clone()
            },
            timeline: if !child.timeline.is_empty() {
                child.timeline.clone()
            } else {
                self.timeline.clone()
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct DashRep {
    pub id: String,
    pub kind: String, // "video" or "audio"
    pub bandwidth: u64,
    pub width: u32,
    pub height: u32,
    pub codecs: String,
    pub lang: String,
    pub default_kid: Option<String>,
    pub base_url: String,
    pub tmpl: SegmentTemplate,
}

#[derive(Clone, Debug)]
pub struct ParsedMpd {
    pub is_dynamic: bool,
    pub availability_start_sec: f64,
    pub min_update_period_sec: f64,
    pub suggested_delay_sec: f64,
    pub period_id: String,
    pub period_start_sec: f64,
    pub video_reps: Vec<DashRep>,
    pub audio_reps: Vec<DashRep>,
}

fn parse_segment_template(block: &str) -> Option<SegmentTemplate> {
    let elems = find_elements(block, "SegmentTemplate");
    let (head, body) = elems.first()?;
    let timescale = find_attr(head, "timescale")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let duration = find_attr(head, "duration")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let start_number = find_attr(head, "startNumber")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let pto = find_attr(head, "presentationTimeOffset")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let initialization = find_attr(head, "initialization").unwrap_or_default();
    let media = find_attr(head, "media").unwrap_or_default();

    let mut timeline = Vec::new();
    if let Some((_, tl_body)) = find_elements(body, "SegmentTimeline").first() {
        let mut cur_t: u64 = 0;
        let mut cur_num: i64 = if start_number > 0 { start_number } else { 1 };
        for (s_head, _) in find_elements(tl_body, "S") {
            if let Some(t_v) = find_attr(s_head, "t").and_then(|v| v.parse::<u64>().ok()) {
                cur_t = t_v;
            }
            let d_v = find_attr(s_head, "d")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            if d_v == 0 {
                continue;
            }
            let r_raw = find_attr(s_head, "r")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let reps = if r_raw < 0 { 1i64 } else { (r_raw + 1).min(4096) };
            for _ in 0..reps {
                timeline.push(TimelineEntry {
                    t: cur_t,
                    d: d_v,
                    num: cur_num,
                });
                cur_t = cur_t.saturating_add(d_v);
                cur_num += 1;
            }
        }
    }

    Some(SegmentTemplate {
        timescale,
        duration,
        start_number,
        presentation_time_offset: pto,
        initialization,
        media,
        timeline,
    })
}

fn join_base_url(parent: &str, child: Option<String>) -> String {
    let Some(c) = child else {
        return parent.to_string();
    };
    if c.starts_with("http://") || c.starts_with("https://") {
        return c;
    }
    Url::parse(parent)
        .ok()
        .and_then(|u| u.join(&c).ok())
        .map(|u| u.to_string())
        .unwrap_or_else(|| c)
}

pub fn expand_dash_template(
    tmpl: &str,
    rep_id: &str,
    bandwidth: u64,
    number: i64,
    time: u64,
) -> String {
    let mut out = String::with_capacity(tmpl.len() + 32);
    let bytes = tmpl.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if let Some(end_rel) = tmpl[i + 1..].find('$') {
                let token = &tmpl[i + 1..i + 1 + end_rel];
                if token.is_empty() {
                    out.push('$');
                } else if token == "RepresentationID" {
                    out.push_str(rep_id);
                } else if token == "Bandwidth" {
                    out.push_str(&bandwidth.to_string());
                } else if token == "Number" {
                    out.push_str(&number.to_string());
                } else if let Some(fmt) = token.strip_prefix("Number%") {
                    out.push_str(&format_dash_width(number as i128, fmt));
                } else if token == "Time" {
                    out.push_str(&time.to_string());
                } else if let Some(fmt) = token.strip_prefix("Time%") {
                    out.push_str(&format_dash_width(time as i128, fmt));
                } else {
                    out.push('$');
                    out.push_str(token);
                    out.push('$');
                }
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn format_dash_width(val: i128, fmt: &str) -> String {
    // Handles common DASH printf specs like `06d`, `04d`, `d`
    let width_digits: String = fmt.chars().take_while(|c| c.is_ascii_digit()).collect();
    if let Ok(w) = width_digits.parse::<usize>() {
        if fmt.starts_with('0') && w > 0 && w <= 24 {
            return format!("{:0width$}", val, width = w);
        }
    }
    val.to_string()
}

pub fn parse_mpd(xml: &str, final_url: &str, now_server_sec: f64) -> Result<ParsedMpd, String> {
    let mpd_elems = find_elements(xml, "MPD");
    let (mpd_head, mpd_body) = mpd_elems
        .first()
        .ok_or_else(|| "Invalid MPD: missing <MPD> root element".to_string())?;

    let mpd_type = find_attr(mpd_head, "type").unwrap_or_else(|| "static".to_string());
    let is_dynamic = mpd_type.eq_ignore_ascii_case("dynamic");
    let ast = find_attr(mpd_head, "availabilityStartTime")
        .and_then(|s| parse_iso8601_utc_f64(&s))
        .unwrap_or(0.0);
    let min_update = find_attr(mpd_head, "minimumUpdatePeriod")
        .and_then(|s| parse_iso_duration(&s))
        .unwrap_or(2.0)
        .clamp(1.5, 10.0);
    let suggested_delay = find_attr(mpd_head, "suggestedPresentationDelay")
        .and_then(|s| parse_iso_duration(&s))
        .unwrap_or(0.0);

    let mpd_base = join_base_url(final_url, find_first_base_url(mpd_body));
    let periods = find_elements(mpd_body, "Period");
    if periods.is_empty() {
        return Err("Invalid MPD: no <Period> elements".to_string());
    }

    // Pick latest live Period whose start <= now - ast (or last Period)
    let mut chosen_period = periods.last().copied().unwrap();
    if is_dynamic && periods.len() > 1 && ast > 0.0 {
        let elapsed = now_server_sec - ast;
        for p in &periods {
            let ps = find_attr(p.0, "start")
                .and_then(|s| parse_iso_duration(&s))
                .unwrap_or(0.0);
            if ps <= elapsed + 1.0 {
                chosen_period = *p;
            }
        }
    }

    let (p_head, p_body) = chosen_period;
    let period_id = find_attr(p_head, "id").unwrap_or_else(|| "0".to_string());
    let period_start_sec = find_attr(p_head, "start")
        .and_then(|s| parse_iso_duration(&s))
        .unwrap_or(0.0);
    let period_base = join_base_url(&mpd_base, find_first_base_url(p_body));

    let mut video_reps = Vec::new();
    let mut audio_reps = Vec::new();

    for (as_head, as_body) in find_elements(p_body, "AdaptationSet") {
        let as_base = join_base_url(&period_base, find_first_base_url(as_body));
        let as_ctype = find_attr(as_head, "contentType").unwrap_or_default().to_ascii_lowercase();
        let as_mime = find_attr(as_head, "mimeType").unwrap_or_default().to_ascii_lowercase();
        let as_lang = find_attr(as_head, "lang").unwrap_or_default();
        let as_codecs = find_attr(as_head, "codecs").unwrap_or_default();
        let as_kid = extract_default_kid(as_body);

        // Extract AdaptationSet-level <SegmentTemplate> (appearing before <Representation> or inside AS)
        let before_rep = as_body
            .find("<Representation")
            .map(|i| &as_body[..i])
            .unwrap_or(as_body);
        let as_tmpl = parse_segment_template(before_rep).unwrap_or_default();

        for (r_head, r_body) in find_elements(as_body, "Representation") {
            let id = find_attr(r_head, "id").unwrap_or_default();
            let bandwidth = find_attr(r_head, "bandwidth")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let width = find_attr(r_head, "width")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let height = find_attr(r_head, "height")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let r_mime = find_attr(r_head, "mimeType")
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| as_mime.clone());
            let r_codecs = find_attr(r_head, "codecs")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| as_codecs.clone());
            let r_kid = extract_default_kid(r_body).or_else(|| as_kid.clone());
            let r_base = join_base_url(&as_base, find_first_base_url(r_body));

            let mut tmpl = if let Some(child_t) = parse_segment_template(r_body) {
                as_tmpl.merge_with(&child_t)
            } else {
                as_tmpl.clone()
            };
            if tmpl.timescale == 0 {
                tmpl.timescale = 1;
            }
            if tmpl.start_number <= 0 {
                tmpl.start_number = 1;
            }
            if tmpl.media.is_empty() {
                continue;
            }

            let kind = if as_ctype == "video"
                || r_mime.starts_with("video/")
                || width > 0
                || height > 0
                || r_codecs.starts_with("avc")
                || r_codecs.starts_with("hev")
                || r_codecs.starts_with("hvc")
            {
                "video"
            } else if as_ctype == "audio"
                || r_mime.starts_with("audio/")
                || r_codecs.starts_with("mp4a")
                || r_codecs.starts_with("ec-3")
                || r_codecs.starts_with("ac-3")
                || r_codecs.starts_with("opus")
            {
                "audio"
            } else {
                continue;
            };

            let rep = DashRep {
                id,
                kind: kind.to_string(),
                bandwidth,
                width,
                height,
                codecs: r_codecs,
                lang: as_lang.clone(),
                default_kid: r_kid,
                base_url: r_base,
                tmpl,
            };
            if kind == "video" {
                video_reps.push(rep);
            } else {
                audio_reps.push(rep);
            }
        }
    }

    if video_reps.is_empty() && audio_reps.is_empty() {
        return Err("MPD contains no playable SegmentTemplate representations".to_string());
    }

    Ok(ParsedMpd {
        is_dynamic,
        availability_start_sec: ast,
        min_update_period_sec: min_update,
        suggested_delay_sec: suggested_delay,
        period_id,
        period_start_sec,
        video_reps,
        audio_reps,
    })
}

fn select_video_rep(reps: &[DashRep], quality: &str) -> Option<DashRep> {
    if reps.is_empty() {
        return None;
    }
    let q = quality.trim().to_ascii_lowercase();
    let max_h: Option<u32> = match q.as_str() {
        "1080p" | "1080" | "fhd" => Some(1080),
        "720p" | "720" | "hd" => Some(720),
        "480p" | "480" | "sd" => Some(480),
        "360p" | "360" => Some(360),
        "low" | "worst" => Some(1),
        _ => None,
    };
    let mut sorted = reps.to_vec();
    if max_h == Some(1) {
        sorted.sort_by_key(|r| (r.height, r.bandwidth));
        return sorted.into_iter().next();
    }
    if let Some(mh) = max_h {
        let mut under: Vec<DashRep> = sorted
            .iter()
            .filter(|r| r.height > 0 && r.height <= mh)
            .cloned()
            .collect();
        if !under.is_empty() {
            under.sort_by(|a, b| b.height.cmp(&a.height).then(b.bandwidth.cmp(&a.bandwidth)));
            return under.into_iter().next();
        }
    }
    // Strivex default: best <= 1080p & <= 16 Mbps (avoid runaway 4K/HEVC if 1080p exists), fallback to highest
    let mut capped: Vec<DashRep> = sorted
        .iter()
        .filter(|r| (r.height == 0 || r.height <= 1080) && (r.bandwidth == 0 || r.bandwidth <= 16_000_000))
        .cloned()
        .collect();
    if !capped.is_empty() {
        capped.sort_by(|a, b| b.height.cmp(&a.height).then(b.bandwidth.cmp(&a.bandwidth)));
        return capped.into_iter().next();
    }
    sorted.sort_by(|a, b| b.height.cmp(&a.height).then(b.bandwidth.cmp(&a.bandwidth)));
    sorted.into_iter().next()
}

fn select_audio_rep(reps: &[DashRep], audio_track: &str) -> Option<DashRep> {
    if reps.is_empty() || audio_track.eq_ignore_ascii_case("none") {
        return None;
    }
    let mut sorted = reps.to_vec();
    // Prefer AAC (mp4a) for rock-solid MPEG-TS remuxing & VLC compatibility
    sorted.sort_by(|a, b| {
        let a_aac = a.codecs.to_ascii_lowercase().starts_with("mp4a");
        let b_aac = b.codecs.to_ascii_lowercase().starts_with("mp4a");
        b_aac.cmp(&a_aac).then(b.bandwidth.cmp(&a.bandwidth))
    });
    if let Ok(idx) = audio_track.trim().parse::<usize>() {
        if idx < sorted.len() {
            return Some(sorted.remove(idx));
        }
    }
    sorted.into_iter().next()
}

/* ============================================================================
 * 3. MP4 Box Parsers (`mdhd` timescale & `tfdt` baseMediaDecodeTime)
 * ============================================================================ */

fn find_mp4_box<'a>(mut buf: &'a [u8], fourcc: &[u8; 4]) -> Option<&'a [u8]> {
    while buf.len() >= 8 {
        let sz32 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let tag = &buf[4..8];
        let (box_len, hdr_len) = if sz32 == 1 {
            if buf.len() < 16 {
                return None;
            }
            let sz64 = u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]) as usize;
            (sz64, 16)
        } else if sz32 == 0 {
            (buf.len(), 8)
        } else {
            (sz32, 8)
        };
        if box_len < hdr_len || box_len > buf.len() {
            return None;
        }
        let payload = &buf[hdr_len..box_len];
        if tag == fourcc {
            return Some(payload);
        }
        buf = &buf[box_len..];
    }
    None
}

/// Extracts `mdhd` timescale from an fMP4 initialization segment (`moov -> trak -> mdia -> mdhd`).
pub fn parse_mp4_mdhd_timescale(init_bytes: &[u8]) -> Option<u32> {
    let moov = find_mp4_box(init_bytes, b"moov")?;
    let trak = find_mp4_box(moov, b"trak")?;
    let mdia = find_mp4_box(trak, b"mdia")?;
    let mdhd = find_mp4_box(mdia, b"mdhd")?;
    if mdhd.len() < 16 {
        return None;
    }
    let version = mdhd[0];
    let ts_off = if version == 1 { 20 } else { 12 };
    if mdhd.len() < ts_off + 4 {
        return None;
    }
    let ts = u32::from_be_bytes([
        mdhd[ts_off],
        mdhd[ts_off + 1],
        mdhd[ts_off + 2],
        mdhd[ts_off + 3],
    ]);
    if ts > 0 { Some(ts) } else { None }
}

/// Extracts `tfdt` `baseMediaDecodeTime` from an fMP4 media segment (`moof -> traf -> tfdt`).
pub fn parse_mp4_tfdt(seg_bytes: &[u8]) -> Option<u64> {
    let moof = find_mp4_box(seg_bytes, b"moof")?;
    let traf = find_mp4_box(moof, b"traf")?;
    let tfdt = find_mp4_box(traf, b"tfdt")?;
    if tfdt.len() < 8 {
        return None;
    }
    let version = tfdt[0];
    if version == 1 {
        if tfdt.len() < 12 {
            return None;
        }
        Some(u64::from_be_bytes([
            tfdt[4], tfdt[5], tfdt[6], tfdt[7], tfdt[8], tfdt[9], tfdt[10], tfdt[11],
        ]))
    } else {
        Some(u32::from_be_bytes([tfdt[4], tfdt[5], tfdt[6], tfdt[7]]) as u64)
    }
}

/* ============================================================================
 * 4. MPEG-TS Continuous CC Rewriter (seamless across remux restarts)
 * ============================================================================ */

pub struct TsCcRewriter {
    rem: Vec<u8>,
    cc: HashMap<u16, u8>,
}

impl TsCcRewriter {
    pub fn new() -> Self {
        Self {
            rem: Vec::with_capacity(TS * 2),
            cc: HashMap::with_capacity(16),
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let mut combined = Vec::with_capacity(self.rem.len() + data.len());
        combined.extend_from_slice(&self.rem);
        combined.extend_from_slice(data);
        self.rem.clear();

        let mut out = Vec::with_capacity(combined.len());
        let mut i = 0usize;
        while i + TS <= combined.len() {
            if combined[i] != 0x47 {
                // Re-sync to next 0x47
                if let Some(rel) = combined[i + 1..].iter().position(|&b| b == 0x47) {
                    i += 1 + rel;
                } else {
                    i = combined.len();
                    break;
                }
                continue;
            }
            let pkt = &mut combined[i..i + TS];
            let pid = (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16;
            if pid != 0x1FFF {
                let afc = (pkt[3] >> 4) & 0x03;
                let has_payload = (afc & 0x01) != 0;
                if has_payload {
                    let next_cc = self
                        .cc
                        .entry(pid)
                        .and_modify(|c| *c = (*c + 1) & 0x0F)
                        .or_insert(0);
                    pkt[3] = (pkt[3] & 0xF0) | *next_cc;
                } else if let Some(&cur_cc) = self.cc.get(&pid) {
                    pkt[3] = (pkt[3] & 0xF0) | cur_cc;
                }
            }
            out.extend_from_slice(pkt);
            i += TS;
        }
        if i < combined.len() {
            self.rem.extend_from_slice(&combined[i..]);
        }
        out
    }
}

/* ============================================================================
 * 5. Track Key Resolution (supports multi-key video/audio KIDs)
 * ============================================================================ */

async fn resolve_key_for_rep(
    client: &Client,
    drm: &DrmManager,
    cfg: &StreamConfig,
    mpd_url: &str,
    ua: &str,
    rep_kid: Option<&str>,
    fallback_key: &str,
) -> String {
    if !cfg.has_incoming_drm() {
        return String::new();
    }
    if let Some(kid) = rep_kid {
        if !cfg.drm_keys.trim().is_empty() {
            let pairs = keys_in(&cfg.drm_keys);
            if !pairs.is_empty() {
                let k = ordered_clearkey_key(&pairs, &[kid.to_string()]);
                if !k.is_empty() {
                    return k;
                }
            }
        }
        if !cfg.drm_key.trim().is_empty() {
            let k = drm_key_hex(&cfg.drm_key);
            if !k.is_empty() {
                return k;
            }
        }
    }
    if !fallback_key.is_empty() {
        return fallback_key.to_string();
    }
    drm.resolve_incoming_clearkey(client, cfg, mpd_url, ua)
        .await
        .unwrap_or_default()
}

/* ============================================================================
 * 6. HTTP Fetchers (with retries & 412 edge-awareness)
 * ============================================================================ */

async fn fetch_mpd_text(client: &Client, url: &str, ua: &str) -> Result<(String, String, f64), String> {
    let eff_ua = if ua.trim().is_empty() { DEFAULT_UA } else { ua.trim() };
    let resp = client
        .get(url)
        .header("User-Agent", eff_ua)
        .header("Accept", "*/*")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("MPD fetch failed: {}", e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("MPD HTTP {}", status.as_u16()));
    }
    let clock_off = resp
        .headers()
        .get("date")
        .and_then(|h| h.to_str().ok())
        .and_then(parse_http_date_unix)
        .map(|srv| srv - now_unix_f64())
        .unwrap_or(0.0);
    let final_url = resp.url().to_string();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("MPD body error: {}", e))?;
    Ok((final_url, text, clock_off))
}

#[derive(Debug)]
enum SegFetchErr {
    NotReady(u16), // 404 / 412 (live edge not yet published)
    Fatal(String),
}

async fn fetch_seg_bytes(client: &Client, url: &str, ua: &str) -> Result<Bytes, SegFetchErr> {
    let eff_ua = if ua.trim().is_empty() { DEFAULT_UA } else { ua.trim() };
    let mut last_err = SegFetchErr::Fatal("empty".to_string());
    for attempt in 0..3u32 {
        match client
            .get(url)
            .header("User-Agent", eff_ua)
            .header("Accept", "*/*")
            .timeout(Duration::from_secs(8))
            .send()
            .await
        {
            Ok(resp) => {
                let st = resp.status().as_u16();
                if st == 200 || st == 206 {
                    match resp.bytes().await {
                        Ok(b) if !b.is_empty() => return Ok(b),
                        Ok(_) => last_err = SegFetchErr::Fatal("empty segment body".to_string()),
                        Err(e) => last_err = SegFetchErr::Fatal(format!("seg read: {}", e)),
                    }
                } else if st == 404 || st == 412 || st == 425 {
                    last_err = SegFetchErr::NotReady(st);
                    tokio::time::sleep(Duration::from_millis(450 * (attempt as u64 + 1))).await;
                } else {
                    last_err = SegFetchErr::Fatal(format!("HTTP {}", st));
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
            }
            Err(e) => {
                last_err = SegFetchErr::Fatal(format!("net: {}", e));
                tokio::time::sleep(Duration::from_millis(350)).await;
            }
        }
    }
    Err(last_err)
}

fn rep_init_url(rep: &DashRep) -> Option<String> {
    if rep.tmpl.initialization.is_empty() {
        return None;
    }
    let rel = expand_dash_template(&rep.tmpl.initialization, &rep.id, rep.bandwidth, 0, 0);
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return Some(rel);
    }
    Url::parse(&rep.base_url)
        .ok()
        .and_then(|u| u.join(&rel).ok())
        .map(|u| u.to_string())
        .or(Some(rel))
}

fn rep_media_url(rep: &DashRep, number: i64, time: u64) -> String {
    let rel = expand_dash_template(&rep.tmpl.media, &rep.id, rep.bandwidth, number, time);
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel;
    }
    Url::parse(&rep.base_url)
        .ok()
        .and_then(|u| u.join(&rel).ok())
        .map(|u| u.to_string())
        .unwrap_or(rel)
}

/* ============================================================================
 * 7. Core Live DASH Puller Engine (shared by AstraG & FFmpeg!)
 * ============================================================================ */

#[derive(Clone)]
struct SegJob {
    num: i64,
    time: u64,
    wall_s: f64,
    dur_s: f64,
    v_url: String,
    a_url: Option<String>,
}

/// Runs a complete live DASH puller session, sending continuous decrypted MPEG-TS chunks
/// into `on_ts`. Returns an error description only on unrecoverable failure or when `should_stop()` returns true.
pub async fn run_dash_pull_core<F, S>(
    client: Client,
    drm: Arc<DrmManager>,
    cfg: StreamConfig,
    mpd_url: String,
    ua: String,
    mut on_ts: F,
    should_stop: S,
) -> String
where
    F: FnMut(&[u8]) -> bool + Send,
    S: Fn() -> bool + Send + Sync + Clone + 'static,
{
    let mut cc_rewriter = TsCcRewriter::new();
    let mut consecutive_stage_errs = 0u32;

    // Resolve default ClearKey upfront so auth/key errors surface quickly
    let base_key = if cfg.has_incoming_drm() {
        match drm.resolve_incoming_clearkey(&client, &cfg, &mpd_url, &ua).await {
            Ok(k) => k,
            Err(e) => return format!("DRM: {}", e),
        }
    } else {
        String::new()
    };

    let ff_bin = if cfg.has_incoming_drm() {
        resolve_drm_ffmpeg_bin(&drm.drm_dir)
    } else {
        "ffmpeg".to_string()
    };

    loop {
        if should_stop() {
            return "stopped".to_string();
        }

        // 1. Fetch & parse MPD
        let (final_url, xml, clock_off) = match fetch_mpd_text(&client, &mpd_url, &ua).await {
            Ok(v) => v,
            Err(e) => {
                consecutive_stage_errs += 1;
                if consecutive_stage_errs >= 4 {
                    return e;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let now_srv = now_unix_f64() + clock_off;
        let mpd = match parse_mpd(&xml, &final_url, now_srv) {
            Ok(m) => m,
            Err(e) => return e,
        };

        let Some(v_rep) = select_video_rep(&mpd.video_reps, &cfg.quality) else {
            return "MPD has no selectable video representation".to_string();
        };
        let a_rep = select_audio_rep(&mpd.audio_reps, &cfg.audio_track);

        let v_key = resolve_key_for_rep(
            &client,
            &drm,
            &cfg,
            &mpd_url,
            &ua,
            v_rep.default_kid.as_deref(),
            &base_key,
        )
        .await;
        let a_key = if let Some(ref ar) = a_rep {
            resolve_key_for_rep(
                &client,
                &drm,
                &cfg,
                &mpd_url,
                &ua,
                ar.default_kid.as_deref(),
                &base_key,
            )
            .await
        } else {
            String::new()
        };

        // 2. Fetch initialization segments in parallel
        let v_init_url = rep_init_url(&v_rep);
        let a_init_url = a_rep.as_ref().and_then(rep_init_url);

        let v_init_bytes = match v_init_url {
            Some(ref u) => match fetch_seg_bytes(&client, u, &ua).await {
                Ok(b) => b,
                Err(e) => {
                    consecutive_stage_errs += 1;
                    if consecutive_stage_errs >= 4 {
                        return format!("DASH video init failed: {:?}", e);
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
            None => Bytes::new(),
        };

        let a_init_bytes = match a_init_url {
            Some(ref u) => match fetch_seg_bytes(&client, u, &ua).await {
                Ok(b) => Some(b),
                Err(_) => None,
            },
            None => None,
        };
        let use_audio = a_rep.is_some() && (a_init_url.is_none() || a_init_bytes.is_some());

        // 3. Determine starting segment (START_BEHIND_SEGS behind live edge!)
        let is_timeline = !v_rep.tmpl.timeline.is_empty();
        let seg_dur_s = if !is_timeline && v_rep.tmpl.duration > 0 {
            (v_rep.tmpl.duration as f64 / v_rep.tmpl.timescale.max(1) as f64).clamp(0.5, 30.0)
        } else if let Some(first) = v_rep.tmpl.timeline.first() {
            (first.d as f64 / v_rep.tmpl.timescale.max(1) as f64).clamp(0.5, 30.0)
        } else {
            2.0
        };

        let mut cur_num: i64 = if !is_timeline && mpd.is_dynamic && mpd.availability_start_sec > 0.0 {
            let elapsed = (now_srv - mpd.availability_start_sec - mpd.period_start_sec).max(0.0);
            let live_num = (elapsed / seg_dur_s).floor() as i64 + v_rep.tmpl.start_number;
            let delay_segs = if mpd.suggested_delay_sec > 0.0 {
                (mpd.suggested_delay_sec / seg_dur_s).ceil() as i64
            } else {
                START_BEHIND_SEGS
            };
            (live_num - delay_segs.max(START_BEHIND_SEGS)).max(v_rep.tmpl.start_number)
        } else if !is_timeline {
            v_rep.tmpl.start_number
        } else {
            0
        };

        let mut timeline_queue: Vec<SegJob> = Vec::new();
        let mut seen_times: HashSet<u64> = HashSet::new();
        if is_timeline {
            let tl = &v_rep.tmpl.timeline;
            let start_idx = if mpd.is_dynamic {
                tl.len().saturating_sub(START_BEHIND_SEGS as usize)
            } else {
                0
            };
            for (idx, ent) in tl.iter().enumerate().skip(start_idx) {
                let a_url = if use_audio {
                    a_rep.as_ref().map(|ar| {
                        let a_ent = ar.tmpl.timeline.get(idx).unwrap_or(ent);
                        rep_media_url(ar, a_ent.num, a_ent.t)
                    })
                } else {
                    None
                };
                let wall = mpd.availability_start_sec
                    + mpd.period_start_sec
                    + (ent.t.saturating_sub(v_rep.tmpl.presentation_time_offset) as f64)
                        / (v_rep.tmpl.timescale.max(1) as f64);
                let dur = (ent.d as f64 / v_rep.tmpl.timescale.max(1) as f64).clamp(0.5, 30.0);
                seen_times.insert(ent.t);
                timeline_queue.push(SegJob {
                    num: ent.num,
                    time: ent.t,
                    wall_s: wall,
                    dur_s: dur,
                    v_url: rep_media_url(&v_rep, ent.num, ent.t),
                    a_url,
                });
            }
        }

        // Helper to build the first segment job to calibrate A/V tfdt offsets
        let first_job = if is_timeline {
            if timeline_queue.is_empty() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            timeline_queue.remove(0)
        } else {
            let wall = mpd.availability_start_sec
                + mpd.period_start_sec
                + ((cur_num - v_rep.tmpl.start_number) as f64) * seg_dur_s;
            let job = SegJob {
                num: cur_num,
                time: 0,
                wall_s: wall,
                dur_s: seg_dur_s,
                v_url: rep_media_url(&v_rep, cur_num, 0),
                a_url: if use_audio {
                    a_rep.as_ref().map(|ar| rep_media_url(ar, cur_num, 0))
                } else {
                    None
                },
            };
            cur_num += 1;
            job
        };

        // Fetch first segment pair (retry stepping back on 412/404 if CDN edge is slightly behind)
        let (first_v_bytes, first_a_bytes) = {
            let mut active_job = first_job.clone();
            let mut got: Option<(Bytes, Option<Bytes>)> = None;
            for step_back in 0..3i64 {
                if step_back > 0 && !is_timeline {
                    let try_num = (first_job.num - step_back * 2).max(v_rep.tmpl.start_number);
                    active_job.num = try_num;
                    active_job.v_url = rep_media_url(&v_rep, try_num, 0);
                    active_job.a_url = if use_audio {
                        a_rep.as_ref().map(|ar| rep_media_url(ar, try_num, 0))
                    } else {
                        None
                    };
                    cur_num = try_num + 1;
                }
                let vf = fetch_seg_bytes(&client, &active_job.v_url, &ua);
                let af = async {
                    if let Some(ref au) = active_job.a_url {
                        fetch_seg_bytes(&client, au, &ua).await.ok()
                    } else {
                        None
                    }
                };
                let (vr, ar) = tokio::join!(vf, af);
                match vr {
                    Ok(vb) => {
                        got = Some((vb, ar));
                        break;
                    }
                    Err(SegFetchErr::NotReady(_)) => {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                    }
                    Err(_) => break,
                }
            }
            match got {
                Some(pair) => pair,
                None => {
                    consecutive_stage_errs += 1;
                    if consecutive_stage_errs >= 4 {
                        return "DASH first segment fetch failed".to_string();
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            }
        };

        // 4. Compute exact A/V sync -itsoffset from MP4 mdhd + tfdt (just like Strivex!)
        let mut v_off = 0.0f64;
        let mut a_off = 0.0f64;
        if let Some(ref ab) = first_a_bytes {
            let v_ts = parse_mp4_mdhd_timescale(&v_init_bytes)
                .unwrap_or(v_rep.tmpl.timescale.max(1) as u32) as f64;
            let a_ts = a_init_bytes
                .as_deref()
                .and_then(parse_mp4_mdhd_timescale)
                .or_else(|| a_rep.as_ref().map(|ar| ar.tmpl.timescale.max(1) as u32))
                .unwrap_or(48000) as f64;
            if let (Some(v_tfdt), Some(a_tfdt)) = (parse_mp4_tfdt(&first_v_bytes), parse_mp4_tfdt(ab)) {
                let vd = v_tfdt as f64 / v_ts;
                let ad = a_tfdt as f64 / a_ts;
                if (vd - ad).abs() < 30.0 {
                    let base = vd.min(ad);
                    v_off = (vd - base).max(0.0);
                    a_off = (ad - base).max(0.0);
                }
            }
        }

        let has_audio_stream = use_audio && first_a_bytes.is_some();

        // 5. Bind local ephemeral TCP listeners to feed video & audio fMP4 byte streams into FFmpeg
        let v_listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => return format!("DASH local tcp bind failed: {}", e),
        };
        let v_port = v_listener.local_addr().map(|a| a.port()).unwrap_or(0);

        let a_listener = if has_audio_stream {
            TcpListener::bind("127.0.0.1:0").await.ok()
        } else {
            None
        };
        let a_port = a_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        let has_audio_stream = has_audio_stream && a_listener.is_some() && a_port > 0;

        // 6. Spawn lightweight FFmpeg fMP4 -> MPEG-TS CENC decryptor & muxer (Strivex flags!)
        let mut cmd = Command::new(&ff_bin);
        cmd.args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            "-copyts",
            "-fflags",
            "+genpts",
            "-itsoffset",
            &format!("{:.6}", v_off),
        ]);
        if !v_key.is_empty() {
            cmd.args(["-decryption_key", &v_key]);
        }
        cmd.args([
            "-probesize",
            "262144",
            "-analyzeduration",
            "500000",
            "-i",
            &format!("tcp://127.0.0.1:{}", v_port),
        ]);
        if has_audio_stream {
            cmd.args(["-itsoffset", &format!("{:.6}", a_off)]);
            if !a_key.is_empty() {
                cmd.args(["-decryption_key", &a_key]);
            }
            cmd.args([
                "-probesize",
                "262144",
                "-analyzeduration",
                "500000",
                "-i",
                &format!("tcp://127.0.0.1:{}", a_port),
                "-map",
                "0:v:0",
                "-map",
                "1:a:0",
            ]);
        } else {
            cmd.args(["-map", "0:v:0"]);
        }
        cmd.args([
            "-c",
            "copy",
            "-f",
            "mpegts",
            "-muxdelay",
            "0",
            "-mpegts_flags",
            "+resend_headers",
            "pipe:1",
        ]);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return format!("DASH ffmpeg spawn failed: {}", e),
        };
        let Some(mut ff_stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return "DASH ffmpeg stdout unavailable".to_string();
        };

        // Drain stderr so pipe never blocks
        if let Some(mut ff_stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                while let Ok(n) = ff_stderr.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        // 7. Spawn feeder task: accepts FFmpeg's TCP connections, pushes init + paced segments
        let (v_tx, mut v_rx) = mpsc::channel::<Bytes>(8);
        let (a_tx, mut a_rx) = mpsc::channel::<Bytes>(8);

        let v_sock_task = tokio::spawn(async move {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_secs(10), v_listener.accept()).await
            else {
                return;
            };
            let _ = sock.set_nodelay(true);
            while let Some(chunk) = v_rx.recv().await {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = sock.shutdown().await;
        });

        let a_sock_task = if let Some(al) = a_listener {
            Some(tokio::spawn(async move {
                let Ok(Ok((mut sock, _))) =
                    tokio::time::timeout(Duration::from_secs(10), al.accept()).await
                else {
                    return;
                };
                let _ = sock.set_nodelay(true);
                while let Some(chunk) = a_rx.recv().await {
                    if sock.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = sock.shutdown().await;
            }))
        } else {
            None
        };

        let feeder_client = client.clone();
        let feeder_ua = ua.clone();
        let feeder_mpd_url = mpd_url.clone();
        let feeder_stop = should_stop.clone();
        let feeder_quality = cfg.quality.clone();
        let feeder_audio = cfg.audio_track.clone();
        let period_id_init = mpd.period_id.clone();

        let feeder_task = tokio::spawn(async move {
            // Send init + first media segment immediately
            if !v_init_bytes.is_empty() && v_tx.send(v_init_bytes).await.is_err() {
                return;
            }
            if has_audio_stream {
                if let Some(ai) = a_init_bytes {
                    if !ai.is_empty() && a_tx.send(ai).await.is_err() {
                        return;
                    }
                }
            }
            if v_tx.send(first_v_bytes).await.is_err() {
                return;
            }
            if has_audio_stream {
                if let Some(ab) = first_a_bytes {
                    if a_tx.send(ab).await.is_err() {
                        return;
                    }
                }
            }

            let start_instant = Instant::now();
            let mut t0_wall = first_job.wall_s;
            let mut segs_fed: u64 = 1;
            let mut cur_clock_off = clock_off;
            let mut last_mpd_refresh = Instant::now();
            let mut not_ready_streak = 0u32;
            let mut fatal_streak = 0u32;
            let mut active_v_rep = v_rep;
            let mut active_a_rep = a_rep;
            let mut active_ast = mpd.availability_start_sec;
            let mut active_pstart = mpd.period_start_sec;
            let mut active_min_upd = mpd.min_update_period_sec;

            loop {
                if feeder_stop() {
                    break;
                }

                // Build next SegJob
                let next_job: SegJob = if is_timeline {
                    if timeline_queue.is_empty() {
                        if !mpd.is_dynamic {
                            break;
                        }
                        let wait_left = Duration::from_secs_f64(active_min_upd)
                            .saturating_sub(last_mpd_refresh.elapsed());
                        if !wait_left.is_zero() {
                            tokio::time::sleep(wait_left.min(Duration::from_secs(2))).await;
                        }
                        last_mpd_refresh = Instant::now();
                        if let Ok((fu, txt, coff)) = fetch_mpd_text(&feeder_client, &feeder_mpd_url, &feeder_ua).await {
                            cur_clock_off = coff;
                            if let Ok(m2) = parse_mpd(&txt, &fu, now_unix_f64() + cur_clock_off) {
                                if m2.period_id != period_id_init {
                                    // Period changed — trigger seamless stage restart
                                    break;
                                }
                                active_ast = m2.availability_start_sec;
                                active_pstart = m2.period_start_sec;
                                active_min_upd = m2.min_update_period_sec;
                                if let Some(vr2) = select_video_rep(&m2.video_reps, &feeder_quality) {
                                    let ar2 = select_audio_rep(&m2.audio_reps, &feeder_audio);
                                    for (idx, ent) in vr2.tmpl.timeline.iter().enumerate() {
                                        if seen_times.insert(ent.t) {
                                            let a_url = if has_audio_stream {
                                                ar2.as_ref().map(|ar| {
                                                    let ae = ar.tmpl.timeline.get(idx).unwrap_or(ent);
                                                    rep_media_url(ar, ae.num, ae.t)
                                                })
                                            } else {
                                                None
                                            };
                                            let wall = active_ast
                                                + active_pstart
                                                + (ent.t.saturating_sub(vr2.tmpl.presentation_time_offset) as f64)
                                                    / (vr2.tmpl.timescale.max(1) as f64);
                                            let dur = (ent.d as f64 / vr2.tmpl.timescale.max(1) as f64).clamp(0.5, 30.0);
                                            timeline_queue.push(SegJob {
                                                num: ent.num,
                                                time: ent.t,
                                                wall_s: wall,
                                                dur_s: dur,
                                                v_url: rep_media_url(&vr2, ent.num, ent.t),
                                                a_url,
                                            });
                                        }
                                    }
                                    active_v_rep = vr2;
                                    active_a_rep = ar2;
                                }
                            }
                        }
                        if seen_times.len() > 256 {
                            seen_times.clear();
                        }
                        if timeline_queue.is_empty() {
                            not_ready_streak += 1;
                            if not_ready_streak > 15 {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(800)).await;
                            continue;
                        }
                    }
                    timeline_queue.remove(0)
                } else {
                    // Duration-based live SegmentTemplate (e.g. MTS / Kion)
                    // Periodically refresh MPD every 45s to catch Period switches or CDN edge token updates
                    if mpd.is_dynamic && last_mpd_refresh.elapsed() >= Duration::from_secs(45) {
                        last_mpd_refresh = Instant::now();
                        if let Ok((fu, txt, coff)) = fetch_mpd_text(&feeder_client, &feeder_mpd_url, &feeder_ua).await {
                            cur_clock_off = coff;
                            if let Ok(m2) = parse_mpd(&txt, &fu, now_unix_f64() + cur_clock_off) {
                                if m2.period_id != period_id_init {
                                    break;
                                }
                                if let Some(vr2) = select_video_rep(&m2.video_reps, &feeder_quality) {
                                    active_v_rep = vr2;
                                }
                                if has_audio_stream {
                                    active_a_rep = select_audio_rep(&m2.audio_reps, &feeder_audio);
                                }
                            }
                        }
                    }

                    // Never race past `live_num - LIVE_SAFETY_EDGE_SEGS`!
                    if mpd.is_dynamic && active_ast > 0.0 {
                        let now_s = now_unix_f64() + cur_clock_off;
                        let live_num = ((now_s - active_ast - active_pstart).max(0.0) / seg_dur_s).floor() as i64
                            + active_v_rep.tmpl.start_number;
                        let safe_max = live_num - LIVE_SAFETY_EDGE_SEGS;
                        if cur_num > safe_max {
                            let wait_s = ((cur_num - safe_max) as f64 * seg_dur_s).clamp(0.4, seg_dur_s);
                            tokio::time::sleep(Duration::from_secs_f64(wait_s)).await;
                            continue;
                        }
                        // If we somehow drifted > 30 segments behind live edge, re-anchor cleanly
                        if live_num - cur_num > 30 {
                            break;
                        }
                    }

                    let wall = active_ast
                        + active_pstart
                        + ((cur_num - active_v_rep.tmpl.start_number) as f64) * seg_dur_s;
                    let job = SegJob {
                        num: cur_num,
                        time: 0,
                        wall_s: wall,
                        dur_s: seg_dur_s,
                        v_url: rep_media_url(&active_v_rep, cur_num, 0),
                        a_url: if has_audio_stream {
                            active_a_rep.as_ref().map(|ar| rep_media_url(ar, cur_num, 0))
                        } else {
                            None
                        },
                    };
                    job
                };

                // Real-time pacer: keep steady 1x flow with LEAD_SEC cushion so FFmpeg never starves or outruns CDN
                let expected_elapsed = if next_job.wall_s > t0_wall && (next_job.wall_s - t0_wall) < 86400.0 {
                    (next_job.wall_s - t0_wall) - LEAD_SEC
                } else {
                    (segs_fed as f64 * next_job.dur_s) - LEAD_SEC
                };
                if expected_elapsed > 0.0 {
                    let cur_el = start_instant.elapsed().as_secs_f64();
                    if expected_elapsed > cur_el {
                        let sleep_s = (expected_elapsed - cur_el).min(next_job.dur_s + 1.0);
                        tokio::time::sleep(Duration::from_secs_f64(sleep_s)).await;
                    }
                }
                if feeder_stop() {
                    break;
                }

                // Fetch video & audio segments concurrently
                let vf = fetch_seg_bytes(&feeder_client, &next_job.v_url, &feeder_ua);
                let af = async {
                    if let Some(ref au) = next_job.a_url {
                        Some(fetch_seg_bytes(&feeder_client, au, &feeder_ua).await)
                    } else {
                        None
                    }
                };
                let (vr, ar_opt) = tokio::join!(vf, af);

                match vr {
                    Ok(vb) => {
                        not_ready_streak = 0;
                        fatal_streak = 0;
                        let ab = match ar_opt {
                            Some(Ok(b)) => Some(b),
                            Some(Err(SegFetchErr::NotReady(_))) => {
                                // Audio segment slightly behind video on CDN — retry once before advancing
                                if let Some(ref au) = next_job.a_url {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                    fetch_seg_bytes(&feeder_client, au, &feeder_ua).await.ok()
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        if has_audio_stream && ab.is_none() {
                            // Don't desync A/V by feeding video without audio; skip or restart cleanly
                            fatal_streak += 1;
                            if fatal_streak >= 4 {
                                break;
                            }
                            if !is_timeline {
                                cur_num += 1;
                            }
                            continue;
                        }
                        if v_tx.send(vb).await.is_err() {
                            break;
                        }
                        if let Some(a_bytes) = ab {
                            if a_tx.send(a_bytes).await.is_err() {
                                break;
                            }
                        }
                        if !is_timeline {
                            cur_num += 1;
                        }
                        segs_fed += 1;
                        if segs_fed == 1 {
                            t0_wall = next_job.wall_s;
                        }
                    }
                    Err(SegFetchErr::NotReady(_)) => {
                        // CDN hasn't published this segment yet — wait and retry SAME segment number!
                        not_ready_streak += 1;
                        if not_ready_streak >= 8 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs_f64((next_job.dur_s * 0.6).clamp(0.6, 2.0))).await;
                    }
                    Err(SegFetchErr::Fatal(_)) => {
                        fatal_streak += 1;
                        if fatal_streak >= 4 {
                            break;
                        }
                        if !is_timeline {
                            cur_num += 1;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        // 8. Pump FFmpeg stdout MPEG-TS through continuous CC rewriter into callback
        let mut buf = vec![0u8; TS * 348];
        let mut got_bytes_this_stage = false;
        let mut consumer_closed = false;

        loop {
            if should_stop() {
                consumer_closed = true;
                break;
            }
            match tokio::time::timeout(Duration::from_secs(20), ff_stdout.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let clean = cc_rewriter.push(&buf[..n]);
                    if !clean.is_empty() {
                        got_bytes_this_stage = true;
                        consecutive_stage_errs = 0;
                        if !on_ts(&clean) {
                            consumer_closed = true;
                            break;
                        }
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }

        // Clean up stage tasks & FFmpeg process
        feeder_task.abort();
        v_sock_task.abort();
        if let Some(t) = a_sock_task {
            t.abort();
        }
        let _ = child.kill().await;

        if consumer_closed || should_stop() {
            return "stopped".to_string();
        }
        if !got_bytes_this_stage {
            consecutive_stage_errs += 1;
            if consecutive_stage_errs >= 4 {
                return "DASH puller received no MPEG-TS data".to_string();
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        } else {
            // Seamless Period switch or transient CDN reset — reconnect immediately!
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/* ============================================================================
 * 8. Integration Entrypoints (AstraG Channel + FFmpeg Internal HTTP Bridge)
 * ============================================================================ */

/// Runs live DASH puller directly into an AstraG `Channel` ring buffer + HLS segmenter.
pub async fn run_dash_pull_into_channel(
    ch: &Arc<Channel>,
    url: &str,
    ua: &str,
    spec: &AstragDrmSpec,
) -> String {
    ch.inner.lock().mode = InputMode::Ts;
    let data_started = Instant::now();
    let ch_stop = Arc::clone(ch);
    let ch_feed = Arc::clone(ch);

    run_dash_pull_core(
        ch.http_client.clone(),
        Arc::clone(&spec.drm_mgr),
        spec.stream_cfg.clone(),
        url.to_string(),
        ua.to_string(),
        move |ts_bytes| {
            if data_started.elapsed() > Duration::from_secs(5) {
                ch_feed.inner.lock().fails_row = 0;
            }
            ch_feed.feed_ts(ts_bytes, false);
            true
        },
        move || {
            !ch_stop.alive.load(Ordering::Acquire)
                || ch_stop.inner.lock().mode == InputMode::Idle
        },
    )
    .await
}

/// Streams continuous live DASH MPEG-TS chunks into an `mpsc::Sender<Bytes>` for FFmpeg's loopback HTTP bridge.
pub async fn stream_dash_pull_to_tx(
    client: Client,
    drm: Arc<DrmManager>,
    cfg: StreamConfig,
    url: String,
    ua: String,
    tx: mpsc::Sender<Bytes>,
) {
    let tx_check = tx.clone();
    let _ = run_dash_pull_core(
        client,
        drm,
        cfg,
        url,
        ua,
        move |ts_bytes| {
            // Non-blocking / bounded send: drop cleanly if HTTP client closed
            match tx.try_send(Bytes::copy_from_slice(ts_bytes)) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
                Err(mpsc::error::TrySendError::Full(b)) => {
                    // Wait briefly via blocking bridge only if needed; check closed
                    let _ = b;
                    !tx.is_closed()
                }
            }
        },
        move || tx_check.is_closed(),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mts_dynamic_mpd_and_expands_template() {
        let sample_mpd = r#"<?xml version="1.0" encoding="utf-8"?>
<MPD type="dynamic" availabilityStartTime="2025-10-23T12:36:13Z" minimumUpdatePeriod="PT10S">
  <Period id="1" start="PT0S">
    <AdaptationSet mimeType="video/mp4" contentType="video">
      <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" cenc:default_KID="00112233-4455-6677-8899-aabbccddeeff"/>
      <SegmentTemplate timescale="10000000" duration="20000000" startNumber="1" initialization="$RepresentationID$.mp4?servicetype=1" media="$RepresentationID$_$Number$.m4v?servicetype=1"/>
      <Representation id="video_hd" bandwidth="5000000" width="1920" height="1080" codecs="avc1.640028"/>
    </AdaptationSet>
    <AdaptationSet mimeType="audio/mp4" contentType="audio" lang="ru">
      <SegmentTemplate timescale="10000000" duration="20000000" startNumber="1" initialization="$RepresentationID$.mp4?servicetype=1" media="$RepresentationID$_$Number$.m4a?servicetype=1"/>
      <Representation id="audio_rus" bandwidth="128000" codecs="mp4a.40.2"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
        let parsed = parse_mpd(
            sample_mpd,
            "https://cache01.cdn.example/live/874983/874983.mpd",
            1762000000.0,
        )
        .expect("should parse MPD");
        assert!(parsed.is_dynamic);
        assert_eq!(parsed.video_reps.len(), 1);
        assert_eq!(parsed.audio_reps.len(), 1);
        let vr = &parsed.video_reps[0];
        assert_eq!(
            vr.default_kid.as_deref(),
            Some("00112233445566778899aabbccddeeff")
        );
        assert_eq!(
            rep_media_url(vr, 17567530, 0),
            "https://cache01.cdn.example/live/874983/video_hd_17567530.m4v?servicetype=1"
        );
        assert_eq!(
            rep_init_url(vr).as_deref(),
            Some("https://cache01.cdn.example/live/874983/video_hd.mp4?servicetype=1")
        );
    }

    #[test]
    fn parses_http_date_and_iso_duration() {
        assert_eq!(parse_iso_duration("PT2S"), Some(2.0));
        assert_eq!(parse_iso_duration("PT1M30.5S"), Some(90.5));
        assert!(parse_http_date_unix("Fri, 04 Dec 2026 04:20:00 GMT").is_some());
    }
}
