use bytes::Bytes;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DVR_SEG_DUR_SECS: u32 = 4;

fn format_utc_day(unix_secs: i64) -> String {
    // Civil date from Unix timestamp (Howard Hinnant's algorithm, zero dependencies)
    let z = unix_secs.div_euclid(86400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}", year, m, d)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Write a finished TS segment into `/var/lib/flustream/dvr/<stream>/YYYY-MM-DD/<unix>_<seq>.ts`.
pub fn write_dvr_segment_async(dvr_root: PathBuf, stream_name: String, seq: i64, data: Arc<Bytes>) {
    tokio::task::spawn_blocking(move || {
        let ts = now_unix_secs();
        let day = format_utc_day(ts);
        let dir = dvr_root.join(&stream_name).join(&day);
        if fs::create_dir_all(&dir).is_ok() {
            let file_path = dir.join(format!("{}_{}.ts", ts, seq));
            let _ = fs::write(file_path, &data[..]);
        }
    });
}

pub fn find_dvr_segments_in_range(
    dvr_root: &Path,
    stream_name: &str,
    start_ts: i64,
    end_ts: i64,
) -> Vec<(i64, String)> {
    let s_dir = dvr_root.join(stream_name);
    if !s_dir.is_dir() || end_ts < start_ts {
        return Vec::new();
    }
    let mut matched = Vec::new();
    let mut cur_day_ts = start_ts - start_ts.rem_euclid(86400);
    while cur_day_ts <= end_ts {
        let day_str = format_utc_day(cur_day_ts);
        let day_dir = s_dir.join(&day_str);
        if day_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&day_dir) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    if fname.ends_with(".ts") {
                        if let Some(ts_part) = fname.split('_').next() {
                            if let Ok(ts_val) = ts_part.parse::<i64>() {
                                if ts_val >= start_ts && ts_val <= end_ts {
                                    matched.push((ts_val, format!("{}/{}", day_str, fname)));
                                }
                            }
                        }
                    }
                }
            }
        }
        cur_day_ts += 86400;
    }
    matched.sort_by_key(|x| x.0);
    matched
}

pub fn build_dvr_catchup_m3u8(
    stream_name: &str,
    matched: &[(i64, String)],
    is_now: bool,
) -> String {
    let first_seq = matched.first().map(|x| x.0).unwrap_or(0);
    let mut lines = vec![
        "#EXTM3U".to_string(),
        "#EXT-X-VERSION:3".to_string(),
        "#EXT-X-TARGETDURATION:5".to_string(),
        format!("#EXT-X-MEDIA-SEQUENCE:{}", first_seq),
    ];
    if !is_now {
        lines.push("#EXT-X-PLAYLIST-TYPE:VOD".to_string());
    }
    for (_, rel) in matched {
        lines.push(format!("#EXTINF:{}.000,", DVR_SEG_DUR_SECS));
        lines.push(format!("/dvr_file/{}/{}", stream_name, rel));
    }
    if !is_now {
        lines.push("#EXT-X-ENDLIST".to_string());
    }
    lines.join("\n")
}

pub fn build_timeshift_m3u8(stream_name: &str, matched: &[(i64, String)]) -> String {
    let slice = if matched.len() > 15 {
        &matched[matched.len() - 15..]
    } else {
        matched
    };
    let first_seq = slice.first().map(|x| x.0).unwrap_or(0);
    let mut lines = vec![
        "#EXTM3U".to_string(),
        "#EXT-X-VERSION:3".to_string(),
        "#EXT-X-TARGETDURATION:5".to_string(),
        format!("#EXT-X-MEDIA-SEQUENCE:{}", first_seq),
    ];
    for (_, rel) in slice {
        lines.push(format!("#EXTINF:{}.000,", DVR_SEG_DUR_SECS));
        lines.push(format!("/dvr_file/{}/{}", stream_name, rel));
    }
    lines.join("\n")
}

/// Cleans expired DVR files according to per-stream `dvr_hours` retention.
pub fn cleanup_dvr_sync(dvr_root: &Path, stream_retentions: &[(String, u32)]) {
    let now = now_unix_secs();
    for (name, hours) in stream_retentions {
        if *hours == 0 {
            continue;
        }
        let s_dir = dvr_root.join(name);
        if !s_dir.is_dir() {
            continue;
        }
        let cutoff = now - (*hours as i64 * 3600);
        let cutoff_day = format_utc_day(cutoff);
        if let Ok(rd) = fs::read_dir(&s_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() {
                    continue;
                }
                let dname = ent.file_name().to_string_lossy().to_string();
                if dname < cutoff_day {
                    let _ = fs::remove_dir_all(&p);
                } else if dname == cutoff_day {
                    if let Ok(files) = fs::read_dir(&p) {
                        for f in files.flatten() {
                            let fname = f.file_name().to_string_lossy().to_string();
                            if fname.ends_with(".ts") {
                                if let Some(ts_s) = fname.split('_').next() {
                                    if let Ok(ts_v) = ts_s.parse::<i64>() {
                                        if ts_v < cutoff {
                                            let _ = fs::remove_file(f.path());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
