use flate2::read::GzDecoder;
use std::io::Read;
use std::sync::OnceLock;

static LOGIN_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/login.html.gz"));
static INDEX_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));

fn gunzip_utf8(gz: &[u8]) -> String {
    let mut dec = GzDecoder::new(gz);
    let mut out = String::new();
    let _ = dec.read_to_string(&mut out);
    out
}

pub fn login_html_template() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| gunzip_utf8(LOGIN_GZ))
}

pub fn index_html_template() -> &'static str {
    static CACHE: OnceLock<String> = OnceLock::new();
    CACHE.get_or_init(|| gunzip_utf8(INDEX_GZ))
}

pub fn render_with_prefs(template: &str, theme: &str, lang: &str) -> String {
    let t = if theme == "4" { "4" } else { "2" };
    let l = if lang == "en" { "en" } else { "ru" };
    template
        .replace("__DEFAULT_THEME__", t)
        .replace("__DEFAULT_LANG__", l)
}
