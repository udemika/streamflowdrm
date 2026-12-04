mod channel;
mod cluster;
mod config;
mod dash_pull;
mod dns;
mod dvr;
mod embed;
mod ffmpeg;
mod hls_in;
mod http;
mod metrics;
mod strivex;
mod ts;

use config::{ConfigPaths, DEFAULT_CONFIG_DIR, DEFAULT_DVR_ROOT, DEFAULT_RAM_ROOT, VERSION_STR};
use std::path::PathBuf;

#[cfg(target_env = "gnu")]
fn tune_glibc_allocator() {
    extern "C" {
        fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
    }
    const M_TRIM_THRESHOLD: libc::c_int = -1;
    const M_MMAP_THRESHOLD: libc::c_int = -3;
    const M_ARENA_MAX: libc::c_int = -8;
    unsafe {
        // Large TS rings & HLS segments (>128 KB) use mmap so drop() returns RSS immediately via munmap
        let _ = mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        let _ = mallopt(M_TRIM_THRESHOLD, 128 * 1024);
        let _ = mallopt(M_ARENA_MAX, 2);
    }
}

#[cfg(not(target_env = "gnu"))]
fn tune_glibc_allocator() {}

fn raise_nofile_limit() {
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            let target = 65536u64.min(rl.rlim_max);
            if rl.rlim_cur < target {
                rl.rlim_cur = target;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
        }
    }
}

fn print_help() {
    println!(
        "StreamFlow Aria {} (Pure Rust + Astrika/AstraG Engine)\n\
         Usage: streamflow-aria [OPTIONS]\n\n\
         Options:\n\
         \x20 -p, --port <PORT>          Override HTTP listening port (default from config: 8080)\n\
         \x20 -c, --config-dir <DIR>     Config directory (default: {})\n\
         \x20     --dvr-root <DIR>       DVR archive directory (default: {})\n\
         \x20     --ram-root <DIR>       RAM buffer directory for optional FFmpeg mode (default: {})\n\
         \x20 -v, --version              Show version and exit\n\
         \x20 -h, --help                 Show this help message",
        VERSION_STR, DEFAULT_CONFIG_DIR, DEFAULT_DVR_ROOT, DEFAULT_RAM_ROOT
    );
}

fn main() {
    tune_glibc_allocator();
    let args: Vec<String> = std::env::args().collect();
    let mut port_override: Option<u16> = None;
    let mut config_dir = PathBuf::from(
        std::env::var("FLUSTREAM_CONFIG_DIR").unwrap_or_else(|_| DEFAULT_CONFIG_DIR.to_string()),
    );
    let mut dvr_root = PathBuf::from(
        std::env::var("FLUSTREAM_DVR_ROOT").unwrap_or_else(|_| DEFAULT_DVR_ROOT.to_string()),
    );
    let mut ram_root = PathBuf::from(
        std::env::var("FLUSTREAM_RAM_ROOT").unwrap_or_else(|_| DEFAULT_RAM_ROOT.to_string()),
    );

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-v" | "--version" => {
                println!("streamflow-aria {}", VERSION_STR);
                return;
            }
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-p" | "--port" => {
                if let Some(val) = args.get(i + 1) {
                    port_override = val.parse::<u16>().ok();
                    i += 1;
                }
            }
            "-c" | "--config-dir" => {
                if let Some(val) = args.get(i + 1) {
                    config_dir = PathBuf::from(val);
                    i += 1;
                }
            }
            "--dvr-root" => {
                if let Some(val) = args.get(i + 1) {
                    dvr_root = PathBuf::from(val);
                    i += 1;
                }
            }
            "--ram-root" => {
                if let Some(val) = args.get(i + 1) {
                    ram_root = PathBuf::from(val);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    raise_nofile_limit();
    let paths = ConfigPaths::from_dir(&config_dir, &dvr_root, &ram_root);

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .thread_name("sf-aria")
        .build()
        .expect("Failed to build Tokio runtime");

    rt.block_on(async move {
        if let Err(e) = http::run_server(paths, port_override).await {
            eprintln!("[streamflow-aria] fatal error: {}", e);
            std::process::exit(1);
        }
    });
}
