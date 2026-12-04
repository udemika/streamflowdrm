import express from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { createServer as createViteServer } from 'vite';
import {
  resolveOrderedDecryptionKey,
  buildStableDrmPipelineArgs,
  computeDualBufferProfile,
} from './src/utils/streamflowLogic.ts';

interface StreamItem {
  name: string;
  title: string;
  description: string;
  mode: 'stream' | 'ondemand';
  quality: string;
  engine: 'astrag' | 'ffmpeg';
  audio_track: string;
  buffer_mode: '30s' | 'normal';
  user_agent: string;
  enabled: boolean;
  inputs: string[];
  source_timeout: number;
  clients_timeout: number;
  dvr_hours: number;
  pushes: string[];
  token: string;
  on_play: string;
  drm_type: string;
  drm_mode: 'keys' | 'url';
  drm_keys: string;
  drm_kid: string;
  drm_key: string;
  drm_url: string;
  _cluster_host?: string;
  _cluster_srv_name?: string;
  _cluster_orig_id?: string;
  _cluster_type?: string;
  active_input_index?: number;
  base_bitrate_kbps?: number;
  codecs?: string;
  clients?: number;
}

const DEFAULT_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

let uiPrefs = { theme: '2', lang: 'ru' };

let streamsState: StreamItem[] = [
  {
    name: 'Animal_Planet_HD',
    title: 'Animal Planet HD (AstraG 2x RAM + ClearKey DRM)',
    description: 'AstraG 2-level RAM Buffer (Ring + Arc<Bytes> HLS) with CENC ClearKey Pipe',
    mode: 'stream',
    quality: 'best',
    engine: 'astrag',
    audio_track: '0',
    buffer_mode: '30s',
    user_agent: DEFAULT_UA,
    enabled: true,
    inputs: [
      'http://185.57.68.33:8090/Animal_Planet_HD/index.m3u8',
      'http://45.141.102.18:8000/play/animal_planet_hd',
    ],
    source_timeout: 30,
    clients_timeout: 45,
    dvr_hours: 24,
    pushes: [],
    token: '',
    on_play: '',
    drm_type: 'clearkey',
    drm_mode: 'keys',
    drm_keys: '11223344556677889900aabbccddeeff:00112233445566778899aabbccddeeff',
    drm_kid: '11223344556677889900aabbccddeeff',
    drm_key: '00112233445566778899aabbccddeeff',
    drm_url: '',
    active_input_index: 0,
    base_bitrate_kbps: 7420,
    codecs: 'H264 1920x1080 / AAC',
    clients: 4,
  },
  {
    name: 'Cinema_UHD_4K_DRM',
    title: 'Cinema UHD 4K (FFmpeg Anti-Stall Widevine MPD)',
    description: 'Stabilized FFmpeg DASH CENC Decryption (-fflags +genpts+discardcorrupt+igndts)',
    mode: 'stream',
    quality: 'best',
    engine: 'ffmpeg',
    audio_track: '0',
    buffer_mode: '30s',
    user_agent: DEFAULT_UA,
    enabled: true,
    inputs: ['https://cdn.example-ott.net/dash/cinema_uhd_4k/manifest.mpd'],
    source_timeout: 30,
    clients_timeout: 45,
    dvr_hours: 48,
    pushes: [],
    token: '',
    on_play: '',
    drm_type: 'widevine',
    drm_mode: 'keys',
    drm_keys: 'a1b2c3d4e5f60718293a4b5c6d7e8f90:9f8e7d6c5b4a39281706f5e4d3c2b1a0',
    drm_kid: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    drm_key: '9f8e7d6c5b4a39281706f5e4d3c2b1a0',
    drm_url: '',
    active_input_index: 0,
    base_bitrate_kbps: 21800,
    codecs: 'HEVC 3840x2160 / EAC3',
    clients: 7,
  },
  {
    name: 'Discovery_Science_HD',
    title: 'Discovery Science HD (AstraG Native Rust AES-128)',
    description: 'Pure Rust AstraG in-memory AES-128-CBC HLS Decryption + 2x RAM Buffer',
    mode: 'stream',
    quality: 'best',
    engine: 'astrag',
    audio_track: '0',
    buffer_mode: 'normal',
    user_agent: DEFAULT_UA,
    enabled: true,
    inputs: [
      'http://185.57.68.33:8090/Discovery_Science/index.m3u8',
      'http://185.9.145.65:8555/play/a03z',
    ],
    source_timeout: 30,
    clients_timeout: 45,
    dvr_hours: 0,
    pushes: [],
    token: '',
    on_play: '',
    drm_type: 'aes-128',
    drm_mode: 'keys',
    drm_keys: '',
    drm_kid: '',
    drm_key: '33445566778899aabbccddeeff001122',
    drm_url: '',
    active_input_index: 0,
    base_bitrate_kbps: 5840,
    codecs: 'H264 1920x1080 / AC3',
    clients: 3,
  },
  {
    name: 'Eurosport_1_4K',
    title: 'Eurosport 1 4K HDR (AstraG Zero-Copy Ring)',
    description: 'Direct RAM 4K 50fps stream on AstraG engine',
    mode: 'stream',
    quality: 'best',
    engine: 'astrag',
    audio_track: '0',
    buffer_mode: '30s',
    user_agent: DEFAULT_UA,
    enabled: true,
    inputs: ['http://185.57.68.33:8090/Eurosport_4K/index.m3u8'],
    source_timeout: 30,
    clients_timeout: 45,
    dvr_hours: 12,
    pushes: ['udp://239.255.1.10:1234'],
    token: '',
    on_play: '',
    drm_type: '',
    drm_mode: 'keys',
    drm_keys: '',
    drm_kid: '',
    drm_key: '',
    drm_url: '',
    active_input_index: 0,
    base_bitrate_kbps: 26400,
    codecs: 'HEVC 3840x2160 / AC3',
    clients: 5,
  },
  {
    name: 'NatGeo_Wild_Cluster',
    title: 'Nat Geo Wild HD (Cluster On-Demand Relay)',
    description: 'Cluster Node Relay from AstraG Peer',
    mode: 'ondemand',
    quality: 'best',
    engine: 'astrag',
    audio_track: '0',
    buffer_mode: 'normal',
    user_agent: DEFAULT_UA,
    enabled: true,
    inputs: ['http://185.9.145.65:8555/play/a06k?auth=admin:admin'],
    source_timeout: 30,
    clients_timeout: 45,
    dvr_hours: 0,
    pushes: [],
    token: '',
    on_play: '',
    drm_type: '',
    drm_mode: 'keys',
    drm_keys: '',
    drm_kid: '',
    drm_key: '',
    drm_url: '',
    _cluster_host: '185.9.145.65:8555',
    _cluster_srv_name: 'AstraG-Peer-EU1',
    _cluster_orig_id: 'a06k',
    _cluster_type: 'astrag',
    active_input_index: 0,
    base_bitrate_kbps: 6150,
    codecs: 'H264 1920x1080 / MP2',
    clients: 1,
  },
];

let clearKeysStore = [
  {
    kid: '11223344556677889900aabbccddeeff',
    key_hex: '00112233445566778899aabbccddeeff',
    label: 'Animal Planet HD ClearKey',
    stream_name: 'Animal_Planet_HD',
    created_at: Math.floor(Date.now() / 1000) - 3600,
  },
  {
    kid: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    key_hex: '9f8e7d6c5b4a39281706f5e4d3c2b1a0',
    label: 'Cinema UHD 4K Widevine CENC',
    stream_name: 'Cinema_UHD_4K_DRM',
    created_at: Math.floor(Date.now() / 1000) - 7200,
  },
];

let hlsAesSessions = [
  {
    stream_name: 'Discovery_Science_HD',
    key_hex: '33445566778899aabbccddeeff001122',
    iv_hex: '00000000000000000000000000000001',
    key_url: '/drm/hls_key/Discovery_Science_HD',
    method: 'AES-128',
    created_at: Math.floor(Date.now() / 1000) - 1800,
  },
];

const startedAtUnix = Math.floor(Date.now() / 1000) - 14820;

function generateRawConf(streams: StreamItem[]): string {
  const lines = [
    '# StreamFlow Aria v5.0 Configuration (AstraG 2x RAM + Multi-DRM Edition)',
    'http 8080;',
    'edit_auth admin admin;',
    'cluster_key flustream_secret;',
    'dvr_root /var/lib/flustream/dvr 85%;',
    '',
  ];
  for (const s of streams) {
    lines.push(`${s.mode === 'ondemand' ? 'ondemand' : 'stream'} ${s.name} {`);
    lines.push(`  title "${s.title}";`);
    lines.push(`  engine ${s.engine};`);
    lines.push(`  buffer_mode ${s.buffer_mode};`);
    for (const u of s.inputs) {
      lines.push(`  url ${u};`);
    }
    if (s.drm_type) {
      lines.push(`  drm_type ${s.drm_type};`);
      if (s.drm_kid) lines.push(`  drm_kid ${s.drm_kid};`);
      if (s.drm_key) lines.push(`  drm_key ${s.drm_key};`);
      if (s.drm_keys) lines.push(`  drm_keys "${s.drm_keys}";`);
      if (s.drm_url) lines.push(`  drm_url "${s.drm_url}";`);
    }
    if (s.dvr_hours > 0) {
      lines.push(`  dvr /var/lib/flustream/dvr ${s.dvr_hours}h;`);
    }
    lines.push('}');
    lines.push('');
  }
  return lines.join('\n');
}

function buildStatusPayload() {
  const nowSec = Math.floor(Date.now() / 1000);
  const uptime = nowSec - startedAtUnix;
  let totalInKbps = 0;
  let totalClients = 0;
  let shmUsedMb = 0;

  const streams = streamsState.map((s) => {
    const profile = computeDualBufferProfile(s.engine, s.buffer_mode);
    const jitter = Math.round(Math.sin(nowSec / 3 + s.name.length) * 140);
    const br = s.enabled ? Math.max(800, (s.base_bitrate_kbps || 6500) + jitter) : 0;
    const isAstrag = s.engine === 'astrag';
    if (s.enabled) {
      totalInKbps += br;
      totalClients += s.clients || 0;
      if (!isAstrag) {
        shmUsedMb += s.buffer_mode === 'normal' ? 12.5 : 36.4;
      }
    }
    const targetBuf = isAstrag ? 0 : profile.targetBufferSec;
    const curBuf = s.enabled && !isAstrag ? targetBuf : 0;
    return {
      ...s,
      runtime: {
        status: s.enabled ? 'Online' : 'Disabled',
        bitrate_kbps: br,
        clients: s.enabled ? s.clients || 0 : 0,
        pushes_running: s.enabled ? s.pushes.length : 0,
        active_input_index: s.active_input_index || 0,
        active_input: s.inputs[s.active_input_index || 0] || '',
        uptime: s.enabled ? uptime : 0,
        codecs: s.enabled ? s.codecs || 'H264 1920x1080 / AAC' : '',
        audio_tracks: [
          { index: 0, pid: 257, codec: 'AAC', lang: 'rus', label: 'Track #1: rus (AAC, PID 257)' },
          { index: 1, pid: 258, codec: 'AC3', lang: 'eng', label: 'Track #2: eng (AC3, PID 258)' },
        ],
        audio_track: s.audio_track || '0',
        buffer_sec: curBuf,
        target_buffer_sec: targetBuf,
        buffer_mode: isAstrag ? 'direct' : s.buffer_mode,
        engine: s.engine,
        engine_error: false,
        engine_error_msg: '',
      },
    };
  });

  shmUsedMb = Math.round(shmUsedMb * 10) / 10;
  const inMbps = Math.round((totalInKbps / 1000) * 100) / 100;
  const outMbps = Math.round(inMbps * 1.45 * 100) / 100;

  const pulseHistory = Array.from({ length: 30 }, (_, i) => {
    const t = nowSec - (29 - i) * 2;
    const wave = Math.sin(t / 7) * 2.5;
    return {
      ts: t,
      cpu: Math.round((7.4 + Math.abs(wave)) * 10) / 10,
      ram: 28.4,
      shm_mb: shmUsedMb,
      in_mbps: Math.max(0, Math.round((inMbps + wave) * 100) / 100),
      out_mbps: Math.max(0, Math.round((outMbps + wave * 1.3) * 100) / 100),
    };
  });

  return {
    version: '5.0.0-rust-astrag-drm',
    http_port: 8080,
    admin_user: 'admin',
    ui_theme: uiPrefs.theme,
    ui_lang: uiPrefs.lang,
    cpu_percent: 8.2,
    ram_percent: 28.4,
    shm_used_mb: shmUsedMb,
    dvr_disk_percent: 17.5,
    dvr_free_gb: 412.6,
    total_in_kbps: totalInKbps,
    total_in_mbps: inMbps,
    total_out_mbps: outMbps,
    total_clients: totalClients,
    system: {
      cpu_percent: 8.2,
      ram_percent: 28.4,
      ram_used_gb: 4.54,
      ram_total_gb: 16.0,
      shm_used_mb: shmUsedMb,
      shm_total_mb: 8192.0,
      dvr_free_gb: 412.6,
      dvr_total_gb: 500.0,
      dvr_used_percent: 17.5,
      nic_in_mbps: inMbps,
      nic_out_mbps: outMbps,
      uptime_sec: uptime,
    },
    pulse_history: pulseHistory,
    streams,
    sessions: [
      {
        id: '101',
        stream: 'Animal_Planet_HD',
        ip: '192.168.10.44',
        proto: 'HLS (AstraG 2x RAM)',
        user_agent: 'TiviMate/4.7.0 (Android TV)',
        duration: 1840,
        bytes_sent: 1640000000,
        mbits: 7.42,
      },
      {
        id: '102',
        stream: 'Cinema_UHD_4K_DRM',
        ip: '10.8.0.19',
        proto: 'MPEG-TS (/play)',
        user_agent: 'VLC/3.0.20 LibVLC/3.0.20',
        duration: 945,
        bytes_sent: 2575000000,
        mbits: 21.8,
      },
    ],
    raw_conf: generateRawConf(streamsState),
    cluster: {
      cluster_key: 'flustream_secret',
      peers: ['185.9.145.65:8555'],
      sources: [],
      servers: [
        {
          name: 'AstraG-Peer-EU1',
          type: 'astrag',
          host: '185.9.145.65',
          port: 8555,
          mode: 'ondemand_relay',
          auth_key: 'admin:admin',
          enabled: true,
        },
      ],
      node_status: {
        '185.9.145.65:8555': {
          online: true,
          streams: 42,
          last_sync: nowSec - 12,
          error: '',
          detected_type: 'astrag',
        },
      },
    },
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '10mb' }));

  const releaseDir = path.resolve(process.cwd(), 'release/StreamFlowAria');
  const installShPath = path.join(releaseDir, 'install.sh');
  const readmePath = path.join(releaseDir, 'README.md');
  const bundlePath = path.join(releaseDir, 'StreamFlowAria-repo-ready.tar.gz');
  const ariaIndexHtmlPath = path.join(releaseDir, 'streamflow-aria/www/index.html');

  // --- Download & GitHub Release Endpoints ---
  app.get('/download/install.sh', (_req, res) => {
    res.setHeader('Content-Type', 'application/x-sh; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="install.sh"');
    res.sendFile(installShPath);
  });

  app.get('/download/README.md', (_req, res) => {
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="README.md"');
    res.sendFile(readmePath);
  });

  app.get('/download/StreamFlowAria-repo-ready.tar.gz', (_req, res) => {
    res.setHeader('Content-Type', 'application/gzip');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="StreamFlowAria-repo-ready.tar.gz"'
    );
    res.sendFile(bundlePath);
  });

  app.get('/download/push-to-github.sh', (req, res) => {
    const origin = `${req.protocol}://${req.get('host')}`;
    const script = `#!/usr/bin/env bash
set -euo pipefail
# Автоматическая отправка обновленного StreamFlowAria (Live DASH Puller + AstraG Direct RAM + Strivex FFmpeg + 5a9989f UI) в ваш GitHub:
# https://github.com/udemika/streamflowdrm/tree/main/release/StreamFlowAria

WORK_DIR="\${1:-./streamflowdrm-push}"
echo "[1/4] Клонирование https://github.com/udemika/streamflowdrm.git в \$WORK_DIR ..."
rm -rf "\$WORK_DIR"
git clone https://github.com/udemika/streamflowdrm.git "\$WORK_DIR"
cd "\$WORK_DIR/release/StreamFlowAria"

echo "[2/4] Загрузка обновленных install.sh и README.md ..."
curl -fsSL "${origin}/download/install.sh" -o install.sh
curl -fsSL "${origin}/download/README.md" -o README.md
chmod +x install.sh

echo "[3/4] Проверка целостности встроенного архива Rust (streamflow-aria) ..."
marker_line=\$(awk '/^__RUST_ARCHIVE_BELOW__\$/{print NR + 1; exit 0;}' install.sh)
tail -n +"\$marker_line" install.sh | base64 -d | tar -ztf - >/dev/null
echo "Архив Rust внутри install.sh проверен успешно!"

echo "[4/4] Коммит и отправка (git push) в main ..."
git add install.sh README.md
git commit -m "Fix DRM 1-segment VLC freeze via Rust Live DASH Puller (Strivex algorithm), restore 5a9989f AstraG Direct RAM & UI spacing"
git push origin main
echo "Готово! Изменения отправлены в https://github.com/udemika/streamflowdrm/tree/main/release/StreamFlowAria"
`;
    res.setHeader('Content-Type', 'application/x-sh; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="push-to-github.sh"');
    res.send(script);
  });

  app.get('/api/release-info', (_req, res) => {
    const installStat = fs.existsSync(installShPath) ? fs.statSync(installShPath) : null;
    const readmeStat = fs.existsSync(readmePath) ? fs.statSync(readmePath) : null;
    const bundleStat = fs.existsSync(bundlePath) ? fs.statSync(bundlePath) : null;

    const installSha256 = installStat
      ? crypto.createHash('sha256').update(fs.readFileSync(installShPath)).digest('hex')
      : '';

    res.json({
      repo_url: 'https://github.com/udemika/streamflowdrm/tree/main/release/StreamFlowAria',
      source_engine_repo: 'https://github.com/udemika/astrika/tree/main/astrika',
      version: '5.0.0-rust-dashpull-drm',
      files: {
        install_sh: {
          size_bytes: installStat?.size || 0,
          sha256: installSha256,
          download_url: '/download/install.sh',
        },
        readme_md: {
          size_bytes: readmeStat?.size || 0,
          download_url: '/download/README.md',
        },
        repo_bundle: {
          size_bytes: bundleStat?.size || 0,
          download_url: '/download/StreamFlowAria-repo-ready.tar.gz',
        },
      },
      rust_modules: [
        {
          file: 'streamflow-aria/src/channel.rs',
          summary:
            'Движок AstraG (из udemika/astrika) с 2-уровневой RAM-буферизацией (Zero-Copy Ring Buffer до 48 МБ + Double-Buffered Arc<Bytes> HLS сегменты 10с/30с), нативным Rust HLS AES-128 и встроенным CENC/DASH DRM пайпом (run_astrag_drm_pipe).',
        },
        {
          file: 'streamflow-aria/src/ffmpeg.rs',
          summary:
            'Настройки FFmpeg приведены к проверенной предпоследней версии (8157688): -fflags +genpts+discardcorrupt+igndts, -rw_timeout 15000000, -threads 1 -probesize 5000000 -analyzeduration 5000000, -mpegts_flags resend_headers+initial_discontinuity, -max_muxing_queue_size 4096, -hls_flags delete_segments+temp_file+independent_segments (без append_list и без -reconnect на MPD/HLS) + 25с анти-фриз watchdog.',
        },
        {
          file: 'streamflow-aria/src/http.rs',
          summary:
            'Монотонная отдача сегментов seg_%06d.ts по last_sent_seq в /<name>/mpegts (исключает повтор сегмента по кругу), глобальное переключение буфера __all__ для AstraG и FFmpeg, передача AstragDrmSpec и static_aes_key.',
        },
        {
          file: 'streamflow-aria/www/index.html',
          summary:
            'Восстановлены кнопки [30 сек] [Обычный] и индикатор Буфер RAM: Xs / Ys для потоков AstraG (как на Скрине 1), панель групповых операций (Вкл/Выкл/Рестарт/Удалить), компактное боковое меню на 100% масштабе и выбор AstraG или FFmpeg при включенном DRM.',
        },
      ],
    });
  });

  // --- Serve the Authentic Embedded StreamFlow Aria Web UI at /aria-ui ---
  app.get('/aria-ui', (_req, res) => {
    if (!fs.existsSync(ariaIndexHtmlPath)) {
      res.status(404).send('StreamFlow Aria index.html not found');
      return;
    }
    const rawHtml = fs.readFileSync(ariaIndexHtmlPath, 'utf-8');
    const rendered = rawHtml
      .replace(/__DEFAULT_THEME__/g, uiPrefs.theme)
      .replace(/__DEFAULT_LANG__/g, uiPrefs.lang);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(rendered);
  });

  // --- StreamFlow Aria v3 API Endpoints so /aria-ui works 100% interactively ---
  app.get('/api/v3/status', (_req, res) => {
    res.json(buildStatusPayload());
  });

  app.post('/api/v3/ui_prefs', (req, res) => {
    if (req.body?.theme) uiPrefs.theme = String(req.body.theme);
    if (req.body?.lang) uiPrefs.lang = String(req.body.lang);
    res.json({ ok: true, ...uiPrefs });
  });

  app.post('/api/v3/streams/buffer_mode', (req, res) => {
    const { name, buffer_mode } = req.body || {};
    const mode: '30s' | 'normal' = buffer_mode === 'normal' ? 'normal' : '30s';
    if (name === '__all__' || name === '*') {
      streamsState = streamsState.map((s) => ({ ...s, buffer_mode: mode }));
      res.json({ ok: true, buffer_mode: mode, updated: streamsState.length });
      return;
    }
    streamsState = streamsState.map((s) => (s.name === name ? { ...s, buffer_mode: mode } : s));
    res.json({ ok: true, buffer_mode: mode });
  });

  app.post('/api/v3/streams/audio_track', (req, res) => {
    const { name, audio_track } = req.body || {};
    streamsState = streamsState.map((s) =>
      s.name === name ? { ...s, audio_track: String(audio_track ?? '0') } : s
    );
    res.json({ ok: true });
  });

  app.post('/api/v3/streams/toggle', (req, res) => {
    const { name, enabled } = req.body || {};
    streamsState = streamsState.map((s) =>
      s.name === name ? { ...s, enabled: Boolean(enabled) } : s
    );
    res.json({ ok: true });
  });

  app.post('/api/v3/streams/reload', (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/v3/streams/reload_all', (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/v3/streams/switch_input', (req, res) => {
    const { name, index } = req.body || {};
    streamsState = streamsState.map((s) =>
      s.name === name ? { ...s, active_input_index: Number(index) || 0 } : s
    );
    res.json({ ok: true });
  });

  app.post('/api/v3/streams/batch', (req, res) => {
    const { action, names } = req.body || {};
    const set = new Set<string>(Array.isArray(names) ? names : []);
    if (action === 'enable') {
      streamsState = streamsState.map((s) => (set.has(s.name) ? { ...s, enabled: true } : s));
    } else if (action === 'disable') {
      streamsState = streamsState.map((s) => (set.has(s.name) ? { ...s, enabled: false } : s));
    } else if (action === 'delete') {
      streamsState = streamsState.filter((s) => !set.has(s.name));
    }
    res.json({ ok: true, affected: set.size });
  });

  app.post('/api/v3/streams', (req, res) => {
    const b = req.body || {};
    const origName = b.orig_name || b.name;
    const newItem: StreamItem = {
      name: String(b.name || 'Channel_New').replace(/[^A-Za-z0-9_.-]/g, '_'),
      title: String(b.title || b.name || 'Channel'),
      description: String(b.description || ''),
      mode: b.mode === 'ondemand' ? 'ondemand' : 'stream',
      quality: String(b.quality || 'best'),
      engine: b.engine === 'ffmpeg' ? 'ffmpeg' : 'astrag',
      audio_track: String(b.audio_track ?? '0'),
      buffer_mode: b.buffer_mode === 'normal' ? 'normal' : '30s',
      user_agent: String(b.user_agent || DEFAULT_UA),
      enabled: b.enabled !== false,
      inputs: Array.isArray(b.inputs) ? b.inputs.filter(Boolean) : [],
      source_timeout: Number(b.source_timeout) || 30,
      clients_timeout: Number(b.clients_timeout) || 45,
      dvr_hours: Number(b.dvr_hours) || 0,
      pushes: Array.isArray(b.pushes) ? b.pushes.filter(Boolean) : [],
      token: String(b.token || ''),
      on_play: String(b.on_play || ''),
      drm_type: String(b.drm_type || ''),
      drm_mode: b.drm_mode === 'url' ? 'url' : 'keys',
      drm_keys: String(b.drm_keys || ''),
      drm_kid: String(b.drm_kid || ''),
      drm_key: String(b.drm_key || ''),
      drm_url: String(b.drm_url || ''),
      active_input_index: 0,
      base_bitrate_kbps: 8200,
      codecs: 'H264 1920x1080 / AAC',
      clients: 1,
    };
    const idx = streamsState.findIndex((s) => s.name === origName || s.name === newItem.name);
    if (idx >= 0) {
      streamsState[idx] = { ...streamsState[idx], ...newItem };
    } else {
      streamsState.push(newItem);
    }
    res.json({ ok: true, stream: newItem });
  });

  app.delete('/api/v3/streams/:name', (req, res) => {
    streamsState = streamsState.filter((s) => s.name !== req.params.name);
    res.json({ ok: true });
  });

  // --- DRM Endpoints ---
  app.get('/api/v3/drm/clearkey/keys', (_req, res) => {
    res.json({ keys: clearKeysStore, total: clearKeysStore.length });
  });

  app.post('/api/v3/drm/clearkey/keys', (req, res) => {
    const b = req.body || {};
    const kid = String(b.kid || crypto.randomBytes(16).toString('hex'));
    const key_hex = String(b.key_hex || crypto.randomBytes(16).toString('hex'));
    const entry = {
      kid,
      key_hex,
      label: String(b.label || kid),
      stream_name: String(b.stream_name || ''),
      created_at: Math.floor(Date.now() / 1000),
    };
    clearKeysStore = [entry, ...clearKeysStore.filter((k) => k.kid !== kid)];
    res.json({ ok: true, ...entry, license_url: `/drm/clearkey/${kid}` });
  });

  app.delete('/api/v3/drm/clearkey/keys/:kid', (req, res) => {
    clearKeysStore = clearKeysStore.filter((k) => k.kid !== req.params.kid);
    res.json({ ok: true });
  });

  app.get('/api/v3/drm/hlsaes/sessions', (_req, res) => {
    res.json({ sessions: hlsAesSessions, total: hlsAesSessions.length });
  });

  app.post('/api/v3/drm/hlsaes/session', (req, res) => {
    const stream_name = String(req.body?.stream_name || 'Channel_1');
    const sess = {
      stream_name,
      key_hex: crypto.randomBytes(16).toString('hex'),
      iv_hex: crypto.randomBytes(16).toString('hex'),
      key_url: `/drm/hls_key/${stream_name}`,
      method: 'AES-128',
      created_at: Math.floor(Date.now() / 1000),
    };
    hlsAesSessions = [sess, ...hlsAesSessions.filter((s) => s.stream_name !== stream_name)];
    res.json({
      ok: true,
      ...sess,
      ext_x_key: `#EXT-X-KEY:METHOD=AES-128,URI="${sess.key_url}",IV=0x${sess.iv_hex}`,
    });
  });

  app.delete('/api/v3/drm/hlsaes/session/:name', (req, res) => {
    hlsAesSessions = hlsAesSessions.filter((s) => s.stream_name !== req.params.name);
    res.json({ ok: true });
  });

  app.get('/api/v3/drm/ffmpeg/status', (_req, res) => {
    res.json({
      ffmpeg_available: true,
      version: 'ffmpeg version 8.1.3-StreamFlowAria-DRM (AstraG 2x RAM + CENC Decryption)',
      cenc_decryption_supported: true,
      hls_aes128_supported: true,
      pinned_installed: true,
      active_binary: '/opt/flustream/streamflow-aria (AstraG + FFmpeg CENC)',
    });
  });

  app.post(['/api/v3/drm/resolve', '/api/v3/drm/clearkey/resolve'], (req, res) => {
    const b = req.body || {};
    const { resolvedKey, matchedKid, pairsCount } = resolveOrderedDecryptionKey({
      drm_kid: b.drm_kid,
      drm_key: b.drm_key,
      drm_keys: b.drm_keys,
    });
    const keyToUse = resolvedKey || '00112233445566778899aabbccddeeff';
    const pipeline = buildStableDrmPipelineArgs({
      name: b.name || 'probe',
      engine: b.engine === 'ffmpeg' ? 'ffmpeg' : 'astrag',
      buffer_mode: b.buffer_mode === 'normal' ? 'normal' : '30s',
      drm_type: b.drm_type || 'clearkey',
      drm_mode: b.drm_mode === 'url' ? 'url' : 'keys',
      drm_kid: b.drm_kid,
      drm_key: keyToUse,
      drm_keys: b.drm_keys,
      input_url: b.input_url || 'https://cdn.example.com/live/manifest.mpd',
      user_agent: b.user_agent,
    });
    res.json({
      ok: true,
      drm_type: b.drm_type || 'clearkey',
      resolved_key: keyToUse,
      matched_kid: matchedKid,
      pairs_count: pairsCount || 1,
      drm_args: pipeline.args,
      pipeline_mode: pipeline.mode,
      ffmpeg_bin: pipeline.mode === 'astrag-native-aes128' ? 'AstraG Native Rust' : 'ffmpeg-cenc',
    });
  });

  // --- EPG & Capture & Cluster Stubs for /aria-ui ---
  app.get('/api/v3/epg/status', (_req, res) => {
    res.json({
      channels_count: 5,
      programmes_count: 120,
      sources: ['https://iptvx.one/epg/epg.xml.gz'],
      last_updated: Math.floor(Date.now() / 1000) - 900,
      export_path: '/var/lib/flustream/epg/epg.xmltv',
    });
  });

  app.get('/api/v3/epg/channels', (_req, res) => {
    res.json({
      channels: streamsState.map((s) => ({
        id: s.name,
        display_name: s.title,
        programmes_count: 24,
      })),
    });
  });

  app.get('/api/v3/capture/devices', (_req, res) => {
    res.json({
      devices: [
        {
          dev_type: 'dvb',
          path: '/dev/dvb/adapter0/frontend0',
          name: 'TBS 6904SE Quad DVB-S2X Tuner #0',
          capabilities: ['DVB-S2', 'DVB-S2X', 'MULTISTREAM'],
          status: 'idle',
        },
      ],
      total: 1,
    });
  });

  app.post('/api/v3/capture/scan', (_req, res) => {
    res.json({
      dvb: [
        {
          dev_type: 'dvb',
          path: '/dev/dvb/adapter0/frontend0',
          name: 'TBS 6904SE Quad DVB-S2X Tuner #0',
          capabilities: ['DVB-S2', 'DVB-S2X'],
          status: 'idle',
        },
      ],
      v4l2: [],
      decklink: [],
      total: 1,
    });
  });

  // Vite middleware for React Workbench UI
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`StreamFlow Aria v5.0 Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
