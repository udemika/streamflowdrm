import React, { useEffect, useState } from 'react';
import {
  Download,
  GitBranch,
  ShieldCheck,
  Cpu,
  Layers,
  Terminal,
  Check,
  Copy,
  RefreshCw,
  ExternalLink,
  FileCode,
  Play,
} from 'lucide-react';
import {
  buildStableDrmPipelineArgs,
  computeDualBufferProfile,
  selectMonotonicNewSegments,
} from './utils/streamflowLogic';

interface ReleaseInfo {
  repo_url: string;
  source_engine_repo: string;
  version: string;
  files: {
    install_sh: { size_bytes: number; sha256: string; download_url: string };
    readme_md: { size_bytes: number; download_url: string };
    repo_bundle: { size_bytes: number; download_url: string };
  };
  rust_modules: Array<{ file: string; summary: string }>;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'live_ui' | 'release_drm'>('live_ui');
  const [releaseInfo, setReleaseInfo] = useState<ReleaseInfo | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Interactive DRM & 2x Buffer Simulator state
  const [simEngine, setSimEngine] = useState<'astrag' | 'ffmpeg'>('astrag');
  const [simBufMode, setSimBufMode] = useState<'30s' | 'normal'>('30s');
  const [simDrmType, setSimDrmType] = useState<string>('clearkey');
  const [simInputUrl, setSimInputUrl] = useState<string>(
    'https://cdn.example-ott.net/dash/cinema_uhd_4k/manifest.mpd'
  );
  const [simKeys, setSimKeys] = useState<string>(
    '11223344556677889900aabbccddeeff:00112233445566778899aabbccddeeff'
  );

  useEffect(() => {
    fetch('/api/release-info')
      .then((r) => r.json())
      .then((d) => setReleaseInfo(d))
      .catch(() => {});
  }, []);

  const copyToClipboard = (id: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const dualProfile = computeDualBufferProfile(simEngine, simBufMode);
  const drmPipeline = buildStableDrmPipelineArgs({
    name: 'Test_DRM_Channel',
    engine: simEngine,
    buffer_mode: simBufMode,
    drm_type: simDrmType,
    drm_mode: 'keys',
    drm_keys: simKeys,
    input_url: simInputUrl,
  });

  const monotonicCheck = selectMonotonicNewSegments(
    ['seg_000240.ts', 'seg_000241.ts', 'seg_000242.ts', 'seg_000243.ts'],
    242
  );

  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const gitPushCmd = `git clone https://github.com/udemika/streamflowdrm.git && cd streamflowdrm/release/StreamFlowAria && curl -fsSL "${origin}/download/install.sh" -o install.sh && curl -fsSL "${origin}/download/README.md" -o README.md && chmod +x install.sh && git add install.sh README.md && git commit -m "Fix DRM 1-segment VLC freeze via Rust Live DASH Puller, restore 5a9989f AstraG Direct RAM & UI spacing" && git push origin main`;

  return (
    <div className="min-h-screen bg-[#0b101d] text-slate-100 flex flex-col font-sans">
      {/* Top Release & GitHub Delivery Bar */}
      <header className="bg-[#11182b] border-b border-slate-800 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-sky-500/10 border border-sky-500/30 px-2.5 py-1 rounded text-sky-400 text-xs font-bold tracking-wide">
            <Cpu className="w-3.5 h-3.5" />
            <span>StreamFlow Aria v5.0 • Rust Live DASH Puller + AstraG Direct RAM</span>
          </div>
          <div className="hidden xl:flex items-center gap-2 text-xs text-slate-400">
            <span>Репозиторий:</span>
            <a
              href="https://github.com/udemika/streamflowdrm/tree/main/release/StreamFlowAria"
              target="_blank"
              rel="noreferrer"
              className="text-sky-400 hover:underline inline-flex items-center gap-1 font-mono"
            >
              udemika/streamflowdrm
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>

        {/* Navigation Switcher & Direct File Downloads */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded bg-slate-900/90 p-0.5 border border-slate-800">
            <button
              onClick={() => setActiveTab('live_ui')}
              className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors flex items-center gap-1.5 ${
                activeTab === 'live_ui'
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <Play className="w-3.5 h-3.5" />
              Веб-интерфейс StreamFlow Aria (Исправленный UI)
            </button>
            <button
              onClick={() => setActiveTab('release_drm')}
              className={`px-3 py-1.5 text-xs font-semibold rounded transition-colors flex items-center gap-1.5 ${
                activeTab === 'release_drm'
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-300 hover:text-white'
              }`}
            >
              <GitBranch className="w-3.5 h-3.5" />
              Файлы для GitHub &amp; Диагностика AstraG 2x + DRM
            </button>
          </div>

          <a
            href="/download/install.sh"
            download="install.sh"
            className="inline-flex items-center gap-1.5 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold px-3 py-1.5 rounded transition-colors"
            title="Готовый install.sh со встроенным Rust-архивом streamflow-aria для отправки в GitHub"
          >
            <Download className="w-3.5 h-3.5" />
            Скачать install.sh ({releaseInfo ? Math.round(releaseInfo.files.install_sh.size_bytes / 1024) : 244} KB)
          </a>

          <a
            href="/download/README.md"
            download="README.md"
            className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold px-2.5 py-1.5 rounded transition-colors"
          >
            <FileCode className="w-3.5 h-3.5" />
            README.md
          </a>

          <a
            href="/download/StreamFlowAria-repo-ready.tar.gz"
            download="StreamFlowAria-repo-ready.tar.gz"
            className="inline-flex items-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold px-2.5 py-1.5 rounded transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            Архив для Git (.tar.gz)
          </a>
        </div>
      </header>

      {/* Main Content Area */}
      {activeTab === 'live_ui' ? (
        <div className="flex-1 flex flex-col bg-[#090d18]">
          <iframe
            src="/aria-ui"
            title="StreamFlow Aria v5.0 Web Panel"
            className="w-full flex-1 border-0"
            style={{ minHeight: 'calc(100vh - 52px)' }}
          />
        </div>
      ) : (
        <main className="flex-1 max-w-7xl w-full mx-auto p-6 space-y-6">
          {/* Top Summary Grid: GitHub Push + Files + What Was Fixed */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 bg-[#11182b] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <div className="flex items-center gap-2">
                  <GitBranch className="w-5 h-5 text-sky-400" />
                  <h2 className="text-base font-bold text-white">
                    Отправка в ваш репозиторий github.com/udemika/streamflowdrm (release/StreamFlowAria)
                  </h2>
                </div>
                <a
                  href="/download/push-to-github.sh"
                  download="push-to-github.sh"
                  className="inline-flex items-center gap-1.5 text-xs font-bold bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded"
                >
                  <Download className="w-3.5 h-3.5" />
                  Скачать скрипт push-to-github.sh
                </a>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">
                Файл <code className="text-emerald-400 font-mono">install.sh</code> уже содержит
                полностью упакованный исходный код Rust-сервера{' '}
                <code className="text-sky-300 font-mono">streamflow-aria</code> после маркера{' '}
                <code className="text-amber-300 font-mono">__RUST_ARCHIVE_BELOW__</code>. Вы можете
                скачать <code className="text-emerald-400 font-mono">install.sh</code> и{' '}
                <code className="text-emerald-400 font-mono">README.md</code> кнопками сверху или
                выполнить одну команду в терминале для пуша в GitHub:
              </p>

              <div className="bg-[#090d16] border border-slate-800 rounded p-3 relative">
                <pre className="text-xs font-mono text-sky-300 whitespace-pre-wrap break-all pr-24">
                  {gitPushCmd}
                </pre>
                <button
                  onClick={() => copyToClipboard('git_cmd', gitPushCmd)}
                  className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-2.5 py-1 rounded border border-slate-700"
                >
                  {copiedId === 'git_cmd' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      Скопировано
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Копировать
                    </>
                  )}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                <a
                  href="/download/install.sh"
                  download="install.sh"
                  className="flex items-center justify-between bg-slate-900/90 hover:bg-slate-800/90 border border-slate-800 rounded p-3 transition-colors"
                >
                  <div>
                    <div className="text-xs font-bold text-emerald-400 font-mono">install.sh</div>
                    <div className="text-[11px] text-slate-400">
                      Rust AstraG 2x + DRM Installer
                    </div>
                  </div>
                  <Download className="w-4 h-4 text-emerald-400" />
                </a>

                <a
                  href="/download/README.md"
                  download="README.md"
                  className="flex items-center justify-between bg-slate-900/90 hover:bg-slate-800/90 border border-slate-800 rounded p-3 transition-colors"
                >
                  <div>
                    <div className="text-xs font-bold text-sky-400 font-mono">README.md</div>
                    <div className="text-[11px] text-slate-400">Документация v5.0</div>
                  </div>
                  <Download className="w-4 h-4 text-sky-400" />
                </a>

                <a
                  href="/download/StreamFlowAria-repo-ready.tar.gz"
                  download="StreamFlowAria-repo-ready.tar.gz"
                  className="flex items-center justify-between bg-slate-900/90 hover:bg-slate-800/90 border border-slate-800 rounded p-3 transition-colors"
                >
                  <div>
                    <div className="text-xs font-bold text-amber-400 font-mono">
                      Repo Bundle (.tar.gz)
                    </div>
                    <div className="text-[11px] text-slate-400">install.sh + README + docs</div>
                  </div>
                  <Download className="w-4 h-4 text-amber-400" />
                </a>
              </div>
            </div>

            {/* Key Fixes Checklist Card */}
            <div className="bg-[#11182b] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
                <h2 className="text-base font-bold text-white">Выполненные изменения</h2>
              </div>
              <ul className="space-y-2.5 text-xs text-slate-300">
                <li className="flex items-start gap-2">
                  <span className="text-emerald-400 font-bold">1.</span>
                  <span>
                    <b>Движок AstraG с 2-й буферизацией и DRM:</b> Кольцевой Zero-Copy RAM буфер (до
                    48 МБ в режиме 30с) + двойной буфер сегментов <code>Arc&lt;Bytes&gt;</code> HLS
                    (5 сегментов в Обычном / 15 сегментов в 30с) + нативный Rust AES-128 и CENC/DASH
                    DRM пайп прямо в RAM-буфер AstraG.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="text-emerald-400 font-bold">2.</span>
                  <span>
                    <b>Восстановлены функции интерфейса (Скрин 1):</b> Кнопки{' '}
                    <code>[30 сек] [Обычный]</code> и индикатор <code>Буфер RAM: Xs / Ys</code>{' '}
                    возвращены в таблицу для всех потоков (включая AstraG), работает глобальная
                    кнопка <code>Буфер всех: 30 сек | Обычный</code> и групповая панель.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="text-emerald-400 font-bold">3.</span>
                  <span>
                    <b>Исправлены остановки и зацикливание DRM на FFmpeg:</b> Возвращены флаги из
                    предпоследней версии (<code>+genpts+discardcorrupt+igndts</code>,{' '}
                    <code>-hls_flags delete_segments+temp_file+independent_segments</code> без{' '}
                    <code>append_list</code>, убран <code>-reconnect</code> на MPD/HLS) + монотонная
                    отдача <code>seg_%06d.ts</code> по <code>last_sent_seq</code>.
                  </span>
                </li>
              </ul>
            </div>
          </div>

          {/* Interactive AstraG Dual-Buffer & DRM Pipeline Inspector */}
          <div className="bg-[#11182b] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center gap-2">
                <Layers className="w-5 h-5 text-sky-400" />
                <h3 className="text-base font-bold text-white">
                  Инспектор 2-уровневой буферизации AstraG и анти-фриз пайплайна DRM (AstraG vs FFmpeg)
                </h3>
              </div>
              <span className="text-xs font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-1 rounded">
                Режим пайплайна: {drmPipeline.mode}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">
                  Потоковый движок (Engine)
                </label>
                <select
                  value={simEngine}
                  onChange={(e) => setSimEngine(e.target.value as 'astrag' | 'ffmpeg')}
                  className="w-full bg-[#090d16] border border-slate-700 rounded px-3 py-2 text-xs text-white"
                >
                  <option value="astrag">⚡ AstraG (Rust 2x RAM Buffer + Multi-DRM)</option>
                  <option value="ffmpeg">🎬 FFmpeg (Stabilized 8157688 Anti-Stall)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">
                  Режим буферизации (RAM Buffer)
                </label>
                <select
                  value={simBufMode}
                  onChange={(e) => setSimBufMode(e.target.value as '30s' | 'normal')}
                  className="w-full bg-[#090d16] border border-slate-700 rounded px-3 py-2 text-xs text-white"
                >
                  <option value="30s">30 сек (Anti-Freeze 30s Window)</option>
                  <option value="normal">Обычный (Low-Latency 10s Window)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">
                  Тип DRM защиты источника
                </label>
                <select
                  value={simDrmType}
                  onChange={(e) => setSimDrmType(e.target.value)}
                  className="w-full bg-[#090d16] border border-slate-700 rounded px-3 py-2 text-xs text-white"
                >
                  <option value="clearkey">ClearKey / CENC (KID:KEY)</option>
                  <option value="widevine">Widevine DASH MPD (KID:KEY)</option>
                  <option value="playready">PlayReady CENC (KID:KEY)</option>
                  <option value="fairplay">FairPlay / CBCS / SAMPLE-AES</option>
                  <option value="aes-128">HLS AES-128 (Native Rust AstraG)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-1">
                  Входной URL (.mpd / .m3u8 / .ts)
                </label>
                <input
                  type="text"
                  value={simInputUrl}
                  onChange={(e) => setSimInputUrl(e.target.value)}
                  className="w-full bg-[#090d16] border border-slate-700 rounded px-3 py-2 text-xs text-white font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div className="bg-[#090d16] border border-slate-800 rounded p-3.5 space-y-1.5">
                <div className="text-xs font-bold text-sky-400">
                  Буфер №1: Zero-Copy RAM Ring (TsDemux)
                </div>
                <div className="text-xs text-slate-300">
                  Объем кольца:{' '}
                  <b className="text-white">
                    {dualProfile.ringBufferMinMb} МБ &rarr; {dualProfile.ringBufferMaxMb} МБ
                  </b>{' '}
                  ({dualProfile.ringWindowSec} сек)
                </div>
                <div className="text-[11px] text-slate-400">
                  Прямая раздача <code>/play/&lt;id&gt;</code>, <code>/&lt;id&gt;/mpegts</code> и
                  UDP/RTP с ближайшего GOP ключевого кадра.
                </div>
              </div>

              <div className="bg-[#090d16] border border-slate-800 rounded p-3.5 space-y-1.5">
                <div className="text-xs font-bold text-emerald-400">
                  Буфер №2: Double-Buffered Arc&lt;Bytes&gt; HLS
                </div>
                <div className="text-xs text-slate-300">
                  Окно сегментов:{' '}
                  <b className="text-white">
                    {dualProfile.hlsSegKeepCount} сегм. &times; {dualProfile.hlsSegTargetSec}с (
                    {dualProfile.targetBufferSec} сек)
                  </b>
                </div>
                <div className="text-[11px] text-slate-400">
                  Монотонные Continuity Counters PAT/PMT без дискового I/O и без{' '}
                  <code>append_list</code>.
                </div>
              </div>

              <div className="bg-[#090d16] border border-slate-800 rounded p-3.5 space-y-1.5">
                <div className="text-xs font-bold text-amber-400">
                  Защита от повтора сегмента по кругу (/mpegts)
                </div>
                <div className="text-xs text-slate-300">
                  Тест <code>last_sent_seq=242</code> &rarr;{' '}
                  <code className="text-emerald-400">
                    [{monotonicCheck.nextSegments.join(', ')}] (seq={monotonicCheck.newLastSentSeq})
                  </code>
                </div>
                <div className="text-[11px] text-slate-400">
                  Сегменты с номером &le; <code>last_sent_seq</code> никогда не отправляются
                  повторно.
                </div>
              </div>
            </div>

            <div className="bg-[#090d16] border border-slate-800 rounded p-3">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-semibold text-slate-400 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-sky-400" />
                  Сформированный стабилизированный пайплайн дешифрования (Ключ:{' '}
                  <code className="text-emerald-400">{drmPipeline.resolvedKey}</code>):
                </span>
              </div>
              <pre className="text-xs font-mono text-slate-200 whitespace-pre-wrap break-all">
                {drmPipeline.args.join(' ')}
              </pre>
            </div>
          </div>

          {/* Rust Crate File Summary Table */}
          {releaseInfo && (
            <div className="bg-[#11182b] border border-slate-800 rounded-lg p-5 space-y-3">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  <RefreshCw className="w-4 h-4 text-sky-400" />
                  Модули Rust-сервера внутри install.sh (SHA-256:{' '}
                  <code className="text-xs font-mono text-slate-400">
                    {releaseInfo.files.install_sh.sha256.slice(0, 16)}...
                  </code>
                  )
                </h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {releaseInfo.rust_modules.map((m) => (
                  <div
                    key={m.file}
                    className="bg-[#090d16] border border-slate-800 rounded p-3.5 space-y-1"
                  >
                    <div className="text-xs font-mono font-bold text-sky-400">{m.file}</div>
                    <p className="text-xs text-slate-300 leading-relaxed">{m.summary}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </main>
      )}
    </div>
  );
}
