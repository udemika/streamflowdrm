export interface DrmStreamSpec {
  name: string;
  engine: 'astrag' | 'ffmpeg';
  buffer_mode: '30s' | 'normal';
  drm_type: string;
  drm_mode: 'keys' | 'url';
  drm_kid?: string;
  drm_key?: string;
  drm_keys?: string;
  drm_url?: string;
  input_url: string;
  user_agent?: string;
  audio_track?: string;
}

export interface DualBufferProfile {
  engine: 'astrag' | 'ffmpeg';
  bufferMode: '30s' | 'normal';
  ringBufferMinMb: number;
  ringBufferMaxMb: number;
  ringWindowSec: number;
  hlsSegTargetSec: number;
  hlsSegKeepCount: number;
  hlsWindowSec: number;
  targetBufferSec: number;
}

/**
 * Normalizes a 16-byte DRM key or KID from 32-char hex, UUID with hyphens, or base64/base64url into lowercase 32-char hex.
 */
export function hexOf16Bytes(raw: string): string {
  const s = (raw || '').trim().replace(/^0x/i, '');
  if (!s) return '';
  const noHyphen = s.replace(/-/g, '');
  if (noHyphen.length === 32 && /^[0-9a-fA-F]{32}$/.test(noHyphen)) {
    return noHyphen.toLowerCase();
  }
  // Try base64url / standard base64 decoding for 16-byte value (22-24 chars)
  if (/^[A-Za-z0-9+/_=-]{21,26}$/.test(s)) {
    try {
      const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      const bin = Buffer.from(padded, 'base64');
      if (bin.length === 16) {
        return bin.toString('hex').toLowerCase();
      }
    } catch {
      return '';
    }
  }
  return '';
}

/**
 * Parses single key or KID:KEY pairs from arbitrary input (matching penultimate StreamFlowAria `drm_key_hex` & `keys_in`).
 */
export function extractDrmKeyPairs(rawText: string, explicitKid = '', explicitKey = ''): Array<{ kid: string; key: string }> {
  const pairs: Array<{ kid: string; key: string }> = [];
  const seen = new Set<string>();

  const pushPair = (kidRaw: string, keyRaw: string) => {
    const kHex = hexOf16Bytes(keyRaw);
    const idHex = hexOf16Bytes(kidRaw);
    if (!kHex) return;
    const sig = `${idHex}:${kHex}`;
    if (!seen.has(sig)) {
      seen.add(sig);
      pairs.push({ kid: idHex, key: kHex });
    }
  };

  if (explicitKey.trim()) {
    if (explicitKey.includes(':')) {
      const [lhs, rhs] = explicitKey.split(':', 2);
      pushPair(explicitKid || lhs, rhs);
    } else {
      pushPair(explicitKid, explicitKey);
    }
  }

  const text = (rawText || '').trim();
  if (text) {
    // Check if JSON (W3C ClearKey JWK or {"keys":[{"kid":"...","k":"..."}]})
    if (text.startsWith('{') || text.startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && Array.isArray(parsed.keys)) {
          for (const item of parsed.keys) {
            pushPair(item.kid || item.id || '', item.k || item.key || item.key_hex || '');
          }
        } else if (parsed && typeof parsed === 'object') {
          for (const [k, v] of Object.entries(parsed)) {
            if (typeof v === 'string') {
              pushPair(k, v);
            }
          }
        }
      } catch {
        // Fallback to line parsing
      }
    }

    for (const token of text.split(/[\r\n,;]+/)) {
      const line = token.trim();
      if (!line) continue;
      if (line.includes(':')) {
        const [k1, k2] = line.split(':', 2);
        pushPair(k1, k2);
      } else {
        pushPair(explicitKid, line);
      }
    }
  }

  return pairs;
}

/**
 * Selects the best 32-hex decryption key given optional manifest default_KID.
 */
export function resolveOrderedDecryptionKey(
  spec: Pick<DrmStreamSpec, 'drm_kid' | 'drm_key' | 'drm_keys'>,
  manifestDefaultKid = ''
): { resolvedKey: string; matchedKid: string; pairsCount: number } {
  const pairs = extractDrmKeyPairs(spec.drm_keys || '', spec.drm_kid || '', spec.drm_key || '');
  if (pairs.length === 0) {
    return { resolvedKey: '', matchedKid: '', pairsCount: 0 };
  }
  const wantKid = hexOf16Bytes(manifestDefaultKid);
  if (wantKid) {
    const found = pairs.find((p) => p.kid === wantKid);
    if (found) {
      return { resolvedKey: found.key, matchedKid: found.kid, pairsCount: pairs.length };
    }
    // Check if user swapped KID:KEY order in config
    const swapped = pairs.find((p) => p.key === wantKid && p.kid.length === 32);
    if (swapped) {
      return { resolvedKey: swapped.kid, matchedKid: swapped.key, pairsCount: pairs.length };
    }
  }
  return {
    resolvedKey: pairs[0].key,
    matchedKid: pairs[0].kid,
    pairsCount: pairs.length,
  };
}

/**
 * Computes AstraG 2-level RAM buffer and FFmpeg RAM buffer parameters for 'normal' vs '30s' Anti-Freeze modes.
 */
export function computeDualBufferProfile(
  engine: 'astrag' | 'ffmpeg',
  bufferMode: '30s' | 'normal'
): DualBufferProfile {
  const is30s = bufferMode !== 'normal';
  if (engine === 'astrag') {
    return {
      engine: 'astrag',
      bufferMode: is30s ? '30s' : 'normal',
      ringBufferMinMb: 4.5,
      ringBufferMaxMb: is30s ? 48 : 28,
      ringWindowSec: is30s ? 30 : 10,
      hlsSegTargetSec: 2,
      hlsSegKeepCount: is30s ? 15 : 5,
      hlsWindowSec: is30s ? 30 : 10,
      targetBufferSec: is30s ? 30 : 10,
    };
  }
  return {
    engine: 'ffmpeg',
    bufferMode: is30s ? '30s' : 'normal',
    ringBufferMinMb: 0,
    ringBufferMaxMb: is30s ? 64 : 24,
    ringWindowSec: is30s ? 30 : 10,
    hlsSegTargetSec: 4,
    hlsSegKeepCount: is30s ? 10 : 5,
    hlsWindowSec: is30s ? 30 : 10,
    targetBufferSec: is30s ? 30 : 10,
  };
}

/**
 * Builds deterministic anti-stall, anti-loop FFmpeg/AstraG DRM arguments matching penultimate StreamFlowAria (8157688).
 */
export function buildStableDrmPipelineArgs(spec: DrmStreamSpec): {
  mode: 'astrag-native-aes128' | 'astrag-cenc-2x-ram-pipe' | 'ffmpeg-stable-hls-ram';
  resolvedKey: string;
  args: string[];
} {
  const { resolvedKey } = resolveOrderedDecryptionKey(spec);
  const url = (spec.input_url || '').trim();
  const lo = url.toLowerCase();
  const isMpd = lo.includes('.mpd') || lo.includes('__dash/');
  const isHls = !isMpd && (lo.includes('.m3u8') || lo.includes('format=m3u8'));
  const isHttp = lo.startsWith('http://') || lo.startsWith('https://');
  const dt = (spec.drm_type || '').trim().toLowerCase();
  const ua =
    (spec.user_agent || '').trim() ||
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

  if (spec.engine === 'astrag' && (dt === '' || dt === 'aes-128' || dt === 'hlsaes') && !isMpd) {
    return {
      mode: 'astrag-native-aes128',
      resolvedKey,
      args: [
        'AstraG::NativeRustHlsAes128',
        `ring_buffer=${spec.buffer_mode === 'normal' ? '28MB(10s)' : '48MB(30s)'}`,
        `arc_bytes_hls_keep=${spec.buffer_mode === 'normal' ? 5 : 15}`,
        ...(resolvedKey ? [`static_aes_key=${resolvedKey}`] : ['ext_x_key=auto']),
      ],
    };
  }

  const args: string[] = [
    '-hide_banner',
    '-loglevel',
    'warning',
    '-nostdin',
    '-threads',
    '1',
    '-probesize',
    '5000000',
    '-analyzeduration',
    '5000000',
    '-fflags',
    '+genpts+discardcorrupt+igndts',
  ];

  if (isHttp) {
    args.push('-user_agent', ua, '-rw_timeout', '15000000');
    if (isHls) {
      args.push('-f', 'hls', '-live_start_index', '-2');
    } else if (!isMpd) {
      args.push('-reconnect', '1', '-reconnect_streamed', '1', '-reconnect_delay_max', '5');
    }
  }

  if (isMpd || isHls) {
    args.push(
      '-allowed_extensions',
      'ALL',
      '-protocol_whitelist',
      'file,http,https,tcp,tls,crypto,data'
    );
  }

  if (resolvedKey) {
    if (isMpd) {
      args.push('-cenc_decryption_key', resolvedKey);
    } else {
      args.push('-decryption_key', resolvedKey);
    }
  }

  args.push('-i', url, '-map', '0:v:0?', '-map', '0:a?', '-sn', '-dn', '-c', 'copy');
  args.push('-max_muxing_queue_size', '4096');

  if (spec.engine === 'astrag') {
    args.push(
      '-mpegts_flags',
      'resend_headers+initial_discontinuity',
      '-f',
      'mpegts',
      'pipe:1 -> AstraG::feed_ts(2x_RAM_Ring+ArcBytes_HLS)'
    );
    return {
      mode: 'astrag-cenc-2x-ram-pipe',
      resolvedKey,
      args,
    };
  }

  const listSize = spec.buffer_mode === 'normal' ? '5' : '10';
  args.push(
    '-f',
    'hls',
    '-hls_time',
    '4',
    '-hls_list_size',
    listSize,
    '-hls_delete_threshold',
    '4',
    '-hls_flags',
    'delete_segments+temp_file+independent_segments',
    '-mpegts_flags',
    'resend_headers+initial_discontinuity',
    '-hls_segment_filename',
    'seg_%06d.ts',
    'index.m3u8'
  );

  return {
    mode: 'ffmpeg-stable-hls-ram',
    resolvedKey,
    args,
  };
}

/**
 * Strictly monotonic segment sequence filter for `/<name>/mpegts` so segments never repeat or loop backwards.
 */
export function selectMonotonicNewSegments(
  segmentNames: string[],
  lastSentSeq: number | null
): { nextSegments: string[]; newLastSentSeq: number | null } {
  const parsed: Array<{ name: string; seq: number }> = [];
  for (const name of segmentNames) {
    const m = name.match(/(?:seg_|segment-)(\d+)\.ts$/i);
    if (m) {
      parsed.push({ name, seq: parseInt(m[1], 10) });
    }
  }
  parsed.sort((a, b) => a.seq - b.seq);

  if (parsed.length === 0) {
    return { nextSegments: [], newLastSentSeq: lastSentSeq };
  }

  if (lastSentSeq === null) {
    // Start from the live edge (last 2 segments) on initial connect
    const startSlice = parsed.slice(-2);
    return {
      nextSegments: startSlice.map((s) => s.name),
      newLastSentSeq: startSlice[startSlice.length - 1].seq,
    };
  }

  const fresh = parsed.filter((s) => s.seq > lastSentSeq);
  if (fresh.length === 0) {
    return { nextSegments: [], newLastSentSeq: lastSentSeq };
  }
  return {
    nextSegments: fresh.map((s) => s.name),
    newLastSentSeq: fresh[fresh.length - 1].seq,
  };
}
