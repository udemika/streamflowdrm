import test from 'node:test';
import assert from 'node:assert/strict';
import {
  hexOf16Bytes,
  extractDrmKeyPairs,
  resolveOrderedDecryptionKey,
  computeDualBufferProfile,
  buildStableDrmPipelineArgs,
  selectMonotonicNewSegments,
} from './streamflowLogic.ts';

test('hexOf16Bytes normalizes 32-hex, UUIDs, and base64url 16-byte keys', () => {
  assert.equal(
    hexOf16Bytes('00112233-4455-6677-8899-AABBCCDDEEFF'),
    '00112233445566778899aabbccddeeff'
  );
  // 16 bytes of 0x00..0x0f in base64url: AAECAwQFBgcICQoLDA0ODw
  assert.equal(
    hexOf16Bytes('AAECAwQFBgcICQoLDA0ODw'),
    '000102030405060708090a0b0c0d0e0f'
  );
  assert.equal(hexOf16Bytes('invalid-short'), '');
});

test('extractDrmKeyPairs & resolveOrderedDecryptionKey handle KID:KEY and swapped pairs', () => {
  const kid1 = '11111111222222223333333344444444';
  const key1 = 'aaaaaaaabbbbbbbbccccccccdddddddd';
  const kid2 = '55555555666666667777777788888888';
  const key2 = '9999999900000000aaaaaaaabbbbbbbb';

  const pairs = extractDrmKeyPairs(`${kid1}:${key1}\n${kid2}:${key2}`);
  assert.equal(pairs.length, 2);

  // Match second KID from MPD default_KID
  const res = resolveOrderedDecryptionKey(
    { drm_keys: `${kid1}:${key1}\n${kid2}:${key2}` },
    '55555555-6666-6666-7777-777788888888'
  );
  assert.equal(res.resolvedKey, key2);
  assert.equal(res.matchedKid, kid2);
});

test('computeDualBufferProfile configures 2x RAM buffer for AstraG in 30s and normal modes', () => {
  const a30 = computeDualBufferProfile('astrag', '30s');
  assert.equal(a30.ringBufferMaxMb, 48);
  assert.equal(a30.hlsSegKeepCount, 15);
  assert.equal(a30.targetBufferSec, 30);

  const aNorm = computeDualBufferProfile('astrag', 'normal');
  assert.equal(aNorm.ringBufferMaxMb, 28);
  assert.equal(aNorm.hlsSegKeepCount, 5);
  assert.equal(aNorm.targetBufferSec, 10);
});

test('buildStableDrmPipelineArgs prevents -reconnect on MPD/HLS and omits append_list', () => {
  const mpdSpec = {
    name: 'Cinema_4K_DRM',
    engine: 'ffmpeg' as const,
    buffer_mode: '30s' as const,
    drm_type: 'widevine',
    drm_mode: 'keys' as const,
    drm_keys: '11111111222222223333333344444444:aaaaaaaabbbbbbbbccccccccdddddddd',
    input_url: 'https://cdn.example.com/live/cinema4k/manifest.mpd',
  };
  const built = buildStableDrmPipelineArgs(mpdSpec);
  assert.equal(built.mode, 'ffmpeg-stable-hls-ram');
  assert.ok(built.args.includes('+genpts+discardcorrupt+igndts'));
  assert.ok(built.args.includes('-cenc_decryption_key'));
  assert.ok(!built.args.includes('-reconnect'), 'must not pass -reconnect on DASH MPD manifests');
  assert.ok(
    built.args.includes('delete_segments+temp_file+independent_segments'),
    'must use atomic temp_file without append_list'
  );

  // AstraG with CENC DRM uses 2x RAM pipe
  const astragCenc = buildStableDrmPipelineArgs({ ...mpdSpec, engine: 'astrag' });
  assert.equal(astragCenc.mode, 'astrag-cenc-2x-ram-pipe');

  // AstraG with HLS AES-128 uses pure Rust decryption
  const astragAes = buildStableDrmPipelineArgs({
    ...mpdSpec,
    engine: 'astrag',
    drm_type: 'aes-128',
    input_url: 'https://cdn.example.com/live/ch1/index.m3u8',
  });
  assert.equal(astragAes.mode, 'astrag-native-aes128');
});

test('selectMonotonicNewSegments never repeats old segments in a loop', () => {
  const segs1 = ['seg_000100.ts', 'seg_000101.ts', 'seg_000102.ts', 'seg_000103.ts'];
  const first = selectMonotonicNewSegments(segs1, null);
  assert.deepEqual(first.nextSegments, ['seg_000102.ts', 'seg_000103.ts']);
  assert.equal(first.newLastSentSeq, 103);

  // Next poll with no new segments -> must return empty array, NEVER loop back to seg_000100.ts
  const second = selectMonotonicNewSegments(segs1, first.newLastSentSeq);
  assert.deepEqual(second.nextSegments, []);
  assert.equal(second.newLastSentSeq, 103);

  // Next poll when seg_000104.ts arrives -> only returns seg_000104.ts
  const third = selectMonotonicNewSegments([...segs1, 'seg_000104.ts'], second.newLastSentSeq);
  assert.deepEqual(third.nextSegments, ['seg_000104.ts']);
  assert.equal(third.newLastSentSeq, 104);
});
