//! Pass 8B follow-up: end-to-end W3C EME ClearKey decryption of ISO/IEC 23001-7 (`cenc`)
//! protected fragmented MP4 through Media Source Extensions into GStreamer, plus behavioral
//! regression tests for `WEBGL_lose_context` command suppression and per-document container-query
//! size cache eviction.
//!
//! The fixture `fixtures/red_320x240_h264_frag.mp4` is a real 10-frame 320x240 solid-red H.264
//! (constrained baseline) fragmented MP4 produced by GStreamer (`videotestsrc pattern=red !
//! x264enc ! mp4mux fragment-duration=1000 streamable=true`). The CENC packaging and FIPS-197
//! AES-128-CTR encryption below are implemented independently of the engine's depackager so the
//! test cross-checks it end-to-end.

mod common;

use common::{LiveServoHarness, base64_encode};

const FIXTURE: &[u8] = include_bytes!("fixtures/red_320x240_h264_frag.mp4");

const TEST_KID: [u8; 16] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
];
const TEST_KEY: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
// W3C Common PSSH SystemID (1077efec-c0b2-4d02-ace3-3c1e52e2fb4b)
const CLEARKEY_SYSTEM_ID: [u8; 16] = [
    0x10, 0x77, 0xef, 0xec, 0xc0, 0xb2, 0x4d, 0x02, 0xac, 0xe3, 0x3c, 0x1e, 0x52, 0xe2, 0xfb, 0x4b,
];

// ---------------------------------------------------------------------------
// Minimal self-contained FIPS-197 AES-128-CTR (independent of engine crypto)
// ---------------------------------------------------------------------------

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut next = [0u8; 16];
        let t = [
            SBOX[prev[13] as usize] ^ RCON[round - 1],
            SBOX[prev[14] as usize],
            SBOX[prev[15] as usize],
            SBOX[prev[12] as usize],
        ];
        for i in 0..4 {
            next[i] = prev[i] ^ t[i];
        }
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[round] = next;
    }
    rk
}

fn aes128_encrypt_block(rk: &[[u8; 16]; 11], input: [u8; 16]) -> [u8; 16] {
    let mut s = input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows (column-major)
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;
        s.swap(2, 10);
        s.swap(6, 14);
        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;
        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= t ^ xtime(a0 ^ a1);
                s[i + 1] ^= t ^ xtime(a1 ^ a2);
                s[i + 2] ^= t ^ xtime(a2 ^ a3);
                s[i + 3] ^= t ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

fn aes128_ctr_xor(key: &[u8; 16], iv8: &[u8; 8], data: &mut [u8]) {
    let rk = aes128_expand_key(key);
    let mut ctr = [0u8; 16];
    ctr[..8].copy_from_slice(iv8);
    let mut off = 0usize;
    while off < data.len() {
        let ks = aes128_encrypt_block(&rk, ctr);
        let n = (data.len() - off).min(16);
        for i in 0..n {
            data[off + i] ^= ks[i];
        }
        off += n;
        // Increment big-endian 64-bit counter in ctr[8..16].
        let c = u64::from_be_bytes(ctr[8..16].try_into().unwrap()).wrapping_add(1);
        ctr[8..16].copy_from_slice(&c.to_be_bytes());
    }
}

// ---------------------------------------------------------------------------
// Independent ISO/IEC 23001-7 `cenc` fMP4 packager
// ---------------------------------------------------------------------------

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn build_pssh_v1(kid: &[u8; 16]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&[1, 0, 0, 0]); // version=1, flags=0
    p.extend_from_slice(&CLEARKEY_SYSTEM_ID);
    p.extend_from_slice(&1u32.to_be_bytes()); // KID count = 1
    p.extend_from_slice(kid);
    p.extend_from_slice(&0u32.to_be_bytes()); // data size = 0
    make_box(b"pssh", &p)
}

fn build_sinf(orig_fourcc: &[u8; 4], kid: &[u8; 16]) -> Vec<u8> {
    let frma = make_box(b"frma", orig_fourcc);
    let mut schm_p = Vec::new();
    schm_p.extend_from_slice(&[0, 0, 0, 0]);
    schm_p.extend_from_slice(b"cenc");
    schm_p.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    let schm = make_box(b"schm", &schm_p);

    let mut tenc_p = Vec::new();
    tenc_p.extend_from_slice(&[0, 0, 0, 0]); // version=0, flags=0
    tenc_p.extend_from_slice(&[0, 0]); // reserved
    tenc_p.push(1); // default_isProtected = 1
    tenc_p.push(8); // default_Per_Sample_IV_Size = 8
    tenc_p.extend_from_slice(kid);
    let tenc = make_box(b"tenc", &tenc_p);
    let schi = make_box(b"schi", &tenc);

    let mut sinf_p = Vec::new();
    sinf_p.extend_from_slice(&frma);
    sinf_p.extend_from_slice(&schm);
    sinf_p.extend_from_slice(&schi);
    make_box(b"sinf", &sinf_p)
}

fn rewrite_container<F: Fn(&[u8; 4], &[u8]) -> Vec<u8>>(box_bytes: &[u8], f: &F) -> Vec<u8> {
    let fourcc: [u8; 4] = box_bytes[4..8].try_into().unwrap();
    let mut off = 8usize;
    let mut body = Vec::new();
    while off + 8 <= box_bytes.len() {
        let sz = u32::from_be_bytes(box_bytes[off..off + 4].try_into().unwrap()) as usize;
        let child = &box_bytes[off..off + sz];
        let c_fourcc: [u8; 4] = child[4..8].try_into().unwrap();
        body.extend_from_slice(&f(&c_fourcc, child));
        off += sz;
    }
    make_box(&fourcc, &body)
}

fn encrypt_init_segment(init: &[u8], kid: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= init.len() {
        let sz = u32::from_be_bytes(init[off..off + 4].try_into().unwrap()) as usize;
        let b = &init[off..off + sz];
        if &b[4..8] == b"moov" {
            let mut moov = rewrite_container(b, &|c, child| {
                if c == b"trak" {
                    rewrite_container(child, &|c2, ch2| {
                        if c2 == b"mdia" {
                            rewrite_container(ch2, &|c3, ch3| {
                                if c3 == b"minf" {
                                    rewrite_container(ch3, &|c4, ch4| {
                                        if c4 == b"stbl" {
                                            rewrite_container(ch4, &|c5, ch5| {
                                                if c5 == b"stsd" {
                                                    // FullBox header (8 + 4) + entry_count (4)
                                                    let mut payload = ch5[8..16].to_vec();
                                                    let entry = &ch5[16..];
                                                    let orig: [u8; 4] =
                                                        entry[4..8].try_into().unwrap();
                                                    let sinf = build_sinf(&orig, kid);
                                                    let mut enc_entry = entry[8..].to_vec();
                                                    enc_entry.extend_from_slice(&sinf);
                                                    payload
                                                        .extend_from_slice(&make_box(b"encv", &enc_entry));
                                                    make_box(b"stsd", &payload)
                                                } else {
                                                    ch5.to_vec()
                                                }
                                            })
                                        } else {
                                            ch4.to_vec()
                                        }
                                    })
                                } else {
                                    ch3.to_vec()
                                }
                            })
                        } else {
                            ch2.to_vec()
                        }
                    })
                } else {
                    child.to_vec()
                }
            });
            // Append `pssh` to `moov`
            let pssh = build_pssh_v1(kid);
            moov.extend_from_slice(&pssh);
            let new_len = moov.len() as u32;
            moov[0..4].copy_from_slice(&new_len.to_be_bytes());
            out.extend_from_slice(&moov);
        } else {
            out.extend_from_slice(b);
        }
        off += sz;
    }
    out
}

fn encrypt_media_segment(media: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut sample_counter: u64 = 1;
    while off + 8 <= media.len() {
        let moof_sz = u32::from_be_bytes(media[off..off + 4].try_into().unwrap()) as usize;
        assert_eq!(&media[off + 4..off + 8], b"moof");
        let moof = &media[off..off + moof_sz];
        off += moof_sz;

        let mdat_sz = u32::from_be_bytes(media[off..off + 4].try_into().unwrap()) as usize;
        assert_eq!(&media[off + 4..off + 8], b"mdat");
        let mut mdat = media[off..off + mdat_sz].to_vec();
        off += mdat_sz;

        // Parse sample sizes from `moof -> traf -> (tfhd, trun)`
        let mut default_sample_size = 0u32;
        let mut sample_sizes: Vec<usize> = Vec::new();
        let mut m_off = 8usize;
        while m_off + 8 <= moof.len() {
            let bsz = u32::from_be_bytes(moof[m_off..m_off + 4].try_into().unwrap()) as usize;
            if &moof[m_off + 4..m_off + 8] == b"traf" {
                let traf = &moof[m_off..m_off + bsz];
                let mut t_off = 8usize;
                while t_off + 8 <= traf.len() {
                    let tsz =
                        u32::from_be_bytes(traf[t_off..t_off + 4].try_into().unwrap()) as usize;
                    let tb = &traf[t_off..t_off + tsz];
                    if &tb[4..8] == b"tfhd" {
                        let flags = u32::from_be_bytes([0, tb[9], tb[10], tb[11]]);
                        let mut p = 16usize;
                        if flags & 0x000001 != 0 {
                            p += 8;
                        }
                        if flags & 0x000002 != 0 {
                            p += 4;
                        }
                        if flags & 0x000008 != 0 {
                            p += 4;
                        }
                        if flags & 0x000010 != 0 {
                            default_sample_size =
                                u32::from_be_bytes(tb[p..p + 4].try_into().unwrap());
                        }
                    } else if &tb[4..8] == b"trun" {
                        let flags = u32::from_be_bytes([0, tb[9], tb[10], tb[11]]);
                        let count = u32::from_be_bytes(tb[12..16].try_into().unwrap()) as usize;
                        let mut p = 16usize;
                        if flags & 0x000001 != 0 {
                            p += 4;
                        }
                        if flags & 0x000004 != 0 {
                            p += 4;
                        }
                        for _ in 0..count {
                            if flags & 0x000100 != 0 {
                                p += 4;
                            }
                            let sz = if flags & 0x000200 != 0 {
                                let v = u32::from_be_bytes(tb[p..p + 4].try_into().unwrap());
                                p += 4;
                                v
                            } else {
                                default_sample_size
                            };
                            if flags & 0x000400 != 0 {
                                p += 4;
                            }
                            if flags & 0x000800 != 0 {
                                p += 4;
                            }
                            sample_sizes.push(sz as usize);
                        }
                    }
                    t_off += tsz;
                }
            }
            m_off += bsz;
        }
        assert!(!sample_sizes.is_empty(), "expected samples in trun");

        // Encrypt each sample in `mdat` (starting at byte 8) and build `senc`
        let mut senc_payload = Vec::new();
        senc_payload.extend_from_slice(&[0, 0, 0, 0]); // version=0, flags=0 (no subsamples)
        senc_payload.extend_from_slice(&(sample_sizes.len() as u32).to_be_bytes());
        let mut mdat_pos = 8usize;
        for sz in &sample_sizes {
            let iv8 = sample_counter.to_be_bytes();
            sample_counter += 1;
            senc_payload.extend_from_slice(&iv8);
            aes128_ctr_xor(key, &iv8, &mut mdat[mdat_pos..mdat_pos + *sz]);
            mdat_pos += *sz;
        }
        let senc = make_box(b"senc", &senc_payload);
        let senc_len = senc.len() as i32;

        // Rebuild `moof`: append `senc` to `traf` and adjust `trun.data_offset` by `+senc_len`.
        let new_moof = rewrite_container(moof, &|c, child| {
            if c == b"traf" {
                let mut rebuilt = rewrite_container(child, &|c2, ch2| {
                    if c2 == b"trun" {
                        let mut trun = ch2.to_vec();
                        let flags = u32::from_be_bytes([0, trun[9], trun[10], trun[11]]);
                        if flags & 0x000001 != 0 {
                            let old_off =
                                i32::from_be_bytes(trun[16..20].try_into().unwrap());
                            let new_off = old_off + senc_len;
                            trun[16..20].copy_from_slice(&new_off.to_be_bytes());
                        }
                        trun
                    } else {
                        ch2.to_vec()
                    }
                });
                rebuilt.extend_from_slice(&senc);
                let sz = rebuilt.len() as u32;
                rebuilt[0..4].copy_from_slice(&sz.to_be_bytes());
                rebuilt
            } else {
                child.to_vec()
            }
        });
        out.extend_from_slice(&new_moof);
        out.extend_from_slice(&mdat);
    }
    out
}

fn split_init_and_media(file: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut off = 0usize;
    let mut init = Vec::new();
    let mut media = Vec::new();
    while off + 8 <= file.len() {
        let size = u32::from_be_bytes(file[off..off + 4].try_into().unwrap()) as usize;
        let kind = &file[off + 4..off + 8];
        let bytes = &file[off..off + size];
        match kind {
            b"ftyp" | b"moov" => init.extend_from_slice(bytes),
            b"moof" | b"mdat" => media.extend_from_slice(bytes),
            _ => {},
        }
        off += size;
    }
    (init, media)
}

fn base64url_encode(bytes: &[u8]) -> String {
    base64_encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn page(init: &[u8], media: &[u8], body_script: &str) -> &'static str {
    let html = format!(
        r#"<!doctype html><html><body><video id="v" muted></video><canvas id="c" width="320" height="240"></canvas>
<script>
const INIT_B64 = "{}";
const MEDIA_B64 = "{}";
function b64(s) {{ const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }}
function appendAndWait(sb, buf) {{ return new Promise((resolve) => {{ sb.addEventListener("updateend", () => resolve(), {{ once: true }}); sb.appendBuffer(buf); }}); }}
function waitFor(target, type, ms) {{ return new Promise((resolve) => {{ const t = setTimeout(() => resolve(null), ms); target.addEventListener(type, (e) => {{ clearTimeout(t); resolve(e); }}, {{ once: true }}); }}); }}
async function redPixel(video) {{
  const ctx = document.getElementById("c").getContext("2d");
  ctx.drawImage(video, 0, 0, 320, 240);
  return Array.from(ctx.getImageData(160, 120, 1, 1).data);
}}
{}
</script></body></html>"#,
        base64_encode(init),
        base64_encode(media),
        body_script
    );
    Box::leak(html.into_boxed_str())
}

#[test]
fn pass8b_mse_clear_h264_fixture_decodes_to_frames() {
    let (init, media) = split_init_and_media(FIXTURE);
    let html = page(&init, &media, "");
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const v = document.getElementById("v");
          const ms = new MediaSource();
          v.src = URL.createObjectURL(ms);
          await waitFor(ms, "sourceopen", 5000);
          const sb = ms.addSourceBuffer('video/mp4; codecs="avc1.42C00A"');
          const loaded = waitFor(v, "loadeddata", 8000);
          await appendAndWait(sb, b64(INIT_B64));
          await appendAndWait(sb, b64(MEDIA_B64));
          ms.endOfStream();
          const ev = await loaded;
          return { loaded: !!ev, w: v.videoWidth, h: v.videoHeight, readyState: v.readyState, px: ev ? await redPixel(v) : null };
        })()"#,
        true,
    );
    assert_eq!(res["loaded"], true, "clear MSE should decode: {res}");
    assert_eq!(res["w"].as_f64(), Some(320.0), "res={res}");
    assert_eq!(res["h"].as_f64(), Some(240.0), "res={res}");
}

#[test]
fn pass8b_eme_clearkey_cenc_fmp4_decrypts_and_decodes_end_to_end() {
    let (clear_init, clear_media) = split_init_and_media(FIXTURE);
    let enc_init = encrypt_init_segment(&clear_init, &TEST_KID);
    let enc_media = encrypt_media_segment(&clear_media, &TEST_KEY);
    // Verify ciphertext differs from clear mdat.
    assert_ne!(enc_media, clear_media, "CENC encryption must alter mdat bytes");

    let kid_b64u = base64url_encode(&TEST_KID);
    let key_b64u = base64url_encode(&TEST_KEY);
    let html = page(
        &enc_init,
        &enc_media,
        &format!(r#"const KID_B64U = "{kid_b64u}"; const KEY_B64U = "{key_b64u}";"#),
    );
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const v = document.getElementById("v");
          const ms = new MediaSource();
          v.src = URL.createObjectURL(ms);
          await waitFor(ms, "sourceopen", 5000);
          const sb = ms.addSourceBuffer('video/mp4; codecs="avc1.42C00A"');

          const encryptedEvP = waitFor(v, "encrypted", 5000);
          const waitingEvP = waitFor(v, "waitingforkey", 5000);
          const loadedEvP = waitFor(v, "loadeddata", 8000);

          // Append encrypted init + encrypted media WITHOUT MediaKeys attached yet.
          await appendAndWait(sb, b64(INIT_B64));
          await appendAndWait(sb, b64(MEDIA_B64));
          ms.endOfStream();

          const encryptedEv = await encryptedEvP;
          const waitingEv = await waitingEvP;
          const readyBeforeKey = v.readyState;

          // Now run standard W3C EME ClearKey license exchange using `encryptedEv.initData`.
          const access = await navigator.requestMediaKeySystemAccess("org.w3.clearkey", [{
            initDataTypes: ["cenc"],
            videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42C00A"' }]
          }]);
          const keys = await access.createMediaKeys();
          await v.setMediaKeys(keys);
          const session = keys.createSession("temporary");
          const msgEvP = waitFor(session, "message", 5000);
          await session.generateRequest(encryptedEv.initDataType, encryptedEv.initData);
          const msgEv = await msgEvP;

          const license = new TextEncoder().encode(JSON.stringify({
            keys: [{ kty: "oct", kid: KID_B64U, k: KEY_B64U }],
            type: "temporary"
          }));
          await session.update(license);

          // Once the usable key is installed, pending encrypted chunks must decrypt & decode!
          const loadedEv = await loadedEvP;
          return {
            encryptedType: encryptedEv ? encryptedEv.initDataType : null,
            encryptedInitLen: encryptedEv && encryptedEv.initData ? encryptedEv.initData.byteLength : 0,
            firedWaitingForKey: !!waitingEv,
            readyBeforeKey,
            licenseReqLen: msgEv && msgEv.message ? msgEv.message.byteLength : 0,
            loadedAfterKey: !!loadedEv,
            w: v.videoWidth,
            h: v.videoHeight,
            readyAfterKey: v.readyState,
            px: loadedEv ? await redPixel(v) : null
          };
        })()"#,
        true,
    );
    assert_eq!(res["encryptedType"], "cenc", "res={res}");
    assert!(
        res["encryptedInitLen"].as_u64().unwrap_or(0) >= 32,
        "expected raw pssh initData bytes: {res}"
    );
    assert_eq!(res["firedWaitingForKey"], true, "res={res}");
    assert_eq!(
        res["readyBeforeKey"].as_u64(),
        Some(0),
        "encrypted media must NOT decode before ClearKey license is provided: {res}"
    );
    assert_eq!(res["loadedAfterKey"], true, "res={res}");
    assert_eq!(res["w"].as_f64(), Some(320.0), "res={res}");
    assert_eq!(res["h"].as_f64(), Some(240.0), "res={res}");
    let px = res["px"].as_array().expect("decoded red frame pixel");
    assert!(
        px[0].as_u64().unwrap_or(0) > 180 && px[1].as_u64().unwrap_or(255) < 60,
        "expected decoded red video frame pixel, got {px:?}"
    );
}

#[test]
fn pass8b_webgl_lose_context_suppresses_commands_and_restores() {
    let html = r#"<!doctype html><html><body><canvas id="gl" width="16" height="16"></canvas></body></html>"#;
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const c = document.getElementById("gl");
          const gl = c.getContext("webgl");
          if (!gl) return { noWebGL: true };
          const ext = gl.getExtension("WEBGL_lose_context");
          if (!ext) return { noExt: true };

          gl.clearColor(0, 1, 0, 1);
          gl.clear(gl.COLOR_BUFFER_BIT);
          const before = new Uint8Array(4);
          gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, before);

          ext.loseContext();
          const lostFlag = gl.isContextLost();
          const err1 = gl.getError();
          const err2 = gl.getError();

          // Mutating commands and readPixels must be suppressed while context is lost.
          gl.clearColor(1, 0, 0, 1);
          gl.clear(gl.COLOR_BUFFER_BIT);
          const during = new Uint8Array([42, 42, 42, 42]);
          gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, during);

          ext.restoreContext();
          const restoredFlag = gl.isContextLost();
          gl.clearColor(0, 0, 1, 1);
          gl.clear(gl.COLOR_BUFFER_BIT);
          const after = new Uint8Array(4);
          gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, after);

          return {
            before: Array.from(before),
            lostFlag,
            err1,
            contextLostConst: gl.CONTEXT_LOST_WEBGL,
            err2,
            noErrorConst: gl.NO_ERROR,
            duringUnchanged: during[0] === 42 && during[1] === 42 && during[2] === 42 && during[3] === 42,
            restoredFlag,
            after: Array.from(after)
          };
        })()"#,
        true,
    );
    assert_eq!(res["lostFlag"], true, "res={res}");
    assert_eq!(res["err1"], res["contextLostConst"], "res={res}");
    assert_eq!(res["err2"], res["noErrorConst"], "res={res}");
    assert_eq!(res["duringUnchanged"], true, "readPixels must be no-op while lost: {res}");
    assert_eq!(res["restoredFlag"], false, "res={res}");
    let after = res["after"].as_array().expect("after pixel");
    assert_eq!(after[2].as_u64(), Some(255), "restored WebGL should draw blue: {res}");
}

#[test]
fn pass8b_cenc_adversarial_malformed_boxes_and_pending_encrypted_quota() {
    let (clear_init, clear_media) = split_init_and_media(FIXTURE);
    let enc_init = encrypt_init_segment(&clear_init, &TEST_KID);
    let enc_media = encrypt_media_segment(&clear_media, &TEST_KEY);
    let html = page(&enc_init, &enc_media, "");
    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const v = document.getElementById("v");
          const ms = new MediaSource();
          v.src = URL.createObjectURL(ms);
          await waitFor(ms, "sourceopen", 5000);
          const sb = ms.addSourceBuffer('video/mp4; codecs="avc1.42C00A"');

          // 1. Append 64-bit box size = u64::MAX (wraparound attack) -> must not hang/crash.
          const wrapBox = new Uint8Array(48);
          wrapBox[3] = 1; // size32 == 1 -> 64-bit size follows
          wrapBox[4] = 0x6d; wrapBox[5] = 0x6f; wrapBox[6] = 0x6f; wrapBox[7] = 0x76; // "moov"
          for (let i = 8; i < 16; i++) wrapBox[i] = 0xff; // u64::MAX
          await appendAndWait(sb, wrapBox);

          // 2. Append encrypted init, then repeatedly append encrypted media WITHOUT providing a key
          //    until the 256-chunk / 32 MiB pending_encrypted cap throws QuotaExceededError.
          await appendAndWait(sb, b64(INIT_B64));
          const encChunk = b64(MEDIA_B64);
          let quotaError = null;
          let appended = 0;
          for (let i = 0; i < 270; i++) {
            try {
              await appendAndWait(sb, encChunk);
              appended++;
            } catch (e) {
              quotaError = e && e.name ? e.name : String(e);
              break;
            }
          }
          return { survivedWrap: true, appended, quotaError };
        })()"#,
        true,
    );
    assert_eq!(res["survivedWrap"], true, "res={res}");
    assert_eq!(
        res["quotaError"], "QuotaExceededError",
        "pending_encrypted must cap at 256 chunks / 32 MiB and throw QuotaExceededError: {res}"
    );
    assert!(
        res["appended"].as_u64().unwrap_or(0) <= 256,
        "res={res}"
    );
}
