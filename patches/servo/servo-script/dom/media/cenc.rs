/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

//! ISO/IEC 23001-7 Common Encryption (`cenc` scheme, AES-128-CTR) depackager for fragmented
//! MP4 byte streams appended through Media Source Extensions.
//!
//! Initialization segments: `encv`/`enca` sample entries are rewritten to their original
//! format (from `frma`) and the protection boxes (`sinf`, `pssh`) are renamed to `free`, so
//! the downstream GStreamer demuxer sees a clear stream. The `pssh` boxes are returned as the
//! `cenc` initialization data for the `encrypted` event.
//!
//! Media segments: per-sample IVs and subsample maps are read from `senc`, sample byte ranges
//! from `tfhd`/`trun`, and each protected sample is decrypted in place with the key for the
//! track's default KID (from `tenc`). Box sizes never change, so all offsets stay valid.
//!
//! Known limitations: only the `cenc` scheme (no `cbcs`/`cens`/`cbc1` pattern encryption),
//! `seig` sample-group key rotation is ignored, and each `moof` must be appended together with
//! its `mdat`.

use std::collections::HashMap;

use super::clearkey::decrypt_cenc_sample;

/// Protection parameters of one encrypted track, taken from its `tenc` box.
#[derive(Clone, Debug)]
pub(crate) struct TrackProtection {
    pub(crate) default_kid: [u8; 16],
    pub(crate) default_is_protected: bool,
    pub(crate) per_sample_iv_size: u8,
    pub(crate) constant_iv: Option<Vec<u8>>,
}

/// Encryption state of one `SourceBuffer` byte stream (per track ID).
#[derive(Debug, Default)]
pub(crate) struct CencStreamState {
    tracks: HashMap<u32, TrackProtection>,
}

impl CencStreamState {
    pub(crate) fn is_encrypted(&self) -> bool {
        !self.tracks.is_empty()
    }
}

/// Result of running an appended byte chunk through the depackager.
#[derive(Debug, PartialEq)]
pub(crate) enum CencOutcome {
    /// The chunk contains no protected data; it was not modified.
    Clear,
    /// An initialization segment with protected tracks was rewritten in place.
    /// `init_data` holds the raw `pssh` boxes (empty if none were present).
    ProtectedInit { init_data: Vec<u8> },
    /// All protected samples were decrypted in place.
    Decrypted { samples: usize },
    /// A key is not yet available. The chunk was left untouched.
    NeedKey { kid: [u8; 16] },
    /// The chunk uses an unsupported protection scheme or is malformed.
    Unsupported(String),
}

struct BoxRef {
    start: usize,
    header: usize,
    end: usize,
    kind: [u8; 4],
}

impl BoxRef {
    fn body(&self) -> std::ops::Range<usize> {
        self.start + self.header..self.end
    }
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_u64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Iterate the ISO-BMFF boxes in `bytes[range]`.
fn boxes(bytes: &[u8], range: std::ops::Range<usize>) -> Vec<BoxRef> {
    let mut out = Vec::new();
    let mut off = range.start;
    while off + 8 <= range.end {
        let Some(size32) = read_u32(bytes, off) else {
            break;
        };
        let mut kind = [0u8; 4];
        kind.copy_from_slice(&bytes[off + 4..off + 8]);
        let (size, header) = match size32 {
            0 => (range.end - off, 8),
            1 => match read_u64(bytes, off + 8) {
                Some(s) => (s as usize, 16),
                None => break,
            },
            s => (s as usize, 8),
        };
        if size < header || off + size > range.end {
            break;
        }
        out.push(BoxRef {
            start: off,
            header,
            end: off + size,
            kind,
        });
        off += size;
    }
    out
}

fn find<'a>(list: &'a [BoxRef], kind: &[u8; 4]) -> Option<&'a BoxRef> {
    list.iter().find(|b| &b.kind == kind)
}

fn rename(bytes: &mut [u8], b: &BoxRef, kind: &[u8; 4]) {
    bytes[b.start + 4..b.start + 8].copy_from_slice(kind);
}

/// Run one appended chunk through the depackager, decrypting in place when keys allow.
pub(crate) fn process_chunk(
    bytes: &mut [u8],
    state: &mut CencStreamState,
    key_for: &dyn Fn(&[u8; 16]) -> Option<[u8; 16]>,
) -> CencOutcome {
    let top = boxes(bytes, 0..bytes.len());
    if let Some(moov) = find(&top, b"moov") {
        return process_init(bytes, moov.body(), state);
    }
    if !state.is_encrypted() || find(&top, b"moof").is_none() {
        return CencOutcome::Clear;
    }

    // First pass: make sure every protected track fragment has its key, without mutating.
    let mut plans = Vec::new();
    for (index, moof) in top.iter().enumerate().filter(|(_, b)| &b.kind == b"moof") {
        match plan_fragment(bytes, &top, index, moof, state) {
            Ok(mut fragment_plans) => plans.append(&mut fragment_plans),
            Err(reason) => return CencOutcome::Unsupported(reason),
        }
    }
    for plan in &plans {
        if key_for(&plan.kid).is_none() {
            return CencOutcome::NeedKey { kid: plan.kid };
        }
    }

    // Second pass: decrypt every protected sample in place and hide the auxiliary boxes.
    let mut samples = 0;
    for plan in plans {
        let Some(key) = key_for(&plan.kid) else {
            return CencOutcome::NeedKey { kid: plan.kid };
        };
        for sample in &plan.samples {
            decrypt_sample_in_place(bytes, &key, sample);
            samples += 1;
        }
        for aux in plan.aux_boxes {
            bytes[aux + 4..aux + 8].copy_from_slice(b"free");
        }
    }
    CencOutcome::Decrypted { samples }
}

fn process_init(
    bytes: &mut [u8],
    moov: std::ops::Range<usize>,
    state: &mut CencStreamState,
) -> CencOutcome {
    let children = boxes(bytes, moov.clone());
    let mut init_data = Vec::new();
    for pssh in children.iter().filter(|b| &b.kind == b"pssh") {
        init_data.extend_from_slice(&bytes[pssh.start..pssh.end]);
    }

    let mut protected_tracks = 0;
    for trak in children.iter().filter(|b| &b.kind == b"trak") {
        let trak_children = boxes(bytes, trak.body());
        let Some(track_id) = find(&trak_children, b"tkhd").and_then(|tkhd| {
            let body = tkhd.body().start;
            let version = bytes[body];
            let at = if version == 1 { body + 4 + 16 } else { body + 4 + 8 };
            read_u32(bytes, at)
        }) else {
            continue;
        };
        let Some(stsd) = find(&trak_children, b"mdia")
            .map(|b| boxes(bytes, b.body()))
            .and_then(|mdia| find(&mdia, b"minf").map(|b| boxes(bytes, b.body())))
            .and_then(|minf| find(&minf, b"stbl").map(|b| boxes(bytes, b.body())))
            .and_then(|stbl| find(&stbl, b"stsd").map(|b| b.body()))
        else {
            continue;
        };
        // stsd: FullBox header (4) + entry_count (4).
        for entry in boxes(bytes, stsd.start + 8..stsd.end) {
            let child_offset = match &entry.kind {
                b"encv" => 8 + 70,
                b"enca" => 8 + 20,
                _ => continue,
            };
            let entry_children = boxes(bytes, entry.body().start + child_offset..entry.end);
            let Some(sinf) = find(&entry_children, b"sinf") else {
                return CencOutcome::Unsupported("encrypted sample entry without sinf".into());
            };
            let sinf_children = boxes(bytes, sinf.body());
            let Some(frma) = find(&sinf_children, b"frma") else {
                return CencOutcome::Unsupported("sinf without frma".into());
            };
            let mut original = [0u8; 4];
            original.copy_from_slice(&bytes[frma.body().start..frma.body().start + 4]);
            if let Some(schm) = find(&sinf_children, b"schm") {
                let scheme = &bytes[schm.body().start + 4..schm.body().start + 8];
                if scheme != b"cenc" {
                    return CencOutcome::Unsupported(format!(
                        "unsupported protection scheme '{}'",
                        String::from_utf8_lossy(scheme)
                    ));
                }
            }
            let Some(tenc) = find(&sinf_children, b"schi")
                .map(|schi| boxes(bytes, schi.body()))
                .and_then(|schi| find(&schi, b"tenc").map(|b| b.body()))
            else {
                return CencOutcome::Unsupported("sinf without schi/tenc".into());
            };
            let Some(protection) = parse_tenc(bytes, tenc) else {
                return CencOutcome::Unsupported("malformed tenc".into());
            };
            state.tracks.insert(track_id, protection);
            rename(bytes, &entry, &original);
            rename(bytes, sinf, b"free");
            protected_tracks += 1;
        }
    }

    for pssh in children.iter().filter(|b| &b.kind == b"pssh") {
        rename(bytes, pssh, b"free");
    }

    if protected_tracks == 0 && init_data.is_empty() {
        CencOutcome::Clear
    } else {
        CencOutcome::ProtectedInit { init_data }
    }
}

fn parse_tenc(bytes: &[u8], body: std::ops::Range<usize>) -> Option<TrackProtection> {
    // FullBox (4) + reserved (1) + reserved/pattern (1) + isProtected (1) + ivSize (1) + KID (16)
    let b = body.start;
    let default_is_protected = *bytes.get(b + 6)? != 0;
    let per_sample_iv_size = *bytes.get(b + 7)?;
    let mut default_kid = [0u8; 16];
    default_kid.copy_from_slice(bytes.get(b + 8..b + 24)?);
    let constant_iv = if default_is_protected && per_sample_iv_size == 0 {
        let len = *bytes.get(b + 24)? as usize;
        Some(bytes.get(b + 25..b + 25 + len)?.to_vec())
    } else {
        None
    };
    if per_sample_iv_size != 0 && per_sample_iv_size != 8 && per_sample_iv_size != 16 {
        return None;
    }
    Some(TrackProtection {
        default_kid,
        default_is_protected,
        per_sample_iv_size,
        constant_iv,
    })
}

struct SamplePlan {
    iv: Vec<u8>,
    /// Absolute byte ranges of the protected parts of the sample, in order.
    protected: Vec<std::ops::Range<usize>>,
}

struct TrafPlan {
    kid: [u8; 16],
    samples: Vec<SamplePlan>,
    aux_boxes: Vec<usize>,
}

fn plan_fragment(
    bytes: &[u8],
    top: &[BoxRef],
    moof_index: usize,
    moof: &BoxRef,
    state: &CencStreamState,
) -> Result<Vec<TrafPlan>, String> {
    let mdat = top[moof_index + 1..]
        .iter()
        .find(|b| &b.kind == b"mdat")
        .ok_or("moof appended without its mdat")?;
    let mut plans = Vec::new();
    for traf in boxes(bytes, moof.body())
        .into_iter()
        .filter(|b| &b.kind == b"traf")
    {
        let children = boxes(bytes, traf.body());
        let tfhd = find(&children, b"tfhd").ok_or("traf without tfhd")?;
        let t = tfhd.body().start;
        let tf_flags = read_u32(bytes, t).ok_or("short tfhd")? & 0x00ff_ffff;
        let track_id = read_u32(bytes, t + 4).ok_or("short tfhd")?;
        let Some(protection) = state.tracks.get(&track_id) else {
            continue;
        };
        if !protection.default_is_protected {
            continue;
        }
        let mut cursor = t + 8;
        // An explicit base-data-offset is relative to the start of the whole file, which is
        // unknown for an MSE append; CMAF/DASH segments use default-base-is-moof instead.
        if tf_flags & 0x1 != 0 {
            return Err("tfhd base-data-offset is not supported for MSE appends".into());
        }
        let base_data_offset = moof.start;
        if tf_flags & 0x2 != 0 {
            cursor += 4;
        }
        if tf_flags & 0x8 != 0 {
            cursor += 4;
        }
        let default_sample_size = if tf_flags & 0x10 != 0 {
            read_u32(bytes, cursor)
        } else {
            None
        };

        // trun: sample sizes and data offset.
        let mut sample_ranges = Vec::new();
        for trun in children.iter().filter(|b| &b.kind == b"trun") {
            let r = trun.body().start;
            let flags = read_u32(bytes, r).ok_or("short trun")? & 0x00ff_ffff;
            let count = read_u32(bytes, r + 4).ok_or("short trun")? as usize;
            let mut c = r + 8;
            let mut data_start = base_data_offset;
            if flags & 0x1 != 0 {
                let off = read_u32(bytes, c).ok_or("short trun")? as i32;
                data_start = (base_data_offset as i64 + off as i64) as usize;
                c += 4;
            } else if let Some(last) = sample_ranges.last() {
                let last: &std::ops::Range<usize> = last;
                data_start = last.end;
            }
            if flags & 0x4 != 0 {
                c += 4;
            }
            let mut pos = data_start;
            for _ in 0..count {
                if flags & 0x100 != 0 {
                    c += 4;
                }
                let size = if flags & 0x200 != 0 {
                    let s = read_u32(bytes, c).ok_or("short trun")?;
                    c += 4;
                    s
                } else {
                    default_sample_size.ok_or("trun without sample sizes")?
                } as usize;
                if flags & 0x400 != 0 {
                    c += 4;
                }
                if flags & 0x800 != 0 {
                    c += 4;
                }
                sample_ranges.push(pos..pos + size);
                pos += size;
            }
        }
        for range in &sample_ranges {
            if range.start < mdat.body().start || range.end > mdat.end {
                return Err("sample data lies outside the appended mdat".into());
            }
        }

        // senc: per-sample IVs and subsample maps.
        let mut aux_boxes = Vec::new();
        let senc = find(&children, b"senc");
        let mut samples = Vec::with_capacity(sample_ranges.len());
        match senc {
            Some(senc) => {
                aux_boxes.push(senc.start);
                let s = senc.body().start;
                let flags = read_u32(bytes, s).ok_or("short senc")? & 0x00ff_ffff;
                let count = read_u32(bytes, s + 4).ok_or("short senc")? as usize;
                if count != sample_ranges.len() {
                    return Err("senc sample count does not match trun".into());
                }
                let iv_size = protection.per_sample_iv_size as usize;
                let mut c = s + 8;
                for range in &sample_ranges {
                    let iv = if iv_size > 0 {
                        let iv = bytes.get(c..c + iv_size).ok_or("short senc")?.to_vec();
                        c += iv_size;
                        iv
                    } else {
                        protection.constant_iv.clone().ok_or("no IV available")?
                    };
                    let mut protected = Vec::new();
                    if flags & 0x2 != 0 {
                        let entries = read_u16(bytes, c).ok_or("short senc")? as usize;
                        c += 2;
                        let mut pos = range.start;
                        for _ in 0..entries {
                            let clear = read_u16(bytes, c).ok_or("short senc")? as usize;
                            let enc = read_u32(bytes, c + 2).ok_or("short senc")? as usize;
                            c += 6;
                            pos += clear;
                            if pos + enc > range.end {
                                return Err("subsample map exceeds sample size".into());
                            }
                            protected.push(pos..pos + enc);
                            pos += enc;
                        }
                    } else {
                        protected.push(range.clone());
                    }
                    samples.push(SamplePlan { iv, protected });
                }
            },
            None => {
                let iv = protection
                    .constant_iv
                    .clone()
                    .ok_or("protected traf without senc or constant IV")?;
                for range in &sample_ranges {
                    samples.push(SamplePlan {
                        iv: iv.clone(),
                        protected: vec![range.clone()],
                    });
                }
            },
        }
        for aux in children
            .iter()
            .filter(|b| &b.kind == b"saiz" || &b.kind == b"saio")
        {
            aux_boxes.push(aux.start);
        }
        plans.push(TrafPlan {
            kid: protection.default_kid,
            samples,
            aux_boxes,
        });
    }
    Ok(plans)
}

/// Decrypt the protected ranges of one sample as a single continuous AES-128-CTR stream
/// (ISO/IEC 23001-7 §9.5.2.2: the counter continues across subsample boundaries).
fn decrypt_sample_in_place(bytes: &mut [u8], key: &[u8; 16], sample: &SamplePlan) {
    let total: usize = sample.protected.iter().map(|r| r.len()).sum();
    if total == 0 {
        return;
    }
    let mut cipher = Vec::with_capacity(total);
    for range in &sample.protected {
        cipher.extend_from_slice(&bytes[range.clone()]);
    }
    let clear = decrypt_cenc_sample(key, &sample.iv, &cipher);
    let mut off = 0;
    for range in &sample.protected {
        let len = range.len();
        bytes[range.clone()].copy_from_slice(&clear[off..off + len]);
        off += len;
    }
}
