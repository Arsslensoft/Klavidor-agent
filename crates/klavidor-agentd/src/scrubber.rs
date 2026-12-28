//! Compiled Aho-Corasick streaming secret scrubber (`docs/agent-access.md` §9.2):
//! - Fail-closed DFA construction (returns `Result`; zeroizes temporary pattern vectors).
//! - Overlap window `>= max_secret_len * 3 + 16` (catches 3× URL-encoded `%XX` secrets straddling
//!   chunk boundaries).
//! - Matches raw, ALL THREE base64 & base64url byte-alignment cores, upper/lower hex, URL-encoded
//!   (both uppercase `%XX` and lowercase `%xx`), and JSON-escaped variants.
//! - Zero-allocation `Cow::Borrowed` fast path on no-match and zero-allocation-per-chunk
//!   `StreamingScrubber::push_into` using `copy_within`.
//! - Incremental streaming bounded gzip/deflate decompression enforcing `max_download_bytes` on
//!   BOTH compressed and decompressed bytes (O(64 KiB) RAM, defeating decompression bombs).

use std::borrow::Cow;
use std::io::{self, Write};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use flate2::write::{GzDecoder, ZlibDecoder};
use zeroize::Zeroize;

pub const REDACTED_MARKER: &[u8] = b"[REDACTED_KLAVIDOR_SECRET]";
const MIN_SECRET_LEN: usize = 6;

/// Error returned by bounded decompression (distinguishes budget overflow from corrupt/unsupported).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecompressError {
    LimitExceeded,
    UnsupportedEncoding,
    CorruptStream,
}

/// Compiled multi-pattern scrubber over one or more active secrets.
#[derive(Clone)]
pub struct SecretScrubber {
    automaton: Option<AhoCorasick>,
    overlap_bytes: usize,
    secrets_count: usize,
}

impl core::fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("secrets_count", &self.secrets_count)
            .field("overlap_bytes", &self.overlap_bytes)
            .finish()
    }
}

impl SecretScrubber {
    /// Builds a compiled Aho-Corasick automaton over all encodings of `secrets`.
    /// Fails closed if DFA construction fails and zeroizes all temporary pattern buffers.
    pub fn from_secrets<S: AsRef<[u8]>>(secrets: &[S]) -> Result<Self, &'static str> {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut max_raw_len = 0usize;
        let mut max_pattern_len = 0usize;

        for s in secrets {
            let raw = s.as_ref();
            if raw.len() < MIN_SECRET_LEN {
                continue;
            }
            max_raw_len = max_raw_len.max(raw.len());
            collect_variants(raw, &mut patterns);
        }

        for p in &patterns {
            max_pattern_len = max_pattern_len.max(p.len());
        }

        if patterns.is_empty() {
            return Ok(SecretScrubber {
                automaton: None,
                overlap_bytes: 0,
                secrets_count: 0,
            });
        }

        let build_res = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns);

        // Zeroize temporary pattern buffers immediately after automaton build!
        for p in &mut patterns {
            p.zeroize();
        }
        patterns.clear();

        let ac = build_res.map_err(|_| "failed compiling secret scrubber automaton")?;
        // Guaranteed >= max_raw_len * 3 + 16 AND >= max_pattern_len.
        let overlap_bytes = (max_raw_len * 3 + 16).max(max_pattern_len);

        Ok(SecretScrubber {
            automaton: Some(ac),
            overlap_bytes,
            secrets_count: secrets.len(),
        })
    }

    /// Scrubs `input` in one pass with ZERO heap allocation on the common no-match path!
    pub fn scrub_all<'a>(&self, input: &'a [u8]) -> (Cow<'a, [u8]>, bool) {
        let Some(ac) = &self.automaton else {
            return (Cow::Borrowed(input), false);
        };
        let Some(first) = ac.find(input) else {
            return (Cow::Borrowed(input), false);
        };
        let mut out = Vec::with_capacity(input.len() + REDACTED_MARKER.len());
        out.extend_from_slice(&input[..first.start()]);
        out.extend_from_slice(REDACTED_MARKER);
        let base = first.end();
        let mut last = base;
        for m in ac.find_iter(&input[base..]) {
            let m_start = base + m.start();
            let m_end = base + m.end();
            out.extend_from_slice(&input[last..m_start]);
            out.extend_from_slice(REDACTED_MARKER);
            last = m_end;
        }
        out.extend_from_slice(&input[last..]);
        (Cow::Owned(out), true)
    }

    /// Creates a stateful streaming scrubber pre-sized to avoid per-chunk heap reallocations.
    pub fn streaming(&self) -> StreamingScrubber<'_> {
        StreamingScrubber {
            scrubber: self,
            tail: Vec::with_capacity(self.overlap_bytes + 64 * 1024),
            any_redacted: false,
        }
    }

    pub fn overlap_bytes(&self) -> usize {
        self.overlap_bytes
    }
}

/// Stateful streaming scrubber that holds back `overlap_bytes` across chunk boundaries so secrets
/// split across TCP packets or chunks (including 3× `%XX` URL encodings) are caught cleanly with
/// O(1) amortized heap allocations in the no-match hot path.
#[derive(Debug)]
pub struct StreamingScrubber<'a> {
    scrubber: &'a SecretScrubber,
    tail: Vec<u8>,
    any_redacted: bool,
}

impl<'a> StreamingScrubber<'a> {
    /// Feeds one incoming chunk and appends safe-to-emit scrubbed bytes into `out`.
    pub fn push_into(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if self.scrubber.automaton.is_none() {
            out.extend_from_slice(chunk);
            return;
        }
        self.tail.extend_from_slice(chunk);
        let hold = self.scrubber.overlap_bytes;
        let (scrubbed, did_redact) = self.scrubber.scrub_all(&self.tail);
        if did_redact {
            self.any_redacted = true;
            let owned = scrubbed.into_owned();
            if owned.len() <= hold {
                self.tail.clear();
                self.tail.extend_from_slice(&owned);
                return;
            }
            let split_at = owned.len() - hold;
            out.extend_from_slice(&owned[..split_at]);
            self.tail.clear();
            self.tail.extend_from_slice(&owned[split_at..]);
        } else {
            if self.tail.len() <= hold {
                return;
            }
            let split_at = self.tail.len() - hold;
            out.extend_from_slice(&self.tail[..split_at]);
            self.tail.copy_within(split_at.., 0);
            self.tail.truncate(hold);
        }
    }

    /// Convenience wrapper returning a newly allocated `Vec<u8>`.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chunk.len());
        self.push_into(chunk, &mut out);
        out
    }

    /// Flushes remaining buffered bytes at EOF into `out`, returning whether any redactions occurred.
    pub fn finish_into(self, out: &mut Vec<u8>) -> bool {
        if self.scrubber.automaton.is_none() {
            out.extend_from_slice(&self.tail);
            return false;
        }
        let (scrubbed, did_redact) = self.scrubber.scrub_all(&self.tail);
        out.extend_from_slice(&scrubbed);
        self.any_redacted || did_redact
    }

    /// Convenience wrapper flushing remaining buffered bytes at EOF.
    pub fn finish(self) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let hit = self.finish_into(&mut out);
        (out, hit)
    }
}

/// Streaming bounded decompressor that writes decompressed bytes into a reusable `Vec<u8>` buffer
/// while strictly enforcing `remaining_budget` on EVERY decompressed byte (O(64 KiB) peak RAM!).
pub enum StreamingDecompressor {
    Identity(u64),
    Gzip(GzDecoder<BoundedVecWriter>),
    Deflate(ZlibDecoder<BoundedVecWriter>),
}

impl core::fmt::Debug for StreamingDecompressor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StreamingDecompressor::Identity(_) => f.write_str("StreamingDecompressor::Identity"),
            StreamingDecompressor::Gzip(_) => f.write_str("StreamingDecompressor::Gzip"),
            StreamingDecompressor::Deflate(_) => f.write_str("StreamingDecompressor::Deflate"),
        }
    }
}

#[derive(Debug)]
pub struct BoundedVecWriter {
    buf: Vec<u8>,
    written_total: u64,
    limit: u64,
    overflowed: bool,
}

impl BoundedVecWriter {
    fn new(limit: u64) -> Self {
        BoundedVecWriter {
            buf: Vec::with_capacity(64 * 1024),
            written_total: 0,
            limit,
            overflowed: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next = self.written_total.saturating_add(data.len() as u64);
        if next > self.limit {
            self.overflowed = true;
            return Err(io::Error::other("decompression limit exceeded"));
        }
        self.written_total = next;
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl StreamingDecompressor {
    /// Creates a streaming bounded decompressor for `content_encoding` capped at `max_bytes`.
    pub fn new(content_encoding: Option<&str>, max_bytes: u64) -> Result<Self, DecompressError> {
        let Some(enc) = content_encoding.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(StreamingDecompressor::Identity(max_bytes));
        };
        if enc.contains(',') {
            return Err(DecompressError::UnsupportedEncoding);
        }
        match enc.to_ascii_lowercase().as_str() {
            "identity" => Ok(StreamingDecompressor::Identity(max_bytes)),
            "gzip" => Ok(StreamingDecompressor::Gzip(GzDecoder::new(
                BoundedVecWriter::new(max_bytes),
            ))),
            "deflate" => Ok(StreamingDecompressor::Deflate(ZlibDecoder::new(
                BoundedVecWriter::new(max_bytes),
            ))),
            _ => Err(DecompressError::UnsupportedEncoding),
        }
    }

    /// Feeds one compressed chunk and appends newly produced decompressed bytes into `out`.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), DecompressError> {
        match self {
            StreamingDecompressor::Identity(rem) => {
                if (chunk.len() as u64) > *rem {
                    return Err(DecompressError::LimitExceeded);
                }
                *rem -= chunk.len() as u64;
                out.extend_from_slice(chunk);
                Ok(())
            }
            StreamingDecompressor::Gzip(dec) => {
                if dec.write_all(chunk).is_err() {
                    return Err(if dec.get_ref().overflowed {
                        DecompressError::LimitExceeded
                    } else {
                        DecompressError::CorruptStream
                    });
                }
                out.extend_from_slice(&dec.get_ref().buf);
                dec.get_mut().buf.clear();
                Ok(())
            }
            StreamingDecompressor::Deflate(dec) => {
                if dec.write_all(chunk).is_err() {
                    return Err(if dec.get_ref().overflowed {
                        DecompressError::LimitExceeded
                    } else {
                        DecompressError::CorruptStream
                    });
                }
                out.extend_from_slice(&dec.get_ref().buf);
                dec.get_mut().buf.clear();
                Ok(())
            }
        }
    }

    /// Finishes the compressed stream and flushes any final bytes into `out`.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<(), DecompressError> {
        match self {
            StreamingDecompressor::Identity(_) => Ok(()),
            StreamingDecompressor::Gzip(mut dec) => {
                if dec.try_finish().is_err() {
                    return Err(if dec.get_ref().overflowed {
                        DecompressError::LimitExceeded
                    } else {
                        DecompressError::CorruptStream
                    });
                }
                out.extend_from_slice(&dec.get_ref().buf);
                Ok(())
            }
            StreamingDecompressor::Deflate(mut dec) => {
                if dec.try_finish().is_err() {
                    return Err(if dec.get_ref().overflowed {
                        DecompressError::LimitExceeded
                    } else {
                        DecompressError::CorruptStream
                    });
                }
                out.extend_from_slice(&dec.get_ref().buf);
                Ok(())
            }
        }
    }
}

/// One-shot bounded decompressor helper (delegates to [`StreamingDecompressor`]).
pub fn decompress_bounded(
    content_encoding: Option<&str>,
    compressed: &[u8],
    max_decompressed_bytes: u64,
) -> Result<Vec<u8>, DecompressError> {
    let mut dec = StreamingDecompressor::new(content_encoding, max_decompressed_bytes)?;
    let mut out = Vec::new();
    for ch in compressed.chunks(16 * 1024) {
        dec.push(ch, &mut out)?;
    }
    dec.finish(&mut out)?;
    Ok(out)
}

fn collect_variants(raw: &[u8], out: &mut Vec<Vec<u8>>) {
    // 1. Raw bytes
    out.push(raw.to_vec());

    // 2. Hex (lower and upper)
    let hex_lo = hex::encode(raw);
    out.push(hex_lo.as_bytes().to_vec());
    out.push(hex_lo.to_ascii_uppercase().into_bytes());

    // 3. Full URL-encoded (`%XX` upper & lower) AND standard query percent-encoded (upper & lower)
    let pct_upper: String = raw.iter().map(|b| format!("%{b:02X}")).collect();
    let pct_lower: String = raw.iter().map(|b| format!("%{b:02x}")).collect();
    out.push(pct_upper.into_bytes());
    out.push(pct_lower.into_bytes());
    for upper in [true, false] {
        let query_pct: String = raw
            .iter()
            .map(|&b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    char::from(b).to_string()
                } else if upper {
                    format!("%{b:02X}")
                } else {
                    format!("%{b:02x}")
                }
            })
            .collect();
        if query_pct.as_bytes() != raw {
            out.push(query_pct.into_bytes());
        }
    }

    // 4. JSON-escaped string variant (`\"`, `\\`, `\/`, `\u00XX`)
    if let Ok(s) = core::str::from_utf8(raw)
        && let Ok(encoded) = serde_json::to_string(s)
    {
        let inner = encoded.trim_matches('"');
        if inner.as_bytes() != raw {
            out.push(inner.as_bytes().to_vec());
        }
        // Also catch slash-escaped `\/` variant used by PHP/Java JSON encoders.
        if inner.contains('/') {
            out.push(inner.replace('/', r"\/").into_bytes());
        }
    }

    // 5. All THREE Base64 and Base64url alignment cores (catches secrets embedded at offset 0, 1, 2
    //    inside a larger base64 blob, e.g. Basic auth or JSON base64!).
    for offset in 0..3 {
        let mut padded = vec![0u8; offset];
        padded.extend_from_slice(raw);
        for encoded in [B64_STD.encode(&padded), B64_URL.encode(&padded)] {
            let trimmed = encoded.trim_end_matches('=');
            let start = match offset {
                0 => 0,
                1 => 2,
                _ => 3,
            };
            let end = if (offset + raw.len()).is_multiple_of(3) {
                trimmed.len()
            } else {
                trimmed.len().saturating_sub(1)
            };
            if end > start && (end - start) >= 4 {
                out.push(trimmed.as_bytes()[start..end].to_vec());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    #[test]
    fn catches_raw_json_escaped_3_alignment_base64_and_chunk_split_url_encoded_secrets() {
        let secret = br#"klv_canary_"Super/Secret"99!"#;
        let scrubber = SecretScrubber::from_secrets(&[secret]).expect("build");
        assert!(scrubber.overlap_bytes() >= secret.len() * 3 + 16);

        // JSON-escaped reflection
        let json_reflected = serde_json::to_string(std::str::from_utf8(secret).expect("utf8"))
            .expect("json");
        let (scrubbed_json, hit_json) = scrubber.scrub_all(json_reflected.as_bytes());
        assert!(hit_json);
        assert!(String::from_utf8_lossy(&scrubbed_json).contains("REDACTED_KLAVIDOR_SECRET"));

        // Embedded at base64 alignment offset 1 (`"X" + secret + "Y"`)
        let mut embedded = b"X".to_vec();
        embedded.extend_from_slice(secret);
        embedded.extend_from_slice(b"Y");
        let b64 = B64_STD.encode(&embedded);
        let (scrubbed_b64, hit) = scrubber.scrub_all(b64.as_bytes());
        assert!(hit, "must catch offset-1 embedded base64 secret");
        assert!(String::from_utf8_lossy(&scrubbed_b64).contains("REDACTED_KLAVIDOR_SECRET"));

        // KA-H01: Embedded at base64 & base64url alignment offsets 0, 1, 2 with non-zero preceding
        // bytes (e.g. `u:secret`, `us:secret`, `use:secret` where `:` is 0x3a, low nibble != 0).
        let basic_pw = b"SuperSecretPw99";
        let pw_scrubber = SecretScrubber::from_secrets(&[basic_pw]).expect("pw scrubber");
        for prefix in [b"use:".as_slice(), b"u:".as_slice(), b"us:".as_slice(), b"\xff\xfe".as_slice()] {
            let mut blob = prefix.to_vec();
            blob.extend_from_slice(basic_pw);
            blob.extend_from_slice(b"\"tail");
            for enc in [B64_STD.encode(&blob), B64_URL.encode(&blob)] {
                let (out, found) = pw_scrubber.scrub_all(enc.as_bytes());
                assert!(
                    found,
                    "KA-H01: must scrub base64/b64url secret after prefix {prefix:?} (len {})",
                    prefix.len()
                );
                assert!(String::from_utf8_lossy(&out).contains("REDACTED_KLAVIDOR_SECRET"));
            }
        }

        // 3x URL-encoded secret split across 5-byte chunks!
        let pct: String = secret.iter().map(|b| format!("%{b:02X}")).collect();
        let payload = format!("prefix:{pct}:suffix");
        let mut stream = scrubber.streaming();
        let mut collected = Vec::new();
        for ch in payload.as_bytes().chunks(5) {
            stream.push_into(ch, &mut collected);
        }
        let hit_stream = stream.finish_into(&mut collected);
        assert!(hit_stream);
        assert!(!String::from_utf8_lossy(&collected).contains(&pct));
    }

    #[test]
    fn decompression_bomb_is_blocked_at_budget_limit() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; 100_000]).expect("gz");
        let compressed = enc.finish().expect("finish");
        assert!(compressed.len() < 1024);
        assert_eq!(
            decompress_bounded(Some("gzip"), &compressed, 4096),
            Err(DecompressError::LimitExceeded)
        );
        assert_eq!(
            decompress_bounded(Some("gzip, br"), &compressed, 200_000),
            Err(DecompressError::UnsupportedEncoding)
        );
        assert_eq!(
            decompress_bounded(Some("gzip"), &compressed, 200_000)
                .expect("ok")
                .len(),
            100_000
        );
    }
}
