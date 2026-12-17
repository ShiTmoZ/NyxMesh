use anyhow::{Context, Result};
use rand::Rng;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep, Sleep};

#[derive(Debug, Clone, Copy)]
pub struct FragmentConfig {
    pub min_size: usize,
    pub max_size: usize,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
    /// When true, split a TLS Handshake (`0x16`) record into multiple smaller valid TLS Handshake records.
    pub record_split: bool,
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            min_size: 8,
            max_size: 16,
            min_delay_ms: 2,
            max_delay_ms: 10,
            record_split: false,
        }
    }
}

impl FragmentConfig {
    pub fn from_ranges(size_range: &str, delay_range: &str, record_split: bool) -> Result<Self> {
        let (min_s, max_s) = parse_usize_range(size_range).context("invalid --fragment-size")?;
        let (min_d, max_d) = parse_u64_range(delay_range).context("invalid --fragment-delay")?;
        Ok(Self {
            min_size: min_s.max(1),
            max_size: max_s.max(min_s.max(1)),
            min_delay_ms: min_d,
            max_delay_ms: max_d.max(min_d),
            record_split,
        })
    }
}

fn parse_usize_range(spec: &str) -> Result<(usize, usize)> {
    if let Some((a, b)) = spec.split_once('-') {
        Ok((a.trim().parse()?, b.trim().parse()?))
    } else {
        let v: usize = spec.trim().parse()?;
        Ok((v, v))
    }
}

fn parse_u64_range(spec: &str) -> Result<(u64, u64)> {
    if let Some((a, b)) = spec.split_once('-') {
        Ok((a.trim().parse()?, b.trim().parse()?))
    } else {
        let v: u64 = spec.trim().parse()?;
        Ok((v, v))
    }
}

/// If `data` is a single TLS Handshake record (`0x16`), split its body into multiple smaller
/// valid TLS Handshake records (`0x16, ver, chunk_len, chunk`).
pub fn split_tls_handshake_records(data: &[u8], min_rec: usize, max_rec: usize) -> Vec<u8> {
    if data.len() <= 5 || data[0] != 0x16 {
        return data.to_vec();
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len != data.len() || rec_len <= min_rec.max(8) {
        return data.to_vec();
    }

    let ver_hi = data[1];
    let ver_lo = data[2];
    let payload = &data[5..];
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut offset = 0usize;
    let lo = min_rec.clamp(8, 256);
    let hi = max_rec.max(lo).clamp(lo, 256);

    while offset < payload.len() {
        let piece_len = if lo == hi {
            lo
        } else {
            rand::thread_rng().gen_range(lo..=hi)
        }
        .min(payload.len() - offset);

        out.push(0x16);
        out.push(ver_hi);
        out.push(ver_lo);
        out.extend_from_slice(&(piece_len as u16).to_be_bytes());
        out.extend_from_slice(&payload[offset..offset + piece_len]);
        offset += piece_len;
    }
    out
}

enum FragmentState {
    /// Initial state before the TLS ClientHello write has started.
    ReadyForClientHello,
    /// Splitting the captured ClientHello buffer into randomized chunks with inter-chunk sleeps.
    SendingFragments {
        buf: Vec<u8>,
        offset: usize,
        chunk_end: usize,
        delay: Option<Pin<Box<Sleep>>>,
        total_reported: usize,
    },
    /// First write completely flushed; pass all subsequent HTTP/2 writes directly through.
    Passthrough,
}

/// Wraps an async TCP stream to fragment (and optionally TLS-record-split) the first outbound
/// write (TLS ClientHello) into small randomized chunks separated by short millisecond delays.
pub struct FragmentingStream<S> {
    inner: S,
    cfg: FragmentConfig,
    state: FragmentState,
}

impl<S> FragmentingStream<S> {
    pub fn new(inner: S, cfg: FragmentConfig) -> Self {
        Self {
            inner,
            cfg,
            state: FragmentState::ReadyForClientHello,
        }
    }
}

fn next_chunk_size_for(cfg: &FragmentConfig) -> usize {
    if cfg.min_size >= cfg.max_size {
        cfg.min_size
    } else {
        rand::thread_rng().gen_range(cfg.min_size..=cfg.max_size)
    }
}

fn next_delay_for(cfg: &FragmentConfig) -> Option<Pin<Box<Sleep>>> {
    if cfg.max_delay_ms == 0 {
        return None;
    }
    let ms = if cfg.min_delay_ms >= cfg.max_delay_ms {
        cfg.min_delay_ms
    } else {
        rand::thread_rng().gen_range(cfg.min_delay_ms..=cfg.max_delay_ms)
    };
    if ms == 0 {
        None
    } else {
        Some(Box::pin(sleep(Duration::from_millis(ms))))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        loop {
            match &mut me.state {
                FragmentState::Passthrough => {
                    return Pin::new(&mut me.inner).poll_write(cx, data);
                }
                FragmentState::ReadyForClientHello => {
                    if data.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let wire_buf = if me.cfg.record_split {
                        split_tls_handshake_records(data, 16, 40)
                    } else {
                        data.to_vec()
                    };
                    let first_chunk = next_chunk_size_for(&me.cfg).min(wire_buf.len());
                    me.state = FragmentState::SendingFragments {
                        buf: wire_buf,
                        offset: 0,
                        chunk_end: first_chunk,
                        delay: None,
                        total_reported: data.len(),
                    };
                }
                FragmentState::SendingFragments {
                    buf,
                    offset,
                    chunk_end,
                    delay,
                    total_reported,
                } => {
                    if let Some(timer) = delay.as_mut() {
                        match timer.as_mut().poll(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {
                                *delay = None;
                            }
                        }
                    }

                    if *offset >= buf.len() {
                        let reported = *total_reported;
                        me.state = FragmentState::Passthrough;
                        return Poll::Ready(Ok(reported));
                    }

                    if *offset >= *chunk_end {
                        *chunk_end = (*offset + next_chunk_size_for(&me.cfg)).min(buf.len());
                    }

                    match Pin::new(&mut me.inner).poll_write(cx, &buf[*offset..*chunk_end]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "underlying stream accepted 0 bytes during fragment write",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            *offset += n;
                            if *offset >= buf.len() {
                                let reported = *total_reported;
                                me.state = FragmentState::Passthrough;
                                return Poll::Ready(Ok(reported));
                            }
                            if *offset >= *chunk_end {
                                *delay = next_delay_for(&me.cfg);
                            }
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    struct RecordingSink {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for RecordingSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fragmenting_stream_splits_first_write_and_passes_subsequent() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let sink = RecordingSink {
            writes: writes.clone(),
        };
        let cfg = FragmentConfig {
            min_size: 4,
            max_size: 8,
            min_delay_ms: 0,
            max_delay_ms: 1,
            record_split: false,
        };
        let mut stream = FragmentingStream::new(sink, cfg);

        let hello = b"CLIENT_HELLO_PAYLOAD_ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        stream.write_all(hello).await.expect("write hello");

        let count_after_hello = writes.lock().unwrap().len();
        assert!(count_after_hello > 1, "first write must be fragmented");
        for chunk in writes.lock().unwrap().iter() {
            assert!(chunk.len() <= 8);
        }

        let second = b"SUBSEQUENT_HTTP2_FRAME_UNFRAGMENTED";
        stream.write_all(second).await.expect("write second");

        let guard = writes.lock().unwrap();
        assert_eq!(guard.len(), count_after_hello + 1);
        assert_eq!(guard.last().unwrap(), second);
        let reassembled: Vec<u8> = guard[..count_after_hello].concat();
        assert_eq!(reassembled.as_slice(), hello);
    }

    #[test]
    fn tls_record_splitter_produces_valid_handshake_records() {
        let body = vec![0xAAu8; 120];
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);

        let split = split_tls_handshake_records(&rec, 16, 32);
        assert!(split.len() > rec.len());

        let mut pos = 0usize;
        let mut collected = Vec::new();
        let mut count = 0usize;
        while pos < split.len() {
            assert_eq!(split[pos], 0x16);
            assert_eq!(split[pos + 1], 0x03);
            assert_eq!(split[pos + 2], 0x01);
            let len = u16::from_be_bytes([split[pos + 3], split[pos + 4]]) as usize;
            assert!(len >= 16 || pos + 5 + len == split.len());
            collected.extend_from_slice(&split[pos + 5..pos + 5 + len]);
            pos += 5 + len;
            count += 1;
        }
        assert!(count >= 4);
        assert_eq!(collected, body);
    }
}
