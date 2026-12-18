// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use std::io::{Error, ErrorKind, Result};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub struct VlessMessageStream<S> {
    stream: S,
    read_buf: Box<[u8]>,
    read_end_index: usize,
    is_eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> VlessMessageStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read_buf: vec![0u8; 65537].into_boxed_slice(),
            read_end_index: 0,
            is_eof: false,
        }
    }

    pub async fn send_message(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > 65535 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "VLESS UDP message size exceeds 65535 bytes",
            ));
        }
        let mut frame = Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn recv_message(&mut self, out_buf: &mut [u8]) -> Result<usize> {
        if self.is_eof {
            return Err(Error::new(ErrorKind::UnexpectedEof, "VLESS UDP EOF"));
        }
        loop {
            if self.read_end_index >= 2 {
                let payload_len = u16::from_be_bytes([self.read_buf[0], self.read_buf[1]]) as usize;
                let total_len = 2 + payload_len;
                if self.read_end_index >= total_len {
                    if out_buf.len() < payload_len {
                        return Err(Error::other("output buffer too small for VLESS message"));
                    }
                    out_buf[..payload_len].copy_from_slice(&self.read_buf[2..total_len]);
                    if self.read_end_index > total_len {
                        self.read_buf.copy_within(total_len..self.read_end_index, 0);
                        self.read_end_index -= total_len;
                    } else {
                        self.read_end_index = 0;
                    }
                    return Ok(payload_len);
                }
            }
            let n = self
                .stream
                .read(&mut self.read_buf[self.read_end_index..])
                .await?;
            if n == 0 {
                self.is_eof = true;
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "EOF reached reading VLESS UDP message",
                ));
            }
            self.read_end_index += n;
        }
    }

    pub fn poll_read_message_slice(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out_buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        if self.is_eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            let this = &mut *self;
            if this.read_end_index >= 2 {
                let payload_len = u16::from_be_bytes([this.read_buf[0], this.read_buf[1]]) as usize;
                let total_len = 2 + payload_len;
                if this.read_end_index >= total_len {
                    if out_buf.remaining() < payload_len {
                        return Poll::Ready(Err(Error::other("out_buf too small")));
                    }
                    out_buf.put_slice(&this.read_buf[2..total_len]);
                    if this.read_end_index > total_len {
                        let end = this.read_end_index;
                        this.read_buf.copy_within(total_len..end, 0);
                        this.read_end_index -= total_len;
                    } else {
                        this.read_end_index = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
            let mut tmp = ReadBuf::new(&mut this.read_buf[this.read_end_index..]);
            match Pin::new(&mut this.stream).poll_read(cx, &mut tmp) {
                Poll::Ready(Ok(())) => {
                    let n = tmp.filled().len();
                    if n == 0 {
                        this.is_eof = true;
                        return if this.read_end_index == 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(Error::new(
                                ErrorKind::UnexpectedEof,
                                "EOF in middle of VLESS message",
                            )))
                        };
                    }
                    this.read_end_index += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
