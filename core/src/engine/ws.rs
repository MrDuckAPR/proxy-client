use super::BoxStream;
use futures_util::{Sink, Stream};
use serde_json::Value;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::header::{HeaderValue, HOST},
    Message,
};
use tokio_tungstenite::WebSocketStream;

/// Обернуть поток в WebSocket, если указан транспорт `ws`.
pub async fn maybe_wrap(stream: BoxStream, ob: &Value, fallback_host: &str) -> Result<BoxStream, String> {
    let Some(tr) = ob.get("transport") else {
        return Ok(stream);
    };
    let kind = tr.get("type").and_then(Value::as_str).unwrap_or("");
    if kind.is_empty() || kind == "tcp" || kind == "raw" {
        return Ok(stream);
    }
    if kind != "ws" {
        return Err(format!("транспорт «{kind}» пока не реализован в Rust-ядре"));
    }

    let raw_path = tr.get("path").and_then(Value::as_str).unwrap_or("/");
    let path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };
    let host = tr
        .get("headers")
        .and_then(|h| h.get("Host"))
        .and_then(Value::as_str)
        .or_else(|| tr.get("host").and_then(Value::as_str))
        .unwrap_or(fallback_host);

    // Для URL IPv6-литерал должен быть в скобках, host:port — уже готов.
    let url_host = if host.matches(':').count() > 1 && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let url = format!("ws://{url_host}{path}");
    let mut req = url.into_client_request().map_err(|e| format!("WebSocket: {e}"))?;
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(host).map_err(|e| format!("WebSocket Host: {e}"))?);

    let (ws, _response) = tokio_tungstenite::client_async(req, stream)
        .await
        .map_err(|e| format!("WebSocket: {e}"))?;
    Ok(Box::new(WsStream {
        ws,
        read_buf: Vec::new(),
        read_pos: 0,
    }))
}

/// Адаптер WebSocketStream -> AsyncRead + AsyncWrite (в 0.26 его нет из коробки).
struct WsStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S> AsyncRead for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = (this.read_buf.len() - this.read_pos).min(buf.remaining());
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        this.read_buf = data.into();
                        this.read_pos = 0;
                    }
                    Message::Text(data) => {
                        this.read_buf = data.as_str().as_bytes().to_vec();
                        this.read_pos = 0;
                    }
                    Message::Close(_) => return Poll::Ready(Ok(())),
                    _ => continue,
                },
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.ws).start_send(Message::Binary(buf.to_vec().into())) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(e) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.ws).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.ws).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
