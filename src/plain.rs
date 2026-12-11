// Optional handling for clients sending cleartext to a TLS port.
use crate::routing::ListenerHosts;
use async_trait::async_trait;
use pingora::{listeners::PreTlsProcess, protocols::l4::stream::Stream, Error, ErrorType, Result};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct Redirect(pub Arc<ListenerHosts>);

impl Redirect {
    async fn location(&self, stream: &mut Stream, first: u8) -> Option<String> {
        let mut data = vec![first];
        loop {
            let mut headers = [httparse::EMPTY_HEADER; 100];
            let mut request = httparse::Request::new(&mut headers);
            if request.parse(&data).ok()?.is_complete() {
                let mut names = request
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case("host"));
                let authority = std::str::from_utf8(names.next()?.value)
                    .ok()?
                    .parse::<http::uri::Authority>()
                    .ok()?;
                if names.next().is_some() || authority.as_str().contains('@') {
                    return None;
                }
                let host = self.0.find(authority.host())?.host;
                let target = request.path?;
                if !target.starts_with('/')
                    || target.starts_with("//")
                    || target.contains('\\')
                    || !target.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    return None;
                }
                return Some(format!("{}{target}", host.origin));
            }
            let mut buf = [0; 2048];
            let available = buf.len().min(32768 - data.len());
            if available == 0 {
                return None;
            }
            let n = stream.read(&mut buf[..available]).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&buf[..n]);
        }
    }
}

#[async_trait]
impl PreTlsProcess for Redirect {
    async fn process(&self, stream: &mut Stream) -> Result<()> {
        let done = || Error::new(ErrorType::ConnectionClosed);
        let timeout = Duration::from_secs(5);
        let mut first = [0u8; 1];
        tokio::time::timeout(timeout, stream.read_exact(&mut first))
            .await
            .map_err(|_| done())?
            .map_err(|_| done())?;
        if !first[0].is_ascii_uppercase() {
            stream.rewind(&first);
            return Ok(());
        }
        let location = tokio::time::timeout(timeout, self.location(stream, first[0])).await;
        let response = match location {
            Ok(Some(location)) => format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            _ => "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        };
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        Err(done())
    }
}
