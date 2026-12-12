use std::io;
use std::time::Duration;

use http::uri::Authority;
use rustls::server::Acceptor;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

const LIMIT: usize = 16 * 1024;
const WAIT: Duration = Duration::from_millis(350);

pub(super) async fn read_prefix(
    stream: &mut (impl AsyncRead + Unpin),
) -> io::Result<(Option<String>, Vec<u8>)> {
    let deadline = Instant::now() + WAIT;
    let mut prefix = Vec::new();
    let mut buffer = [0; 2048];
    let mut tls = Acceptor::default();
    let mut tls_read = 0;
    while prefix.len() < LIMIT {
        let remaining = (LIMIT - prefix.len()).min(buffer.len());
        let Ok(result) = timeout_at(deadline, stream.read(&mut buffer[..remaining])).await else {
            break;
        };
        let n = result?;
        if n == 0 {
            break;
        }
        prefix.extend_from_slice(&buffer[..n]);
        let host = if prefix[0] == 0x16 {
            let mut pending = &prefix[tls_read..];
            while !pending.is_empty() {
                match tls.read_tls(&mut pending) {
                    Ok(n) if n > 0 => tls_read += n,
                    _ => return Ok((None, prefix)),
                }
            }
            match tls.accept() {
                Ok(None) => continue,
                Ok(Some(hello)) => hello.client_hello().server_name().map(str::to_owned),
                Err(_) => None,
            }
        } else {
            match http_host(&prefix) {
                None => continue,
                Some(host) => host,
            }
        };
        return Ok((host, prefix));
    }
    Ok((None, prefix))
}

// The outer Option indicates that the header is complete or the input is invalid.
fn http_host(bytes: &[u8]) -> Option<Option<String>> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(bytes) {
        Ok(httparse::Status::Partial) => return None,
        Err(_) => return Some(None),
        Ok(httparse::Status::Complete(_)) => {}
    }
    let mut headers = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"));
    let host = headers
        .next()
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .and_then(|value| value.trim().parse::<Authority>().ok())
        .filter(|authority| !authority.as_str().contains('@'));
    Some(if headers.next().is_none() {
        host.map(|authority| authority.host().to_owned())
    } else {
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn reads_fragmented_http_and_preserves_payload() {
        let (mut write, mut read) = tokio::io::duplex(32);
        let sent = b"POST / HTTP/1.1\r\nHost: example.test:8080\r\nContent-Length: 4\r\n\r\ndata";
        let worker = tokio::spawn(async move { write.write_all(sent).await.unwrap() });
        let (host, mut prefix) = read_prefix(&mut read).await.unwrap();
        assert_eq!(host.as_deref(), Some("example.test"));
        read.read_to_end(&mut prefix).await.unwrap();
        worker.await.unwrap();
        assert_eq!(prefix, sent);
    }

    #[tokio::test]
    async fn reads_real_client_hello_without_completing_handshake() {
        use std::sync::Arc;

        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = "tls.example.test".try_into().unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let (host, prefix) = read_prefix(&mut bytes.as_slice()).await.unwrap();
        assert_eq!(host.as_deref(), Some("tls.example.test"));
        assert_eq!(prefix, bytes);
    }
}
