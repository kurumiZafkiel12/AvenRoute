use super::DnsResolver;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
pub(super) async fn post(
    dns: &DnsResolver,
    url: &reqwest::Url,
    packet: &[u8],
) -> io::Result<Vec<u8>> {
    let host = url
        .host_str()
        .ok_or(io::ErrorKind::InvalidInput)?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let addrs = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => dns.bootstrap(host, port).await?,
    };
    let tcp = crate::egress::any(&addrs).await?;
    let tls = tokio_rustls::TlsConnector::from(dns.tls_config.clone())
        .connect(
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(io::Error::other)?,
            tcp,
        )
        .await?;
    let (mut send, conn) = http1::handshake(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(conn);
    let uri = url
        .as_str()
        .parse::<http::Uri>()
        .map_err(io::Error::other)?;
    let req = Request::post(
        uri.path_and_query()
            .ok_or(io::ErrorKind::InvalidInput)?
            .as_str(),
    )
    .header(
        "Host",
        uri.authority().ok_or(io::ErrorKind::InvalidInput)?.as_str(),
    )
    .header("Content-Type", "application/dns-message")
    .header("Accept", "application/dns-message")
    .body(Full::new(Bytes::copy_from_slice(packet)))
    .map_err(io::Error::other)?;
    let response = send.send_request(req).await.map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "DoH HTTP status {}",
            response.status()
        )));
    }
    Ok(Limited::new(response.into_body(), 65535)
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes()
        .to_vec())
}
