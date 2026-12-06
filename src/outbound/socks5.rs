use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dns::DnsResolver;
use crate::outbound::tls::{BoxStream, connect_tcp};
use crate::route::Target;

pub async fn connect_socks5(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    let mut stream = connect_tcp(server, port, dns).await?;

    // Greeting
    let has_auth = username.is_some();
    if has_auth {
        stream.write_all(&[5, 2, 0, 2]).await?;
    } else {
        stream.write_all(&[5, 1, 0]).await?;
    }

    let mut greeting_resp = [0u8; 2];
    stream.read_exact(&mut greeting_resp).await?;
    if greeting_resp[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream is not SOCKS5",
        ));
    }

    match greeting_resp[1] {
        0 => {}
        2 => {
            let user = username.unwrap_or_default().as_bytes();
            let pass = password.unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials too long",
                ));
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(1);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            stream.write_all(&auth).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "upstream SOCKS5 auth failed",
                ));
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "upstream SOCKS5 rejected auth methods",
            ));
        }
    }

    // CONNECT request (preserve domain name for remote DNS resolution)
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[5, 1, 0]);
    encode_socks_addr(&mut req, target)?;
    stream.write_all(&req).await?;

    let mut resp_head = [0u8; 4];
    stream.read_exact(&mut resp_head).await?;
    if resp_head[0] != 5 || resp_head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream SOCKS5 CONNECT failed with code {}", resp_head[1]),
        ));
    }
    match resp_head[3] {
        1 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        3 => {
            let len = usize::from(stream.read_u8().await?);
            let mut skip = vec![0u8; len + 2];
            stream.read_exact(&mut skip).await?;
        }
        4 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream SOCKS5 address type",
            ));
        }
    }

    Ok(Box::new(stream))
}

pub fn encode_socks_addr(buf: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target.ip() {
        Some(IpAddr::V4(v4)) => {
            buf.push(1);
            buf.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            buf.push(4);
            buf.extend_from_slice(&v6.octets());
        }
        None => {
            let domain = target.host_str();
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain name exceeds 255 bytes",
                ));
            }
            buf.push(3);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
        }
    }
    buf.extend_from_slice(&target.port().to_be_bytes());
    Ok(())
}
