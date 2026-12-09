use std::io::{self, Write};
use std::sync::OnceLock;

use rama_boring::error::ErrorStack;
use rama_boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod,
    SslSignatureAlgorithm, SslVerifyMode, SslVersion,
};
use rama_boring::x509::{X509, store::X509StoreBuilder, verify::X509CheckFlags};
use rama_boring_tokio::SslStreamBuilder;

use super::BoxStream;

// Chrome 154 TCP capture in rama-boring's browser fixtures. Keep Chrome's
// cipher order even on machines without hardware AES. BoringSSL supplies fresh
// GREASE values, key material, and extension permutation per connection.
const CIPHERS: &[u16] = &[
    0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
    0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const GROUPS: &[u16] = &[0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018];
const SIGNATURES: &[u16] = &[
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
    0x0601,
];

struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut &input[..], output)
    }
}

fn connector() -> Result<SslConnector, ErrorStack> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_grease_enabled(true);
    builder.set_permute_extensions(true);
    builder.enable_ocsp_stapling();
    builder.enable_signed_cert_timestamps();
    builder.add_certificate_compression_algorithm(Brotli)?;
    builder.set_verify_algorithm_prefs(
        &SIGNATURES.iter().copied().map(SslSignatureAlgorithm::from).collect::<Vec<_>>(),
    )?;

    // Use the Mozilla server root list, as the default rustls path does. Do
    // not silently add system roots or turn off hostname verification.
    let mut roots = X509StoreBuilder::new()?;
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        roots.add_cert(X509::from_der(cert.as_ref())?)?;
    }
    builder.set_cert_store_builder(roots);
    Ok(builder.build())
}

pub(super) async fn wrap(
    stream: BoxStream,
    sni: &str,
    skip_cert_verify: bool,
    alpn: &[String],
) -> io::Result<BoxStream> {
    static CONNECTOR: OnceLock<Result<SslConnector, ErrorStack>> = OnceLock::new();
    let connector = CONNECTOR.get_or_init(connector).as_ref().map_err(|e| {
        io::Error::other(format!("Chrome TLS configuration failed: {e}"))
    })?;
    let mut wire_alpn = Vec::new();
    for protocol in alpn {
        let len = u8::try_from(protocol.len()).ok().filter(|len| *len != 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ALPN protocol length"))?;
        wire_alpn.push(len);
        wire_alpn.extend_from_slice(protocol.as_bytes());
    }
    if wire_alpn.len() > u16::MAX as usize - 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "ALPN protocol list is too long"));
    }

    let configure = || -> Result<_, ErrorStack> {
        let mut config = connector.configure()?;
        config.set_verify_hostname(!skip_cert_verify);
        if skip_cert_verify {
            config.set_verify(SslVerifyMode::NONE);
        }
        let mut ssl = config.into_ssl(Some(sni))?;
        ssl.param_mut().set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        ssl.set_raw_cipher_list(CIPHERS)?;
        ssl.set_raw_supported_groups(GROUPS)?;
        ssl.set_raw_key_shares(&GROUPS[..3])?;
        let mut signatures = vec![0x0a0a];
        signatures.extend_from_slice(SIGNATURES);
        ssl.set_raw_signature_algorithms(&signatures)?;
        ssl.set_enable_ech_grease(true);
        if !wire_alpn.is_empty() {
            ssl.set_alpn_protos(&wire_alpn)?;
        }
        if alpn.iter().any(|protocol| protocol == "h2") {
            ssl.set_alps_use_new_codepoint(true);
            ssl.add_application_settings(b"h2")?;
        }
        Ok(ssl)
    };
    let ssl = configure().map_err(|e| io::Error::other(format!("Chrome TLS setup failed: {e}")))?;
    let tls = SslStreamBuilder::new(ssl, stream)
        .connect()
        .await
        .map_err(|e| io::Error::other(format!("Chrome TLS handshake failed: {e}")))?;
    Ok(Box::new(tls))
}
