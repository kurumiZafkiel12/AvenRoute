//! Measure successful underlying I/O calls, not allocations or physical memory copies.
//! cargo run --locked --example relay_profile
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};

struct Measured {
    tcp: TcpStream,
    reads: usize,
    writes: usize,
}
impl AsyncRead for Measured {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.tcp).poll_read(cx, buf);
        self.reads += usize::from(buf.filled().len() > before);
        r
    }
}
impl AsyncWrite for Measured {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.tcp).poll_write(cx, buf);
        self.writes += usize::from(matches!(r,Poll::Ready(Ok(n)) if n>0));
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}
async fn pair() -> io::Result<(TcpStream, Measured)> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let (s, (tcp, _)) = tokio::try_join!(TcpStream::connect(l.local_addr()?), l.accept())?;
    Ok((
        s,
        Measured {
            tcp,
            reads: 0,
            writes: 0,
        },
    ))
}
#[tokio::main]
async fn main() -> io::Result<()> {
    for kib in [8, 32, 64, 64, 32, 8] {
        let (mut sender, mut src) = pair().await?;
        let (mut receiver, mut dst) = pair().await?;
        let buf = vec![0; 1 << 20];
        let start = Instant::now();
        let tx = tokio::spawn(async move {
            for _ in 0..128 {
                sender.write_all(&buf).await?;
            }
            sender.shutdown().await
        });
        let rx = tokio::spawn(async move {
            receiver.shutdown().await?;
            tokio::io::copy(&mut receiver, &mut tokio::io::sink()).await
        });
        let (bytes, reverse) =
            tokio::io::copy_bidirectional_with_sizes(&mut src, &mut dst, kib * 1024, 8192).await?;
        tx.await??;
        assert_eq!(rx.await??, 128 << 20);
        assert_eq!((bytes, reverse), (128 << 20, 0));
        println!(
            "{kib} KiB: reads={} writes={} {:.1} MiB/s",
            src.reads,
            dst.writes,
            128. / start.elapsed().as_secs_f64()
        );
    }
    Ok(())
}
