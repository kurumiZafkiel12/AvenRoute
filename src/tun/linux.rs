use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

use super::run_data_plane;
use super::tcp::TcpLayer;
use crate::config::TunConfig;
use crate::route::Router;

pub async fn start_tun(cfg: TunConfig, router: Arc<RwLock<Arc<Router>>>) -> io::Result<()> {
    let name = cfg.device.as_deref().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "Linux TUN requires tun.device")
    })?;
    if cfg.auto_route {
        eprintln!(
            "[warn] Linux TUN ignores auto-route; configure routing and core egress externally"
        );
    }
    let (fd, mtu) = attach(name)
        .map_err(|err| io::Error::new(err.kind(), format!("Linux TUN `{name}`: {err}")))?;
    if let Some(configured) = cfg.mtu
        && usize::from(configured) != mtu
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Linux TUN `{name}` MTU is {mtu}, but tun.mtu is {configured}"),
        ));
    }
    // SAFETY: attach returns an owned File. Its descriptor remains stable until
    // deregistration; the read/write paths only borrow the file by shared reference.
    let fd = unsafe { AsyncFd::register(fd) }?;
    // AnyIP uses this internal address as its next hop; it does not configure the device.
    let tcp = TcpLayer::new(Ipv4Addr::new(198, 18, 0, 1), None, mtu);
    let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(256);
    // Leave room to detect and discard oversize packets without parsing a truncated frame.
    let mut buffer = vec![0; mtu + 1];
    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "TUN {name}")?;
        stdout.flush()?;
    }

    tokio::select! {
        result = run_data_plane(
            cfg,
            router,
            tcp,
            mtu,
            true,
            |cx| receive(&fd, cx, &mut buffer),
            move |raw| {
                // Bound the queue. TCP can retransmit; UDP is best-effort.
                let _ = tx.try_send(raw);
            },
        ) => result,
        result = async {
            while let Some(packet) = outgoing.recv().await {
                transmit(&fd, &packet).await?;
            }
            Ok(())
        } => result,
    }
}

fn attach(name: &str) -> io::Result<(File, usize)> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid interface name",
        ));
    }
    let c_name = CString::new(name).expect("validated interface name contains no NUL");
    // SAFETY: c_name points to a NUL-terminated name valid for the duration of the call.
    if unsafe { libc::if_nametoindex(c_name.as_ptr()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface is not prepared",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is an integer/byte-array/union C POD. The ioctls below
    // receive a pointer to a full ifreq with a NUL-terminated ifr_name.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (field, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *field = byte as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: file is a live /dev/net/tun descriptor; req is a writable ifreq.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the ioctls write the flags/MTU union member on success.
    unsafe {
        if libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        if i32::from(req.ifr_ifru.ifru_flags) & libc::IFF_PERSIST == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a persistent TUN",
            ));
        }
        // Raw IP frames must arrive with complete checksums and no GSO segments.
        // This fd ioctl is permitted after the kernel authorizes attachment.
        if libc::ioctl(file.as_raw_fd(), libc::TUNSETOFFLOAD, 0 as libc::c_ulong) < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        if i32::from(req.ifr_ifru.ifru_flags) & libc::IFF_UP == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface must be up",
            ));
        }
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU as _, &raw mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mtu = req.ifr_ifru.ifru_mtu;
        if !(576..=65_535).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported IPv4 MTU",
            ));
        }
        Ok((file, mtu as usize))
    }
}

fn receive(
    fd: &AsyncFd<File>,
    cx: &mut Context<'_>,
    buffer: &mut [u8],
) -> Poll<io::Result<Option<Vec<u8>>>> {
    // A readable TUN can stay ready indefinitely; let the writer and control
    // tasks get scheduled even if ingress never drains.
    let budget = ready!(tokio::task::coop::poll_proceed(cx));
    loop {
        let mut guard = ready!(fd.poll_read_ready(cx))?;
        match guard.try_io(|inner| inner.get_ref().read(buffer)) {
            Ok(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Ok(Ok(len)) => {
                budget.made_progress();
                return Poll::Ready(Ok(Some(buffer[..len].to_vec())));
            }
            Ok(Err(err)) if err.kind() != io::ErrorKind::Interrupted => {
                return Poll::Ready(Err(err));
            }
            _ => continue,
        }
    }
}

async fn transmit(fd: &AsyncFd<File>, packet: &[u8]) -> io::Result<()> {
    // A write is one full IP packet; never retry just the unwritten suffix.
    loop {
        match fd
            .async_io(tokio::io::Interest::WRITABLE, |mut file| file.write(packet))
            .await
        {
            Ok(len) if len == packet.len() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}
