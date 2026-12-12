use super::WindowsRoutes;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{fs, io, path::PathBuf, time::SystemTime};
use std::os::windows::fs::OpenOptionsExt;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn WaitForSingleObject(handle: isize, timeout: u32) -> u32;
    fn CloseHandle(handle: isize) -> i32;
}

fn dead(pid: u32) -> io::Result<bool> {
    // SYNCHRONIZE only. Access denial cannot prove a process is dead.
    unsafe {
        let process = OpenProcess(0x100000, 0, pid);
        if process == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(87) { Ok(true) } else { Err(error) };
        }
        let result = WaitForSingleObject(process, 0);
        CloseHandle(process);
        Ok(result == 0)
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    prefix: IpNet,
    next_hop: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    pid: u32,
    timestamp: u64,
    index: u32,
    name: String,
    guid: String,
    routes: Vec<Entry>,
}

pub(super) struct Journal {
    path: PathBuf,
    _lock: fs::File,
}

impl Journal {
    pub(super) fn acquire() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let bin = exe.parent().ok_or_else(|| io::Error::other("missing binary directory"))?;
        // Approved updates live one level deeper than the bundled executable.
        let dir = bin.ancestors().take(2)
            .find(|path| path.ends_with("Kazenlo/bin"))
            .and_then(|path| path.parent()).unwrap_or(bin);
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).share_mode(0)
            .open(dir.join("tun-routes.lock"))?;
        Ok(Self { path: dir.join("tun-routes.json"), _lock: lock })
    }

    pub(super) fn pending(&self, force: bool) -> io::Result<bool> {
        if !self.path.try_exists()? { return Ok(false) }
        let data=fs::read(&self.path)?;
        if force && serde_json::from_slice::<Record>(&data).is_err(){
            // No trusted interface identity remains. Quarantine metadata only.
            fs::rename(&self.path,self.path.with_extension(format!("corrupt-{}",rand::random::<u64>())))?;
            eprintln!("[warn] corrupt TUN journal quarantined; unowned routes left intact");
            return Ok(false)
        }
        let _: Record=serde_json::from_slice(&data)?;
        Ok(true)
    }

    pub(super) fn recover(&self, wintun: &wintun::Wintun) -> io::Result<usize> {
        if !self.path.try_exists()? { return Ok(0); }
        let mut record: Record = serde_json::from_slice(&fs::read(&self.path)?)?;
        if !dead(record.pid)? { return Err(io::Error::other("TUN owner still running")); }
        let mut count = 0;
        match wintun::Adapter::open(wintun, &record.name) {
            Ok(adapter) => {
                if adapter.get_adapter_index().map_err(io::Error::other)? != record.index ||
                    adapter.get_guid().to_string() != record.guid {
                    return Err(io::Error::other("TUN interface identity changed; recovery refused"));
                }
                while let Some(entry) = record.routes.last() {
                    WindowsRoutes::update(record.index, "delete", entry.prefix)?;
                    record.routes.pop();
                    self.save(&record)?;
                    count += 1;
                }
                drop(adapter);
            }
            Err(error) => {
                // A removed interface takes its active routes with it.
                if !matches!(error, wintun::Error::Io(ref err) if matches!(err.raw_os_error(),Some(2 | 1168))) {
                    return Err(io::Error::other(error));
                }
            }
        }
        fs::remove_file(&self.path)?;
        Ok(count)
    }

    fn save(&self, record: &Record) -> io::Result<()> {
        use std::io::Write;
        let tmp = self.path.with_extension("tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(&serde_json::to_vec(record)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, &self.path)
    }

    pub(super) fn sync(&self, index: u32, name: &str, guid: u128, routes: &[IpNet]) -> io::Result<()> {
        if routes.is_empty() {
            if self.path.try_exists()? { fs::remove_file(&self.path)?; }
            return Ok(());
        }
        self.save(&Record {
            pid: std::process::id(),
            timestamp: SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs(),
            index, name: name.to_owned(), guid: guid.to_string(),
            routes: routes.iter().map(|&prefix| Entry {
                prefix, next_hop: if prefix.network().is_ipv4() { "0.0.0.0" } else { "::" }.to_owned(),
            }).collect(),
        })
    }
}
