use std::net::IpAddr;
use std::path::{Path, PathBuf};

use maxminddb::geoip2;

const MAX_DATABASE_BYTES: usize = 128 * 1024 * 1024;

pub struct GeoIpDb {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
    loaded_path: Option<PathBuf>,
}

impl GeoIpDb {
    pub fn load(configured_path: Option<&str>, base_dir: Option<&Path>) -> Self {
        let mut candidates = Vec::new();
        if let Some(p) = configured_path {
            candidates.push(PathBuf::from(p));
        }
        if let Some(dir) = base_dir {
            candidates.push(dir.join("Country.mmdb"));
            candidates.push(dir.join("geoip.mmdb"));
        }
        candidates.push(PathBuf::from("Country.mmdb"));
        candidates.push(PathBuf::from("geoip.mmdb"));

        for path in candidates {
            if let Ok(data) = crate::provider::read_bounded_file(&path, MAX_DATABASE_BYTES)
                && let Ok(reader) = maxminddb::Reader::from_source(data)
            {
                return Self {
                    reader: Some(reader),
                    loaded_path: Some(path),
                };
            }
        }

        Self {
            reader: None,
            loaded_path: None,
        }
    }

    pub fn loaded_path(&self) -> Option<&Path> {
        self.loaded_path.as_deref()
    }

    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let reader = self.reader.as_ref()?;
        let country: geoip2::Country = reader.lookup(ip).ok()?;
        country
            .country
            .and_then(|c| c.iso_code)
            .map(|code| code.to_ascii_uppercase())
    }
}
