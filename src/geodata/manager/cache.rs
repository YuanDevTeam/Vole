//! Downloaded assets are keyed independently. Only the runtime supplies URLs;
//! direct file users keep the existing local-file API.
use super::*;
use crate::geodata::service::resource_url;

const SLOTS: [(&str, &str); 4] = [
    ("geosite", super::super::GEOSITE_FILE_NAME),
    ("geoip", super::super::GEOIP_FILE_NAME),
    ("mmdb", "geoip.metadb"),
    ("asn", super::super::ASN_FILE_NAME),
];
const KEEP: usize = 4;
const MAX_IDLE: Duration = Duration::from_secs(30 * 86400);
const MARKER: &str = "use.lock";

fn slot(kind: GeoDataKind, mmdb: bool) -> (&'static str, &'static str) {
    SLOTS[match kind {
        GeoDataKind::GeoSite => 0,
        GeoDataKind::GeoIp if !mmdb => 1,
        GeoDataKind::GeoIp => 2,
        GeoDataKind::Asn => 3,
    }]
}

fn directory(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err)
            if err.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn marker(dir: &Path, create: bool) -> io::Result<File> {
    let path = dir.join(MARKER);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && !meta.is_file()
    {
        return Err(io::Error::other("invalid GeoData cache marker"));
    }
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.read(true).write(true).create(create).open(path)
}

#[derive(Debug, Clone)]
pub(super) struct CacheEntry {
    pub(super) key: String,
    pub(super) path: PathBuf,
    // A shared lock pins this source across processes until every reader and
    // update session releases it. The marker timestamp tracks reuse, not HTTP.
    _pin: Arc<File>,
}

impl CacheEntry {
    fn open(store: &Path, slot: (&str, &str), url: &str) -> io::Result<Self> {
        let (name, file) = slot;
        let digest = hex_digest(&Sha256::digest(url.as_bytes()).into());
        let key = format!("{name}/{digest}");
        let dir = store.join(&key);
        directory(&store.join(name))?;
        directory(&dir)?;
        let pin = marker(&dir, true)?;
        pin.try_lock_shared().map_err(io::Error::from)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // A concurrent prune may have unlinked the marker between open
            // and lock. Never rely on a pin for an already retired directory.
            if pin.metadata()?.nlink() == 0 {
                return Err(io::Error::other("GeoData cache was retired"));
            }
        }
        let _ = pin.set_modified(SystemTime::now());
        Ok(Self {
            key,
            path: dir.join(file),
            _pin: Arc::new(pin),
        })
    }

    pub(super) fn matches(&self, url: &str) -> bool {
        self.key
            .ends_with(&hex_digest(&Sha256::digest(url.as_bytes()).into()))
    }
}

#[derive(Debug, Clone)]
pub(super) struct AssetPaths {
    paths: [PathBuf; 3],
    cache: [Option<CacheEntry>; 3],
    errors: [Option<String>; 3],
    pub(super) mmdb: bool,
}

impl AssetPaths {
    pub(super) fn dat(store: &Path) -> Self {
        Self {
            paths: GeoDataKind::ALL.map(|kind| store.join(kind.file_name())),
            cache: Default::default(),
            errors: Default::default(),
            mmdb: false,
        }
    }

    pub(super) fn for_registration(
        store: &Path,
        req: &GeoRequirements,
        state: &PersistentState,
    ) -> Self {
        let mut result = Self::dat(store);
        result.mmdb = !req.geodata_mode;
        for kind in GeoDataKind::ALL {
            if req.sources.is_none() || req.requires(kind) {
                result.resolve(store, req, state, kind);
            }
        }
        result
    }

    fn resolve(
        &mut self,
        store: &Path,
        req: &GeoRequirements,
        state: &PersistentState,
        kind: GeoDataKind,
    ) {
        let index = kind as usize;
        let local = || {
            if self.mmdb && kind == GeoDataKind::GeoIp {
                discover_country(store)
            } else {
                Ok(store.join(kind.file_name()))
            }
        };
        self.errors[index] = None;
        let Some(urls) = &req.sources else {
            match local() {
                Ok(path) => self.paths[index] = path,
                Err(error) => self.errors[index] = Some(error.to_string()),
            }
            return;
        };
        let url = resource_url(urls, kind, req.geodata_mode);
        let (name, file) = slot(kind, self.mmdb);
        match CacheEntry::open(store, (name, file), url) {
            Ok(entry) => {
                self.paths[index] = entry.path.clone();
                // Seeds without a download identity belong to the default
                // source only. Never consult a seed for an arbitrary mirror.
                let previous = state.local(kind);
                let defaults = crate::config::GeoDataUrls::default();
                if url == resource_url(&defaults, kind, req.geodata_mode)
                    && previous.source_identity.is_none()
                    && previous.source_url.is_none()
                    && let Ok(seed) = local()
                    && seed.is_file()
                {
                    self.paths[index] = seed;
                }
                self.cache[index] = Some(entry);
            }
            Err(error) => self.errors[index] = Some(format!("cannot open {file} cache: {error}")),
        }
    }

    pub(super) fn retry_failed(
        &mut self,
        store: &Path,
        req: &GeoRequirements,
        state: &PersistentState,
    ) -> bool {
        let mut recovered = false;
        for kind in GeoDataKind::ALL {
            if req.requires(kind) && self.errors[kind as usize].is_some() {
                self.resolve(store, req, state, kind);
                recovered |= self.errors[kind as usize].is_none();
            }
        }
        recovered
    }

    pub(super) fn cache(&self, kind: GeoDataKind) -> Option<&CacheEntry> {
        self.cache[kind as usize].as_ref()
    }

    pub(super) fn check(&self, kind: GeoDataKind) -> Result<(), GeoDataManagerError> {
        match &self.errors[kind as usize] {
            Some(error) => Err(GeoDataManagerError::Validation(error.clone())),
            None => Ok(()),
        }
    }

    pub(super) fn path(&self, kind: GeoDataKind) -> &Path {
        self.cache(kind)
            .map_or(&self.paths[kind as usize], |entry| &entry.path)
    }

    pub(super) fn read_path(&self, kind: GeoDataKind) -> &Path {
        let path = self.path(kind);
        if self.cache(kind).is_some()
            && matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            &self.paths[kind as usize]
        } else {
            path
        }
    }

    pub(super) fn identity(&self, kind: GeoDataKind) -> String {
        if kind == GeoDataKind::GeoIp {
            format!(
                "{}:{}",
                if self.mmdb { "mmdb" } else { "dat" },
                self.path(kind).file_name().unwrap().to_string_lossy()
            )
        } else {
            kind.file_name().into()
        }
    }

    // Only the updated kind comes from staging. The other kinds stay pinned
    // to their own sources, so no hard links or copies of unrelated files.
    pub(super) fn staged(&self, kind: GeoDataKind, directory: &Path) -> Self {
        let mut staged = self.clone();
        staged.cache[kind as usize] = None;
        staged.paths[kind as usize] = directory.join(self.path(kind).file_name().unwrap());
        staged
    }
}

fn discover_country(store: &Path) -> io::Result<PathBuf> {
    let root = store.parent().unwrap_or(store);
    let mut selected = None;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else { continue };
        if ["Country.mmdb", "geoip.db", "geoip.metadb"]
            .iter()
            .any(|file| text.eq_ignore_ascii_case(file))
            && !entry.file_type()?.is_dir()
            && selected.as_ref().is_none_or(|old| &name < old)
        {
            selected = Some(name);
        }
    }
    Ok(root.join(selected.unwrap_or_else(|| "geoip.metadb".into())))
}

// Called only while holding the global update lock. Never take a path from
// state.json, follow cache directory links, or recursively remove user files.
pub(super) fn prune(store: &Path, state: &mut PersistentState, now: SystemTime) -> bool {
    let mut changed = false;
    for (name, file) in SLOTS {
        let root = store.join(name);
        if !fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut candidates = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let digest = entry.file_name();
            let Some(digest) = digest.to_str() else {
                continue;
            };
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || !entry.file_type().is_ok_and(|m| m.is_dir())
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(path.join(MARKER)) else {
                continue;
            };
            if meta.is_file()
                && let Ok(modified) = meta.modified()
            {
                // Evict failed/empty attempts before a usable download.
                let present = fs::symlink_metadata(path.join(file)).is_ok_and(|m| m.is_file());
                candidates.push((present, modified, path, format!("{name}/{digest}")));
            }
        }
        candidates.sort_unstable();
        let mut count = candidates.len();
        for (_, modified, path, key) in candidates {
            if count <= KEEP && now.duration_since(modified).unwrap_or_default() < MAX_IDLE {
                continue;
            }
            let Ok(pin) = marker(&path, false) else {
                continue;
            };
            if pin.try_lock().is_err()
                || !pin
                    .metadata()
                    .is_ok_and(|meta| meta.modified().ok() == Some(modified))
            {
                continue;
            }
            let body = path.join(file);
            match fs::symlink_metadata(&body) {
                Ok(meta) if meta.is_file() => {
                    if fs::remove_file(body).is_err() {
                        continue;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => continue,
            }
            changed |= state.cache.remove(&key).is_some();
            let _ = fs::remove_file(path.join(MARKER));
            drop(pin);
            let _ = fs::remove_dir(path);
            count -= 1;
        }
    }
    changed
}

#[cfg(test)]
mod tests;
