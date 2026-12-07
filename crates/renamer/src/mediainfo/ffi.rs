//! libmediainfo through its C interface (`MediaInfoDLL.h`), loaded at run
//! time: the app builds and runs without it, and uses it when it is
//! installed or shipped next to the executable.
//!
//! Release builds bundle the official libmediainfo 22.12 (the version
//! tinyMediaManager 3.1.18 ships; see `scripts/fetch-mediainfo.sh`) in the
//! app's resources, so users install nothing.
//!
//! Search order: `REBORN_MEDIAINFO_LIB` (a full path), the bundled copy
//! (`<resources>/mediainfo/`), next to the executable (and `../Resources`,
//! `../lib` for app bundles), then the system's usual names (Homebrew paths
//! on macOS).

use super::{Kind, Snapshot, Track};
use libloading::{Library, Symbol};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

type NewFn = unsafe extern "C" fn() -> *mut c_void;
type OpenFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> usize;
type CloseFn = unsafe extern "C" fn(*mut c_void);
type DeleteFn = unsafe extern "C" fn(*mut c_void);
type OptionFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *const c_char;
type GetIFn = unsafe extern "C" fn(*mut c_void, c_int, usize, usize, c_int) -> *const c_char;
type CountGetFn = unsafe extern "C" fn(*mut c_void, c_int, usize) -> usize;

/// `MediaInfo_info_C`: `Name` = 0, `Text` = 1.
const INFO_NAME: c_int = 0;
const INFO_TEXT: c_int = 1;

struct Api {
    _lib: Library,
    new: NewFn,
    open: OpenFn,
    close: CloseFn,
    delete: DeleteFn,
    option: OptionFn,
    get_i: GetIFn,
    count_get: CountGetFn,
    path: String,
}

static BUNDLED_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Folder holding the copy bundled with the app (set once at start-up from
/// Tauri's resource directory, before the library is first used).
pub fn set_bundled_dir(dir: PathBuf) {
    let _ = BUNDLED_DIR.set(dir);
}

const NAMES: &[&str] = if cfg!(target_os = "macos") {
    &["libmediainfo.0.dylib", "libmediainfo.dylib"]
} else if cfg!(windows) {
    &["MediaInfo.dll"]
} else {
    &["libmediainfo.so.0", "libmediainfo.so"]
};

fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = std::env::var_os("REBORN_MEDIAINFO_LIB") {
        out.push(PathBuf::from(p));
    }
    let names = NAMES;
    if let Some(dir) = BUNDLED_DIR.get() {
        for n in names {
            out.push(dir.join(n));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for sub in [".", "../Resources", "../lib", "resources"] {
            for n in names {
                out.push(dir.join(sub).join(n));
            }
        }
    }
    if cfg!(target_os = "macos") {
        for prefix in ["/opt/homebrew/lib", "/usr/local/lib", "/opt/local/lib"] {
            for n in names {
                out.push(Path::new(prefix).join(n));
            }
        }
    }
    // bare names: the platform's library search path
    for n in names {
        out.push(PathBuf::from(n));
    }
    out
}

fn load(path: &Path) -> Option<Api> {
    // Bare names go through the loader's search path; full paths must exist.
    if path.components().count() > 1 && !path.exists() {
        return None;
    }
    // SAFETY: loading libmediainfo runs its initialisers; the candidates
    // are fixed locations or the path the user set explicitly.
    let lib = unsafe { Library::new(path.as_os_str()) }.ok()?;
    // SAFETY: the signatures match MediaInfoDLL.h (MediaInfoA_* functions).
    unsafe {
        let new: Symbol<NewFn> = lib.get(b"MediaInfoA_New\0").ok()?;
        let open: Symbol<OpenFn> = lib.get(b"MediaInfoA_Open\0").ok()?;
        let close: Symbol<CloseFn> = lib.get(b"MediaInfoA_Close\0").ok()?;
        let delete: Symbol<DeleteFn> = lib.get(b"MediaInfoA_Delete\0").ok()?;
        let option: Symbol<OptionFn> = lib.get(b"MediaInfoA_Option\0").ok()?;
        let get_i: Symbol<GetIFn> = lib.get(b"MediaInfoA_GetI\0").ok()?;
        let count_get: Symbol<CountGetFn> = lib.get(b"MediaInfoA_Count_Get\0").ok()?;
        let api = Api {
            new: *new,
            open: *open,
            close: *close,
            delete: *delete,
            option: *option,
            get_i: *get_i,
            count_get: *count_get,
            path: path.display().to_string(),
            _lib: lib,
        };
        Some(api)
    }
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| candidates().iter().find_map(|p| load(p)))
        .as_ref()
}

/// Where libmediainfo was found, if it was.
pub fn library_path() -> Option<String> {
    api().map(|a| a.path.clone())
}

/// `MediaInfo_Option("Info_Version")`, e.g. `MediaInfoLib - v22.12`.
pub fn version() -> Option<String> {
    let api = api()?;
    let key = CString::new("Info_Version").ok()?;
    let empty = CString::new("").ok()?;
    // SAFETY: a fresh handle used and deleted here; the string is copied.
    unsafe {
        let handle = (api.new)();
        if handle.is_null() {
            return None;
        }
        let v = owned((api.option)(handle, key.as_ptr(), empty.as_ptr()));
        (api.delete)(handle);
        Some(v)
    }
}

/// Copies a string MediaInfo returns (valid until its next call).
///
/// # Safety
/// `p` must be null or a NUL-terminated string owned by libmediainfo.
unsafe fn owned(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// `MediaInfo.snapshot()` of tmm's wrapper: every stream of every kind,
/// every parameter with a non-empty value.
pub fn snapshot(path: &Path) -> Option<Snapshot> {
    let api = api()?;
    let c_path = CString::new(path.to_str()?).ok()?;
    let charset = CString::new("CharSet").ok()?;
    let utf8 = CString::new("UTF-8").ok()?;
    // SAFETY: the handle is created, used and deleted here only; returned
    // strings are copied before the next call.
    unsafe {
        let handle = (api.new)();
        if handle.is_null() {
            return None;
        }
        (api.option)(handle, charset.as_ptr(), utf8.as_ptr());
        if (api.open)(handle, c_path.as_ptr()) == 0 {
            (api.delete)(handle);
            return None;
        }
        let mut snap = Snapshot::default();
        for (code, kind) in Kind::ALL.iter().enumerate() {
            let streams = (api.count_get)(handle, code as c_int, usize::MAX);
            for n in 0..streams.min(256) {
                let params = (api.count_get)(handle, code as c_int, n);
                let mut track: Track = Vec::new();
                for p in 0..params.min(4096) {
                    let value = owned((api.get_i)(handle, code as c_int, n, p, INFO_TEXT));
                    if value.is_empty() {
                        continue;
                    }
                    let name = owned((api.get_i)(handle, code as c_int, n, p, INFO_NAME));
                    // LinkedHashMap.put: a repeated name keeps its first
                    // position and the last value
                    match track.iter_mut().find(|(k, _)| *k == name) {
                        Some(entry) => entry.1 = value,
                        None => track.push((name, value)),
                    }
                }
                snap.push(*kind, track);
            }
        }
        (api.close)(handle);
        (api.delete)(handle);
        (!snap.is_empty()).then_some(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs when `scripts/fetch-mediainfo.sh` has put the library in
    /// `resources/mediainfo/` (as release builds do); skipped otherwise.
    #[test]
    fn bundled_library_loads_and_reads_a_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/mediainfo");
        if !NAMES.iter().any(|n| dir.join(n).exists()) {
            eprintln!("libmediainfo not fetched; skipping");
            return;
        }
        set_bundled_dir(dir.clone());
        let path = library_path().expect("bundled libmediainfo loads");
        assert!(path.starts_with(&dir.display().to_string()), "{path}");
        assert_eq!(version().as_deref(), Some("MediaInfoLib - v22.12"));

        // a minimal Matroska header MediaInfo recognises
        let tmp = tempfile::tempdir().expect("tmp");
        let f = tmp.path().join("a.mkv");
        std::fs::write(&f, super::super::native::tests::sample_mkv()).expect("write");
        let snap = snapshot(&f).expect("snapshot");
        // a synthetic header without frames: MediaInfo reads the track
        // layout (codecs need real frames)
        assert_eq!(snap.get(Kind::General, 0, &["Format"]), "Matroska");
        let details = super::super::gather(&snap, "a", false, super::super::MiSource::Library);
        assert_eq!((details.width, details.height), (3840, 1600));
        assert_eq!(
            (
                snap.count(Kind::Video),
                snap.count(Kind::Audio),
                snap.count(Kind::Text)
            ),
            (1, 2, 1)
        );
    }
}

#[cfg(test)]
mod real_file {
    use super::*;

    /// `REBORN_MI_SAMPLE=<video> cargo test real_sample -- --ignored --nocapture`:
    /// prints what the bundled library and the built-in reader see.
    #[test]
    #[ignore]
    fn real_sample() {
        let f = PathBuf::from(std::env::var_os("REBORN_MI_SAMPLE").expect("REBORN_MI_SAMPLE"));
        set_bundled_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("resources/mediainfo"));
        let lib = snapshot(&f).expect("library snapshot");
        let a = super::super::gather(&lib, "x", false, super::super::MiSource::Library);
        let nat = super::super::native::snapshot(&f).expect("native snapshot");
        let b = super::super::gather(&nat, "x", false, super::super::MiSource::Native);
        for d in [&a, &b] {
            println!(
                "{:?}: {} {} {} | {:?} {:?} {:?}",
                d.source,
                d.video_format(),
                d.video_codec,
                d.hdr_format,
                d.audio_codec_list(),
                d.audio_channel_list(),
                d.audio_language_list()
            );
        }
    }
}
