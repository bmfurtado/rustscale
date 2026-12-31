//! The admin console's built files, embedded so the server is still one
//! binary.
//!
//! This crate knows nothing of the tailnet and holds no rights: the
//! console is a page that calls the server's API as the person signed in.
//! The files are whatever `web/dist` held when this crate was built; see
//! `build.rs`.

/// Every embedded file, by its path below the console's root, sorted.
static FILES: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/files.rs"));

/// The page every address of the console is answered with.
const INDEX: &str = "index.html";
/// Files under this directory carry a hash of their contents in their
/// names, so a browser may keep them for good.
const HASHED: &str = "assets/";

/// A file of the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub bytes: &'static [u8],
    /// The `Content-Type` to serve it with.
    pub content_type: &'static str,
    /// Whether the file's name changes whenever its contents do.
    pub immutable: bool,
}

/// Whether the console was built before this crate was. If not, there
/// are no files at all.
pub fn is_built() -> bool {
    index().is_some()
}

/// The console's page.
pub fn index() -> Option<File> {
    file(INDEX)
}

/// The file at `path` below the console's root, such as
/// `assets/index-1a2b.js`.
pub fn file(path: &str) -> Option<File> {
    let at = FILES.binary_search_by(|(name, _)| (*name).cmp(path)).ok()?;
    let (name, bytes) = FILES[at];
    Some(File {
        bytes,
        content_type: content_type(name),
        immutable: name.starts_with(HASHED),
    })
}

/// The names of the embedded files.
pub fn names() -> impl Iterator<Item = &'static str> {
    FILES.iter().map(|(name, _)| *name)
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_typed_by_their_extension() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(
            content_type("assets/a-1.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("assets/a-1.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("LICENSE"), "application/octet-stream");
    }

    /// Holds whether or not the console was built: with it, the page
    /// and what it loads are there; without it, nothing is.
    #[test]
    fn a_built_console_has_its_page_and_only_hashed_files_are_kept_for_good() {
        assert_eq!(is_built(), names().any(|name| name == INDEX));
        assert!(file("no/such/file").is_none());
        assert!(file("../Cargo.toml").is_none());
        for name in names() {
            let file = file(name).expect("a listed file");
            assert_eq!(file.immutable, name.starts_with(HASHED), "{name}");
        }
        if let Some(page) = index() {
            assert_eq!(page.content_type, "text/html; charset=utf-8");
            assert!(!page.immutable);
            // Everything the page loads is embedded with it.
            let html = std::str::from_utf8(page.bytes).expect("the page is text");
            for reference in html.split("\"/admin/").skip(1) {
                let path = reference.split('"').next().unwrap_or_default();
                assert!(
                    file(path).is_some(),
                    "the page loads {path}, which is missing"
                );
            }
        } else {
            assert_eq!(names().count(), 0);
        }
    }
}
