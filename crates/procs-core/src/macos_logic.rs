//! Path and plist rules for macOS app grouping.
//!
//! This module is pure: it does not call libc. The macOS provider uses it
//! after reading an executable path and `Info.plist` text.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Component, Path, PathBuf};

/// Shortest ancestor whose file name ends with `.app`.
///
/// Nested helper bundles stay inside the outer application. Matching is
/// case-sensitive, so `Foo.App` is not a bundle.
pub(crate) fn outermost_app_bundle(path: &Path) -> Option<PathBuf> {
    let mut outer = None;
    for ancestor in path.ancestors() {
        let is_bundle = ancestor
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().ends_with(b".app"));
        if is_bundle {
            outer = Some(ancestor.to_path_buf());
        }
    }
    outer
}

/// Reads `CFBundleIdentifier` from an XML property list.
///
/// The value is the next `<string>` after `<key>CFBundleIdentifier</key>`,
/// with surrounding whitespace removed. Other keys are ignored.
pub(crate) fn bundle_id_from_plist(xml: &str) -> Option<String> {
    const KEY: &str = "<key>CFBundleIdentifier</key>";
    let after_key = xml.split_once(KEY)?.1;
    let value = after_key
        .split_once("<string>")?
        .1
        .split_once("</string>")?
        .0
        .trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

/// Arguments from a `KERN_PROCARGS2` buffer.
///
/// The buffer starts with a native `argc`, then the executable path, NUL
/// padding, and `argc` NUL-terminated argument strings. Returns `None` when
/// the buffer is too short or contains no arguments.
pub(crate) fn parse_procargs2(buffer: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buffer.get(0..4)?.try_into().ok()?);
    if argc <= 0 {
        return None;
    }
    let argc = (argc as usize).min(4096);
    let mut pos = 4usize;
    while pos < buffer.len() && buffer[pos] != 0 {
        pos += 1;
    }
    while pos < buffer.len() && buffer[pos] == 0 {
        pos += 1;
    }
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        if pos >= buffer.len() {
            break;
        }
        let start = pos;
        while pos < buffer.len() && buffer[pos] != 0 {
            pos += 1;
        }
        if pos == start {
            break;
        }
        args.push(String::from_utf8_lossy(&buffer[start..pos]).into_owned());
        pos += 1;
    }
    if args.is_empty() {
        None
    } else {
        Some(args)
    }
}

/// True when `exe` is `{bundle}/Contents/MacOS/<file>` and nothing deeper.
pub(crate) fn is_outer_main_executable(exe: &Path, bundle: &Path) -> bool {
    let Ok(relative) = exe.strip_prefix(bundle) else {
        return false;
    };
    let mut parts = relative.components();
    let Some(Component::Normal(contents)) = parts.next() else {
        return false;
    };
    if contents != "Contents" {
        return false;
    }
    let Some(Component::Normal(macos)) = parts.next() else {
        return false;
    };
    if macos != "MacOS" {
        return false;
    }
    matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "/Applications/Google Chrome.app";
    const CHROME_EXE: &str = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    const HELPER_EXE: &str = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper";

    #[test]
    fn outermost_bundle_prefers_the_outer_app_over_a_nested_helper() {
        assert_eq!(
            outermost_app_bundle(Path::new(HELPER_EXE)),
            Some(PathBuf::from(CHROME))
        );
        assert_eq!(
            outermost_app_bundle(Path::new(CHROME_EXE)),
            Some(PathBuf::from(CHROME))
        );
        assert_eq!(
            outermost_app_bundle(Path::new(CHROME)),
            Some(PathBuf::from(CHROME))
        );
    }

    #[test]
    fn outermost_bundle_is_none_when_the_path_has_no_app_component() {
        assert_eq!(outermost_app_bundle(Path::new("/bin/zsh")), None);
        assert_eq!(outermost_app_bundle(Path::new("/usr/bin/python3")), None);
        assert_eq!(
            outermost_app_bundle(Path::new("/Applications/Foo.App/Contents/MacOS/Foo")),
            None
        );
        assert_eq!(outermost_app_bundle(Path::new("")), None);
    }

    #[test]
    fn bundle_id_from_plist_skips_other_keys_and_trims_whitespace() {
        let xml = r#"
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
              <key>CFBundleName</key>
              <string>Google Chrome</string>
              <key>CFBundleIdentifier</key>
              <string>
                com.google.Chrome
              </string>
              <key>CFBundleVersion</key>
              <string>120.0</string>
            </dict></plist>
        "#;
        assert_eq!(
            bundle_id_from_plist(xml).as_deref(),
            Some("com.google.Chrome")
        );
    }

    #[test]
    fn bundle_id_from_plist_is_none_when_the_key_or_value_is_missing() {
        assert_eq!(
            bundle_id_from_plist("<key>CFBundleName</key><string>Chrome</string>"),
            None
        );
        assert_eq!(
            bundle_id_from_plist("<key>CFBundleIdentifier</key><string>   </string>"),
            None
        );
        assert_eq!(bundle_id_from_plist(""), None);
    }

    #[test]
    fn outer_main_executable_accepts_only_a_direct_contents_macos_file() {
        let bundle = Path::new(CHROME);
        let main = Path::new(CHROME_EXE);
        let helper = Path::new(HELPER_EXE);
        assert!(is_outer_main_executable(main, bundle));
        assert!(!is_outer_main_executable(helper, bundle));
        let helper_bundle = Path::new("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app");
        assert!(is_outer_main_executable(helper, helper_bundle));
        assert!(!is_outer_main_executable(
            Path::new("/Applications/Google Chrome.app/Contents/MacOS/Support/helper"),
            bundle
        ));
        assert!(!is_outer_main_executable(Path::new("/bin/zsh"), bundle));
    }

    #[test]
    fn procargs2_reads_argc_strings_after_the_executable_path() {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&2i32.to_ne_bytes());
        buffer.extend_from_slice(b"/usr/bin/exe\0\0\0");
        buffer.extend_from_slice(b"exe\0");
        buffer.extend_from_slice(b"--version\0");
        assert_eq!(
            parse_procargs2(&buffer),
            Some(vec!["exe".to_owned(), "--version".to_owned()])
        );
        assert_eq!(parse_procargs2(&[]), None);
        assert_eq!(parse_procargs2(&0i32.to_ne_bytes()), None);
        assert_eq!(parse_procargs2(&(-1i32).to_ne_bytes()), None);
    }
}
