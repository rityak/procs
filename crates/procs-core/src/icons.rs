use crate::{IconData, ProcsError, Result};
use std::collections::HashMap;
use std::path::{Component, Path};

pub(crate) const MAX_ICON_FILE_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_ENTRIES: usize = 256;
const DEFAULT_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const NEGATIVE_ENTRY_COST: usize = 64;

struct CacheEntry {
    icon: Option<IconData>,
    bytes: usize,
    last_used: u64,
}

pub(crate) struct IconCache {
    entries: HashMap<String, CacheEntry>,
    total_bytes: usize,
    clock: u64,
    max_entries: usize,
    max_total_bytes: usize,
}

impl Default for IconCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_TOTAL_BYTES)
    }
}

impl IconCache {
    pub(crate) fn with_limits(max_entries: usize, max_total_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            clock: 0,
            max_entries: max_entries.max(1),
            max_total_bytes: max_total_bytes.max(NEGATIVE_ENTRY_COST),
        }
    }

    pub(crate) fn get_or_load(
        &mut self,
        key: &str,
        loader: impl FnOnce(&str) -> Result<Option<IconData>>,
    ) -> Result<Option<IconData>> {
        if key.is_empty() || key.contains('\0') {
            return Err(ProcsError::InvalidIconKey(key.to_owned()));
        }
        if let Some(entry) = self.entries.get_mut(key) {
            self.clock = self.clock.saturating_add(1);
            entry.last_used = self.clock;
            return Ok(entry.icon.clone());
        }
        let icon = loader(key)?;
        self.insert(key.to_owned(), icon.clone());
        Ok(icon)
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.clock = 0;
    }

    fn insert(&mut self, key: String, icon: Option<IconData>) {
        let cost = icon_cost(&icon);
        if cost > self.max_total_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(cost) > self.max_total_bytes)
        {
            self.evict_lru();
        }
        self.clock = self.clock.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(cost);
        self.entries.insert(
            key,
            CacheEntry {
                icon,
                bytes: cost,
                last_used: self.clock,
            },
        );
    }

    fn evict_lru(&mut self) {
        let Some(victim) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        if let Some(removed) = self.entries.remove(&victim) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
        }
    }
}

fn icon_cost(icon: &Option<IconData>) -> usize {
    match icon {
        None => NEGATIVE_ENTRY_COST,
        Some(IconData::Png(bytes) | IconData::Svg(bytes)) => bytes.len().max(NEGATIVE_ENTRY_COST),
        Some(IconData::Rgba { bytes, .. }) => bytes.len().max(NEGATIVE_ENTRY_COST),
    }
}

pub(crate) fn validate_safe_path(raw: &str) -> Result<&Path> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ProcsError::InvalidIconKey(
            "empty or NUL icon path".to_owned(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ProcsError::InvalidIconKey(
            "network UNC icon paths are rejected".to_owned(),
        ));
    }
    let path = Path::new(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ProcsError::InvalidIconKey(
            "parent traversal in icon path is rejected".to_owned(),
        ));
    }
    Ok(path)
}

pub(crate) fn is_png_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
}

pub(crate) fn is_valid_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let lower_head: String = trimmed
        .chars()
        .take(512)
        .collect::<String>()
        .to_ascii_lowercase();
    (lower_head.starts_with("<svg")
        || lower_head.starts_with("<?xml")
        || lower_head.starts_with("<!doctype svg"))
        && text.to_ascii_lowercase().contains("<svg")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_evicts_oldest_by_entry_and_byte_budget() {
        let mut cache = IconCache::with_limits(2, 200);
        cache
            .get_or_load("a", |_| Ok(Some(IconData::Png(vec![1; 80]))))
            .unwrap();
        cache
            .get_or_load("b", |_| Ok(Some(IconData::Png(vec![2; 80]))))
            .unwrap();
        // Touch "a" so "b" becomes least recently used.
        cache
            .get_or_load("a", |_| panic!("should hit cache"))
            .unwrap();
        cache
            .get_or_load("c", |_| Ok(Some(IconData::Png(vec![3; 80]))))
            .unwrap();

        assert!(cache.entries.contains_key("a"));
        assert!(!cache.entries.contains_key("b"));
        assert!(cache.entries.contains_key("c"));
        assert!(cache.total_bytes <= 200);
    }

    #[test]
    fn rejects_traversal_unc_and_invalid_magic() {
        assert!(validate_safe_path("../etc/passwd").is_err());
        assert!(validate_safe_path("/usr/share/../etc/passwd").is_err());
        assert!(validate_safe_path(r"\\evil\share\a.exe").is_err());
        assert!(validate_safe_path("//evil/share/a.exe").is_err());
        assert!(validate_safe_path("/usr/share/icons/app.png").is_ok());
        assert!(is_png_magic(b"\x89PNG\r\n\x1a\nrest"));
        assert!(!is_png_magic(b"GIF89a"));
        assert!(is_valid_svg(
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
        ));
        assert!(is_valid_svg(b"\xef\xbb\xbf<?xml version=\"1.0\"?><svg/>"));
        assert!(!is_valid_svg(b"<html>not svg</html>"));
    }
}
