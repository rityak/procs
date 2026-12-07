use procs_core::{
    AppGroup, AppSnapshot, IconData, LinuxAppMeta, MacosAppMeta, OsKind, PlatformMeta, ProcsError,
    SnapshotOptions, WindowsAppMeta,
};

fn snapshot(platform: PlatformMeta, os: OsKind) -> AppSnapshot {
    AppSnapshot {
        timestamp_ms: 1_700_000_000_000,
        os,
        apps: vec![AppGroup {
            id: "example".to_owned(),
            name: "Example".to_owned(),
            exe_path: None,
            is_gui: true,
            owner: procs_core::OwnerKind::CurrentUser,
            pids: vec![42],
            processes: Vec::new(),
            stats: None,
            icon_key: None,
            platform,
        }],
    }
}

#[test]
fn snapshot_json_round_trip_preserves_platform_tag() {
    for (platform, os, expected) in [
        (
            PlatformMeta::Linux(LinuxAppMeta {
                desktop_id: Some("firefox.desktop".to_owned()),
                ..LinuxAppMeta::default()
            }),
            OsKind::Linux,
            "\"os\":\"linux\"",
        ),
        (
            PlatformMeta::Windows(WindowsAppMeta {
                file_description: Some("Example".to_owned()),
                ..WindowsAppMeta::default()
            }),
            OsKind::Windows,
            "\"os\":\"windows\"",
        ),
        (
            PlatformMeta::Macos(MacosAppMeta::default()),
            OsKind::Macos,
            "\"os\":\"macos\"",
        ),
    ] {
        let original = snapshot(platform, os);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains(expected), "{json}");
        let decoded: AppSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, original);
    }
}

#[test]
fn icon_and_error_json_round_trip() {
    let icon = IconData::Png(vec![1, 2, 3]);
    let json = serde_json::to_string(&icon).unwrap();
    assert_eq!(serde_json::from_str::<IconData>(&json).unwrap(), icon);

    let err = ProcsError::InvalidIconKey("bad".into());
    let json = serde_json::to_string(&err).unwrap();
    assert_eq!(serde_json::from_str::<ProcsError>(&json).unwrap(), err);
}

#[test]
fn options_have_explicit_fast_and_full_modes() {
    let fast = SnapshotOptions::fast();
    assert!(!fast.include_background);
    assert!(!fast.include_processes);
    assert!(!fast.include_stats);
    assert!(fast.include_system);
    let full = SnapshotOptions::full();
    assert!(full.include_background);
    assert!(full.include_processes);
    assert!(full.include_stats);
    assert!(full.include_system);
}
