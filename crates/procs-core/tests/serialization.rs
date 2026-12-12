use procs_core::{
    AppGroup, AppSnapshot, GroupingMode, IconData, LinuxAppMeta, MacosAppMeta, OsKind,
    PlatformMeta, ProcsError, SnapshotOptions, WindowsAppMeta,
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
    assert_eq!(fast.grouping, GroupingMode::App);
    let full = SnapshotOptions::full();
    assert!(full.include_background);
    assert!(full.include_processes);
    assert!(full.include_stats);
    assert!(full.include_system);
    assert_eq!(full.grouping, GroupingMode::App);
    let picker = SnapshotOptions::picker();
    assert!(!picker.include_background);
    assert!(picker.include_processes);
    assert!(!picker.include_stats);
    assert!(!picker.include_system);
    assert_eq!(picker.grouping, GroupingMode::App);
}

#[test]
fn missing_grouping_deserializes_as_app() {
    let options: SnapshotOptions = serde_json::from_str(
        r#"{"include_background":false,"include_processes":true,"include_stats":false,"include_system":false}"#,
    )
    .unwrap();
    assert_eq!(options, SnapshotOptions::picker());
    let encoded = serde_json::to_string(&GroupingMode::ProcessTree).unwrap();
    assert_eq!(encoded, "\"process_tree\"");
    let round_trip: SnapshotOptions =
        serde_json::from_str(&serde_json::to_string(&SnapshotOptions::fast()).unwrap()).unwrap();
    assert_eq!(round_trip, SnapshotOptions::fast());
}
