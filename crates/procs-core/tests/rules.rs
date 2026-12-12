use procs_core::{
    rule_spec_from_group, AppGroup, LinuxAppMeta, MacosAppMeta, OwnerKind, PlatformMeta,
    ProcessInfo, ProcessMatcher, ProcessOwner, RuleScope, RuleSpec, WindowsAppMeta,
};
use std::path::PathBuf;

fn process(pid: u32, exe: Option<&str>) -> ProcessInfo {
    let name = exe
        .and_then(|path| path.rsplit(['/', '\\']).next())
        .filter(|name| !name.is_empty())
        .unwrap_or("process")
        .to_owned();
    ProcessInfo {
        pid,
        ppid: None,
        name,
        exe_path: exe.map(PathBuf::from),
        cmdline: Vec::new(),
        owner: ProcessOwner::default(),
        stats: None,
    }
}

fn linux(desktop: Option<&str>, flatpak: Option<&str>) -> PlatformMeta {
    PlatformMeta::Linux(LinuxAppMeta {
        desktop_id: desktop.map(str::to_owned),
        flatpak_id: flatpak.map(str::to_owned),
        ..LinuxAppMeta::default()
    })
}

fn windows(aumid: Option<&str>) -> PlatformMeta {
    PlatformMeta::Windows(WindowsAppMeta {
        app_user_model_id: aumid.map(str::to_owned),
        ..WindowsAppMeta::default()
    })
}

fn group(
    id: &str,
    name: &str,
    exe: Option<&str>,
    processes: Vec<ProcessInfo>,
    platform: PlatformMeta,
) -> AppGroup {
    let pids = processes.iter().map(|process| process.pid).collect();
    AppGroup {
        id: id.to_owned(),
        name: name.to_owned(),
        exe_path: exe.map(PathBuf::from),
        is_gui: true,
        owner: OwnerKind::CurrentUser,
        pids,
        processes,
        stats: None,
        icon_key: None,
        platform,
    }
}

fn firefox_group() -> AppGroup {
    let exe = "/usr/lib/firefox/firefox";
    group(
        "org.mozilla.firefox",
        "Firefox",
        Some(exe),
        vec![process(4100, Some(exe)), process(4150, Some(exe))],
        linux(Some("firefox.desktop"), Some("org.mozilla.firefox")),
    )
}

fn prefixes(spec: &RuleSpec) -> Vec<String> {
    spec.matchers
        .iter()
        .filter_map(|matcher| match matcher {
            ProcessMatcher::PathPrefix(path) => Some(path.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn exe_paths(spec: &RuleSpec) -> Vec<String> {
    spec.matchers
        .iter()
        .filter_map(|matcher| match matcher {
            ProcessMatcher::ExePath(path) => Some(path.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn exe_names(spec: &RuleSpec) -> Vec<String> {
    spec.matchers
        .iter()
        .filter_map(|matcher| match matcher {
            ProcessMatcher::ExeName(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn linux_firefox_group_exports_identity_exe_and_lib_prefix() {
    let spec = rule_spec_from_group(&firefox_group(), RuleScope::App);
    assert_eq!(spec.schema_version, 1);
    assert_eq!(spec.durable_id, "org.mozilla.firefox");
    assert_eq!(spec.display_name, "Firefox");
    assert_eq!(spec.scope, RuleScope::App);
    assert!(spec.include_future_members);
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::DesktopId("firefox.desktop".into()),
            ProcessMatcher::FlatpakId("org.mozilla.firefox".into()),
            ProcessMatcher::ExePath(PathBuf::from("/usr/lib/firefox/firefox")),
            ProcessMatcher::ExeName("firefox".into()),
            ProcessMatcher::PathPrefix(PathBuf::from("/usr/lib/firefox")),
        ]
    );
    assert!(!prefixes(&spec).iter().any(|prefix| prefix == "/usr/bin"));
}

#[test]
fn usr_bin_curl_does_not_emit_usr_bin_prefix() {
    let spec = rule_spec_from_group(
        &group(
            "curl",
            "curl",
            Some("/usr/bin/curl"),
            vec![],
            linux(None, None),
        ),
        RuleScope::Exact,
    );
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::ExePath(PathBuf::from("/usr/bin/curl")),
            ProcessMatcher::ExeName("curl".into()),
        ]
    );
}

#[test]
fn windows_chrome_keeps_application_directory_and_exe_suffix() {
    let exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let spec = rule_spec_from_group(
        &group(
            "chrome",
            "Google Chrome",
            Some(exe),
            vec![process(10, Some(exe))],
            windows(Some("Google.Chrome")),
        ),
        RuleScope::App,
    );
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::Aumid("Google.Chrome".into()),
            ProcessMatcher::ExePath(PathBuf::from(exe)),
            ProcessMatcher::ExeName("chrome.exe".into()),
            ProcessMatcher::PathPrefix(PathBuf::from(
                r"C:\Program Files\Google\Chrome\Application"
            )),
        ]
    );
}

#[test]
fn duplicate_exe_paths_collapse_to_one_matcher() {
    let exe = "/opt/app/app";
    let spec = rule_spec_from_group(
        &group(
            "app",
            "App",
            Some(exe),
            vec![process(1, Some(exe)), process(2, Some(exe))],
            linux(None, None),
        ),
        RuleScope::App,
    );
    assert_eq!(exe_paths(&spec), vec![exe.to_owned()]);
    assert_eq!(exe_names(&spec), vec!["app".to_owned()]);
}

#[test]
fn macos_bundle_id_becomes_a_matcher() {
    let exe = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
    let spec = rule_spec_from_group(
        &group(
            "com.google.Chrome",
            "Google Chrome",
            Some(exe),
            vec![],
            PlatformMeta::Macos(MacosAppMeta {
                bundle_id: Some("com.google.Chrome".into()),
            }),
        ),
        RuleScope::App,
    );
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::BundleId("com.google.Chrome".into()),
            ProcessMatcher::ExePath(PathBuf::from(exe)),
            ProcessMatcher::ExeName("Google Chrome".into()),
            ProcessMatcher::PathPrefix(PathBuf::from(
                "/Applications/Google Chrome.app/Contents/MacOS"
            )),
        ]
    );
}

#[test]
fn scope_controls_future_members() {
    let group = group("id", "App", None, vec![], linux(None, None));
    let app = rule_spec_from_group(&group, RuleScope::App);
    let exact = rule_spec_from_group(&group, RuleScope::Exact);
    let tree = rule_spec_from_group(&group, RuleScope::ProcessTree);
    assert!(app.include_future_members);
    assert!(!exact.include_future_members);
    assert!(!tree.include_future_members);
    assert_eq!(app.schema_version, 1);
    assert_eq!(app.durable_id, "id");
    assert_eq!(app.display_name, "App");
    assert_eq!(exact.scope, RuleScope::Exact);
    assert_eq!(tree.scope, RuleScope::ProcessTree);
    assert_eq!(
        serde_json::to_value(RuleScope::Exact).unwrap(),
        serde_json::json!("exact")
    );
    assert_eq!(
        serde_json::to_value(RuleScope::ProcessTree).unwrap(),
        serde_json::json!("process_tree")
    );
}

#[test]
fn rule_spec_json_round_trip_keeps_kind_tag() {
    let spec = rule_spec_from_group(&firefox_group(), RuleScope::App);
    let json = serde_json::to_value(&spec).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["scope"], "app");
    assert_eq!(json["include_future_members"], true);
    let kinds: Vec<&str> = json["matchers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|matcher| {
            assert!(matcher.get("kind").is_some(), "{matcher}");
            matcher["kind"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "desktop_id",
            "flatpak_id",
            "exe_path",
            "exe_name",
            "path_prefix"
        ]
    );
    assert_eq!(json["matchers"][2]["value"], "/usr/lib/firefox/firefox");
    assert_eq!(json["matchers"][4]["value"], "/usr/lib/firefox");

    let encoded = serde_json::to_string(&spec).unwrap();
    assert!(encoded.contains("\"kind\":\"exe_path\""), "{encoded}");
    let decoded: RuleSpec = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, spec);

    let documented = r#"{
      "schema_version": 1,
      "durable_id": "org.mozilla.firefox",
      "display_name": "Firefox",
      "scope": "app",
      "include_future_members": true,
      "matchers": [
        {"kind": "desktop_id", "value": "firefox.desktop"},
        {"kind": "flatpak_id", "value": "org.mozilla.firefox"},
        {"kind": "exe_path", "value": "/usr/lib/firefox/firefox"},
        {"kind": "exe_name", "value": "firefox"},
        {"kind": "path_prefix", "value": "/usr/lib/firefox"}
      ]
    }"#;
    let from_doc: RuleSpec = serde_json::from_str(documented).unwrap();
    assert_eq!(from_doc, spec);
}

#[test]
fn path_prefix_keeps_app_dirs_and_drops_generic_bins() {
    let cases = [
        ("/usr/lib/firefox/firefox", Some("/usr/lib/firefox")),
        ("/usr/bin/curl", None),
        ("/usr/local/bin/rg", None),
        ("/bin/ls", None),
        ("/sbin/init", None),
        ("/usr/sbin/iptables", None),
        ("/opt/homebrew/bin/curl", None),
        ("/run/foo", None),
        ("/opt/custom/bin/tool", None),
        ("/opt/google/chrome/chrome", Some("/opt/google/chrome")),
        (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            Some("/Applications/Google Chrome.app/Contents/MacOS"),
        ),
        (
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application"),
        ),
        (r"C:\Windows\System32\cmd.exe", None),
        (r"C:\Windows\SysWOW64\cmd.exe", None),
        (r"C:\Windows\notepad.exe", None),
        (r"C:\chrome.exe", None),
        ("/firefox", None),
        ("/USR/BIN/curl", None),
        (r"c:\windows\system32\cmd.exe", None),
        ("C:/Windows/System32/cmd.exe", None),
    ];
    for (exe, expected) in cases {
        let spec = rule_spec_from_group(
            &group("id", "Name", Some(exe), vec![], linux(None, None)),
            RuleScope::App,
        );
        match expected {
            Some(prefix) => assert_eq!(prefixes(&spec), vec![prefix.to_owned()], "{exe}"),
            None => assert!(
                prefixes(&spec).is_empty(),
                "{exe}: {}",
                prefixes(&spec).join(", ")
            ),
        }
    }
}

#[test]
fn exe_paths_keep_representative_first_then_sorted_rest() {
    let spec = rule_spec_from_group(
        &group(
            "id",
            "App",
            Some("/opt/zzz/zzz"),
            vec![
                process(1, Some("/opt/zzz/zzz")),
                process(2, Some("/opt/mmm/mmm")),
                process(3, Some("/opt/aaa/aaa")),
            ],
            linux(None, None),
        ),
        RuleScope::App,
    );
    assert_eq!(
        exe_paths(&spec),
        vec![
            "/opt/zzz/zzz".to_owned(),
            "/opt/aaa/aaa".to_owned(),
            "/opt/mmm/mmm".to_owned(),
        ]
    );
    assert_eq!(
        exe_names(&spec),
        vec!["aaa".to_owned(), "mmm".to_owned(), "zzz".to_owned()]
    );
    assert_eq!(
        prefixes(&spec),
        vec![
            "/opt/aaa".to_owned(),
            "/opt/mmm".to_owned(),
            "/opt/zzz".to_owned()
        ]
    );
}

#[test]
fn shared_install_dir_is_one_path_prefix() {
    let spec = rule_spec_from_group(
        &group(
            "chrome",
            "Chrome",
            Some("/opt/google/chrome/chrome"),
            vec![process(
                2,
                Some("/opt/google/chrome/chrome_crashpad_handler"),
            )],
            linux(Some("google-chrome.desktop"), None),
        ),
        RuleScope::App,
    );
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::DesktopId("google-chrome.desktop".into()),
            ProcessMatcher::ExePath(PathBuf::from("/opt/google/chrome/chrome")),
            ProcessMatcher::ExePath(PathBuf::from("/opt/google/chrome/chrome_crashpad_handler")),
            ProcessMatcher::ExeName("chrome".into()),
            ProcessMatcher::ExeName("chrome_crashpad_handler".into()),
            ProcessMatcher::PathPrefix(PathBuf::from("/opt/google/chrome")),
        ]
    );
}

#[test]
fn windows_paths_and_exe_names_collapse_ascii_case() {
    let upper = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let lower = r"c:\program files\google\chrome\application\chrome.exe";
    let spec = rule_spec_from_group(
        &group(
            "chrome",
            "Chrome",
            Some(upper),
            vec![process(1, Some(lower)), process(2, Some(upper))],
            windows(None),
        ),
        RuleScope::App,
    );
    assert_eq!(exe_paths(&spec), vec![upper.to_owned()]);
    assert_eq!(exe_names(&spec), vec!["chrome.exe".to_owned()]);
    assert_eq!(
        prefixes(&spec),
        vec![r"C:\Program Files\Google\Chrome\Application".to_owned()]
    );

    let mixed = rule_spec_from_group(
        &group(
            "id",
            "App",
            Some(r"C:\App\Chrome.exe"),
            vec![process(2, Some(r"C:\Other\chrome.exe"))],
            windows(None),
        ),
        RuleScope::App,
    );
    assert_eq!(exe_paths(&mixed).len(), 2);
    assert_eq!(exe_names(&mixed), vec!["Chrome.exe".to_owned()]);
}

#[test]
fn unix_exe_names_stay_case_sensitive() {
    let spec = rule_spec_from_group(
        &group(
            "id",
            "App",
            Some("/opt/One/Foo"),
            vec![process(2, Some("/opt/Two/foo"))],
            linux(None, None),
        ),
        RuleScope::App,
    );
    assert_eq!(exe_names(&spec), vec!["Foo".to_owned(), "foo".to_owned()]);
}

#[test]
fn empty_paths_and_identity_strings_are_omitted() {
    let spec = rule_spec_from_group(
        &group(
            "id",
            "App",
            Some(""),
            vec![process(1, Some("")), process(2, Some("/opt/app/app"))],
            linux(Some(""), Some("org.foo")),
        ),
        RuleScope::App,
    );
    assert_eq!(
        spec.matchers,
        vec![
            ProcessMatcher::FlatpakId("org.foo".into()),
            ProcessMatcher::ExePath(PathBuf::from("/opt/app/app")),
            ProcessMatcher::ExeName("app".into()),
            ProcessMatcher::PathPrefix(PathBuf::from("/opt/app")),
        ]
    );
}
