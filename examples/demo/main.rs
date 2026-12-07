use eframe::egui;
use procs_core::{
    AppSnapshot, IconData, OwnerKind, ProcessDetails, ProcessInfo, ProcessPlatformMeta,
    ProcsMonitor, SnapshotOptions,
};
use std::cmp::Ordering as StdOrdering;
use std::collections::{HashMap, HashSet};
use std::sync::mpsc;
use std::time::Duration;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1050.0, 680.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Диспетчер задач",
        options,
        Box::new(|_| Ok(Box::new(DemoApp::new()))),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Category {
    Apps,
    Background,
    System,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Name,
    Pid,
    Owner,
    Cpu,
    Memory,
}

#[derive(Clone, Copy)]
enum KillMode {
    Process,
    Tree,
}

#[derive(Clone)]
struct ProcessEntry {
    process: ProcessInfo,
    icon_key: Option<String>,
    category: Category,
    primary: bool,
}

struct DisplayRow {
    entry: ProcessEntry,
    depth: usize,
    has_children: bool,
}

struct DemoApp {
    snapshot: Option<AppSnapshot>,
    receiver: mpsc::Receiver<Result<AppSnapshot, String>>,
    monitor: ProcsMonitor,
    category: Category,
    tree_view: bool,
    search: String,
    sort_column: SortColumn,
    ascending: bool,
    selected: Option<u32>,
    collapsed: HashSet<u32>,
    textures: HashMap<String, egui::TextureHandle>,
    missing_icons: HashSet<String>,
    details_pid: Option<u32>,
    details: Option<ProcessDetails>,
    details_open: bool,
    confirm_kill: Option<KillMode>,
    error: Option<String>,
    notice: Option<String>,
}

impl DemoApp {
    fn new() -> Self {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut monitor = ProcsMonitor::new();
            loop {
                let result = monitor
                    .snapshot(SnapshotOptions::full())
                    .map_err(|error| error.to_string());
                if sender.send(result).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
        Self {
            snapshot: None,
            receiver,
            monitor: ProcsMonitor::new(),
            category: Category::Apps,
            tree_view: false,
            search: String::new(),
            sort_column: SortColumn::Name,
            ascending: true,
            selected: None,
            collapsed: HashSet::new(),
            textures: HashMap::new(),
            missing_icons: HashSet::new(),
            details_pid: None,
            details: None,
            details_open: false,
            confirm_kill: None,
            error: None,
            notice: None,
        }
    }

    fn receive_snapshots(&mut self) -> bool {
        let mut latest = None;
        while let Ok(result) = self.receiver.try_recv() {
            latest = Some(result);
        }
        let Some(result) = latest else {
            return false;
        };
        match result {
            Ok(snapshot) => {
                self.snapshot = Some(snapshot);
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
        true
    }

    fn entries(&self) -> Vec<ProcessEntry> {
        self.snapshot
            .iter()
            .flat_map(|snapshot| &snapshot.apps)
            .flat_map(|app| {
                let primary_pid = app.pids.first().copied();
                let category = match app.owner {
                    OwnerKind::System => Category::System,
                    OwnerKind::CurrentUser | OwnerKind::Mixed if app.is_gui => Category::Apps,
                    _ => Category::Background,
                };
                app.processes.iter().map(move |process| ProcessEntry {
                    primary: Some(process.pid) == primary_pid,
                    process: process.clone(),
                    icon_key: app.icon_key.clone(),
                    category,
                })
            })
            .collect()
    }

    fn rows(&self) -> Vec<DisplayRow> {
        let entries = self.entries();
        let search = self.search.trim().to_lowercase();
        let tree = self.tree_view || !search.is_empty();
        if !tree {
            let mut entries: Vec<ProcessEntry> = entries
                .into_iter()
                .filter(|entry| {
                    entry.category == self.category
                        && (self.category != Category::Apps || entry.primary)
                        && matches_search(&entry.process, &search)
                })
                .collect();
            entries.sort_by(|left, right| self.compare(left, right));
            return entries
                .into_iter()
                .map(|entry| DisplayRow {
                    entry,
                    depth: 0,
                    has_children: false,
                })
                .collect();
        }

        let by_pid: HashMap<u32, usize> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.process.pid, index))
            .collect();
        let mut children = vec![Vec::new(); entries.len()];
        for (index, entry) in entries.iter().enumerate() {
            if entry.category != self.category {
                continue;
            }
            if let Some(parent) = entry.process.ppid.and_then(|pid| by_pid.get(&pid)) {
                if entries[*parent].category == self.category && *parent != index {
                    children[*parent].push(index);
                }
            }
        }

        let mut visible: HashSet<usize> = if search.is_empty() {
            entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.category == self.category)
                .map(|(index, _)| index)
                .collect()
        } else {
            let matched: Vec<usize> = entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| {
                    entry.category == self.category && matches_search(&entry.process, &search)
                })
                .map(|(index, _)| index)
                .collect();
            let mut visible = HashSet::new();
            for index in matched {
                let mut current = Some(index);
                let mut ancestors = HashSet::new();
                while let Some(index) = current {
                    if !ancestors.insert(index) {
                        break;
                    }
                    visible.insert(index);
                    current = entries[index]
                        .process
                        .ppid
                        .and_then(|pid| by_pid.get(&pid))
                        .copied();
                }
                let mut stack = vec![index];
                let mut descendants = HashSet::new();
                while let Some(index) = stack.pop() {
                    if descendants.insert(index) {
                        visible.insert(index);
                        stack.extend(children[index].iter().copied());
                    }
                }
            }
            visible
        };
        visible.retain(|index| entries[*index].category == self.category);

        let mut roots = Vec::new();
        let mut visible_children = vec![Vec::new(); entries.len()];
        for index in visible.iter().copied() {
            let parent = entries[index]
                .process
                .ppid
                .and_then(|pid| by_pid.get(&pid))
                .copied()
                .filter(|parent| visible.contains(parent));
            if let Some(parent) = parent {
                visible_children[parent].push(index);
            } else {
                roots.push(index);
            }
        }
        for children in &mut visible_children {
            children.sort_by(|left, right| self.compare(&entries[*left], &entries[*right]));
        }
        roots.sort_by(|left, right| self.compare(&entries[*left], &entries[*right]));

        let mut rows = Vec::new();
        let mut visited = HashSet::new();
        for root in roots {
            self.append_tree_rows(
                root,
                0,
                &entries,
                &visible_children,
                !search.is_empty(),
                &mut visited,
                &mut rows,
            );
        }
        let mut remaining: Vec<usize> = visible.difference(&visited).copied().collect();
        remaining.sort_by(|left, right| self.compare(&entries[*left], &entries[*right]));
        for root in remaining {
            self.append_tree_rows(
                root,
                0,
                &entries,
                &visible_children,
                !search.is_empty(),
                &mut visited,
                &mut rows,
            );
        }
        rows
    }

    #[allow(clippy::too_many_arguments)]
    fn append_tree_rows(
        &self,
        index: usize,
        depth: usize,
        entries: &[ProcessEntry],
        children: &[Vec<usize>],
        searching: bool,
        visited: &mut HashSet<usize>,
        rows: &mut Vec<DisplayRow>,
    ) {
        if !visited.insert(index) {
            return;
        }
        let pid = entries[index].process.pid;
        let has_children = !children[index].is_empty();
        rows.push(DisplayRow {
            entry: entries[index].clone(),
            depth,
            has_children,
        });
        if has_children && (searching || !self.collapsed.contains(&pid)) {
            for child in &children[index] {
                self.append_tree_rows(
                    *child,
                    depth + 1,
                    entries,
                    children,
                    searching,
                    visited,
                    rows,
                );
            }
        }
    }

    fn compare(&self, left: &ProcessEntry, right: &ProcessEntry) -> StdOrdering {
        let ordering = compare_processes(&left.process, &right.process, self.sort_column);
        if self.ascending {
            ordering
        } else {
            ordering.reverse()
        }
    }

    fn load_icons(&mut self, context: &egui::Context, rows: &[DisplayRow]) {
        let keys: Vec<String> = rows
            .iter()
            .filter_map(|row| row.entry.icon_key.clone())
            .filter(|key| !self.textures.contains_key(key) && !self.missing_icons.contains(key))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for key in keys {
            match self.monitor.get_icon(&key) {
                Ok(Some(icon)) => match decode_icon(icon) {
                    Some(image) => {
                        let texture =
                            context.load_texture(key.clone(), image, egui::TextureOptions::LINEAR);
                        self.textures.insert(key, texture);
                    }
                    None => {
                        self.missing_icons.insert(key);
                    }
                },
                Ok(None) => {
                    self.missing_icons.insert(key);
                }
                Err(error) => {
                    self.error = Some(error.to_string());
                    self.missing_icons.insert(key);
                }
            }
        }
    }

    fn open_details(&mut self, pid: u32) {
        self.details_pid = Some(pid);
        self.details_open = true;
        self.refresh_details();
    }

    fn refresh_details(&mut self) {
        let Some(pid) = self.details_pid else {
            return;
        };
        match self.monitor.process_details(pid) {
            Ok(details) => {
                self.details = Some(details);
                self.error = None;
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn terminate_selected(&mut self, mode: KillMode) {
        let Some(pid) = self.selected else {
            return;
        };
        let pids = match mode {
            KillMode::Process => vec![pid],
            KillMode::Tree => process_tree(pid, &self.entries()),
        };
        let mut terminated = 0;
        let mut errors = Vec::new();
        for pid in pids {
            match self.monitor.terminate_process(pid) {
                Ok(()) => terminated += 1,
                Err(error) => errors.push(format!("{pid}: {error}")),
            }
        }
        if errors.is_empty() {
            self.notice = Some(if terminated == 1 {
                format!("Задача {pid} завершена")
            } else {
                format!("Завершено процессов: {terminated}")
            });
            self.error = None;
        } else {
            self.error = Some(errors.join("; "));
        }
        self.selected = None;
        self.details_open = false;
        self.details = None;
        self.confirm_kill = None;
    }

    fn show_details(&mut self, context: &egui::Context) {
        if !self.details_open {
            return;
        }
        let mut open = self.details_open;
        let title = self
            .details
            .as_ref()
            .map(|details| format!("{} — PID {}", details.process.name, details.process.pid))
            .or_else(|| self.details_pid.map(|pid| format!("Процесс — PID {pid}")))
            .unwrap_or_else(|| "Процесс".to_owned());
        egui::Window::new(title)
            .open(&mut open)
            .resizable(true)
            .default_width(620.0)
            .show(context, |ui| {
                if let Some(details) = &self.details {
                    details_view(ui, details);
                } else {
                    ui.label("Детали недоступны");
                }
                if ui.button("Обновить").clicked() {
                    self.refresh_details();
                }
            });
        self.details_open = open;
    }

    fn show_kill_confirmation(&mut self, context: &egui::Context) {
        let Some(mode) = self.confirm_kill else {
            return;
        };
        let mut open = true;
        let pid = self.selected.unwrap_or_default();
        egui::Window::new("Завершение задачи")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(context, |ui| {
                ui.label(match mode {
                    KillMode::Process => format!("Завершить процесс с PID {pid}?"),
                    KillMode::Tree => format!("Завершить процесс {pid} и все дочерние процессы?"),
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Завершить").clicked() {
                        self.terminate_selected(mode);
                    }
                    if ui.button("Отмена").clicked() {
                        self.confirm_kill = None;
                    }
                });
            });
        if self.confirm_kill.is_some() && !open {
            self.confirm_kill = None;
        }
    }
}

impl eframe::App for DemoApp {
    fn update(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        let refreshed = self.receive_snapshots();
        if refreshed && self.details_open {
            self.refresh_details();
        }
        let rows = self.rows();
        self.load_icons(context, &rows);

        egui::TopBottomPanel::top("toolbar").show(context, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Диспетчер задач");
                ui.add_sized(
                    [250.0, 26.0],
                    egui::TextEdit::singleline(&mut self.search).hint_text("Имя, PID или команда"),
                );
                ui.checkbox(&mut self.tree_view, "Дерево процессов");
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                for (category, title) in [
                    (Category::Apps, "Приложения"),
                    (Category::Background, "Фоновые процессы"),
                    (Category::System, "Системные процессы"),
                ] {
                    if ui
                        .selectable_label(self.category == category, title)
                        .clicked()
                    {
                        self.category = category;
                        self.selected = None;
                    }
                }
            });
        });

        egui::TopBottomPanel::bottom("actions").show(context, |ui| {
            ui.horizontal(|ui| {
                let has_selection = self.selected.is_some();
                if ui
                    .add_enabled(has_selection, egui::Button::new("Завершить"))
                    .clicked()
                {
                    self.confirm_kill = Some(KillMode::Process);
                    self.notice = None;
                }
                if ui
                    .add_enabled(has_selection, egui::Button::new("Завершить дерево"))
                    .clicked()
                {
                    self.confirm_kill = Some(KillMode::Tree);
                    self.notice = None;
                }
                if ui
                    .add_enabled(has_selection, egui::Button::new("Подробнее"))
                    .clicked()
                {
                    if let Some(pid) = self.selected {
                        self.open_details(pid);
                    }
                }
                if let Some(pid) = self.selected {
                    ui.label(format!("PID: {pid}"));
                }
                if let Some(notice) = &self.notice {
                    ui.label(notice);
                }
            });
        });

        egui::CentralPanel::default().show(context, |ui| {
            if let Some(error) = &self.error {
                ui.colored_label(egui::Color32::RED, error);
                ui.add_space(4.0);
            }
            if self.snapshot.is_none() {
                ui.spinner();
                ui.label("Загрузка процессов…");
                context.request_repaint_after(Duration::from_millis(100));
                return;
            }
            ui.label(format!("Процессов: {}", rows.len()));
            ui.add_space(4.0);
            let widths = column_widths(ui.available_width());
            ui.horizontal(|ui| {
                sort_header(ui, self, SortColumn::Name, "Имя", widths[0]);
                sort_header(ui, self, SortColumn::Pid, "PID", widths[1]);
                sort_header(ui, self, SortColumn::Owner, "Пользователь", widths[2]);
                sort_header(ui, self, SortColumn::Cpu, "ЦП", widths[3]);
                sort_header(ui, self, SortColumn::Memory, "Память", widths[4]);
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for row in &rows {
                        show_process_row(ui, self, row, widths);
                    }
                });
        });

        self.show_details(context);
        self.show_kill_confirmation(context);
        context.request_repaint_after(Duration::from_millis(200));
    }
}

fn show_process_row(ui: &mut egui::Ui, app: &mut DemoApp, row: &DisplayRow, widths: [f32; 5]) {
    let process = &row.entry.process;
    let pid = process.pid;
    let selected = app.selected == Some(pid);
    let fill = if selected {
        ui.visuals().selection.bg_fill
    } else {
        egui::Color32::TRANSPARENT
    };
    let response = egui::Frame::new()
        .fill(fill)
        .inner_margin(egui::Margin::symmetric(2, 1))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.allocate_ui_with_layout(
                    egui::vec2(widths[0], 24.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add_space(row.depth as f32 * 16.0);
                        if row.has_children {
                            let arrow = if app.collapsed.contains(&pid) {
                                "▶"
                            } else {
                                "▼"
                            };
                            if ui
                                .add_sized([18.0, 20.0], egui::Button::new(arrow).frame(false))
                                .clicked()
                                && !app.collapsed.remove(&pid)
                            {
                                app.collapsed.insert(pid);
                            }
                        } else {
                            ui.add_space(22.0);
                        }
                        if let Some(key) = &row.entry.icon_key {
                            if let Some(texture) = app.textures.get(key) {
                                ui.add(egui::Image::new((texture.id(), egui::vec2(18.0, 18.0))));
                            } else {
                                ui.allocate_space(egui::vec2(18.0, 18.0));
                            }
                        } else {
                            ui.allocate_space(egui::vec2(18.0, 18.0));
                        }
                        ui.add_sized(
                            [(widths[0] - row.depth as f32 * 16.0 - 52.0).max(20.0), 20.0],
                            egui::Label::new(&process.name).truncate(),
                        );
                    },
                );
                cell(ui, widths[1], pid.to_string());
                cell(
                    ui,
                    widths[2],
                    process
                        .owner
                        .name
                        .clone()
                        .unwrap_or_else(|| owner_label(process.owner.kind).to_owned()),
                );
                cell(
                    ui,
                    widths[3],
                    process
                        .stats
                        .as_ref()
                        .map(|stats| format!("{:.1} %", stats.cpu_usage_percent))
                        .unwrap_or_else(|| "—".to_owned()),
                );
                cell(
                    ui,
                    widths[4],
                    process
                        .stats
                        .as_ref()
                        .map(|stats| format_bytes(stats.memory_rss_bytes))
                        .unwrap_or_else(|| "—".to_owned()),
                );
            });
        })
        .response
        .interact(egui::Sense::click());
    if response.clicked() {
        app.selected = Some(pid);
        app.notice = None;
    }
    if response.double_clicked() {
        app.open_details(pid);
    }
    response.on_hover_text(process.cmdline.join(" "));
}

fn cell(ui: &mut egui::Ui, width: f32, text: String) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 24.0),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            ui.add(egui::Label::new(text).truncate());
        },
    );
}

fn column_widths(available: f32) -> [f32; 5] {
    [180.0_f32.max(available - 470.0), 70.0, 160.0, 80.0, 110.0]
}

fn sort_header(ui: &mut egui::Ui, app: &mut DemoApp, column: SortColumn, title: &str, width: f32) {
    let suffix = if app.sort_column == column {
        if app.ascending {
            " ↑"
        } else {
            " ↓"
        }
    } else {
        ""
    };
    if ui
        .add_sized(
            [width, 24.0],
            egui::Button::new(format!("{title}{suffix}")).frame(false),
        )
        .clicked()
    {
        if app.sort_column == column {
            app.ascending = !app.ascending;
        } else {
            app.sort_column = column;
            app.ascending = true;
        }
    }
}

fn matches_search(process: &ProcessInfo, search: &str) -> bool {
    let search = search.trim().to_lowercase();
    search.is_empty()
        || process.name.to_lowercase().contains(&search)
        || process.pid.to_string().contains(&search)
        || process
            .cmdline
            .iter()
            .any(|argument| argument.to_lowercase().contains(&search))
}

fn compare_processes(left: &ProcessInfo, right: &ProcessInfo, column: SortColumn) -> StdOrdering {
    let ordering = match column {
        SortColumn::Name => left.name.to_lowercase().cmp(&right.name.to_lowercase()),
        SortColumn::Pid => left.pid.cmp(&right.pid),
        SortColumn::Owner => owner_label(left.owner.kind).cmp(owner_label(right.owner.kind)),
        SortColumn::Cpu => cpu(left).total_cmp(&cpu(right)),
        SortColumn::Memory => memory(left).cmp(&memory(right)),
    };
    ordering.then_with(|| left.pid.cmp(&right.pid))
}

fn cpu(process: &ProcessInfo) -> f32 {
    process
        .stats
        .as_ref()
        .map_or(0.0, |stats| stats.cpu_usage_percent)
}

fn memory(process: &ProcessInfo) -> u64 {
    process
        .stats
        .as_ref()
        .map_or(0, |stats| stats.memory_rss_bytes)
}

fn process_tree(root: u32, entries: &[ProcessEntry]) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries {
        if let Some(parent) = entry.process.ppid {
            children.entry(parent).or_default().push(entry.process.pid);
        }
    }
    let mut result = Vec::new();
    let mut stack = vec![root];
    let mut visited = HashSet::new();
    while let Some(pid) = stack.pop() {
        if !visited.insert(pid) {
            continue;
        }
        result.push(pid);
        if let Some(children) = children.get(&pid) {
            stack.extend(children.iter().copied());
        }
    }
    result.reverse();
    result
}

fn details_view(ui: &mut egui::Ui, details: &ProcessDetails) {
    let process = &details.process;
    egui::Grid::new("process_details")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            detail_row(ui, "PID", process.pid.to_string());
            detail_row(ui, "Родительский PID", optional(process.ppid));
            detail_row(
                ui,
                "Пользователь",
                process
                    .owner
                    .name
                    .clone()
                    .unwrap_or_else(|| owner_label(process.owner.kind).to_owned()),
            );
            detail_row(
                ui,
                "ID владельца",
                process.owner.id.clone().unwrap_or_else(|| "—".into()),
            );
            detail_row(ui, "Состояние", format!("{:?}", details.state));
            detail_row(ui, "Запущен (Unix, мс)", optional(details.started_at_ms));
            detail_row(ui, "Потоки", optional(details.thread_count));
            detail_row(ui, "Дескрипторы / handles", optional(details.handle_count));
            detail_row(ui, "ЦП пользователя, мс", optional(details.cpu_user_ms));
            detail_row(ui, "ЦП ядра, мс", optional(details.cpu_kernel_ms));
            detail_row(ui, "Память RSS", optional_bytes(details.memory.rss_bytes));
            detail_row(
                ui,
                "Виртуальная память",
                optional_bytes(details.memory.virtual_bytes),
            );
            detail_row(
                ui,
                "Частная память",
                optional_bytes(details.memory.private_bytes),
            );
            detail_row(
                ui,
                "Пиковая RSS",
                optional_bytes(details.memory.peak_rss_bytes),
            );
            detail_row(ui, "Прочитано", optional_bytes(details.io.read_bytes));
            detail_row(ui, "Записано", optional_bytes(details.io.write_bytes));
            detail_row(ui, "Операции чтения", optional(details.io.read_operations));
            detail_row(ui, "Операции записи", optional(details.io.write_operations));
            detail_row(ui, "Приоритет", optional(details.priority));
            detail_row(
                ui,
                "Дочерние PID",
                if details.children.is_empty() {
                    "—".into()
                } else {
                    details
                        .children
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            );
            match &details.platform {
                ProcessPlatformMeta::Linux(platform) => {
                    detail_row(ui, "UID", optional(platform.uid));
                    detail_row(ui, "GID", optional(platform.gid));
                    detail_row(ui, "Nice", optional(platform.nice));
                    detail_row(
                        ui,
                        "Cgroup",
                        platform.cgroup_unit.clone().unwrap_or_else(|| "—".into()),
                    );
                }
                ProcessPlatformMeta::Windows(platform) => {
                    detail_row(ui, "Session ID", optional(platform.session_id));
                    detail_row(ui, "Priority class", optional(platform.priority_class));
                }
                ProcessPlatformMeta::Macos(platform) => {
                    detail_row(ui, "UID", optional(platform.uid));
                    detail_row(
                        ui,
                        "Bundle ID",
                        platform.bundle_id.clone().unwrap_or_else(|| "—".into()),
                    );
                }
            }
        });
    ui.add_space(8.0);
    ui.label("Исполняемый файл");
    ui.label(
        process
            .exe_path
            .as_ref()
            .map_or_else(|| "—".into(), |path| path.display().to_string()),
    );
    ui.add_space(4.0);
    ui.label("Командная строка");
    ui.add(
        egui::Label::new(if process.cmdline.is_empty() {
            "—".into()
        } else {
            process.cmdline.join(" ")
        })
        .wrap(),
    );
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: String) {
    ui.strong(label);
    ui.label(value);
    ui.end_row();
}

fn optional(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "—".into(), |value| value.to_string())
}

fn optional_bytes(value: Option<u64>) -> String {
    value.map_or_else(|| "—".into(), format_bytes)
}

fn owner_label(owner: OwnerKind) -> &'static str {
    match owner {
        OwnerKind::CurrentUser => "текущий пользователь",
        OwnerKind::OtherUser => "другой пользователь",
        OwnerKind::System => "система",
        OwnerKind::Mixed => "разные владельцы",
        OwnerKind::Unknown => "неизвестно",
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn decode_icon(icon: IconData) -> Option<egui::ColorImage> {
    match icon {
        IconData::Rgba {
            width,
            height,
            bytes,
        } => {
            let expected = usize::try_from(width.checked_mul(height)?.checked_mul(4)?).ok()?;
            (bytes.len() == expected).then(|| {
                egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], &bytes)
            })
        }
        IconData::Png(bytes) => {
            let image = image::load_from_memory(&bytes).ok()?.to_rgba8();
            let size = [image.width() as usize, image.height() as usize];
            Some(egui::ColorImage::from_rgba_unmultiplied(
                size,
                image.as_raw(),
            ))
        }
        IconData::Svg(bytes) => {
            let tree =
                resvg::usvg::Tree::from_data(&bytes, &resvg::usvg::Options::default()).ok()?;
            let size = tree.size().to_int_size();
            let mut pixmap = resvg::tiny_skia::Pixmap::new(size.width(), size.height())?;
            resvg::render(
                &tree,
                resvg::tiny_skia::Transform::default(),
                &mut pixmap.as_mut(),
            );
            Some(egui::ColorImage::from_rgba_unmultiplied(
                [size.width() as usize, size.height() as usize],
                pixmap.data(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use procs_core::{AppGroup, LinuxAppMeta, PlatformMeta, ProcessOwner, ProcessStats};

    fn process(pid: u32, ppid: Option<u32>, name: &str, cpu: f32) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            name: name.into(),
            exe_path: None,
            cmdline: Vec::new(),
            owner: ProcessOwner::default(),
            stats: Some(ProcessStats {
                cpu_usage_percent: cpu,
                memory_rss_bytes: 1024,
            }),
        }
    }

    fn entry(pid: u32, ppid: Option<u32>, name: &str) -> ProcessEntry {
        ProcessEntry {
            process: process(pid, ppid, name, 1.0),
            icon_key: None,
            category: Category::Apps,
            primary: ppid.is_none(),
        }
    }

    #[test]
    fn searches_and_sorts_processes() {
        let editor = process(42, None, "Editor", 4.0);
        assert!(matches_search(&editor, "edit"));
        assert!(matches_search(&editor, "42"));
        assert!(!matches_search(&editor, "browser"));
        let other = process(7, None, "Browser", 8.0);
        assert_eq!(
            compare_processes(&editor, &other, SortColumn::Name),
            StdOrdering::Greater
        );
        assert_eq!(
            compare_processes(&editor, &other, SortColumn::Cpu),
            StdOrdering::Less
        );
    }

    #[test]
    fn terminates_tree_children_first() {
        let entries = vec![
            entry(1, None, "parent"),
            entry(2, Some(1), "child"),
            entry(3, Some(2), "grandchild"),
            entry(4, None, "other"),
        ];
        assert_eq!(process_tree(1, &entries), vec![3, 2, 1]);
        assert_eq!(process_tree(2, &entries), vec![3, 2]);
    }

    #[test]
    fn search_shows_parent_and_matching_subprocesses() {
        let mut app = DemoApp::new();
        app.snapshot = Some(AppSnapshot {
            timestamp_ms: 0,
            os: procs_core::OsKind::Linux,
            apps: vec![AppGroup {
                id: "editor".into(),
                name: "Editor".into(),
                exe_path: None,
                is_gui: true,
                owner: OwnerKind::CurrentUser,
                pids: vec![1, 2, 3],
                processes: vec![
                    process(1, None, "editor", 0.0),
                    process(2, Some(1), "renderer", 0.0),
                    process(3, Some(2), "worker", 0.0),
                ],
                stats: None,
                icon_key: None,
                platform: PlatformMeta::Linux(LinuxAppMeta::default()),
            }],
        });
        assert_eq!(
            app.rows()
                .iter()
                .map(|row| row.entry.process.pid)
                .collect::<Vec<_>>(),
            vec![1]
        );
        app.search = "renderer".into();
        let rows = app.rows();
        assert_eq!(
            rows.iter()
                .map(|row| row.entry.process.pid)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(rows[1].depth, 1);
        assert_eq!(rows[2].depth, 2);
    }

    #[test]
    fn rasterizes_svg_icons() {
        let image = decode_icon(IconData::Svg(
            br##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="#ff0000"/></svg>"##.to_vec(),
        ))
        .unwrap();
        assert_eq!(image.size, [16, 16]);
        assert_eq!(image.pixels[0], egui::Color32::RED);
    }
}
