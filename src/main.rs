#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod artwork;
#[cfg(windows)]
mod desktop_windows;
#[cfg(windows)]
mod queue;

#[cfg(windows)]
mod desktop {
    use crate::{
        artwork::{self, Artwork, TINTS},
        desktop_windows as native, queue,
    };
    use relay_inventory::{Product, setup, trust};
    use slint::{
        CloseRequestResponse, Color, ComponentHandle, Image, Model, ModelRc, SharedString, Timer,
        TimerMode, VecModel,
    };
    use std::{
        cell::{Cell, RefCell},
        env,
        rc::Rc,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    slint::include_modules!();

    type State = Rc<RefCell<Dashboard>>;

    struct Dashboard {
        apps: Vec<Product>,
        pending: Option<(Vec<(usize, bool)>, bool)>,
        picked: [bool; 4],
        info: Option<queue::Snapshot>,
        rows: Rc<VecModel<AppRow>>,
        log: Rc<VecModel<SharedString>>,
        helpers: Rc<VecModel<HelperRow>>,
        stipples: [Image; 4],
        stop: Option<Arc<AtomicBool>>,
        completed: Option<Instant>,
        sources: Result<Vec<trust::Package>, String>,
    }

    impl Dashboard {
        fn refresh(&self, ui: &RelayWindow) {
            let badges = ["Ps", "Ai", "Pr", "Ae"];
            let size = |id: &str| {
                self.sources
                    .as_ref()
                    .ok()
                    .and_then(|packages| packages.iter().find(|p| p.id == id))
                    .map_or(0, |p| p.size)
            };
            let mut total = 0;
            let mut install = false;
            let mut missing_source = false;
            let mut unknown = false;
            let rows = self
                .apps
                .iter()
                .enumerate()
                .map(|(i, app)| {
                    let info = self.info.as_ref().and_then(|s| s.statuses.get(i));
                    let bytes = size(app.id);
                    let installed = info.and_then(|s| s.installed);
                    let unavailable = installed == Some(false) && bytes == 0;
                    if self.picked[i] {
                        unknown |= installed.is_none();
                        missing_source |= unavailable;
                        if installed == Some(false) {
                            install = true;
                            total += bytes;
                        }
                    }
                    let version = if bytes == 0 {
                        format!("2027   /   {}", app.version)
                    } else {
                        format!(
                            "2027   /   {}   ·   {:.1} GiB",
                            app.version,
                            bytes as f64 / 1073741824.0
                        )
                    };
                    AppRow {
                        name: app.name.into(),
                        badge: badges[i].into(),
                        tint: Color::from_argb_encoded(0xff000000 | TINTS[i]),
                        stipple: self.stipples[i].clone(),
                        version: version.into(),
                        status: if unavailable {
                            "Thiếu nguồn tải đã ký"
                        } else {
                            info.map_or("Đang kiểm tra…", |s| s.label.as_str())
                        }
                        .into(),
                        folder: app.root.to_string_lossy().as_ref().into(),
                        picked: self.picked[i],
                        ready: self.info.as_ref().is_some_and(|s| s.problem.is_none())
                            && info.is_some_and(|s| s.installed == Some(true) && !s.gap),
                    }
                })
                .collect::<Vec<_>>();
            let count = self.picked.into_iter().filter(|p| *p).count();
            if self.rows.row_count() != rows.len() {
                self.rows.set_vec(rows);
            } else {
                for (index, row) in rows.into_iter().enumerate() {
                    if self.rows.row_data(index).as_ref() != Some(&row) {
                        self.rows.set_row_data(index, row);
                    }
                }
            }
            ui.set_selected(count as i32);
            ui.set_selection(
                format!("{count} APP   /   {:.1} GiB", total as f64 / 1073741824.0).into(),
            );
            ui.set_can_run(count > 0 && !unknown && !missing_source);
            ui.set_run_label(
                if count == 0 {
                    "Chọn ứng dụng"
                } else if unknown {
                    "Kiểm tra lại thư mục"
                } else if missing_source {
                    "Thiếu nguồn tải"
                } else if install {
                    "Tải và cài đặt"
                } else {
                    "Kiểm tra và áp rule"
                }
                .into(),
            );
            ui.set_can_repair(
                self.info
                    .as_ref()
                    .is_some_and(|s| s.statuses.iter().any(|app| app.gap)),
            );
        }

        fn selection_changed(&mut self, ui: &RelayWindow) {
            self.completed = None;
            ui.set_complete(false);
            ui.set_progress(0.0);
            let count = self.picked.into_iter().filter(|p| *p).count();
            ui.set_stage(if count == 0 {
                "Chọn ứng dụng".into()
            } else {
                format!("Đã chọn {count} ứng dụng").into()
            });
            ui.set_detail("Ứng dụng đã cài sẽ được kiểm tra, không cài lại.".into());
            self.refresh(ui);
        }

        fn log(&self, entry: String) {
            if self.log.row_count() == 150 {
                for index in 0..149 {
                    if let Some(line) = self.log.row_data(index + 1) {
                        self.log.set_row_data(index, line);
                    }
                }
                self.log.set_row_data(149, entry.into());
            } else {
                self.log.push(entry.into());
            }
        }
    }

    fn publish_scan(
        ui: &RelayWindow,
        state: &mut Dashboard,
        result: queue::Result<queue::Snapshot>,
    ) {
        match result {
            Ok(snapshot) => {
                let ready = snapshot
                    .statuses
                    .iter()
                    .filter(|app| {
                        app.installed == Some(true) && !app.gap && snapshot.problem.is_none()
                    })
                    .count();
                let sources = match &state.sources {
                    Ok(packages) => format!("{} nguồn tải đã ký", packages.len()),
                    Err(_) => "Danh mục lỗi · xem Logs".into(),
                };
                let label = match &snapshot.problem {
                    Some(error) => format!("Chưa xác minh firewall: {error}"),
                    None => format!(
                        "{ready}/{} đủ rule · {} tệp trong phạm vi · {sources}",
                        state.apps.len(),
                        snapshot.count
                    ),
                };
                ui.set_status(label.as_str().into());
                state.log(format!(
                    "Quét {:.1} ms · {label}",
                    snapshot.elapsed.as_secs_f64() * 1000.0
                ));
                if let Err(err) = &state.sources {
                    state.log(format!("Danh mục: {err}"));
                }
                for (index, row) in snapshot.helpers.iter().enumerate() {
                    let row = HelperRow {
                        group: row.group.into(),
                        name: row.name.as_str().into(),
                        path: row.path.as_str().into(),
                        inbound: row.inbound.as_str().into(),
                        outbound: row.outbound.as_str().into(),
                    };
                    if let Some(previous) = state.helpers.row_data(index) {
                        if previous != row {
                            state.helpers.set_row_data(index, row);
                        }
                    } else {
                        state.helpers.push(row);
                    }
                }
                while state.helpers.row_count() > snapshot.helpers.len() {
                    state.helpers.remove(state.helpers.row_count() - 1);
                }
                state.info = Some(snapshot);
            }
            Err(err) => {
                ui.set_status(format!("Không quét được: {err}").into());
                state.log(format!("Lỗi quét: {err}"));
                state.info = None;
                while state.helpers.row_count() != 0 {
                    state.helpers.remove(state.helpers.row_count() - 1);
                }
            }
        }
        state.refresh(ui);
    }

    fn scan(ui: &RelayWindow, state: &State) {
        if ui.get_busy() {
            return;
        }
        ui.set_busy(true);
        state.borrow_mut().completed = None;
        ui.set_stage("Đang quét…".into());
        ui.set_detail("Đọc phiên bản và chính sách tường lửa có hiệu lực.".into());
        ui.set_complete(false);
        ui.set_progress(0.0);
        let weak = ui.as_weak();
        let apps = state.borrow().apps.clone();
        let return_to = state.clone();
        // Slint callbacks are Send; the UI-owned state is retrieved in the event loop.
        NEXT.with(|slot| *slot.borrow_mut() = Some(return_to));
        std::thread::spawn(move || {
            let sources = trust::load_catalog(&apps).map_err(|err| err.to_string());
            let snapshot = queue::scan(&apps);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                NEXT.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    let Some(state) = slot.take() else {
                        return;
                    };
                    let mut state = state.borrow_mut();
                    state.sources = sources;
                    let complete = snapshot.as_ref().is_ok_and(|s| s.problem.is_none());
                    publish_scan(&ui, &mut state, snapshot);
                    finish(
                        &ui,
                        &mut state,
                        complete,
                        "Quét hoàn tất",
                        if complete {
                            "Đã đối chiếu phiên bản và rule có hiệu lực."
                        } else {
                            "Không xác minh được chính sách. Xem Logs."
                        },
                    );
                })
            });
        });
    }

    thread_local! { static NEXT: RefCell<Option<State>> = const { RefCell::new(None) }; }

    fn finish(ui: &RelayWindow, state: &mut Dashboard, success: bool, title: &str, details: &str) {
        ui.set_busy(false);
        ui.set_cancellable(false);
        state.stop = None;
        state.completed = success.then(Instant::now);
        ui.set_complete(success);
        ui.set_stage(if success { title } else { "Đã dừng" }.into());
        ui.set_detail(details.into());
        ui.set_progress(if success { 1.0 } else { 0.0 });
    }

    fn begin(ui: &RelayWindow, state: &State, repair_only: bool) {
        if ui.get_busy() || ui.get_closing() || (!repair_only && !ui.get_can_run()) {
            return;
        }
        let mut state = state.borrow_mut();
        let Some(snapshot) = &state.info else {
            return;
        };
        let mut chosen = Vec::new();
        let mut lines = Vec::new();
        let mut install = false;
        for (i, (app, status)) in state.apps.iter().zip(&snapshot.statuses).enumerate() {
            let selected = if repair_only {
                status.gap
            } else {
                state.picked[i]
            };
            if !selected {
                continue;
            }
            chosen.push((i, status.installed == Some(false)));
            let action = if status.installed == Some(false) {
                install = true;
                "Tải và cài"
            } else {
                "Kiểm tra rule"
            };
            lines.push(format!("{action} · {}\n{}", app.name, app.root.display()));
        }
        if lines.is_empty() {
            return;
        }
        if install {
            lines.push("Chỉ cài từ nguồn bạn tin cậy. Chọn đúng thư mục, bỏ qua phần mềm đi kèm và không mở Adobe trước khi kiểm tra xong.".into());
        }
        lines.push("NETNUT sẽ thêm rule chặn Inbound và Outbound còn thiếu, kể cả LAN và helper dùng chung.".into());
        ui.set_needs_rar(install);
        ui.set_rar_folder(
            snapshot
                .winrar
                .as_deref()
                .map_or_else(SharedString::default, |path| {
                    path.to_string_lossy().as_ref().into()
                }),
        );
        ui.set_rar_error(SharedString::default());
        ui.set_confirmation(lines.join("\n\n").into());
        state.pending = Some((chosen, repair_only));
        ui.set_panel(3);
        ui.invoke_focus_panel();
    }

    fn final_check(
        scan: Option<&queue::Snapshot>,
        chosen: &[(usize, bool)],
    ) -> Result<(), &'static str> {
        let scan = scan.ok_or("Lần quét cuối không thành công. Hãy quét lại.")?;
        if scan.problem.is_some() {
            return Err("Chưa xác minh được firewall ở lần quét cuối. Xem Logs rồi quét lại.");
        }
        for &(i, _) in chosen {
            let status = &scan.statuses[i];
            if status.installed != Some(true) {
                return Err("Không xác minh được ứng dụng đã chọn ở lần quét cuối.");
            }
            if status.gap {
                return Err("Lần quét cuối phát hiện thiếu rule cho ứng dụng đã chọn.");
            }
        }
        Ok(())
    }

    #[test]
    fn completion_requires_a_verified_final_scan_of_the_selected_apps() {
        use queue::{Snapshot, Status};
        let row = |installed, gap| Status {
            installed,
            gap,
            label: String::new(),
        };
        let mut scan = Snapshot {
            statuses: vec![row(Some(true), true), row(Some(true), false)],
            helpers: vec![],
            count: 2,
            elapsed: Duration::ZERO,
            problem: None,
            winrar: None,
        };
        let selected = [(1, false)];
        assert!(final_check(Some(&scan), &selected).is_ok());
        assert!(final_check(None, &selected).unwrap_err().contains("quét"));
        scan.problem = Some("WMI".into());
        assert!(
            final_check(Some(&scan), &selected)
                .unwrap_err()
                .contains("xác minh")
        );
        scan.problem = None;
        assert!(
            final_check(Some(&scan), &[(0, false), (1, true)])
                .unwrap_err()
                .contains("thiếu rule")
        );
        for state in [None, Some(false)] {
            scan.statuses[1].installed = state;
            assert!(
                final_check(Some(&scan), &selected)
                    .unwrap_err()
                    .contains("ứng dụng")
            );
        }
    }

    fn start_queue(ui: &RelayWindow, state: &State) {
        if ui.get_busy() || ui.get_closing() || ui.get_panel() != 3 {
            return;
        }
        let winrar = state.borrow().info.as_ref().and_then(|s| s.winrar.clone());
        if ui.get_needs_rar() && (winrar.is_none() || !ui.get_rar_error().is_empty()) {
            return;
        }
        let Some((chosen, repair_only)) = state.borrow_mut().pending.take() else {
            return;
        };
        ui.set_panel(0);
        let owner = native::hwnd(ui.window()) as usize;
        let weak = ui.as_weak();
        let cancel = Arc::new(AtomicBool::new(false));
        let apps = state.borrow().apps.clone();
        {
            let mut state = state.borrow_mut();
            state.stop = Some(cancel.clone());
            state.completed = None;
        }
        NEXT.with(|slot| *slot.borrow_mut() = Some(state.clone()));
        ui.set_busy(true);
        ui.set_cancellable(true);
        ui.set_complete(false);
        std::thread::spawn(move || {
            let result = queue::run(
                &chosen,
                winrar.as_deref(),
                repair_only,
                &apps,
                cancel,
                |progress| {
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        if progress.log {
                            NEXT.with(|slot| {
                                if let Some(state) = slot.borrow().as_ref() {
                                    state
                                        .borrow()
                                        .log(format!("{} · {}", progress.stage, progress.detail));
                                }
                            });
                        }
                        ui.set_stage(progress.stage.into());
                        ui.set_detail(progress.detail.into());
                        ui.set_progress(progress.ratio);
                    });
                },
                |app| {
                    native::confirm(
                        owner as _,
                        &format!(
                            "Sau khi đóng hẳn trình cài {}, hãy xác nhận kết quả. Chọn Có nếu cài xong và không cần khởi động lại; chọn Không nếu đã hủy hoặc cần khởi động lại.",
                            app.name
                        ),
                    )
                },
            );
            let snapshot = queue::scan(&apps);
            let _ = weak.upgrade_in_event_loop(move |ui| {
                NEXT.with(|slot| {
                    let Some(state) = slot.borrow_mut().take() else {
                        return;
                    };
                    let mut state = state.borrow_mut();
                    publish_scan(&ui, &mut state, snapshot);
                    let outcome = result.map_err(|e| e.to_string()).and_then(|_| {
                        final_check(state.info.as_ref(), &chosen).map_err(str::to_owned)
                    });
                    if let Err(message) = outcome {
                        state.log(format!("Dừng: {message}"));
                        finish(&ui, &mut state, false, "", &message);
                    } else {
                        state.picked.fill(false);
                        state.refresh(&ui);
                        finish(
                            &ui,
                            &mut state,
                            true,
                            "Hoàn tất",
                            "Đã xác minh đủ rule Inbound và Outbound cho các ứng dụng đã chọn.",
                        );
                    }
                })
            });
        });
    }

    fn connect(ui: &RelayWindow, state: &State) {
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_scan(move || {
            if let Some(ui) = weak.upgrade() {
                scan(&ui, &state_);
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_pick(move |index| {
            if let Some(ui) = weak.upgrade() {
                let mut state = state_.borrow_mut();
                if let Some(val) = state.picked.get_mut(index as usize) {
                    *val = !*val;
                    state.selection_changed(&ui);
                }
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_pick_all(move || {
            if let Some(ui) = weak.upgrade() {
                let mut state = state_.borrow_mut();
                let pick = !state.picked.iter().all(|v| *v);
                state.picked.fill(pick);
                state.selection_changed(&ui);
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_folder(move |index| {
            if let Some(ui) = weak.upgrade() {
                let result = (|| -> queue::Result<bool> {
                    let Some(path) = native::folder(native::hwnd(ui.window()))? else {
                        return Ok(false);
                    };
                    let mut state = state_.borrow_mut();
                    state
                        .apps
                        .get_mut(index as usize)
                        .ok_or("Ứng dụng không hợp lệ.")?
                        .set_root(path)?;
                    state.info = None;
                    state.refresh(&ui);
                    Ok(true)
                })();
                match result {
                    Ok(true) => scan(&ui, &state_),
                    Ok(false) => {}
                    Err(err) => ui.set_status(err.to_string().into()),
                }
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_begin(move |repair| {
            if let Some(ui) = weak.upgrade() {
                begin(&ui, &state_, repair);
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_choose_rar(move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let selected = (|| -> queue::Result<_> {
                let Some(dir) = native::folder(native::hwnd(ui.window()))? else {
                    return Ok(None);
                };
                setup::rar_in(&dir)?;
                Ok(Some(dir))
            })();
            match selected {
                Ok(None) => return,
                Ok(Some(dir)) => {
                    ui.set_rar_folder(dir.to_string_lossy().as_ref().into());
                    ui.set_rar_error(SharedString::default());
                    if let Some(scan) = &mut state_.borrow_mut().info {
                        scan.winrar = Some(dir);
                    }
                }
                Err(err) => {
                    state_.borrow().log(format!("WinRAR: {err}"));
                    ui.set_rar_error(
                        "Không tìm thấy Rar.exe hợp lệ. Chọn lại thư mục WinRAR.".into(),
                    );
                }
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_proceed(move || {
            if let Some(ui) = weak.upgrade() {
                start_queue(&ui, &state_);
            }
        });
        let weak = ui.as_weak();
        let state_ = state.clone();
        ui.on_cancel(move || {
            if let Some(ui) = weak.upgrade() {
                if let Some(stop) = &state_.borrow().stop {
                    stop.store(true, Ordering::Relaxed);
                    ui.set_status("Đang chờ dừng ở bước an toàn…".into());
                }
            }
        });
    }

    pub fn run() -> Result<(), slint::PlatformError> {
        let ui = RelayWindow::new()?;
        let state = Rc::new(RefCell::new(Dashboard {
            apps: Vec::new(),
            pending: None,
            picked: [false; 4],
            info: None,
            rows: Rc::new(VecModel::default()),
            log: Rc::new(VecModel::default()),
            helpers: Rc::new(VecModel::default()),
            stipples: TINTS.map(|tint| artwork::stipple(tint, 45, 180, 32, true)),
            stop: None,
            completed: None,
            sources: Ok(Vec::new()),
        }));
        {
            let state = state.borrow();
            ui.set_apps(ModelRc::from(state.rows.clone()));
            ui.set_helpers(ModelRc::from(state.helpers.clone()));
            ui.set_logs(ModelRc::from(state.log.clone()));
        }
        connect(&ui, &state);
        let weak = ui.as_weak();
        let (auth, auth_results) = std::sync::mpsc::channel();
        ui.on_unlock(move |password| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if ui.get_busy() {
                return;
            }
            if password.as_str() != "minh2908" {
                ui.set_login_error("Mật khẩu không đúng.".into());
                ui.invoke_focus_lock();
                return;
            }
            ui.set_busy(true);
            ui.set_login_error("Đang mở…".into());
            let auth = auth.clone();
            std::thread::spawn(move || {
                let _ = auth.send(queue::apps());
            });
        });
        let enabled = native::motion_enabled();
        ui.set_motion(enabled);
        if enabled {
            ui.set_brand_veil(artwork::dissolve(40, 40, 0.0, false));
        }
        ui.show()?;
        let focus = ui.as_weak();
        Timer::single_shot(Duration::ZERO, move || {
            if let Some(ui) = focus.upgrade() {
                ui.invoke_focus_lock();
            }
        });
        let handle = native::hwnd(ui.window());
        native::icon(handle);
        ui.set_footer_art(artwork::stipple(0xc4f26c, 110, 440, 3, true));
        ui.set_divider_art(artwork::stipple(0xa3b0a3, 100, 210, 1, false));
        ui.set_sweep_art(artwork::stipple(0xdeff9a, 255, 24, 8, true));
        let badges = Rc::new(VecModel::from(
            (0..4)
                .map(|i| artwork::badge(i, 0.0, 0.0))
                .collect::<Vec<_>>(),
        ));
        ui.set_badges(ModelRc::from(badges.clone()));
        let closing = Rc::new(Cell::new(None::<Instant>));
        let close = closing.clone();
        let weak = ui.as_weak();
        ui.window().on_close_requested(move || {
            if weak.upgrade().is_some_and(|ui| ui.get_busy()) {
                return CloseRequestResponse::KeepWindowShown;
            }
            if !enabled {
                let _ = slint::quit_event_loop();
                return CloseRequestResponse::HideWindow;
            }
            if close.get().is_none() {
                close.set(Some(Instant::now()));
                if let Some(ui) = weak.upgrade() {
                    ui.set_closing(true);
                }
            }
            CloseRequestResponse::KeepWindowShown
        });
        let art = Artwork::new();
        ui.set_art(art.draw(0.0, false, 0.0, if enabled { 0.2 } else { 1.0 }));
        let timer = Timer::default();
        let weak = ui.as_weak();
        let start = Instant::now();
        let state_ = state.clone();
        let mut last = Instant::now();
        let mut idle_complete = false;
        let mut current_view = (false, 0);
        let mut entered = None::<Instant>;
        let mut veil_active = false;
        let mut revealing_brand = enabled;
        let mut last_art = None::<Instant>;
        let mut hover = [0.0_f32; 4];
        timer.start(
            TimerMode::Repeated,
            Duration::from_millis(if enabled { 17 } else { 85 }),
            move || {
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                if let Ok(result) = auth_results.try_recv() {
                    ui.set_busy(false);
                    match result {
                        Ok(apps) => {
                            state_.borrow_mut().apps = apps.into();
                            ui.set_login_error(SharedString::default());
                            state_.borrow().refresh(&ui);
                            ui.set_unlocked(true);
                            ui.invoke_scan();
                        }
                        Err(err) => {
                            ui.set_login_error(err.to_string().into());
                            ui.invoke_focus_lock();
                        }
                    }
                }
                let close = closing
                    .get()
                    .map(|at| at.elapsed().as_secs_f32() / 0.28)
                    .unwrap_or(0.0);
                if close >= 1.0 {
                    let _ = slint::quit_event_loop();
                    return;
                }
                if ui.window().is_minimized() {
                    return;
                }
                let active = unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() == handle
                };
                if enabled
                    && !active
                    && close == 0.0
                    && last.elapsed()
                        < Duration::from_millis(if entered.is_some() { 24 } else { 55 })
                {
                    return;
                }
                last = Instant::now();
                let done = state_
                    .borrow()
                    .completed
                    .map(|at| {
                        if enabled {
                            (at.elapsed().as_secs_f32() / 0.8).min(1.0)
                        } else {
                            1.0
                        }
                    })
                    .unwrap_or(0.0);
                if !enabled && !ui.get_busy() && (done == 1.0) == idle_complete {
                    return;
                }
                idle_complete = done == 1.0;
                let t = if enabled {
                    start.elapsed().as_secs_f32()
                } else {
                    0.0
                };
                let reveal = if enabled {
                    1.0 - 0.9 * (1.0 - (t / 0.65).min(1.0)).powi(2)
                } else {
                    1.0
                };
                if enabled {
                    if revealing_brand {
                        revealing_brand = t < 0.65;
                        ui.set_brand_veil(if revealing_brand {
                            artwork::dissolve(40, 40, t / 0.65, false)
                        } else {
                            Image::default()
                        });
                    }
                    if close > 0.0 {
                        ui.set_exit_progress(close);
                    }
                    let view = (ui.get_unlocked(), ui.get_panel());
                    if view != current_view {
                        entered = (view.1 != 0 || !current_view.0).then(Instant::now);
                        current_view = view;
                    }
                    let transition = entered.map(|at| {
                        at.elapsed().as_secs_f32() / if current_view.1 == 0 { 0.45 } else { 0.20 }
                    });
                    if close > 0.0 || transition.is_some_and(|t| t < 1.0) {
                        ui.set_veil(artwork::dissolve(
                            ui.get_shell_width(),
                            ui.get_shell_height() - if close > 0.0 { 0 } else { 134 },
                            if close > 0.0 {
                                close
                            } else {
                                transition.unwrap()
                            },
                            close > 0.0,
                        ));
                        veil_active = true;
                    } else if veil_active {
                        ui.set_veil(Image::default());
                        entered = None;
                        veil_active = false;
                    }
                }
                if ui.get_panel() == 0
                    && (last_art.is_none_or(|at| at.elapsed() >= Duration::from_millis(50))
                        || !enabled)
                {
                    last_art = Some(Instant::now());
                    ui.set_phase(t);
                    ui.set_art(art.draw(t, ui.get_busy(), done, reveal));
                    if enabled && ui.get_unlocked() {
                        for (i, value) in hover.iter_mut().enumerate() {
                            let step = if ui.get_hover_row() == i as i32 {
                                0.25
                            } else {
                                -0.25
                            };
                            *value = (*value + step).clamp(0.0, 1.0);
                            badges.set_row_data(i, artwork::badge(i, t, *value));
                        }
                    }
                }
            },
        );
        slint::run_event_loop()
    }
}

#[cfg(windows)]
fn main() -> Result<(), slint::PlatformError> {
    let mut args = std::env::args_os().skip(1);
    if let Some(first) = args.next() {
        if first != "--repair" {
            std::process::exit(2);
        }
        let (Some(id), Some(path), None) = (args.next(), args.next(), args.next()) else {
            std::process::exit(2);
        };
        let result = id
            .to_str()
            .ok_or_else(|| -> Box<dyn std::error::Error + Send + Sync> {
                "ID không hợp lệ".into()
            })
            .and_then(|id| queue::repair_worker(id, path.into()));
        if let Err(error) = result {
            let message = desktop_windows::wide(error.to_string());
            let title = desktop_windows::wide("NETNUT / Lỗi firewall");
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                    std::ptr::null_mut(),
                    message.as_ptr(),
                    title.as_ptr(),
                    0x10,
                );
            }
            std::process::exit(1);
        }
        return Ok(());
    }
    desktop::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("NETNUT requires Windows.");
}
