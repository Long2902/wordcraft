//! In-app auto-updater UI & service contract (WASM-safe).
//!
//! All network requests, file downloads, SHA-256 verification and installer launches live in the
//! desktop host (`apps/wordcraft/src/updater.rs`) and are injected through
//! [`crate::Services::updater`]. When [`crate::Services::updater`] is `None` (web builds or tests
//! using `Services::default()`), nothing is drawn in the top chrome or About dialog.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::{Color32, Margin, RichText, Stroke, Ui};
use serde_json::json;

use crate::theme::{Tokens, semibold};
use crate::{WordApp, i18n, widgets};

/// How the running desktop binary was installed (controls asset selection and install strategy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallKind {
    WindowsMsi,
    WindowsPortable,
    MacOsDmg,
    LinuxAppImage,
    LinuxManual,
}

impl InstallKind {
    /// Whether applying an update requires closing the running application.
    pub fn closes_app(self) -> bool {
        matches!(self, InstallKind::WindowsMsi | InstallKind::WindowsPortable | InstallKind::LinuxAppImage)
    }
}

/// Metadata describing an available release newer than the running version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    /// Clean version string without leading `v`, e.g. `"0.10.0"`.
    pub version: String,
    /// Release tag as published on GitHub, e.g. `"v0.10.0"`.
    pub tag_name: String,
    /// Release page URL on GitHub.
    pub html_url: String,
    /// Release notes body (may be empty).
    pub notes: String,
    /// Direct download URL for the matching asset, if one exists for this platform/install kind.
    pub asset_url: Option<String>,
    /// File name of the matching release asset.
    pub asset_name: Option<String>,
    /// Expected asset size in bytes, if reported by the release API.
    pub asset_size: Option<u64>,
    /// Direct download URL of `SHA256SUMS.txt` in the release, if present.
    pub checksums_url: Option<String>,
    /// Detected install kind of the running application.
    pub install_kind: InstallKind,
}

/// Asynchronous events streamed from the host updater worker back to [`UpdateUi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    UpToDate { current: String },
    Available(UpdateInfo),
    Progress { downloaded: u64, total: Option<u64> },
    ReadyToInstall { info: UpdateInfo, file: PathBuf, expected_sha256: String },
    Error(String),
}

/// Host-supplied updater callbacks injected via [`crate::Services::updater`].
pub struct UpdaterService {
    /// Spawn a background check for a newer GitHub Release.
    pub check: Box<dyn Fn(egui::Context) -> Receiver<UpdateEvent>>,
    /// Spawn a background download (and checksum verification) for the selected release asset.
    pub download: Box<dyn Fn(UpdateInfo, egui::Context) -> Receiver<UpdateEvent>>,
    /// Launch the downloaded installer / swap helper after re-verifying `expected_sha256`.
    ///
    /// Returns `Ok(true)` when the application should exit so the installer or helper script can
    /// replace the running binary, or `Ok(false)` when an external package/page was merely opened.
    pub apply: Box<dyn Fn(&UpdateInfo, &Path, &str) -> Result<bool, String>>,
    /// Running application version string.
    pub current_version: String,
    /// Detected installation kind.
    pub install_kind: InstallKind,
}

/// Current state of the in-app updater UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate,
    Available(UpdateInfo),
    Downloading {
        info: UpdateInfo,
        downloaded: u64,
        total: Option<u64>,
    },
    ReadyToInstall {
        info: UpdateInfo,
        file: PathBuf,
        expected_sha256: String,
    },
    Error(String),
}

/// Per-window updater state held by [`WordApp`].
#[derive(Default)]
pub struct UpdateUi {
    pub status: UpdateStatus,
    /// Version whose top banner the user dismissed for this session.
    pub dismissed_version: Option<String>,
    /// Whether the inline unsaved-changes confirmation is showing before restart/install.
    pub confirm_unsaved: bool,
    /// Whether an error should also surface in the top banner (true for banner-initiated downloads/apply).
    banner_error: bool,
    /// True while a silent startup check is running (errors and up-to-date stay invisible).
    silent_check: bool,
    /// Deferred silent startup check kicked off on the first `poll` once `egui::Context` exists.
    pending_startup_check: bool,
    /// Active background receiver for check or download events.
    rx: Option<Receiver<UpdateEvent>>,
}

impl UpdateUi {
    /// Schedule a silent startup update check (begins on the next [`UpdateUi::poll`]).
    pub fn trigger_startup_check(&mut self) {
        self.pending_startup_check = true;
    }

    /// Start checking for updates through `service`.
    pub fn start_check(&mut self, service: &UpdaterService, ctx: &egui::Context, silent: bool) {
        if matches!(self.status, UpdateStatus::Checking | UpdateStatus::Downloading { .. }) {
            return;
        }
        self.silent_check = silent;
        self.confirm_unsaved = false;
        self.banner_error = false;
        self.status = UpdateStatus::Checking;
        self.rx = Some((service.check)(ctx.clone()));
        ctx.request_repaint();
    }

    /// Start downloading `info`'s release asset through `service`.
    pub fn start_download(&mut self, service: &UpdaterService, info: UpdateInfo, ctx: &egui::Context) {
        if matches!(self.status, UpdateStatus::Downloading { .. }) {
            return;
        }
        self.silent_check = false;
        self.confirm_unsaved = false;
        self.banner_error = true;
        let total = info.asset_size;
        self.status = UpdateStatus::Downloading { info: info.clone(), downloaded: 0, total };
        self.rx = Some((service.download)(info, ctx.clone()));
        ctx.request_repaint();
    }

    /// Drain background events from the active worker and start a pending startup check.
    pub fn poll(&mut self, service: Option<&UpdaterService>, ctx: &egui::Context) {
        if self.pending_startup_check {
            self.pending_startup_check = false;
            if let Some(svc) = service {
                self.start_check(svc, ctx, true);
            }
        }
        let Some(rx) = self.rx.take() else { return };
        let mut keep = true;
        loop {
            match rx.try_recv() {
                Ok(event) => match event {
                    UpdateEvent::UpToDate { .. } => {
                        self.status = if self.silent_check { UpdateStatus::Idle } else { UpdateStatus::UpToDate };
                        self.silent_check = false;
                        self.banner_error = false;
                        keep = false;
                        break;
                    }
                    UpdateEvent::Available(info) => {
                        if !self.silent_check {
                            self.dismissed_version = None;
                        }
                        self.status = UpdateStatus::Available(info);
                        self.silent_check = false;
                        self.banner_error = false;
                        keep = false;
                        break;
                    }
                    UpdateEvent::Progress { downloaded, total } => {
                        if let UpdateStatus::Downloading { info, .. } = &self.status {
                            self.status = UpdateStatus::Downloading { info: info.clone(), downloaded, total };
                        }
                    }
                    UpdateEvent::ReadyToInstall { info, file, expected_sha256 } => {
                        self.dismissed_version = None;
                        self.status = UpdateStatus::ReadyToInstall { info, file, expected_sha256 };
                        self.confirm_unsaved = false;
                        self.silent_check = false;
                        self.banner_error = false;
                        keep = false;
                        break;
                    }
                    UpdateEvent::Error(msg) => {
                        if self.silent_check {
                            log::debug!("startup update check failed: {msg}");
                            self.status = UpdateStatus::Idle;
                            self.banner_error = false;
                        } else {
                            self.status = UpdateStatus::Error(msg);
                        }
                        self.silent_check = false;
                        keep = false;
                        break;
                    }
                },
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if matches!(self.status, UpdateStatus::Checking | UpdateStatus::Downloading { .. }) {
                        if self.silent_check {
                            self.status = UpdateStatus::Idle;
                            self.banner_error = false;
                        } else {
                            self.status = UpdateStatus::Error(tl!("Update check stopped unexpectedly.").to_string());
                        }
                    }
                    self.silent_check = false;
                    keep = false;
                    break;
                }
            }
        }
        if keep {
            self.rx = Some(rx);
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    /// Whether the top update banner should be drawn in the current state.
    fn should_show_banner(&self) -> bool {
        match &self.status {
            UpdateStatus::Available(info) => self.dismissed_version.as_deref() != Some(info.version.as_str()),
            UpdateStatus::Downloading { .. } => true,
            UpdateStatus::ReadyToInstall { info, .. } => self.dismissed_version.as_deref() != Some(info.version.as_str()),
            UpdateStatus::Error(_) => self.banner_error,
            UpdateStatus::Idle | UpdateStatus::Checking | UpdateStatus::UpToDate => false,
        }
    }
}

/// Deferred UI action triggered inside banner/dialog closures to avoid overlapping borrows of `app`.
enum Action {
    Check,
    Download(UpdateInfo),
    RequestInstall(UpdateInfo, PathBuf, String),
    SaveAndUpdate(UpdateInfo, PathBuf, String),
    DiscardAndUpdate(UpdateInfo, PathBuf, String),
    CancelConfirm,
    Dismiss(Option<String>),
    OpenUrl(String),
}

fn has_unsaved_work(app: &WordApp) -> bool {
    app.session.dirty || app.save_unconfirmed() || crate::panes::has_comment_drafts(app)
}

fn apply_update(app: &mut WordApp, info: &UpdateInfo, file: &Path, expected_sha256: &str) {
    let result = match app.services.updater.as_ref() {
        Some(service) => (service.apply)(info, file, expected_sha256),
        None => return,
    };
    match result {
        Ok(should_quit) => {
            app.update_ui.confirm_unsaved = false;
            app.update_ui.banner_error = false;
            if should_quit {
                app.session.dirty = false;
                app.quit_requested = true;
            } else {
                app.status(tl!("Update installer opened.").to_string());
                app.update_ui.dismissed_version = Some(info.version.clone());
            }
        }
        Err(err) => {
            app.update_ui.confirm_unsaved = false;
            app.update_ui.banner_error = true;
            app.update_ui.status = UpdateStatus::Error(err.clone());
            app.status(i18n::fmt(tl!("Update failed: {error}"), &[("error", &err)]));
        }
    }
}

fn handle_action(app: &mut WordApp, ctx: &egui::Context, action: Action) {
    match action {
        Action::Check => {
            if let Some(service) = app.services.updater.as_ref() {
                app.update_ui.start_check(service, ctx, false);
            }
        }
        Action::Download(info) => {
            if let Some(service) = app.services.updater.as_ref() {
                app.update_ui.start_download(service, info, ctx);
            }
        }
        Action::RequestInstall(info, file, expected_sha256) => {
            if info.install_kind.closes_app() && has_unsaved_work(app) {
                app.update_ui.confirm_unsaved = true;
            } else {
                apply_update(app, &info, &file, &expected_sha256);
            }
        }
        Action::SaveAndUpdate(info, file, expected_sha256) => {
            let saved = app.run("file.save", json!({}));
            if saved.is_ok() && !has_unsaved_work(app) {
                apply_update(app, &info, &file, &expected_sha256);
            } else {
                // Save As dialog opened or save failed: leave update ready so the user can retry once saved.
                app.update_ui.confirm_unsaved = false;
            }
        }
        Action::DiscardAndUpdate(info, file, expected_sha256) => {
            apply_update(app, &info, &file, &expected_sha256);
        }
        Action::CancelConfirm => {
            app.update_ui.confirm_unsaved = false;
        }
        Action::Dismiss(version) => {
            app.update_ui.confirm_unsaved = false;
            app.update_ui.banner_error = false;
            if let Some(v) = version {
                app.update_ui.dismissed_version = Some(v);
            } else if matches!(app.update_ui.status, UpdateStatus::Error(_)) {
                app.update_ui.status = UpdateStatus::Idle;
            }
        }
        Action::OpenUrl(url) => {
            ctx.open_url(egui::OpenUrl::new_tab(url));
        }
    }
}

fn progress_text(version: &str, downloaded: u64, total: Option<u64>) -> (String, Option<f32>) {
    match total.filter(|&t| t > 0) {
        Some(t) => {
            let frac = (downloaded as f64 / t as f64).clamp(0.0, 1.0) as f32;
            let pct = (frac * 100.0).round() as u32;
            let pct_s = pct.to_string();
            (i18n::fmt(tl!("Downloading DuyLong Word {version}… {pct}%"), &[("version", version), ("pct", &pct_s)]), Some(frac))
        }
        None => (i18n::fmt(tl!("Downloading DuyLong Word {version}…"), &[("version", version)]), None),
    }
}

/// Top notification banner drawn directly below the ribbon.
///
/// Never renders when `Services::default()` (`app.services.updater.is_none()`), in Focus Mode, or
/// in Backstage.
pub fn show_banner(app: &mut WordApp, ui: &mut Ui) {
    if app.services.updater.is_none() || app.session.view.focus_mode || app.ui.backstage {
        return;
    }
    if !app.update_ui.should_show_banner() {
        return;
    }
    let ctx = ui.ctx().clone();
    let t = Tokens::get(&ctx);
    let bg = if t.dark { Color32::from_rgb(0x1E, 0x29, 0x42) } else { Color32::from_rgb(0xED, 0xF2, 0xFF) };
    let status = app.update_ui.status.clone();
    let confirm_unsaved = app.update_ui.confirm_unsaved;
    let mut action: Option<Action> = None;

    egui::Panel::top("duylong_update_banner")
        .resizable(false)
        .frame(egui::Frame::NONE.fill(bg).inner_margin(Margin::symmetric(12, 6)).stroke(Stroke::new(1.0, t.border)))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| match &status {
                UpdateStatus::Available(info) => {
                    ui.label(
                        RichText::new(i18n::fmt(tl!("DuyLong Word {version} is available."), &[("version", &info.version)])).font(semibold(13.0)),
                    );
                    if info.asset_url.is_some() {
                        if ui.add(widgets::primary_button(ui, tl!("Update now"))).clicked() {
                            action = Some(Action::Download(info.clone()));
                        }
                    } else if !info.html_url.is_empty() && ui.add(widgets::primary_button(ui, tl!("Open download page"))).clicked() {
                        action = Some(Action::OpenUrl(info.html_url.clone()));
                    }
                    if !info.html_url.is_empty() && ui.button(tl!("Release notes")).clicked() {
                        action = Some(Action::OpenUrl(info.html_url.clone()));
                    }
                    if ui.button(tl!("Later")).clicked() {
                        action = Some(Action::Dismiss(Some(info.version.clone())));
                    }
                }
                UpdateStatus::Downloading { info, downloaded, total } => {
                    let (label, frac) = progress_text(&info.version, *downloaded, *total);
                    ui.spinner();
                    ui.label(RichText::new(label).font(semibold(13.0)));
                    if let Some(f) = frac {
                        ui.add(egui::ProgressBar::new(f).desired_width(140.0));
                    }
                }
                UpdateStatus::ReadyToInstall { info, file, expected_sha256 } => {
                    if confirm_unsaved {
                        ui.label(RichText::new(tl!("You have unsaved changes. Save before updating?")).font(semibold(13.0)));
                        if ui.add(widgets::primary_button(ui, tl!("Save & Update"))).clicked() {
                            action = Some(Action::SaveAndUpdate(info.clone(), file.clone(), expected_sha256.clone()));
                        }
                        if ui.button(tl!("Discard & Update")).clicked() {
                            action = Some(Action::DiscardAndUpdate(info.clone(), file.clone(), expected_sha256.clone()));
                        }
                        if ui.button(tl!("Cancel")).clicked() {
                            action = Some(Action::CancelConfirm);
                        }
                    } else {
                        ui.label(
                            RichText::new(i18n::fmt(tl!("DuyLong Word {version} is ready to install."), &[("version", &info.version)]))
                                .font(semibold(13.0)),
                        );
                        if ui.add(widgets::primary_button(ui, tl!("Restart & Install"))).clicked() {
                            action = Some(Action::RequestInstall(info.clone(), file.clone(), expected_sha256.clone()));
                        }
                        if ui.button(tl!("Later")).clicked() {
                            action = Some(Action::Dismiss(Some(info.version.clone())));
                        }
                    }
                }
                UpdateStatus::Error(err) => {
                    ui.label(RichText::new(i18n::fmt(tl!("Update failed: {error}"), &[("error", err)])).color(ui.visuals().error_fg_color));
                    if ui.button(tl!("Check for Updates")).clicked() {
                        action = Some(Action::Check);
                    }
                    if ui.button(tl!("Dismiss")).clicked() {
                        action = Some(Action::Dismiss(None));
                    }
                }
                UpdateStatus::Idle | UpdateStatus::Checking | UpdateStatus::UpToDate => {}
            });
        });

    if let Some(act) = action {
        handle_action(app, &ctx, act);
    }
}

/// Update controls rendered inside the About dialog when `app.services.updater.is_some()`.
pub fn about_controls(app: &mut WordApp, ui: &mut Ui) {
    if app.services.updater.is_none() {
        return;
    }
    let ctx = ui.ctx().clone();
    let status = app.update_ui.status.clone();
    let confirm_unsaved = app.update_ui.confirm_unsaved;
    let mut action: Option<Action> = None;

    ui.add_space(8.0);
    ui.separator();
    ui.add_space(6.0);
    ui.label(RichText::new(tl!("Updates")).font(semibold(14.0)));
    ui.add_space(4.0);
    ui.checkbox(&mut app.ui.auto_check_updates, tl!("Automatically check for updates on startup"));
    ui.add_space(6.0);

    ui.horizontal_wrapped(|ui| match &status {
        UpdateStatus::Idle => {
            if ui.button(tl!("Check for Updates")).clicked() {
                action = Some(Action::Check);
            }
        }
        UpdateStatus::Checking => {
            ui.spinner();
            ui.label(tl!("Checking for updates…"));
        }
        UpdateStatus::UpToDate => {
            ui.label(tl!("You're up to date."));
            if ui.button(tl!("Check for Updates")).clicked() {
                action = Some(Action::Check);
            }
        }
        UpdateStatus::Available(info) => {
            ui.label(i18n::fmt(tl!("Version {version} is available."), &[("version", &info.version)]));
            if info.asset_url.is_some() {
                if ui.add(widgets::primary_button(ui, tl!("Update now"))).clicked() {
                    action = Some(Action::Download(info.clone()));
                }
            } else if !info.html_url.is_empty() && ui.add(widgets::primary_button(ui, tl!("Open download page"))).clicked() {
                action = Some(Action::OpenUrl(info.html_url.clone()));
            }
            if !info.html_url.is_empty() && ui.button(tl!("Release notes")).clicked() {
                action = Some(Action::OpenUrl(info.html_url.clone()));
            }
        }
        UpdateStatus::Downloading { info, downloaded, total } => {
            let (label, frac) = progress_text(&info.version, *downloaded, *total);
            ui.spinner();
            ui.label(label);
            if let Some(f) = frac {
                ui.add(egui::ProgressBar::new(f).desired_width(140.0));
            }
        }
        UpdateStatus::ReadyToInstall { info, file, expected_sha256 } => {
            if confirm_unsaved {
                ui.label(tl!("You have unsaved changes. Save before updating?"));
                if ui.add(widgets::primary_button(ui, tl!("Save & Update"))).clicked() {
                    action = Some(Action::SaveAndUpdate(info.clone(), file.clone(), expected_sha256.clone()));
                }
                if ui.button(tl!("Discard & Update")).clicked() {
                    action = Some(Action::DiscardAndUpdate(info.clone(), file.clone(), expected_sha256.clone()));
                }
                if ui.button(tl!("Cancel")).clicked() {
                    action = Some(Action::CancelConfirm);
                }
            } else {
                ui.label(i18n::fmt(tl!("DuyLong Word {version} is ready to install."), &[("version", &info.version)]));
                if ui.add(widgets::primary_button(ui, tl!("Restart & Install"))).clicked() {
                    action = Some(Action::RequestInstall(info.clone(), file.clone(), expected_sha256.clone()));
                }
            }
        }
        UpdateStatus::Error(err) => {
            ui.label(RichText::new(i18n::fmt(tl!("Update failed: {error}"), &[("error", err)])).color(ui.visuals().error_fg_color));
            if ui.button(tl!("Check for Updates")).clicked() {
                action = Some(Action::Check);
            }
        }
    });

    if let Some(act) = action {
        handle_action(app, &ctx, act);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::mpsc;

    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::{Services, UiState};

    fn sample_info() -> UpdateInfo {
        UpdateInfo {
            version: "0.10.0".into(),
            tag_name: "v0.10.0".into(),
            html_url: "https://github.com/Long2902/wordcraft/releases/tag/v0.10.0".into(),
            notes: "Bug fixes".into(),
            asset_url: Some("https://github.com/Long2902/wordcraft/releases/download/v0.10.0/wordcraft-0.10.0-windows-x64.msi".into()),
            asset_name: Some("wordcraft-0.10.0-windows-x64.msi".into()),
            asset_size: Some(1000),
            checksums_url: None,
            install_kind: InstallKind::WindowsMsi,
        }
    }

    fn mock_service(applied: Rc<Cell<bool>>) -> UpdaterService {
        UpdaterService {
            check: Box::new(|_| {
                let (tx, rx) = mpsc::channel();
                let _ = tx.send(UpdateEvent::Available(sample_info()));
                rx
            }),
            download: Box::new(|info, _| {
                let (tx, rx) = mpsc::channel();
                let _ = tx.send(UpdateEvent::Progress { downloaded: 500, total: Some(1000) });
                let _ = tx.send(UpdateEvent::ReadyToInstall { info, file: PathBuf::from("update.msi"), expected_sha256: "a".repeat(64) });
                rx
            }),
            apply: Box::new(move |info, _, _| {
                applied.set(true);
                Ok(info.install_kind.closes_app())
            }),
            current_version: "0.9.0".into(),
            install_kind: InstallKind::WindowsMsi,
        }
    }

    #[test]
    fn poll_transitions_and_silent_error_stays_idle() {
        let ctx = egui::Context::default();
        let applied = Rc::new(Cell::new(false));
        let svc = mock_service(applied);
        let mut ui = UpdateUi::default();

        ui.trigger_startup_check();
        ui.poll(Some(&svc), &ctx);
        assert!(matches!(ui.status, UpdateStatus::Available(ref i) if i.version == "0.10.0"));

        let info = match &ui.status {
            UpdateStatus::Available(i) => i.clone(),
            other => panic!("unexpected status: {other:?}"),
        };
        ui.start_download(&svc, info, &ctx);
        ui.poll(Some(&svc), &ctx);
        assert!(matches!(ui.status, UpdateStatus::ReadyToInstall { .. }));

        // Silent startup check error must revert to Idle rather than alarming the user.
        let failing = UpdaterService {
            check: Box::new(|_| {
                let (tx, rx) = mpsc::channel();
                let _ = tx.send(UpdateEvent::Error("offline".into()));
                rx
            }),
            download: Box::new(|_, _| mpsc::channel().1),
            apply: Box::new(|_, _, _| Ok(false)),
            current_version: "0.9.0".into(),
            install_kind: InstallKind::WindowsMsi,
        };
        let mut silent_ui = UpdateUi::default();
        silent_ui.start_check(&failing, &ctx, true);
        silent_ui.poll(Some(&failing), &ctx);
        assert_eq!(silent_ui.status, UpdateStatus::Idle);

        // Manual check error surfaces as Error.
        silent_ui.start_check(&failing, &ctx, false);
        silent_ui.poll(Some(&failing), &ctx);
        assert_eq!(silent_ui.status, UpdateStatus::Error("offline".into()));
    }

    #[test]
    fn default_services_hide_banner_and_about_controls() {
        let mut app = WordApp::new(wordcraft_engine::Session::new(wordcraft_doc::Document::new()), Services::default());
        app.update_ui.status = UpdateStatus::Available(sample_info());
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(
            |ui, app: &mut WordApp| {
                let ctx = ui.ctx().clone();
                app.logic(&ctx);
                app.ui(ui);
            },
            app,
        );
        h.run_steps(4);
        assert!(h.query_by_label("Update now").is_none());
        h.state_mut().run("ui.dialog", json!({"name": "about"})).unwrap();
        h.run_steps(4);
        assert!(h.query_by_label("Check for Updates").is_none());
    }

    #[test]
    fn banner_respects_focus_mode_and_guards_unsaved_changes() {
        let applied = Rc::new(Cell::new(false));
        let services = Services { updater: Some(mock_service(applied.clone())), ..Default::default() };
        let mut app = WordApp::new(wordcraft_engine::Session::new(wordcraft_doc::Document::new()), services);
        app.session.run("text.insert", &json!({"text": "Unsaved work"})).unwrap();
        assert!(app.session.dirty);
        app.update_ui.status =
            UpdateStatus::ReadyToInstall { info: sample_info(), file: PathBuf::from("update.msi"), expected_sha256: "a".repeat(64) };

        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(
            |ui, app: &mut WordApp| {
                let ctx = ui.ctx().clone();
                app.logic(&ctx);
                app.ui(ui);
            },
            app,
        );
        h.run_steps(4);
        assert!(h.query_by_label("Restart & Install").is_some());

        // Focus mode hides the banner completely.
        h.state_mut().session.view.focus_mode = true;
        h.run_steps(2);
        assert!(h.query_by_label("Restart & Install").is_none());
        h.state_mut().session.view.focus_mode = false;
        h.run_steps(2);

        // Clicking Restart & Install while dirty opens inline unsaved guard instead of quitting.
        h.get_by_label("Restart & Install").click();
        h.run_steps(2);
        assert!(h.state().update_ui.confirm_unsaved);
        assert!(!applied.get());
        assert!(!h.state().quit_requested);
        assert!(h.query_by_label("Save & Update").is_some());
        assert!(h.query_by_label("Discard & Update").is_some());

        // Cancel returns to the banner without applying.
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(!h.state().update_ui.confirm_unsaved);
        assert!(!applied.get());

        // Discard & Update applies and requests app quit.
        h.get_by_label("Restart & Install").click();
        h.run_steps(2);
        h.get_by_label("Discard & Update").click();
        h.run_steps(2);
        assert!(applied.get());
        assert!(h.state().quit_requested);
        assert!(!h.state().session.dirty);

        // Non-self-closing install kinds (MacOsDmg, LinuxManual) skip the unsaved guard and keep the app open.
        assert!(InstallKind::WindowsMsi.closes_app());
        assert!(InstallKind::WindowsPortable.closes_app());
        assert!(InstallKind::LinuxAppImage.closes_app());
        assert!(!InstallKind::MacOsDmg.closes_app());
        assert!(!InstallKind::LinuxManual.closes_app());

        let dmg_applied = Rc::new(Cell::new(false));
        let dmg_services = Services { updater: Some(mock_service(dmg_applied.clone())), ..Default::default() };
        let mut dmg_app = WordApp::new(wordcraft_engine::Session::new(wordcraft_doc::Document::new()), dmg_services);
        dmg_app.session.run("text.insert", &json!({"text": "Keep me open"})).unwrap();
        let mut dmg_info = sample_info();
        dmg_info.install_kind = InstallKind::MacOsDmg;
        dmg_app.update_ui.status = UpdateStatus::ReadyToInstall { info: dmg_info, file: PathBuf::from("app.dmg"), expected_sha256: "b".repeat(64) };
        let mut h2 = egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(
            |ui, app: &mut WordApp| {
                let ctx = ui.ctx().clone();
                app.logic(&ctx);
                app.ui(ui);
            },
            dmg_app,
        );
        h2.run_steps(4);
        h2.get_by_label("Restart & Install").click();
        h2.run_steps(2);
        assert!(dmg_applied.get());
        assert!(!h2.state().update_ui.confirm_unsaved);
        assert!(!h2.state().quit_requested);
        assert!(h2.state().session.dirty);
    }

    #[test]
    fn discard_and_update_preserves_dirty_state_on_apply_error() {
        let failing_apply = UpdaterService {
            check: Box::new(|_| mpsc::channel().1),
            download: Box::new(|_, _| mpsc::channel().1),
            apply: Box::new(|_, _, _| Err("installer refused to start".into())),
            current_version: "0.9.0".into(),
            install_kind: InstallKind::WindowsMsi,
        };
        let services = Services { updater: Some(failing_apply), ..Default::default() };
        let mut app = WordApp::new(wordcraft_engine::Session::new(wordcraft_doc::Document::new()), services);
        app.session.run("text.insert", &json!({"text": "Unsaved work must stay dirty"})).unwrap();
        assert!(app.session.dirty);
        app.update_ui.status =
            UpdateStatus::ReadyToInstall { info: sample_info(), file: PathBuf::from("update.msi"), expected_sha256: "a".repeat(64) };

        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(
            |ui, app: &mut WordApp| {
                let ctx = ui.ctx().clone();
                app.logic(&ctx);
                app.ui(ui);
            },
            app,
        );
        h.run_steps(4);
        h.get_by_label("Restart & Install").click();
        h.run_steps(2);
        assert!(h.state().update_ui.confirm_unsaved);
        h.get_by_label("Discard & Update").click();
        h.run_steps(2);
        assert!(h.state().session.dirty, "dirty state must NOT be cleared when apply fails");
        assert!(!h.state().quit_requested);
        assert!(matches!(h.state().update_ui.status, UpdateStatus::Error(ref m) if m.contains("installer refused")));
    }

    #[test]
    fn about_dialog_renders_update_controls_when_service_is_attached() {
        let applied = Rc::new(Cell::new(false));
        let services = Services { updater: Some(mock_service(applied)), ..Default::default() };
        let mut app = WordApp::new(wordcraft_engine::Session::new(wordcraft_doc::Document::new()), services);
        app.run("ui.dialog", json!({"name": "about"})).unwrap();
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(
            |ui, app: &mut WordApp| {
                let ctx = ui.ctx().clone();
                app.logic(&ctx);
                app.ui(ui);
            },
            app,
        );
        h.run_steps(4);
        assert!(h.query_by_label("Check for Updates").is_some());
        assert!(h.query_by_label("Automatically check for updates on startup").is_some());
    }

    #[test]
    fn auto_check_updates_defaults_true_and_round_trips() {
        let legacy = UiState::from_json(br#"{"tab":"Home"}"#).unwrap();
        assert!(legacy.auto_check_updates);
        let off = UiState::from_json(br#"{"autoCheckUpdates":false}"#).unwrap();
        assert!(!off.auto_check_updates);
        let serialized = serde_json::to_vec(&off).unwrap();
        let restored = UiState::from_json(&serialized).unwrap();
        assert!(!restored.auto_check_updates);
    }
}
