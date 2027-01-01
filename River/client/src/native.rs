//! One egui window drawn into a native, top-down Windows DIB.
//! Graphics resources belong to the window, never the resident tray session.
use crate::{
    app::River,
    design,
    painter::{Damage, FrameCache, Painter},
    platform::{Instance, TrayAction},
};
use egui::{Context, ViewportId};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{
    cell::Cell,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::Gdi::{
        GetDC, ReleaseDC, SetDIBitsToDevice, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        HDC,
    },
};
use winit::{
    application::ApplicationHandler,
    dpi::{LogicalSize, PhysicalPosition},
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy},
    platform::run_on_demand::EventLoopExtRunOnDemand,
    window::{Icon, Window, WindowId},
};

// Never batch actual input. Coalesce only hover-only redraws and the
// immediate follow-up frames that egui needs for layout and animation.
const FRAME_INTERVAL: Duration = Duration::from_micros(16_667);
const RETRY_DELAY: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Painting,
    Egui,
}

thread_local! {
    static PHASE: Cell<Phase> = const { Cell::new(Phase::Idle) };
}

// Protect the whole render, including platform output and GDI. Only
// callbacks inside ctx.run are already reflected in viewport output.
struct PaintScope;
impl PaintScope {
    fn enter() -> Option<Self> {
        if PHASE.get() != Phase::Idle {
            return None;
        }
        PHASE.set(Phase::Painting);
        Some(Self)
    }

    fn egui<T>(&self, run: impl FnOnce() -> T) -> T {
        PHASE.set(Phase::Egui);
        let result = run();
        PHASE.set(Phase::Painting);
        result
    }
}
impl Drop for PaintScope {
    fn drop(&mut self) {
        PHASE.set(Phase::Idle);
    }
}

/// Shared with the offscreen DIB check. Invalidate the old frame *before*
/// the first write. Neither a later successful band nor missing callbacks
/// can make a short transfer complete.
pub(crate) struct Submission {
    remaining: usize,
    valid: bool,
}
impl Submission {
    pub(crate) fn begin(cache: &mut FrameCache, rows: usize) -> Self {
        cache.clear();
        Self {
            remaining: rows,
            valid: rows != 0,
        }
    }

    pub(crate) fn band(&mut self, rows: usize, copied: usize) {
        self.valid &= rows > 0 && copied == rows && rows <= self.remaining;
        self.remaining = self.remaining.saturating_sub(rows);
    }

    pub(crate) fn finish(self, drawn: bool) -> bool {
        drawn && self.valid && self.remaining == 0
    }
}

fn after_paint(
    retried: &mut bool,
    complete: bool,
    requested: Option<Instant>,
    now: impl FnOnce() -> Instant,
) -> Option<Instant> {
    let previous_failure = std::mem::replace(retried, !complete);
    if complete {
        requested
    } else if previous_failure {
        None
    } else {
        // Override even a zero-delay animation after a partial write.
        // Input, resize, restore and worker events still wake normally.
        Some(now() + RETRY_DELAY)
    }
}

fn next_update(pending: Option<Instant>, frame: Instant) -> Instant {
    pending.map_or(frame, |at| at.min(frame))
}

#[cfg(not(feature = "preview"))]
pub(crate) fn check_scheduling() -> anyhow::Result<()> {
    use anyhow::ensure;
    let now = Instant::now();
    let mut retried = false;
    let immediate = Some(now);
    ensure!(after_paint(&mut retried, false, immediate, || now) == Some(now + RETRY_DELAY));
    ensure!(retried && after_paint(&mut retried, false, immediate, || now).is_none());
    ensure!(retried && after_paint(&mut retried, false, None, || now).is_none());
    ensure!(after_paint(&mut retried, true, immediate, || now) == immediate && !retried);
    ensure!(after_paint(&mut retried, false, None, || now) == Some(now + RETRY_DELAY));
    ensure!(next_update(immediate, now + FRAME_INTERVAL) == now);
    ensure!(next_update(Some(now + RETRY_DELAY), now) == now);
    {
        let guard = PaintScope::enter().ok_or_else(|| anyhow::anyhow!("paint in progress"))?;
        ensure!(PHASE.get() == Phase::Painting && PaintScope::enter().is_none());
        ensure!(guard.egui(|| PHASE.get() == Phase::Egui && PaintScope::enter().is_none()));
        ensure!(PHASE.get() == Phase::Painting);
    }
    ensure!(PHASE.get() == Phase::Idle);
    let mut cache = FrameCache::default();
    let mut short = Submission::begin(&mut cache, 10);
    short.band(3, 3);
    short.band(4, 3);
    short.band(3, 3);
    ensure!(!short.finish(true));
    let mut missing = Submission::begin(&mut cache, 10);
    missing.band(5, 5);
    ensure!(!missing.finish(true));
    let mut zero = Submission::begin(&mut cache, 10);
    zero.band(10, 0);
    ensure!(!zero.finish(true));
    let mut invalid = Submission::begin(&mut cache, 10);
    invalid.band(10, 10);
    ensure!(!invalid.finish(false));
    for (parked, tray, created, recover) in [
        (true, true, false, true),
        (false, true, false, false),
        (true, false, false, false),
        (true, true, true, false),
    ] {
        let failure = Some("open".to_owned());
        let expected = if recover {
            Ok(true)
        } else {
            Err("open".to_owned())
        };
        ensure!(recover_open_error(parked, tray, created, failure) == expected);
        ensure!(recover_open_error(parked, tray, created, None) == Ok(false));
    }
    Ok(())
}

pub fn event_loop() -> Result<EventLoop<()>, String> {
    EventLoop::new().map_err(|e| e.to_string())
}

// Only an unsuccessful tray restore may fall back to the existing tray pump.
// A normal loop exit (including explicit Quit) never requests recovery.
fn recover_open_error(
    was_parked: bool,
    has_tray: bool,
    created: bool,
    error: Option<String>,
) -> Result<bool, String> {
    match error {
        None => Ok(false),
        Some(_) if was_parked && has_tray && !created => Ok(true),
        Some(error) => Err(error),
    }
}

fn window_attributes()->winit::window::WindowAttributes {
        let data = design::icon_data();
        let icon = Icon::from_rgba(data.rgba, data.width, data.height).ok();
        let attrs = Window::default_attributes()
            .with_title("River  ·  Mihomo")
            .with_window_icon(icon)
            .with_visible(false)
            .with_inner_size(LogicalSize::new(1020., 712.))
            .with_min_inner_size(LogicalSize::new(870., 640.));
        attrs
}

// Win32 permits a hidden top-level window before run_app_on_demand. Keep
// this very HWND for the first frame, without bringing up a second tray.
#[cfg(not(feature="preview"))]
#[allow(deprecated)]
pub(crate) fn prepare_desktop(events:&EventLoop<()>)->Result<Window,String>{
    events.create_window(window_attributes()).map_err(|e|e.to_string())
}

pub fn open(
    events: &mut EventLoop<()>,
    app: &mut River,
    instance: &Instance,
) -> Result<(), String> {
    open_prepared(events, app, instance, None)
}

pub(crate) fn open_prepared(
    events:&mut EventLoop<()>, app:&mut River, instance:&Instance, prepared:Option<Window>,
) -> Result<(), String> {
    let was_parked = app.park;
    let mut shell = Shell {
        app,
        instance,
        proxy: events.create_proxy(),
        view: None,
        prepared,
        repaint: None,
        check: Instant::now(),
        error: None,
    };
    let error = events
        .run_app_on_demand(&mut shell)
        .err()
        .map(|e| e.to_string())
        .or_else(|| shell.error.take());
    if recover_open_error(
        was_parked,
        shell.app.tray.is_some(),
        shell.view.is_some(),
        error,
    )? {
        // after_window will wait for another user action without dropping the worker.
        shell.app.park = true;
        shell
            .app
            .note("恢复窗口失败，River 已留在托盘。可稍后再试。", true);
    }
    Ok(())
}

struct Shell<'a> {
    app: &'a mut River,
    instance: &'a Instance,
    proxy: EventLoopProxy<()>,
    view: Option<View>,
    prepared: Option<Window>,
    repaint: Option<Instant>,
    check: Instant,
    error: Option<String>,
}

struct View {
    window: Window,
    state: egui_winit::State,
    ctx: Context,
    painter: Painter,
    cache: FrameCache,
    last_motion: Option<Instant>,
    first: bool,
    minimized: bool,
    native_pending: bool,
    next_frame: Instant,
    retried: bool,
}

impl View {
    fn create(
        events: &ActiveEventLoop,
        proxy: EventLoopProxy<()>,
        app: &mut River,
        prepared: Option<Window>,
    ) -> Result<Self, String> {
        let window = match prepared {
            Some(window) => window,
            None => events.create_window(window_attributes()).map_err(|e|e.to_string())?,
        };
        if let Some(display) = window.current_monitor() {
            let pos = display.position();
            let size = display.size();
            let frame = window.outer_size();
            window.set_outer_position(PhysicalPosition::new(
                pos.x + (size.width.saturating_sub(frame.width) / 2) as i32,
                pos.y + (size.height.saturating_sub(frame.height) / 2) as i32,
            ));
        }
        let ctx = Context::default();
        let worker_repaint = proxy.clone();
        ctx.set_request_repaint_callback(move |info| {
            // The viewport output below already contains all requests made
            // during ctx.run. A second queued event would defeat frame pacing.
            // A request on a different thread is still a real wake-up.
            if info.delay.is_zero() && PHASE.get() != Phase::Egui {
                let _ = proxy.send_event(());
            }
        });
        app.attach(&ctx, worker_repaint);
        let state = egui_winit::State::new(
            ctx.clone(),
            ViewportId::ROOT,
            events,
            Some(window.scale_factor() as f32),
            window.theme(),
            Some(2048),
        );
        window.set_visible(true);
        window.request_redraw();
        Ok(Self {
            window,
            state,
            ctx,
            painter: Painter::default(),
            cache: FrameCache::default(),
            last_motion: None,
            first: true,
            minimized: false,
            native_pending: true,
            next_frame: Instant::now(),
            retried: false,
        })
    }

    fn native_redraw(&mut self) {
        self.native_pending = true;
        self.cache.clear();
        self.window.request_redraw();
    }

    // Keep one bounded tessellation for consecutive Home samples. Other
    // pages release it via the existing heartbeat after pointer activity.
    fn may_retain(&mut self, now: Instant, overview: bool) -> bool {
        if self
            .last_motion
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(900))
        {
            return true;
        }
        self.last_motion = None;
        if overview && !self.minimized {
            return true;
        }
        self.cache.clear();
        false
    }

    fn sync_minimized(&mut self, app: &mut River) {
        let minimized = self.window.is_minimized() == Some(true);
        if minimized != self.minimized {
            self.minimized = minimized;
            app.set_foreground(!minimized);
            if minimized {
                self.native_pending = false;
                self.last_motion = None;
                self.cache.clear();
                self.painter.release_frame();
            } else {
                self.native_redraw();
            }
        }
    }

    fn render(&mut self, app: &mut River, reason: PaintReason) -> Draw {
        let Some(scope) = PaintScope::enter() else {
            self.native_redraw();
            return Draw::Wait(None);
        };
        if matches!(reason, PaintReason::Native) {
            self.native_pending = false;
            self.cache.clear();
        }
        let size = self.window.inner_size();
        if self.minimized || size.width == 0 || size.height == 0 {
            self.cache.clear();
            return Draw::Wait(None);
        }
        let mut measure = app.frame_stats.begin();
        self.next_frame = Instant::now() + FRAME_INTERVAL;
        let mut input = self.state.take_egui_input(&self.window);
        let moved = input
            .events
            .iter()
            .any(|e| matches!(e, egui::Event::PointerMoved(_) | egui::Event::MouseMoved(_)));
        if moved {
            self.last_motion = Some(Instant::now());
        }
        let retain = self.may_retain(Instant::now(), app.updating_overview());
        // Even a scheduled frame can inherit keyboard, drop or button
        // input. Always draw those and any frame with an active drag.
        let other = input
            .events
            .iter()
            .any(|e| !matches!(e, egui::Event::PointerMoved(_) | egui::Event::MouseMoved(_)));
        let may_reuse = retain
            && matches!(reason, PaintReason::Scheduled)
            && !self.first
            && !self.retried
            && !self.native_pending
            && input.hovered_files.is_empty()
            && input.dropped_files.is_empty()
            && !other
            && !self.ctx.input(|state| state.pointer.any_down());
        egui_winit::update_viewport_info(
            input.viewports.entry(ViewportId::ROOT).or_default(),
            &self.ctx,
            &self.window,
            self.first,
        );
        self.first = false;
        let mut output = scope.egui(|| self.ctx.run(input, |ctx| app.draw(ctx)));
        self.state
            .handle_platform_output(&self.window, output.platform_output);
        let meshes = self.ctx.tessellate(output.shapes, output.pixels_per_point);
        if let Some(m) = measure.as_mut() {
            m.laid_out();
        }
        let width = size.width as usize;
        let height = size.height as usize;
        #[cfg(feature = "preview")]
        let capture = output
            .viewport_output
            .get(&ViewportId::ROOT)
            .is_some_and(|root| {
                root.commands
                    .iter()
                    .any(|cmd| matches!(cmd, egui::ViewportCommand::Screenshot(_)))
            });
        #[cfg(not(feature = "preview"))]
        let capture = false;
        #[cfg(feature = "preview")]
        let mut screenshot: Option<egui::ColorImage> = None;
        let p = output.pixels_per_point;
        let delta = &output.textures_delta;
        let damage = if may_reuse && !capture {
            self.cache
                .damage(width, height, p, &meshes, delta, app.p.bg)
        } else {
            Damage::full(width, height)
        };
        let unchanged = damage.is_empty();
        let required = damage.len();
        let whole = required == height;
        let mut complete = unchanged;
        if !unchanged {
            let mut transfer = Submission::begin(&mut self.cache, required);
            let mut dc = WindowDc::acquire(&self.window, size.width, size.height);
            let drawn = self.painter.draw_bands(
                width,
                height,
                p,
                &meshes,
                delta,
                app.p.bg,
                &damage,
                |top, pixels| {
                    let copied = dc.as_mut().map_or(0, |dc| dc.submit(top, pixels));
                    transfer.band(pixels.len() / width, copied);
                    #[cfg(feature = "preview")]
                    if capture {
                        let image = screenshot.get_or_insert_with(|| {
                            egui::ColorImage::new([width, height], egui::Color32::BLACK)
                        });
                        for (dst, &p) in image.pixels[top * width..].iter_mut().zip(pixels) {
                            *dst =
                                egui::Color32::from_rgb((p >> 16) as u8, (p >> 8) as u8, p as u8);
                        }
                    }
                },
            );
            drop(dc);
            complete = transfer.finish(drawn);
            if complete && retain && (self.last_motion.is_some() || app.updating_overview()) {
                self.cache
                    .remember(width, height, p, meshes, delta, app.p.bg);
            }
        }
        if let Some(measure) = measure {
            app.frame_stats.submit(
                measure,
                crate::frame_stats::Flags {
                    native: matches!(reason, PaintReason::Native),
                    moved,
                    other,
                    full: whole,
                    skipped: unchanged,
                    failed: !complete,
                },
            );
        }
        #[cfg(feature = "preview")]
        let screenshot = screenshot.map(std::sync::Arc::new);

        let mut next = None;
        if let Some(root) = output.viewport_output.remove(&ViewportId::ROOT) {
            next = if root.repaint_delay.is_zero() {
                Some(self.next_frame)
            } else {
                Instant::now().checked_add(root.repaint_delay)
            };
            for command in root.commands {
                match command {
                    egui::ViewportCommand::Close => return Draw::Exit,
                    egui::ViewportCommand::InnerSize(sz) => {
                        self.cache.clear();
                        let scale = output.pixels_per_point as f64 / self.window.scale_factor();
                        let _ = self.window.request_inner_size(LogicalSize::new(
                            sz.x as f64 * scale,
                            sz.y as f64 * scale,
                        ));
                    }
                    #[cfg(feature = "preview")]
                    egui::ViewportCommand::Screenshot(user_data) => {
                        let Some(image) = screenshot.clone() else {
                            continue;
                        };
                        self.state
                            .egui_input_mut()
                            .events
                            .push(egui::Event::Screenshot {
                                viewport_id: ViewportId::ROOT,
                                image,
                                user_data,
                            });
                        self.native_redraw();
                    }
                    _ => {}
                }
            }
        }
        #[cfg(not(feature = "preview"))]
        if complete {
            if let Some(link) = &app.worker.link { link.first_frame(); }
        }
        // A clipped device can report zero rows. A failed DIB allocation
        // or a transient device failure must never tear down a live tunnel.
        // Retry just once, then wait for normal input, resize or worker data.
        Draw::Wait(after_paint(&mut self.retried, complete, next, Instant::now))
    }
}

enum PaintReason {
    Native,
    Scheduled,
}

enum Draw {
    Wait(Option<Instant>),
    Exit,
}

impl Shell<'_> {
    fn fail(&mut self, events: &ActiveEventLoop, error: String) {
        self.error = Some(error);
        events.exit();
    }

    fn controls(&mut self, events: &ActiveEventLoop) {
        let Some(view) = &mut self.view else { return };
        view.may_retain(Instant::now(), self.app.updating_overview());
        let mut show = self.instance.requested();
        if show { self.app.check_directory_notice(); }
        while let Some(action) = self.app.action() {
            match action {
                TrayAction::Show => show = true,
                TrayAction::ToggleWindow => {
                    if view.minimized {
                        show = true;
                    } else if self.app.close_requested() {
                        events.exit();
                        return;
                    } else {
                        view.window.set_minimized(true);
                        view.sync_minimized(self.app);
                    }
                }
                TrayAction::Exit => {
                    events.exit();
                    return;
                }
                other => {
                    self.app.dispatch_tray(other);
                    self.app.sync_tray();
                }
            }
        }
        if show {
            self.app.consume_pending_uri();
            view.window.set_minimized(false);
            view.window.focus_window();
            view.native_redraw();
        }
        view.sync_minimized(self.app);
        self.app.drain();
        self.app.poll_login_tun();
        self.app.schedule_tick();
    }
}

impl ApplicationHandler for Shell<'_> {
    fn resumed(&mut self, events: &ActiveEventLoop) {
        if !events.exiting() && self.view.is_none() {
            match View::create(events, self.proxy.clone(), self.app, self.prepared.take()) {
                Ok(view) => self.view = Some(view),
                Err(e) => self.fail(events, e),
            }
        }
    }

    fn user_event(&mut self, events: &ActiveEventLoop, _: ()) {
        if events.exiting() {
            return;
        }
        self.controls(events);
        if events.exiting() {
            return;
        }
        if let Some(view) = &mut self.view {
            // Worker data changes the model, not the backing surface. Limit
            // this fast path to the active overview. A system WM_PAINT,
            // focus/resize, button, restore or failed submission still
            // invalidates the previous contents unconditionally.
            if !view.minimized && !view.native_pending && self.app.updating_overview() {
                self.repaint = Some(next_update(self.repaint, view.next_frame));
            } else if !view.minimized && !view.native_pending {
                view.native_redraw();
            }
        }
    }

    fn window_event(&mut self, events: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        if events.exiting() {
            return;
        }
        let Some(view) = self.view.as_mut().filter(|v| v.window.id() == id) else {
            return;
        };
        if matches!(event, WindowEvent::Focused(_)) {
            self.app.frame_stats.focus_changed();
        }
        if matches!(
            event,
            WindowEvent::Resized(_)
                | WindowEvent::Focused(_)
                | WindowEvent::Occluded(_)
                | WindowEvent::ScaleFactorChanged { .. }
                | WindowEvent::RedrawRequested
        ) {
            view.cache.clear();
            view.sync_minimized(self.app);
        }
        match event {
            WindowEvent::CloseRequested => {
                if self.app.close_requested() {
                    events.exit();
                } else {
                    view.window.set_minimized(true);
                    view.sync_minimized(self.app);
                }
            }
            // A user close was already handled by CloseRequested. Losing
            // the replacement window unexpectedly must never send EXIT.
            WindowEvent::Destroyed if self.app.has_directory_origin() => {
                self.fail(events,"交接后的窗口意外关闭，正在恢复原窗口。".into());
            }
            WindowEvent::Destroyed => events.exit(),
            // A WM_PAINT may be damage from another window, a display
            // transition, or normal input. Never skip a native paint.
            WindowEvent::RedrawRequested => match view.render(self.app, PaintReason::Native) {
                Draw::Wait(at) => self.repaint = at,
                Draw::Exit => events.exit(),
            },
            _ => {
                let changed = view.state.on_window_event(&view.window, &event).repaint;
                if changed && !view.minimized {
                    if matches!(event, WindowEvent::CursorMoved { .. })
                        && !view.ctx.input(|input| input.pointer.any_down())
                    {
                        // Every pointer position went into egui. Keep a
                        // trailing redraw, without delaying an earlier timer.
                        self.repaint = Some(next_update(self.repaint, view.next_frame));
                    } else {
                        view.native_redraw();
                    }
                }
            }
        }
    }

    fn about_to_wait(&mut self, events: &ActiveEventLoop) {
        if events.exiting() {
            return;
        }
        let now = Instant::now();
        if now >= self.check {
            self.check = now + Duration::from_secs(1);
            self.controls(events);
        }
        if events.exiting() {
            return;
        }
        if self.repaint.is_some_and(|at| at <= now) {
            self.repaint = None;
            if let Some(view) = &mut self.view {
                view.sync_minimized(self.app);
                // This scheduled update does not invalidate the HWND.
                // A pending native paint takes priority and will consume
                // all the same egui input and timers in its full redraw.
                if !view.minimized && !view.native_pending {
                    match view.render(self.app, PaintReason::Scheduled) {
                        Draw::Wait(at) => self.repaint = at,
                        Draw::Exit => {
                            events.exit();
                            return;
                        }
                    }
                }
            }
        }
        let next = self.repaint.map_or(self.check, |time| time.min(self.check));
        events.set_control_flow(ControlFlow::WaitUntil(next));
    }
}

/// A single borrowed device context per frame, including all its bands.
struct WindowDc<'a> {
    _window: &'a Window,
    hwnd: HWND,
    dc: HDC,
    info: BITMAPINFO,
}

impl<'a> WindowDc<'a> {
    fn acquire(window: &'a Window, width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 || width > i32::MAX as u32 || height > i32::MAX as u32 {
            return None;
        }
        let RawWindowHandle::Win32(raw) = window.window_handle().ok()?.as_raw() else {
            return None;
        };
        let hwnd = raw.hwnd.get() as HWND;
        // SAFETY: the HWND is borrowed from a live winit window on its
        // owner thread. BITMAPINFO contains only integer fields.
        let dc = unsafe { GetDC(hwnd) };
        if dc.is_null() {
            return None;
        }
        let info = dib_info(width);
        Some(Self {
            _window: window,
            hwnd,
            dc,
            info,
        })
    }

    fn submit(&mut self, top: usize, pixels: &[u32]) -> usize {
        // SAFETY: WindowDc owns a borrowed, live GetDC and a matching header.
        unsafe { submit_band(self.dc, &mut self.info, top, pixels) }
    }
}

pub(crate) fn dib_info(width: u32) -> BITMAPINFO {
    let mut info = unsafe { std::mem::zeroed::<BITMAPINFO>() };
    info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = width as i32;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    info
}

/// SAFETY: the caller must own a live HDC and pass the unmodified 32-bit
/// BI_RGB format from dib_info. The routine only updates the band height.
pub(crate) unsafe fn submit_band(
    dc: HDC,
    info: &mut BITMAPINFO,
    top: usize,
    pixels: &[u32],
) -> usize {
    if info.bmiHeader.biWidth <= 0 || dc.is_null() {
        return 0;
    }
    let width = info.bmiHeader.biWidth as usize;
    let height = pixels.len() / width;
    if height == 0
        || height > i32::MAX as usize
        || top > i32::MAX as usize
        || height * width != pixels.len()
    {
        return 0;
    }
    info.bmiHeader.biHeight = -(height as i32);
    // SAFETY: A top-down BGRA band is an independent, DWORD-aligned
    // DIB. Only the destination origin changes, never the source scan.
    unsafe {
        SetDIBitsToDevice(
            dc,
            0,
            top as i32,
            width as u32,
            height as u32,
            0,
            0,
            0,
            height as u32,
            pixels.as_ptr().cast(),
            info,
            DIB_RGB_COLORS,
        )
        .max(0) as usize
    }
}

impl Drop for WindowDc<'_> {
    fn drop(&mut self) {
        // SAFETY: exactly one successful GetDC above, on the same thread.
        unsafe { ReleaseDC(self.hwnd, self.dc) };
    }
}
