//! Synthetic, unpaced Home frames. No real pointer, message pump or adapter.
//! The four independent scenes share a deterministic warm-up and history.
use super::{cycles, Probe};
use crate::{
    app::{Page, River},
    design,
    frame_stats::current,
    meter::Source,
    native::{dib_info, submit_band, Submission},
    painter::{Damage, FrameCache, Painter},
    worker::Command,
};
use anyhow::{ensure, Result};
use egui::{pos2, vec2, Context, Event, RawInput, Rect, ViewportId};
use serde::Serialize;
use serde_json::json;
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

const WIDTH: usize = 1020;
const HEIGHT: usize = 712;
const FPS: usize = 60;
const FRAMES: usize = 2 * FPS;
const WARMUP: usize = 12;
const SCENES: [&str; 4] = ["still", "hover", "hover_traffic", "forced"];

#[derive(Clone, Copy, Default, Serialize)]
struct Frame {
    frame: usize,
    w: usize,
    h: usize,
    scale: f32,
    moved: bool,
    x: Option<usize>,
    y: Option<usize>,
    counter: bool,
    force: bool,
    hit: bool,
    bands: usize,
    rows: usize,
    first_row: usize,
    envelope_rows: usize,
    cache_bytes: usize,
    full_buffer: usize,
    band_buffer: usize,
    pws: usize,
    private_bytes: usize,
    memory_readable: bool,
    elapsed_us: u128,
    raster_us: u128,
    layout_cycles: u64,
    raster_cycles: u64,
    cycles: u64,
}

// Advance the existing disconnected interface model. No clock waits. Rates
// use the same bounded arithmetic as the standard offline traffic chart.
fn feed(view: &mut River, origin: Instant, bytes: &mut [u64; 2], second: u64) -> Result<()> {
    let rates = [(second * 178901) % 12582912, (second * 99787) % 555012];
    bytes[0] += rates[0];
    bytes[1] += rates[1];
    view.replay_interface(*bytes, origin + Duration::from_secs(second));
    ensure!(
        view.meter.current().is_some_and(|c| c.bytes == *bytes)
            && view.meter.rates.len() == second.min(60) as usize
            && (second == 0 || view.meter.rates.back() == Some(&rates)),
        "motion history"
    );
    Ok(())
}

fn play(mode: &str, scene: &str, frames: &mut [Frame]) -> Result<(usize, usize)> {
    let compare = mode == "compare";
    let cacheable = compare || mode == "bands";
    let ctx = Context::default();
    let (mut view, commands) = River::offline_display(&ctx);
    view.page = Page::Home;
    view.running = true;
    view.version = "offline".into();
    view.tun = true;
    view.lib.follow_system = false;
    view.lib.dark = false;
    view.p = design::Palette::new(false);
    design::style(&ctx, false);
    let (w, h) = (WIDTH, HEIGHT);
    let mut full = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible = if compare {
        vec![0u32; w * h]
    } else {
        Vec::new()
    };
    let probe = if compare {
        Some(Probe::new(w, h)?)
    } else {
        None
    };
    let mut changes = 0;
    let mut compared = 0;
    let origin = Instant::now();
    let mut bytes = [79_000_000, 805_500];
    for tick in 0..WARMUP + FRAMES {
        let measured = tick.checked_sub(WARMUP);
        let i = measured.unwrap_or_default();
        // First draw switches the offline command channel to the adapter.
        // Seed a full rate history only after that switch clears the graph.
        if tick == 1 {
            for second in 0..=60 {
                feed(&mut view, origin, &mut bytes, second)?;
            }
        }
        let moved = measured.is_some() && scene != "still";
        let counter =
            measured.is_some() && matches!(scene, "hover_traffic" | "forced") && i % FPS == 0;
        let force = measured.is_some() && scene == "forced";
        if counter {
            feed(&mut view, origin, &mut bytes, 61 + (i / FPS) as u64)?;
        }
        let x = moved.then_some(25 + i * 11 % 780);
        let y = moved.then_some(90 + i * 29 % 485);
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(w as f32, h as f32))),
            time: Some(tick as f64 / FPS as f64),
            focused: true,
            ..Default::default()
        };
        let root = input.viewports.entry(ViewportId::ROOT).or_default();
        root.native_pixels_per_point = Some(1.);
        root.focused = Some(true);
        if let (Some(x), Some(y)) = (x, y) {
            input
                .events
                .push(Event::PointerMoved(pos2(x as f32, y as f32)));
        }

        let t0 = Instant::now();
        let c0 = cycles()?;
        let out = ctx.run(input, |ctx| view.draw(ctx));
        for cmd in commands.try_iter() {
            ensure!(
                tick == 0
                    && changes == 0
                    && matches!(cmd, Command::WatchTraffic(Source::Adapter, 1)),
                "unexpected motion command"
            );
            changes += 1;
        }
        ensure!(
            changes == 1 && view.updating_overview() && view.traffic_source() == Source::Adapter,
            "motion source"
        );
        let p = out.pixels_per_point;
        let delta = &out.textures_delta;
        let meshes = ctx.tessellate(out.shapes, p);
        ensure!(p == 1. && !meshes.is_empty(), "motion geometry");
        let c1 = cycles()?;
        let t1 = Instant::now();
        let expected = if compare || mode == "full" {
            let pixels = full.draw(w, h, p, &meshes, delta, view.p.bg);
            ensure!(pixels.len() == w * h, "motion frame size");
            black_box(pixels);
            Some(pixels)
        } else {
            None
        };
        let damage = if cacheable && !force {
            cache.damage(w, h, p, &meshes, delta, view.p.bg)
        } else {
            Damage::full(w, h)
        };
        let hit = damage.is_empty();
        let mut batches = 0;
        if mode != "full" && !hit {
            let mut transfer = Submission::begin(&mut cache, damage.len());
            let mut plan = damage.bands();
            let mut header = dib_info(w as u32);
            let mut previous = 0;
            let mut ordered = true;
            let ok = bands.draw_bands(
                w,
                h,
                p,
                &meshes,
                delta,
                view.p.bg,
                &damage,
                |top, pixels| {
                    let rows = pixels.len() / w;
                    if top < previous
                        || top > h
                        || rows == 0
                        || rows > h - top
                        || pixels.len() % w != 0
                        || plan.next() != Some(top..top + rows)
                    {
                        ordered = false;
                        return;
                    }
                    let copied = if let Some(dc) = &probe {
                        // SAFETY: the private DIB has exactly this width and height.
                        let n = unsafe { submit_band(dc.dc, &mut header, top, pixels) };
                        visible[top * w..(top + rows) * w].copy_from_slice(pixels);
                        n
                    } else {
                        rows
                    };
                    transfer.band(rows, copied);
                    black_box(pixels);
                    previous = top + rows;
                    batches += 1;
                },
            );
            ensure!(
                transfer.finish(ok)
                    && ordered
                    && plan.next().is_none()
                    && (1..=16).contains(&batches),
                "motion band transfer"
            );
            if cacheable {
                cache.remember(w, h, p, meshes, delta, view.p.bg);
            } else {
                drop(meshes);
            }
        } else {
            drop(meshes);
        }
        let c2 = cycles()?;
        ensure!(c0 <= c1 && c1 <= c2, "thread cycle counter moved backwards");
        let raster_us = t1.elapsed().as_micros();
        let elapsed_us = t0.elapsed().as_micros();
        let (pws, private_bytes) = current();
        if let Some(dc) = &probe {
            ensure!(
                expected == Some(visible.as_slice()) && dc.matches(&visible),
                "motion pixel mismatch"
            );
            compared += usize::from(measured.is_some());
        }
        if measured.is_some() {
            ensure!(!counter || !hit, "motion counter skipped");
            frames[i] = Frame {
                frame: i,
                w,
                h,
                scale: p,
                moved,
                x,
                y,
                counter,
                force,
                hit,
                bands: batches,
                rows: damage.len(),
                first_row: damage.first_row(),
                envelope_rows: damage.envelope(),
                cache_bytes: cache.retained_bytes(),
                full_buffer: full.buffer_bytes(),
                band_buffer: bands.buffer_bytes(),
                pws,
                private_bytes,
                memory_readable: pws != 0 && private_bytes != 0,
                elapsed_us,
                raster_us,
                layout_cycles: c1 - c0,
                raster_cycles: c2 - c1,
                cycles: c2 - c0,
            };
        }
    }
    ensure!(
        !cacheable || scene != "still" || frames.iter().any(|f| f.hit),
        "motion cache unused"
    );
    Ok((changes, compared))
}

pub(super) fn run(mode: &str) -> Result<()> {
    // Do not grow a JSON tree between scenes. Reserve all sample storage
    // before measuring and derive the maxima after the last sample.
    let mut samples = vec![Frame::default(); SCENES.len() * FRAMES];
    let mut checks = [(0, 0); SCENES.len()];
    for (i, part) in samples.chunks_exact_mut(FRAMES).enumerate() {
        checks[i] = play(mode, SCENES[i], part)?;
    }
    let segments: Vec<_> = samples.chunks_exact(FRAMES).enumerate().map(|(i, frames)| {
        macro_rules! peak {
            ($field:ident) => { frames.iter().map(|f| f.$field).max().unwrap_or_default() };
        }
        let (watch_changes, compared) = checks[i];
        json!({
            "name":SCENES[i], "watch_changes":watch_changes, "compared":compared,
            "pixels":compared*WIDTH*HEIGHT, "frames":frames,
            "peak":{"layout_cycles":peak!(layout_cycles),"raster_cycles":peak!(raster_cycles),
                "cycles":peak!(cycles),"elapsed_us":peak!(elapsed_us),"raster_us":peak!(raster_us),
                "pws":peak!(pws),"private_bytes":peak!(private_bytes)}
        })
    }).collect();
    println!(
        "{}",
        json!({
            "app":env!("CARGO_PKG_VERSION"), "render":mode, "offline":true,
            "gdi":mode=="compare", "motion":true, "synthetic":true, "fps":FPS,
            "warmup":WARMUP, "frames_per_segment":FRAMES, "segments":segments
        })
    );
    Ok(())
}
