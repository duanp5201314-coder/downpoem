//! Bounded offline display diagnostic in the shipping executable. No renderer
//! window, real library, tray, worker, proxy, controller or service is created.
#[path = "render_motion.rs"]
mod motion;

use crate::frame_stats::current;
use crate::{
    api::Traffic,
    app::{Page, River},
    design,
    native::Submission,
    painter::{Damage, FrameCache, Painter},
};
use anyhow::{ensure, Result};
use egui::{pos2, vec2, Context, Event, RawInput, Rect, ViewportId};
use serde_json::json;
use std::{ffi::OsString, hint::black_box, time::Instant};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, SelectObject,
    DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};

/// A private top-down DIB, never selected into a desktop/window DC.
/// Timings in full/strips/bands modes never include this instrumentation.
struct Probe {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u32,
    width: usize,
    len: usize,
}
impl Probe {
    fn new(w: usize, h: usize) -> Result<Self> {
        use std::ptr::null_mut;
        ensure!(w > 0 && h > 0 && w <= 4096 && h <= 4096, "size");
        let mut info = crate::native::dib_info(w as u32);
        info.bmiHeader.biHeight = -(h as i32);
        // SAFETY: no borrowed HWND. Probe owns both resources and restores
        // the original selection on all paths, including early errors.
        unsafe {
            let mut probe = Self {
                dc: CreateCompatibleDC(null_mut()),
                bitmap: null_mut(),
                previous: null_mut(),
                bits: null_mut(),
                width: w,
                len: w * h,
            };
            ensure!(!probe.dc.is_null(), "memory dc");
            let mut bits = null_mut();
            probe.bitmap =
                CreateDIBSection(probe.dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            ensure!(!probe.bitmap.is_null() && !bits.is_null(), "dib");
            probe.bits = bits.cast();
            let old = SelectObject(probe.dc, probe.bitmap);
            ensure!(!old.is_null() && old as isize != -1, "select dib");
            probe.previous = old;
            Ok(probe)
        }
    }

    // Unit-scale synthetic scenes use a black clear color. Require both
    // complete DIB coverage and a correct pixel copy, even on frames that
    // intentionally reject a texture update and must not enter the cache.
    fn apply(
        &self,
        bands: &mut Painter,
        cache: &mut FrameCache,
        pieces: &[egui::ClippedPrimitive],
        delta: &egui::TexturesDelta,
        damage: &Damage,
        visible: &mut [u32],
    ) -> Result<bool> {
        let w = self.width;
        let h = self.len / w;
        let mut info = crate::native::dib_info(w as u32);
        let mut ordered = visible.len() == self.len && !damage.is_empty();
        let mut expected = damage.bands();
        let mut transfer = Submission::begin(cache, damage.len());
        let mut previous = 0;
        let ok = bands.draw_bands(
            w,
            h,
            1.,
            pieces,
            delta,
            egui::Color32::BLACK,
            damage,
            |top, pixels| {
                let rows = pixels.len() / w;
                ordered &= top >= previous
                    && top <= h
                    && rows > 0
                    && rows <= h - top
                    && pixels.len() % w == 0
                    && expected.next() == Some(top..top + rows);
                if ordered {
                    // SAFETY: self owns the DIB, and the caller supplied an exact band.
                    let actual =
                        unsafe { crate::native::submit_band(self.dc, &mut info, top, pixels) };
                    transfer.band(rows, actual);
                    ordered &= actual == rows;
                    visible[top * w..top * w + pixels.len()].copy_from_slice(pixels);
                    previous = top + rows;
                }
            },
        );
        ensure!(
            ordered && expected.next().is_none() && self.matches(visible),
            "probe transfer"
        );
        Ok(transfer.finish(ok))
    }

    fn matches(&self, expected: &[u32]) -> bool {
        if expected.len() != self.len {
            return false;
        }
        // SAFETY: Flush before inspecting the bitmap. No drawing happens
        // while the slice is borrowed. GDI leaves BI_RGB's high byte unused.
        unsafe {
            if GdiFlush() == 0 {
                return false;
            }
            std::slice::from_raw_parts(self.bits, self.len)
                .iter()
                .zip(expected)
                .all(|(actual, target)| (actual ^ target) & 0x00ff_ffff == 0)
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        // SAFETY: only locally allocated, same-thread GDI resources.
        unsafe {
            if !self.previous.is_null() {
                SelectObject(self.dc, self.previous);
            }
            if !self.dc.is_null() {
                DeleteDC(self.dc);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
        }
    }
}

pub(crate) fn cli(args: &[OsString]) -> Option<i32> {
    if args.first()?.to_str()? != "--check-render" {
        return None;
    }
    let (basic, series, motion) = match args {
        [_, _, v] if v == "--series" => (&args[..2], true, false),
        [_, _, v] if v == "--motion" => (&args[..2], false, true),
        _ => (args, false, false),
    };
    let mode = match basic {
        [_] => "compare",
        [_, v] if (series || motion) && v == "compare" => "compare",
        [_, v] if v == "full" => "full",
        [_, v] if v == "bands" => "bands",
        [_, v] if v == "strips" => "strips",
        _ => return Some(2),
    };
    let result = if motion {
        motion::run(mode)
    } else {
        run(mode, series)
    };
    Some(match result {
        Ok(()) => 0,
        Err(error) => {
            // All diagnostics in this module have static reasons. No user
            // profile, window text, controller response or paths are used.
            eprintln!("离屏绘制诊断失败（{error}）");
            2
        }
    })
}
fn cycles() -> Result<u64> {
    crate::frame_stats::cycles().ok_or_else(|| anyhow::anyhow!("thread cycle counter unavailable"))
}
// Fixed sequence, independent of the timing trace. Change indices, clips,
// colors and texture state. Include translucent overlaps and a moving layer
// disappearing off the window. Retained rows must match the full rasterizer
// even after a discarded, partially transferred frame.
fn verify_damage() -> Result<serde_json::Value> {
    use egui::{
        epaint::{ImageDelta, Primitive},
        ClippedPrimitive, Color32, ColorImage, Mesh, TextureId, TextureOptions, TexturesDelta,
    };
    let (w, h) = (763, 563);
    crate::native::check_scheduling()?;
    let mut whole = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible = vec![0u32; w * h];
    let probe = Probe::new(w, h)?;
    let mut info = crate::native::dib_info(w as u32);
    let mut partial = 0;
    let mut identical = 0;
    let mut losses = 0;
    let mut recovered = 0;
    let mut checked = 0;
    let mut copied = 0;
    let mut sparse = 0;
    let mut omitted = 0;
    let mut seed = 0x391f2035u32;
    let mut rand = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed
    };
    for frame in 0..160usize {
        let i = frame % 40;
        let p = [1., 1.25, 1.5, 2.0][frame / 40];
        let mut td = TexturesDelta::default();
        let id = TextureId::default();
        let image = |n, c| ColorImage::new([n, n], c);
        if i == 0 {
            td.set.push((
                id,
                ImageDelta::full(image(4, Color32::WHITE), TextureOptions::NEAREST),
            ));
        } else if i == 17 || i == 20 {
            td.set.push((
                id,
                ImageDelta::partial(
                    [0, 0],
                    image(
                        1,
                        if i == 17 {
                            Color32::YELLOW
                        } else {
                            Color32::WHITE
                        },
                    ),
                    TextureOptions::NEAREST,
                ),
            ));
        }
        if i == 39 {
            td.free.push(id);
        }
        let color = if i == 27 {
            Color32::GRAY
        } else {
            Color32::from_rgb(23, 28, 39)
        };
        let mut mesh = Mesh::default();
        let clip = Rect::from_min_size(pos2(0., 0.), vec2(w as f32, h as f32) / p);
        let vector = |x, y| vec2(x, y) / p;
        let point = |x, y| pos2(x / p, y / p);
        mesh.add_colored_rect(clip, Color32::from_rgba_unmultiplied(148, 133, 72, 55));
        let j = if i == 3 { 2 } else { i };
        for k in 0..76 {
            let y = k as f32 * 7.5;
            if k == 13 && (5..=7).contains(&i) {
                // Inserting/removing a digit changes all following indices.
                // The suffix must remain unchanged despite renumbering.
                for digit in 0..(i - 4) {
                    mesh.add_colored_rect(
                        Rect::from_min_size(point(11. + 16. * digit as f32, y), vector(15., 21.)),
                        Color32::LIGHT_BLUE,
                    );
                }
            }
            if k == 75 && i == 30 {
                continue;
            }
            let x = if k == 8 { j as f32 * 3.25 } else { 0. };
            let alpha = if k == 10 && (8..15).contains(&j) {
                160
            } else {
                78
            };
            mesh.add_colored_rect(
                Rect::from_min_size(point(x, y), vector(204., 11.25)),
                Color32::from_rgba_unmultiplied(150, 20, 60, alpha),
            );
        }
        if (13..16).contains(&i) {
            mesh.indices.swap(7, 40);
        }
        if (34..=36).contains(&i) {
            // Two widely separated edits. On the middle frame, one band
            // succeeds and another transfers only a prefix of its rows.
            let tint = if i == 34 { Color32::BLUE } else { Color32::RED };
            for y in [5., 510.] {
                mesh.add_colored_rect(Rect::from_min_size(point(9., y), vector(148., 21.)), tint);
            }
        }
        let mut layer = Mesh::default();
        let y = if i < 8 {
            130.
        } else if i == 8 {
            650.
        } else {
            (rand() % 655) as f32 - 40.
        };
        let y = if (34..=36).contains(&i) { 130. } else { y };
        layer.add_colored_rect(
            Rect::from_min_size(point(30.15, y), vector(588.25, 18.75)),
            Color32::from_rgba_unmultiplied(180, 240, 199, 181),
        );
        let mut pieces = vec![
            ClippedPrimitive {
                clip_rect: clip,
                primitive: Primitive::Mesh(mesh),
            },
            ClippedPrimitive {
                clip_rect: if i == 15 { clip.shrink(95.) } else { clip },
                primitive: Primitive::Mesh(layer),
            },
        ];
        if (9..=10).contains(&i) {
            pieces.pop();
        }
        if i == 18 {
            pieces.swap(0, 1);
        }
        let reference = whole.draw(w, h, p, &pieces, &td, color);
        let damage = cache.damage(w, h, p, &pieces, &td, color);
        if (5..=7).contains(&i) {
            ensure!(
                damage.bands().eq([59..73, 96..120]),
                "variable glyph span {frame}"
            );
        }
        if i == 0 || i == 17 || i == 20 || i == 27 || i == 28 || i == 39 {
            ensure!(damage.len() == h, "cache invalidation");
        }
        if i == 36 {
            ensure!(damage.bands().eq([59..73]), "partial reuse after recovery");
        }
        if damage.is_empty() {
            identical += 1;
        } else {
            if damage.len() < h {
                partial += 1;
            }
            if damage.len() < damage.envelope() {
                sparse += 1;
                omitted += damage.envelope() - damage.len();
            }
            let mut ordered = true;
            let mut lost = false;
            let before_loss = (i == 35).then(|| visible.clone());
            let mut expected = damage.bands();
            let mut transfer = Submission::begin(&mut cache, damage.len());
            let (mut previous, mut delivered, mut batches) = (0, 0, 0);
            let ok = bands.draw_bands(w, h, p, &pieces, &td, color, &damage, |row, pixels| {
                let rows = pixels.len() / w;
                ordered &= rows > 0
                    && pixels.len() % w == 0
                    && row >= previous
                    && row <= h
                    && rows <= h - row
                    && expected.next() == Some(row..row + rows);
                batches += 1;
                delivered += rows;
                previous = row.saturating_add(rows);
                if !ordered || lost {
                    transfer.band(rows, 0);
                    return;
                }
                let sent = if i == 35 && batches == 2 {
                    rows / 2
                } else {
                    rows
                };
                let prefix = &pixels[..sent * w];
                // SAFETY: uniquely owned offscreen DC and a matching width.
                let actual =
                    unsafe { crate::native::submit_band(probe.dc, &mut info, row, prefix) };
                ordered &= sent > 0 && actual == sent;
                transfer.band(rows, actual);
                visible[row * w..row * w + prefix.len()].copy_from_slice(prefix);
                copied += sent;
                lost = sent != rows;
            });
            ensure!(
                ok && ordered
                    && expected.next().is_none()
                    && delivered == damage.len()
                    && (1..=16).contains(&batches),
                "band coverage {frame}"
            );
            let complete = transfer.finish(ok);
            if i == 35 {
                let prior = before_loss.as_deref().expect("loss snapshot");
                ensure!(
                    lost && visible != reference && damage.bands().eq([4..27, 59..73, 509..532]),
                    "partial transfer not exercised"
                );
                for y in 0..h {
                    let source = if (4..27).contains(&y) || (59..66).contains(&y) {
                        reference
                    } else {
                        prior
                    };
                    let row = y * w..(y + 1) * w;
                    ensure!(
                        visible[row.clone()] == source[row],
                        "partial transfer row {y}"
                    );
                }
                ensure!(probe.matches(&visible), "partial transfer GDI");
                ensure!(
                    !complete && cache.retained_bytes() == 0,
                    "short write retained a cache"
                );
                losses += 1;
                // Replay precisely the failed frame. The entire window must
                // be restored before any later partial update is allowed.
                let retry = cache.damage(w, h, p, &pieces, &td, color);
                ensure!(retry.len() == h, "retry was not a full redraw");
                let mut next = 0;
                let mut second = Submission::begin(&mut cache, retry.len());
                let draw_ok =
                    bands.draw_bands(w, h, p, &pieces, &td, color, &retry, |top, pixels| {
                        let rows = pixels.len() / w;
                        if top != next || top > h || rows > h - top || pixels.len() % w != 0 {
                            second.band(rows, 0);
                            return;
                        }
                        // SAFETY: the same probe owns the DIB throughout this retry.
                        let n =
                            unsafe { crate::native::submit_band(probe.dc, &mut info, top, pixels) };
                        second.band(rows, n);
                        visible[top * w..top * w + pixels.len()].copy_from_slice(pixels);
                        next += rows;
                    });
                ensure!(second.finish(draw_ok) && next == h, "retry row coverage");
                ensure!(
                    reference == visible && probe.matches(reference),
                    "retry pixel recovery"
                );
                ensure!(cache.remember(w, h, p, pieces, &td, color), "retry cache");
                recovered += 1;
                continue;
            }
            ensure!(complete && !lost, "GDI coverage");
            let kept = cache.remember(w, h, p, pieces, &td, color);
            ensure!(kept == (i != 39), "cache retention");
        }
        ensure!(
            reference == visible && probe.matches(reference),
            "dirty pixel mismatch on {frame}"
        );
        checked += 1;
    }
    ensure!(
        checked == 156
            && partial >= 64
            && identical >= 4
            && losses == 4
            && recovered == losses
            && sparse >= 12,
        "damage coverage"
    );
    Ok(
        json!({"compared":checked,"pixels":checked*w*h,"partial":partial,"identical":identical,
    "failures_injected":losses,"copied_rows":copied, "recovery_rows":recovered*h, "sparse":sparse,
            "full_recoveries":recovered,"recovered_pixels":recovered*w*h,"scheduling_checked":true,
            "fonts":crate::design::verify_fonts()?, "textures":verify_textures()?, "pair_chains":verify_pair_chains()?,
            "rows_omitted_from_envelope":omitted,"boundaries":verify_boundaries()?}),
    )
}

// Force both the fallback for excessive fragmentation and a real 16th
// band, independent of the text shaping and of the performance trace.
fn verify_boundaries() -> Result<serde_json::Value> {
    use egui::{
        epaint::{ImageDelta, Primitive},
        ClippedPrimitive, Color32, ColorImage, Mesh, TextureId, TextureOptions, TexturesDelta,
    };
    let (w, h) = (257usize, 576usize);
    let mut whole = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible = vec![0u32; w * h];
    let probe = Probe::new(w, h)?;
    let bg = Color32::BLACK;
    let mut calls = 0;
    let mut baseline = Vec::new();
    for frame in 0..10 {
        let mut delta = TexturesDelta::default();
        if frame == 0 {
            delta.set.push((
                TextureId::default(),
                ImageDelta::full(
                    ColorImage::new([1, 1], Color32::WHITE),
                    TextureOptions::NEAREST,
                ),
            ));
        }
        let mut mesh = Mesh::default();
        for i in 0..32 {
            let y = if frame >= 3 && i == 31 {
                11
            } else {
                7 + 18 * i
            };
            let color = if frame == 0 || (frame >= 2 && i % 2 == 1) {
                Color32::RED
            } else {
                Color32::BLUE
            };
            mesh.add_colored_rect(
                Rect::from_min_size(pos2(10., y as f32), vec2(197., 2.)),
                color,
            );
        }
        match frame {
            4 => mesh.indices[0] = u32::MAX,
            6 => mesh.vertices[0].pos.y = f32::NAN,
            8 => mesh.indices.push(0),
            _ => {}
        }
        let pieces = vec![ClippedPrimitive {
            clip_rect: Rect::EVERYTHING,
            primitive: Primitive::Mesh(mesh),
        }];
        let reference = whole.draw(w, h, 1., &pieces, &delta, bg);
        let damage = cache.damage(w, h, 1., &pieces, &delta, bg);
        match frame {
            1 => ensure!(damage.bands().eq([6..388, 388..568]), "fragment fallback"),
            2 => ensure!(
                damage.bands().count() == 16 && damage.len() == 64,
                "sixteenth band"
            ),
            3 => ensure!(damage.bands().eq([10..14, 564..568]), "old and new move"),
            _ => ensure!(damage.len() == h, "malformed geometry fallback {frame}"),
        }
        ensure!(
            probe.apply(
                &mut bands,
                &mut cache,
                &pieces,
                &delta,
                &damage,
                &mut visible
            )?,
            "boundary transfer"
        );
        calls += damage.bands().count();
        ensure!(visible == reference, "boundary pixels {frame}");
        if frame == 9 {
            baseline = pieces.clone();
        }
        ensure!(
            cache.remember(w, h, 1., pieces, &delta, bg),
            "boundary cache"
        );
    }
    let invalid = [
        (0, h, 1., Damage::full(0, h)),
        (w, 0, 1., Damage::full(w, 0)),
        (usize::MAX, 2, 1., Damage::full(usize::MAX, 2)),
        (w, h, f32::NAN, Damage::full(w, h)),
        (w, h, 0., Damage::full(w, h)),
        (w, h, 1., Damage::full(w, h + 1)),
        (w, h, 1., Damage::default()),
    ];
    let prior = visible.clone();
    let delta = TexturesDelta::default();
    for (width, height, scale, damage) in &invalid {
        ensure!(
            cache.damage(w, h, 1., &baseline, &delta, bg).is_empty(),
            "valid baseline"
        );
        let attempt = Submission::begin(&mut cache, damage.len());
        let mut called = false;
        let ok = bands.draw_bands(
            *width,
            *height,
            *scale,
            &[],
            &TexturesDelta::default(),
            bg,
            damage,
            |_, _| called = true,
        );
        ensure!(
            !ok && !attempt.finish(ok)
                && !called
                && bands.buffer_bytes() == 0
                && cache.retained_bytes() == 0,
            "invalid dimensions or plan"
        );
        let retry = cache.damage(w, h, 1., &baseline, &delta, bg);
        ensure!(retry.len() == h, "invalid dimensions retained cache");
        ensure!(
            probe.apply(
                &mut bands,
                &mut cache,
                &baseline,
                &delta,
                &retry,
                &mut visible
            )?,
            "invalid dimensions retry"
        );
        ensure!(prior == visible, "invalid input changed display");
        ensure!(
            cache.remember(w, h, 1., baseline.clone(), &delta, bg),
            "restored baseline"
        );
    }
    Ok(
        json!({"compared":10,"pixels":10*w*h,"calls":calls,"invalid":invalid.len(),
    "full_recoveries":invalid.len(),"recovery_calls":invalid.len()*Damage::full(w,h).bands().count()}),
    )
}

// Both painters share the texture implementation. Compare to literal
// colors as well, including the first unchanged frame after bad data.
fn verify_textures() -> Result<serde_json::Value> {
    use egui::{
        epaint::{ImageDelta, Primitive},
        ClippedPrimitive, Color32, ColorImage, Mesh, TextureId, TextureOptions, TexturesDelta,
    };
    let (w, h) = (17usize, 13usize);
    let probe = Probe::new(w, h)?;
    let mut whole = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible = vec![0; w * h];
    let bg = Color32::BLACK;
    let id = TextureId::default();
    let solid = |color| ImageDelta::full(ColorImage::new([1, 1], color), TextureOptions::NEAREST);
    for frame in 0..7 {
        let mut delta = TexturesDelta::default();
        match frame {
            0 => delta.set.push((id, solid(Color32::RED))),
            1 => delta.set.push((
                id,
                ImageDelta::full(
                    ColorImage {
                        size: [2, 2],
                        pixels: vec![Color32::WHITE],
                    },
                    TextureOptions::NEAREST,
                ),
            )),
            3 => delta.set.push((id, solid(Color32::BLUE))),
            4 => delta.set.push((
                id,
                ImageDelta::partial(
                    [1, 0],
                    ColorImage::new([1, 1], Color32::WHITE),
                    TextureOptions::NEAREST,
                ),
            )),
            6 => delta.set.push((id, solid(Color32::WHITE))),
            _ => {}
        }
        let mut mesh = Mesh::default();
        mesh.add_colored_rect(
            Rect::from_min_size(pos2(0., 0.), vec2(w as f32, h as f32)),
            Color32::WHITE,
        );
        let pieces = vec![ClippedPrimitive {
            clip_rect: Rect::EVERYTHING,
            primitive: Primitive::Mesh(mesh),
        }];
        let expected = match frame {
            0 => 0xffff_0000u32,
            3 => 0xff00_00ff,
            6 => 0xffff_ffff,
            _ => 0xff00_0000,
        };
        let reference = whole.draw(w, h, 1., &pieces, &delta, bg);
        let damage = cache.damage(w, h, 1., &pieces, &delta, bg);
        ensure!(damage.len() == h, "texture retried partially {frame}");
        let accepted = probe.apply(
            &mut bands,
            &mut cache,
            &pieces,
            &delta,
            &damage,
            &mut visible,
        )?;
        ensure!(
            accepted != matches!(frame, 1 | 4)
                && visible == reference
                && visible.iter().all(|p| *p == expected),
            "stale texture {frame}"
        );
        if accepted {
            ensure!(
                cache.remember(w, h, 1., pieces, &delta, bg),
                "texture cache"
            );
        } else {
            ensure!(cache.retained_bytes() == 0, "invalid texture retained");
        }
    }
    Ok(json!({"compared":7,"pixels":7*w*h,"rejected":2}))
}

// A possible glyph pair starts at triangle 16, fails, then overlaps
// the real pair. A duplicate vertex with a different index can switch
// the glyph path off even when all expanded vertex values are equal.
fn verify_pair_chains() -> Result<serde_json::Value> {
    use egui::{
        epaint::{ImageDelta, Primitive},
        ClippedPrimitive, Color32, FontImage, Mesh, TextureId, TextureOptions, TexturesDelta,
    };
    let (w, h) = (1024usize, 256usize);
    let probe = Probe::new(w, h)?;
    let mut whole = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible = vec![0; w * h];
    let bg = Color32::BLACK;
    for frame in 0..5 {
        let mut delta = TexturesDelta::default();
        if frame == 0 {
            let mut font = FontImage::new([8, 10]);
            for (i, alpha) in font.pixels.iter_mut().enumerate() {
                *alpha = (i % 2) as f32;
            }
            delta.set.push((
                TextureId::default(),
                ImageDelta::full(font, TextureOptions::LINEAR),
            ));
        }
        let mut mesh = Mesh::default();
        let y = if frame < 3 { 91. } else { 187. };
        let height = if frame == 3 { 11. } else { 10. };
        // Offset is within the mask fast path tolerance. Linear sampling
        // of alternating black and white texels makes the switch visible.
        let eps = 0.0008 / 8.;
        mesh.add_rect_with_uv(
            Rect::from_min_size(pos2(12., y), vec2(8., height)),
            Rect::from_min_max(pos2(eps, 0.), pos2(1. + eps, height / 10.)),
            Color32::WHITE,
        );
        let ids = std::mem::take(&mut mesh.indices);
        ensure!(ids == [0, 1, 2, 2, 1, 3], "glyph topology");
        mesh.indices.resize(15 * 3, 3);
        mesh.indices.extend([0, 1, 0]);
        mesh.indices.extend(ids);
        if frame == 1 {
            let same = mesh.vertices[1];
            mesh.vertices.push(same);
            mesh.indices[52] = 4;
        }
        let pieces = vec![ClippedPrimitive {
            clip_rect: Rect::EVERYTHING,
            primitive: Primitive::Mesh(mesh),
        }];
        let reference = whole.draw(w, h, 1., &pieces, &delta, bg);
        let mut damage = cache.damage(w, h, 1., &pieces, &delta, bg);
        match frame {
            1 | 2 => ensure!(
                damage.bands().eq([90..102]) && reference != visible.as_slice(),
                "index-only glyph change {frame}"
            ),
            3 => {
                ensure!(damage.bands().eq([90..102, 186..199]), "glyph move");
                ensure!(
                    probe.apply(
                        &mut bands,
                        &mut cache,
                        &pieces,
                        &delta,
                        &damage,
                        &mut visible
                    )? && visible == reference,
                    "sparse glyph move"
                );
                // Deliberately split the glyph at y=192. The final row
                // overflows the atlas, invalidating the entire fast path.
                damage = Damage::full(w, h);
                ensure!(damage.bands().eq([0..96, 96..192, 192..256]), "glyph split");
            }
            4 => ensure!(damage.bands().eq([186..199]), "restored glyph"),
            _ => ensure!(damage.len() == h, "first glyph"),
        }
        ensure!(
            probe.apply(
                &mut bands,
                &mut cache,
                &pieces,
                &delta,
                &damage,
                &mut visible
            )? && visible == reference,
            "glyph pixels {frame}"
        );
        ensure!(cache.remember(w, h, 1., pieces, &delta, bg), "glyph cache");
    }
    Ok(
        json!({"compared":5,"pixels":5*w*h,"index_only_changes":2,"overflow_split":true,
        "extra_sparse_pixels":w*h}),
    )
}

// Only three unsigned integers per sample on stdin. No filenames, data
// sources or URLs. This can reproduce graph layout without touching TUN.
fn read_series() -> Result<Vec<[u64; 3]>> {
    use std::io::{IsTerminal, Read};
    let input = std::io::stdin();
    ensure!(!input.is_terminal(), "redirected input required");
    let mut raw = Vec::new();
    input
        .lock()
        .take(24577)
        .read_to_end(&mut raw)
        .map_err(|_| anyhow::anyhow!("input"))?;
    ensure!(raw.len() <= 24576, "series length");
    let rows: Vec<[u64; 3]> =
        serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("series format"))?;
    ensure!(
        (2..=240).contains(&rows.len())
            && rows[0][0] == 0
            && rows.last().unwrap()[0] <= 600_000_000
            && rows
                .windows(2)
                .all(|r| r[0][0] < r[1][0] && r[0][1] <= r[1][1] && r[0][2] <= r[1][2]),
        "counter sequence"
    );
    Ok(rows)
}

fn run(mode: &str, series: bool) -> Result<()> {
    let samples = if series { read_series()? } else { Vec::new() };
    let compare = mode == "compare";
    let pages = compare && !series;
    if pages {
        crate::manual_update::offline_check()?;
        crate::tunnel::guard::offline_check()?;
        crate::local_copy::selected::offline_check()?;
        River::check_sample_epoch()?;
    }
    let ctx = Context::default();
    let (mut view, commands) = River::offline_display(&ctx);
    for (tray, enabled, park) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ] {
        ensure!(
            River::park_on_close(tray, enabled) == park,
            "window close policy"
        );
    }
    let saved_hide = view.lib.hide_on_close;
    for enabled in [true, false] {
        view.lib.hide_on_close = enabled;
        ensure!(
            !view.close_requested() && !view.park,
            "missing tray must minimize"
        );
    }
    view.lib.hide_on_close = saved_hide;
    use crate::meter::Source;
    let mut traffic = Source::Core;
    let mut groups = false;
    let mut changes = 0;
    let mut rule_loads = 0;
    let timeline = Instant::now();
    view.running = true;
    view.version = "offline".into();
    view.traffic = Traffic {
        up: 1590000,
        down: 105771528,
        connections: 38,
    };
    view.rates = (0_u64..60)
        .map(|i| [(i * 178901) % 12582912, (i * 99787) % 555012])
        .collect();
    let mut full = Painter::default();
    let mut bands = Painter::default();
    let mut cache = FrameCache::default();
    let mut visible: Vec<u32> = Vec::new();
    let mut probe = None::<Probe>;
    let mut frames = Vec::new();
    let count = if series {
        samples.len() + 1
    } else if compare {
        78
    } else {
        120
    };
    for i in 0..count {
        let (w, h, scale) = if pages {
            match i / 10 {
                0 => (1020, 712, 1.0_f32),
                1 => (1021, 715, 1.),
                2 => (1281, 891, 1.25),
                3 => (1530, 1068, 1.5),
                4 => (2040, 1424, 2.),
                5 => (871, 641, 1.),
                7 => (870, 640, 1.),
                _ => (1020, 712, 1.),
            }
        } else {
            (1020, 712, 1.)
        };
        if compare && (i == 0 || (pages && i % 10 == 0)) {
            probe = Some(Probe::new(w, h)?);
            view.lib.dark = i / 10 % 2 == 1;
            view.p = design::Palette::new(view.lib.dark);
            design::style(&ctx, view.lib.dark);
        }
        let panels = pages && i >= 70;
        if pages {
            crate::local_copy::illustrate_library(&mut view, i)?;
            // Exercise the fixed-path prompt on Home at each DPI and in Settings.
            view.lib.use_bundle = !(i % 10 == 2 || (i % 10 == 9 && view.lib.dark));
        }
        view.page = if panels {
            view.activity.illustration(i - 70);
            if i == 77 {
                view.frame_stats.illustrate();
            }
            Page::Activity
        } else if pages {
            match i % 10 {
                5 => Page::Activity,
                6 => Page::Nodes,
                7 => Page::Rules,
                8 => Page::Profiles,
                9 => Page::Settings,
                _ => Page::Home,
            }
        } else {
            Page::Home
        };
        if series {
            view.tun = true;
            if i > 0 {
                let [us, rx, tx] = samples[i - 1];
                view.replay_interface([rx, tx], timeline + std::time::Duration::from_micros(us));
                ensure!(
                    view.updating_overview()
                        && view.meter.current().is_some_and(|s| s.bytes == [rx, tx]),
                    "meter event"
                );
            }
        } else if pages {
            view.tun = if panels { i >= 74 } else { i / 10 % 2 == 1 };
            if view.tun && view.page == Page::Home {
                view.meter.illustration(
                    i % 10,
                    timeline + std::time::Duration::from_secs((i / 10 * 10) as u64),
                );
            }
        }
        if i % 20 == 0 {
            view.traffic.down += 1258123;
            view.rates.pop_front();
            view.rates.push_back([1258123, 4864]);
        }
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(
                pos2(0., 0.),
                vec2(w as f32, h as f32) / scale,
            )),
            time: Some(if series && i > 0 {
                1.0 + samples[i - 1][0] as f64 / 1e6
            } else {
                i as f64 / 60.
            }),
            focused: series || i % 31 != 30,
            ..Default::default()
        };
        let root = input.viewports.entry(ViewportId::ROOT).or_default();
        root.native_pixels_per_point = Some(scale);
        root.focused = Some(input.focused);
        if series {
            // No invented cursor positions in a counter replay.
        } else if i % 31 == 30 {
            input.events.push(Event::PointerGone);
        } else if compare && (1..=4).contains(&(i % 10)) {
            input.events.push(Event::PointerMoved(pos2(300., 212.)));
        } else {
            input.events.push(Event::PointerMoved(pos2(
                25. + (i * 11 % 780) as f32,
                90. + (i * 29 % 485) as f32,
            )));
        }
        let t0 = Instant::now();
        let c0 = cycles()?;
        let out = ctx.run(input, |ctx| view.draw(ctx));
        for command in commands.try_iter() {
            use crate::worker::Command;
            match command {
                Command::WatchTraffic(active, _) => {
                    ensure!(traffic != active, "repeated traffic change");
                    traffic = active;
                }
                Command::WatchGroups(active) => {
                    ensure!(groups != active, "repeated group change");
                    groups = active;
                }
                Command::LoadRules if view.page == Page::Rules => {
                    ensure!(view.busy, "untracked rule load");
                    // Accept the ordinary page-entry request without a worker.
                    // It must not run when another page is being rendered.
                    view.busy = false;
                    rule_loads += 1;
                    continue;
                }
                _ => anyhow::bail!("unexpected offline command"),
            }
            changes += 1;
        }
        ensure!(
            traffic
                == match view.page {
                    Page::Home if view.tun => Source::Adapter,
                    Page::Activity if panels && (i - 70) % 4 != 0 => Source::Off,
                    Page::Activity | Page::Home => Source::Core,
                    _ => Source::Off,
                }
                && groups == (view.page == Page::Nodes),
            "polling on wrong page"
        );
        let p = out.pixels_per_point;
        ensure!((p - scale).abs() < 0.001, "scale");
        let delta = &out.textures_delta;
        let meshes = ctx.tessellate(out.shapes, p);
        ensure!(!meshes.is_empty(), "no geometry");
        let c1 = cycles()?;
        let t1 = Instant::now();
        let expected = if compare || mode == "full" {
            let pixels = full.draw(w, h, p, &meshes, delta, view.p.bg);
            ensure!(pixels.len() == w * h, "whole frame size");
            black_box(pixels);
            Some(pixels)
        } else {
            None
        };
        let mut batches = 0;
        let allow_cache = mode == "bands" || compare;
        let force = if series {
            i == 0
        } else if compare {
            i % 10 == 0 || i % 10 == 4
        } else {
            i % 20 == 0 || matches!(i % 31, 0 | 30)
        };
        let damage = if allow_cache && !force {
            cache.damage(w, h, p, &meshes, delta, view.p.bg)
        } else {
            Damage::full(w, h)
        };
        let mut previous = 0;
        let mut submitted = 0;
        let hit = damage.is_empty();
        if mode != "full" && !hit {
            let mut transfer = Submission::begin(&mut cache, damage.len());
            if compare {
                visible.resize(w * h, 0);
            }
            let mut same = true;
            let mut plan = damage.bands();
            let mut header = crate::native::dib_info(w as u32);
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
                        same = false;
                        return;
                    }
                    let mut copied = rows;
                    if compare {
                        let dc = probe.as_ref().expect("allocated probe").dc;
                        // SAFETY: the probe owns dc, and the header uses its width.
                        copied =
                            unsafe { crate::native::submit_band(dc, &mut header, top, pixels) };
                        if let Some(dest) = visible.get_mut(top * w..top * w + pixels.len()) {
                            dest.copy_from_slice(pixels);
                        } else {
                            same = false;
                        }
                    }
                    transfer.band(rows, copied);
                    black_box(pixels);
                    submitted += rows;
                    previous = top + rows;
                    batches += 1;
                },
            );
            ensure!(
                transfer.finish(ok)
                    && same
                    && plan.next().is_none()
                    && submitted == damage.len()
                    && batches > 0
                    && batches <= 16,
                "mismatched frame"
            );
            if allow_cache {
                cache.remember(w, h, p, meshes, delta, view.p.bg);
            } else {
                drop(meshes);
            }
        } else {
            drop(meshes);
        }
        let c2 = cycles()?;
        ensure!(c0 <= c1 && c1 <= c2, "thread cycle counter moved backwards");
        let ras_us = t1.elapsed().as_micros();
        let elapsed_us = t0.elapsed().as_micros();
        let (private, commit) = current();
        if compare {
            ensure!(expected == Some(visible.as_slice()), "pixel mismatch");
            ensure!(
                probe.as_ref().is_some_and(|p| p.matches(&visible)),
                "GDI mismatch"
            );
        }
        frames.push(json!({"frame":i,"w":w,"h":h,"scale":p,"bands":batches,
            "rows":damage.len(),"first_row":damage.first_row(),"envelope_rows":damage.envelope(),
            "cache_bytes":cache.retained_bytes(),"hit":hit,"force":force,
            "full_buffer":full.buffer_bytes(),"band_buffer":bands.buffer_bytes(),
            "pws":private,"private_bytes":commit,"elapsed_us":elapsed_us,"raster_us":ras_us,
            "memory_readable":private != 0 && commit != 0,
            "layout_cycles":c1-c0,"raster_cycles":c2-c1}));
        if pages && i % 10 == 9 {
            cache.clear();
            bands.release_frame();
            ensure!(bands.buffer_bytes() == 0, "minimized");
        }
    }
    if pages {
        crate::independence::panel::verify_panel()?;
    }
    let dirty = if pages { Some(verify_damage()?) } else { None };
    println!(
        "{}",
        json!({"app":env!("CARGO_PKG_VERSION"),"render":mode,"damage_check":dirty,
             "offline":true,"gdi":compare,"watch_changes":changes,"rule_loads":rule_loads,"series":samples.len(),"frames":frames})
    );
    Ok(())
}
