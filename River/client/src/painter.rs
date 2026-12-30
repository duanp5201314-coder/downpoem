//! Small CPU renderer for egui's premultiplied, gamma-space triangle meshes.
//! Rows are top down, native Windows little-endian BGRA. No depth/back buffer.
use egui::{
    ecolor::{gamma_u8_from_linear_f32, linear_f32_from_gamma_u8},
    epaint::{ImageDelta, Primitive, Vertex},
    ClippedPrimitive, Color32, ColorImage, ImageData, Mesh, TextureFilter, TextureId,
    TextureOptions, TextureWrapMode, TexturesDelta,
};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

type Color = [u8; 4];
const WHITE: Color = [255; 4];
// Allows an 8K monitor, rejects overflowing or nonsensical external dimensions.
const MAX_PIXELS: usize = 40 * 1024 * 1024;
// Keep the normal Windows DIB near 384 KiB, with a bounded number of
// transfers even at high DPI. A band is always an integer number of rows.
const BAND_PIXELS: usize = 96 * 1024;
const MAX_BANDS: usize = 16;
const BUCKETS: usize = MAX_BANDS * 2;
const MAX_RUNS: usize = 4096;

fn band_height(width: usize, height: usize) -> usize {
    BAND_PIXELS
        .checked_div(width)
        .unwrap_or(height)
        .max(height.div_ceil(MAX_BANDS))
        .min(height)
}

#[derive(Clone, Copy, Default)]
struct Rows {
    top: usize,
    bottom: usize,
}

/// Sorted, disjoint, half-open output bands. No per-frame allocation.
#[derive(Default)]
pub struct Damage {
    spans: [Rows; MAX_BANDS],
    count: usize,
}

impl Damage {
    pub fn full(width: usize, height: usize) -> Self {
        Self::cover(0, height, band_height(width, height))
    }

    // rows is at least ceil(window_height / MAX_BANDS). This includes
    // the one-slice, full-frame reference where rows == window_height.
    fn cover(mut top: usize, height: usize, rows: usize) -> Self {
        let mut out = Self::default();
        while top < height {
            let bottom = top.saturating_add(rows).min(height);
            out.spans[out.count] = Rows { top, bottom };
            out.count += 1;
            top = bottom;
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn bands(&self) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
        self.spans[..self.count].iter().map(|r| r.top..r.bottom)
    }

    pub fn len(&self) -> usize {
        self.bands().map(|r| r.len()).sum()
    }

    pub fn first_row(&self) -> usize {
        self.spans[0].top
    }

    pub fn envelope(&self) -> usize {
        self.spans[self.count.saturating_sub(1)].bottom - self.first_row()
    }

    fn valid_for(&self, height: usize, rows: usize) -> bool {
        let mut next = 0;
        !self.is_empty()
            && self.bands().all(|r| {
                let ok = next <= r.start && !r.is_empty() && r.end <= height && r.len() <= rows;
                next = r.end;
                ok
            })
    }

    // All intersecting bands are contiguous in this sorted list, even
    // when the covered screen rows are not. Work in u32 for the 16th bit.
    fn mask(&self, top: usize, bottom: usize) -> u16 {
        if top >= bottom {
            return 0;
        }
        let spans = &self.spans[..self.count];
        let first = spans.partition_point(|r| r.bottom <= top);
        let end = spans.partition_point(|r| r.top < bottom);
        ((1u32 << end) - (1u32 << first)) as u16
    }
}

/// Retain an already-owned mesh list, never another copy of the pixels.
/// Only callers drawing a non-damaging scheduled frame may use a match.
#[derive(Default)]
pub struct FrameCache(Option<SubmittedFrame>);

struct SubmittedFrame {
    width: usize,
    height: usize,
    p: f32,
    clear: Color32,
    meshes: Vec<ClippedPrimitive>,
    bytes: usize,
}

impl FrameCache {
    const LIMIT: usize = 384 * 1024;

    pub fn clear(&mut self) {
        self.0 = None;
    }

    pub fn retained_bytes(&self) -> usize {
        self.0.as_ref().map_or(0, |frame| frame.bytes)
    }

    /// Compare complete frame state. Only a scheduled, non-damaging
    /// paint may retain rows from the previous submission.
    pub fn damage(
        &self,
        width: usize,
        height: usize,
        p: f32,
        meshes: &[ClippedPrimitive],
        delta: &TexturesDelta,
        clear: Color32,
    ) -> Damage {
        let Some(old) = &self.0 else {
            return Damage::full(width, height);
        };
        if old.width != width
            || old.height != height
            || old.p != p
            || old.clear != clear
            || !delta.set.is_empty()
            || !delta.free.is_empty()
        {
            return Damage::full(width, height);
        }
        let mut changed = Extent::new(p, height);
        // Compare by drawing order, never by a lossy hash or a texture ID
        // alone. Added/removed primitives are covered in full on both sides.
        for i in 0..old.meshes.len().max(meshes.len()) {
            let a = old.meshes.get(i);
            let b = meshes.get(i);
            if let (Some(a), Some(b)) = (a, b) {
                if let (Primitive::Mesh(before), Primitive::Mesh(after)) =
                    (&a.primitive, &b.primitive)
                {
                    if a.clip_rect == b.clip_rect && before == after {
                        continue;
                    }
                    if a.clip_rect == b.clip_rect && before.texture_id == after.texture_id {
                        if !changed.mesh_change(before, after) {
                            return Damage::full(width, height);
                        }
                        continue;
                    }
                }
            }
            for item in a.into_iter().chain(b) {
                let Primitive::Mesh(m) = &item.primitive else {
                    return Damage::full(width, height);
                };
                if !changed.include_mesh(m) {
                    return Damage::full(width, height);
                }
            }
        }
        changed.finish(width)
    }

    /// Call only after every damaged row has been transferred. A texture released
    /// after drawing makes the post-frame state different from what was shown.
    pub fn remember(
        &mut self,
        width: usize,
        height: usize,
        p: f32,
        meshes: Vec<ClippedPrimitive>,
        delta: &TexturesDelta,
        clear: Color32,
    ) -> bool {
        use std::mem::size_of;
        self.clear();
        if !delta.free.is_empty()
            || !p.is_finite()
            || p <= 0.0
            || !width
                .checked_mul(height)
                .is_some_and(|n| (1..=MAX_PIXELS).contains(&n))
        {
            return false;
        }
        let mut bytes = size_of::<Self>().saturating_add(
            meshes
                .capacity()
                .saturating_mul(size_of::<ClippedPrimitive>()),
        );
        if bytes > Self::LIMIT {
            return false;
        }
        for primitive in &meshes {
            let Primitive::Mesh(mesh) = &primitive.primitive else {
                return false;
            };
            bytes = bytes
                .saturating_add(mesh.indices.capacity().saturating_mul(size_of::<u32>()))
                .saturating_add(mesh.vertices.capacity().saturating_mul(size_of::<Vertex>()));
            if bytes > Self::LIMIT {
                return false;
            }
        }
        self.0 = Some(SubmittedFrame {
            width,
            height,
            p,
            clear,
            meshes,
            bytes,
        });
        true
    }
}

struct Extent {
    buckets: [Rows; BUCKETS],
    step: usize,
    p: f32,
    height: usize,
}

impl Extent {
    fn new(p: f32, height: usize) -> Self {
        Self {
            buckets: [Rows::default(); BUCKETS],
            step: height.div_ceil(BUCKETS).max(1),
            p,
            height,
        }
    }

    // The whole y-span of each chain is covered, including the space
    // between vertices. Do not join the old and new positions of a move.
    fn include(&mut self, mesh: &Mesh, ids: &[u32]) -> bool {
        let (mut lo, mut hi) = (f32::INFINITY, f32::NEG_INFINITY);
        for &id in ids {
            let Some(v) = mesh.vertices.get(id as usize) else {
                return false;
            };
            let y = v.pos.y * self.p;
            if !y.is_finite() || !v.pos.x.is_finite() || !v.uv.is_finite() {
                return false;
            }
            lo = lo.min(y);
            hi = hi.max(y);
        }
        let first = (lo.floor() as usize).saturating_sub(1);
        let end = (hi.ceil() as usize).saturating_add(1).min(self.height);
        if first >= end {
            return true;
        }
        let mut n = first / self.step;
        let mut top = first;
        while top < end {
            let bottom = end.min((n + 1) * self.step);
            let bucket = &mut self.buckets[n];
            if bucket.bottom == 0 {
                *bucket = Rows { top, bottom };
            } else {
                bucket.top = bucket.top.min(top);
                bucket.bottom = bucket.bottom.max(bottom);
            }
            n += 1;
            top = bottom;
        }
        true
    }

    fn finish(self, width: usize) -> Damage {
        let rows = band_height(width, self.height);
        let mut out = Damage::default();
        for mut span in self.buckets.iter().copied() {
            if span.bottom == 0 {
                continue;
            }
            if out.count > 0 {
                let last = &mut out.spans[out.count - 1];
                let limit = last.top + rows;
                // Merge small gaps only when doing so saves a GDI call.
                if last.bottom == span.top || (span.top - last.bottom <= 4 && span.bottom <= limit)
                {
                    last.bottom = span.bottom.min(limit);
                    span.top = last.bottom;
                }
            }
            if span.top < span.bottom {
                // More than sixteen sparse transfers? Fall back to the
                // enclosing interval, split into ordinary DIB bands.
                if out.count == MAX_BANDS {
                    let end = self
                        .buckets
                        .iter()
                        .map(|r| r.bottom)
                        .max()
                        .unwrap_or(self.height);
                    return Damage::cover(out.first_row(), end, rows);
                }
                out.spans[out.count] = span;
                out.count += 1;
            }
        }
        out
    }

    fn include_mesh(&mut self, mesh: &Mesh) -> bool {
        let ids = &mesh.indices;
        if ids.len() % 3 != 0 {
            return false;
        }
        let mut start = 0;
        while start < ids.len() {
            let end = Self::head(ids, start);
            if !self.include(mesh, &ids[start..end]) {
                return false;
            }
            start = end;
        }
        true
    }

    fn paired(ids: &[u32], at: usize) -> bool {
        at > 0 && at < ids.len() && ids[at] == ids[at - 1] && ids[at + 1] == ids[at - 2]
    }

    fn head(ids: &[u32], from: usize) -> usize {
        let mut i = from + 3;
        while Self::paired(ids, i) {
            i += 3;
        }
        i
    }

    fn tail(ids: &[u32], until: usize) -> usize {
        let mut i = until - 3;
        while Self::paired(ids, i) {
            i -= 3;
        }
        i
    }

    // One optional look-ahead for a normal triangle or a glyph. Never
    // scan a long chain here, or mismatched graphs could cost O(n²).
    fn short_next(ids: &[u32], at: usize, end: usize) -> Option<&[u32]> {
        if at >= end {
            return None;
        }
        let mut cut = at + 3;
        if cut < end && Self::paired(ids, cut) {
            cut += 3;
        }
        (cut == end || !Self::paired(ids, cut)).then(|| &ids[at..cut])
    }

    fn mesh_change(&mut self, before: &Mesh, after: &Mesh) -> bool {
        let idx = &before.indices;
        if idx.len() % 3 != 0 || after.indices.len() % 3 != 0 {
            return false;
        }
        if before.vertices.len() != after.vertices.len() || before.indices != after.indices {
            return self.changed_middle(before, after);
        }
        // A vertex change affects every triangle using it, even at an
        // unrelated index. The glyph fast path can consume two triangles,
        // so join entire chains of possible partners in the old AND new
        // frame (indices are identical). No partner crosses a cut.
        let mut start = 0;
        while start < idx.len() {
            let end = Self::head(idx, start);
            let mut different = false;
            for &id in &idx[start..end] {
                let i = id as usize;
                if i >= before.vertices.len() {
                    return false;
                }
                different |= before.vertices[i] != after.vertices[i];
            }
            let ids = &idx[start..end];
            if different && !(self.include(before, ids) && self.include(after, ids)) {
                return false;
            }
            start = end;
        }
        true
    }

    // Inserting a single digit can renumber every later vertex. Compare
    // ordered, resolved triangles on either side of the edit. A possible
    // two-triangle fast path must never straddle either boundary. Inside a
    // chain every adjacent pair satisfies the same index test in mesh().
    fn changed_middle(&mut self, before: &Mesh, after: &Mesh) -> bool {
        let a = &before.indices;
        let b = &after.indices;
        let equal = |x: &[u32], y: &[u32]| {
            x.len() == y.len()
                && x.iter().zip(y).all(|(&ai, &bi)| {
                    before
                        .vertices
                        .get(ai as usize)
                        .is_some_and(|v| Some(v) == after.vertices.get(bi as usize))
                })
        };
        let mut start = 0;
        let (mut left, mut right) = (a.len(), b.len());
        while start < left && start < right {
            let x = Self::head(a, start);
            let y = Self::head(b, start);
            if !equal(&a[start..x], &b[start..y]) {
                break;
            }
            start = x;
        }
        while start < left && start < right {
            let x = Self::tail(a, left);
            let y = Self::tail(b, right);
            if !equal(&a[x..left], &b[y..right]) {
                break;
            }
            left = x;
            right = y;
        }
        // Resolve changed chains in order, retaining exact common islands
        // between two changing numbers. Remaining lengths pick which side
        // to advance, never which side is equal. Cache chain ends so one
        // long unmatched chain cannot force repeated scans of its indices.
        let (mut x, mut y) = (start, start);
        let (mut ax, mut by) = (x, y);
        while x < left || y < right {
            if x == ax && x < left {
                ax = Self::head(a, x);
            }
            if y == by && y < right {
                by = Self::head(b, y);
            }
            if x < left && y < right && equal(&a[x..ax], &b[y..by]) {
                x = ax;
                y = by;
                continue;
            }
            let (na, nb) = (left - x, right - y);
            let mut advance_a = na >= nb;
            let mut advance_b = nb >= na;
            if na != 0 && nb != 0 {
                let next_a = Self::short_next(a, ax, left);
                let next_b = Self::short_next(b, by, right);
                let missing_a = next_a.is_some_and(|s| equal(s, &b[y..by]));
                let missing_b = next_b.is_some_and(|s| equal(&a[x..ax], s));
                if missing_a != missing_b {
                    advance_a = missing_a;
                    advance_b = missing_b;
                } else if next_a.zip(next_b).is_some_and(|(s, t)| equal(s, t)) {
                    // One substitution followed by equal geometry, even
                    // when a more distant edit changes the total length.
                    advance_a = true;
                    advance_b = true;
                }
            }
            if advance_a {
                if !self.include(before, &a[x..ax]) {
                    return false;
                }
                x = ax;
            }
            if advance_b {
                if !self.include(after, &b[y..by]) {
                    return false;
                }
                y = by;
            }
        }
        true
    }
}

#[derive(Default)]
pub struct Painter {
    textures: HashMap<TextureId, Texture>,
    frame: Vec<u32>,
    runs: Vec<Run>,
}

impl Painter {
    /// The window can be restored from the texture atlas. A minimized window
    /// does not need a screen-sized back buffer.
    pub fn release_frame(&mut self) {
        self.frame = Vec::new();
        self.runs = Vec::new();
    }

    /// Pixel and index scratch capacity only. Textures and egui meshes are
    /// deliberately excluded, since both drawing paths share those costs.
    pub fn buffer_bytes(&self) -> usize {
        self.frame.capacity() * std::mem::size_of::<u32>()
            + self.runs.capacity() * std::mem::size_of::<Run>()
    }

    /// Full-frame reference for the offline pixel comparison.
    pub fn draw(
        &mut self,
        width: usize,
        height: usize,
        pixels_per_point: f32,
        meshes: &[ClippedPrimitive],
        delta: &TexturesDelta,
        clear: Color32,
    ) -> &[u32] {
        self.paint(
            Scene {
                width,
                height,
                p: pixels_per_point,
                meshes,
                clear,
            },
            delta,
            false,
            &Damage::cover(0, height, height),
            |_, _| {},
        );
        &self.frame
    }

    /// Emit the planned top-down BGRA bands, retaining any clean rows
    /// between them. The caller must consume each slice before returning.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_bands(
        &mut self,
        width: usize,
        height: usize,
        pixels_per_point: f32,
        meshes: &[ClippedPrimitive],
        delta: &TexturesDelta,
        clear: Color32,
        damage: &Damage,
        submit: impl FnMut(usize, &[u32]),
    ) -> bool {
        self.paint(
            Scene {
                width,
                height,
                p: pixels_per_point,
                meshes,
                clear,
            },
            delta,
            true,
            damage,
            submit,
        )
    }

    fn paint(
        &mut self,
        scene: Scene<'_>,
        delta: &TexturesDelta,
        banded: bool,
        damage: &Damage,
        mut submit: impl FnMut(usize, &[u32]),
    ) -> bool {
        let mut textures_ok = true;
        for (id, change) in &delta.set {
            let accepted = if let Some(pos) = change.pos {
                self.textures
                    .get_mut(id)
                    .is_some_and(|tex| tex.patch(pos, change))
            } else if let Some(tex) = Texture::new(change) {
                self.textures.insert(*id, tex);
                true
            } else {
                false
            };
            if !accepted {
                // A rejected replacement or patch must never display the
                // preceding contents under an unchanged texture ID. Keep
                // rendering other layers, but don't cache this submission.
                self.textures.remove(id);
                textures_ok = false;
            }
        }
        let Scene {
            width,
            height,
            p,
            clear,
            ..
        } = scene;
        let len = width
            .checked_mul(height)
            .filter(|n| *n <= MAX_PIXELS)
            .unwrap_or(0);
        let mut ok = false;
        self.runs.clear();
        let rows = if banded {
            band_height(width, height)
        } else {
            height
        };
        if len == 0 || !p.is_finite() || p <= 0.0 || !damage.valid_for(height, rows) {
            self.release_frame();
        } else {
            let len = rows * width;
            let clear = packed(clear.to_array());
            let capacity = self.frame.capacity();
            if capacity < len || capacity.saturating_sub(len) > (len / 4).max(16_384) {
                // Release the old surface before allocating a differently sized one.
                self.frame = Vec::new();
                // Small steps during interactive resizing need no new allocation.
                let reserve = if banded {
                    len.next_multiple_of(4096)
                } else {
                    len
                };
                let _ = self.frame.try_reserve_exact(reserve);
            }
            if self.frame.capacity() >= len {
                let indexed = (damage.count > 1
                    || damage.spans[0].bottom - damage.spans[0].top < height)
                    && scene.plan(&mut self.runs, damage);
                for (band, range) in damage.bands().enumerate() {
                    // Initialize only this band's rows. A small number
                    // changing should not clear an entire large scratch DIB.
                    let used = range.len() * width;
                    self.frame.truncate(used);
                    self.frame.fill(clear);
                    self.frame.resize(used, clear);
                    scene.draw(
                        &mut self.frame,
                        range.start,
                        range.end,
                        &self.textures,
                        indexed.then_some(self.runs.as_slice()),
                        1u16 << band,
                    );
                    submit(range.start, &self.frame);
                }
                ok = true;
            }
        }
        // Egui is allowed to free a texture in the frame that uses it last.
        for id in &delta.free {
            self.textures.remove(id);
        }
        ok && textures_ok
    }
}

struct Scene<'a> {
    width: usize,
    height: usize,
    p: f32,
    meshes: &'a [ClippedPrimitive],
    clear: Color32,
}

struct Run {
    item: usize,
    start: usize,
    end: usize,
    mask: u16,
}

impl Scene<'_> {
    // Keep the original order of overlapping and translucent primitives.
    // The index is an optimization only. For exceptionally complex geometry
    // the same rasterizer can clip a direct scan independently to each band.
    fn plan(&self, runs: &mut Vec<Run>, damage: &Damage) -> bool {
        for (item, primitive) in self.meshes.iter().enumerate() {
            let Primitive::Mesh(mesh) = &primitive.primitive else {
                continue;
            };
            let r = primitive.clip_rect;
            let clip_top = (r.min.y * self.p).round() as usize;
            let clip_bottom = ((r.max.y * self.p).round() as usize).min(self.height);
            let clip_mask = damage.mask(clip_top, clip_bottom);
            if clip_mask == 0 {
                continue;
            }
            let first_span = damage.spans[clip_mask.trailing_zeros() as usize];
            let split = first_span.top > clip_top || first_span.bottom < clip_bottom;
            let mut start = 0;
            let indices = &mesh.indices;
            while start < indices.len() {
                let mut mask = clip_mask;
                let mut end = indices.len();
                if split {
                    end = (start + 16 * 3).min(end);
                    // Never cut a possible pair of glyph triangles, including
                    // overlapping candidates where an earlier pair may fail.
                    while end + 3 <= indices.len()
                        && indices[end] == indices[end - 1]
                        && indices[end + 1] == indices[end - 2]
                    {
                        end += 3;
                    }
                    let mut lo = f32::INFINITY;
                    let mut hi = f32::NEG_INFINITY;
                    for &i in &indices[start..end] {
                        if let Some(v) = mesh.vertices.get(i as usize) {
                            lo = lo.min(v.pos.y);
                            hi = hi.max(v.pos.y);
                        }
                    }
                    mask = damage.mask(
                        clip_top.max(first(lo * self.p)),
                        clip_bottom.min(first(hi * self.p)),
                    );
                }
                if mask != 0 {
                    if let Some(last) = runs
                        .last_mut()
                        .filter(|run| run.item == item && run.end == start && run.mask == mask)
                    {
                        last.end = end;
                    } else {
                        if runs.len() == MAX_RUNS || runs.try_reserve(1).is_err() {
                            return false;
                        }
                        runs.push(Run {
                            item,
                            start,
                            end,
                            mask,
                        });
                    }
                }
                start = end;
            }
        }
        true
    }

    fn draw(
        &self,
        pixels: &mut [u32],
        top: usize,
        bottom: usize,
        textures: &HashMap<TextureId, Texture>,
        runs: Option<&[Run]>,
        band: u16,
    ) {
        let mut draw = |item: &ClippedPrimitive, span: Option<&Run>| {
            let Primitive::Mesh(mesh) = &item.primitive else {
                return;
            };
            let r = item.clip_rect;
            let bound = |v: f32, max| ((v * self.p).round() as usize).min(max);
            let x0 = bound(r.min.x, self.width);
            let x1 = bound(r.max.x, self.width);
            let y0 = bound(r.min.y, self.height);
            let y1 = bound(r.max.y, self.height);
            if x0 >= x1 || y0.max(top) >= y1.min(bottom) {
                return;
            }
            let Some(tex) = textures.get(&mesh.texture_id) else {
                return;
            };
            let indices = span.map_or(mesh.indices.as_slice(), |r| &mesh.indices[r.start..r.end]);
            Surface {
                pixels,
                width: self.width,
                top,
                bottom,
                x0,
                x1,
                y0,
                y1,
            }
            .mesh(mesh, indices, tex, self.p);
        };
        if let Some(runs) = runs {
            for run in runs.iter().filter(|r| r.mask & band != 0) {
                draw(&self.meshes[run.item], Some(run));
            }
        } else {
            for item in self.meshes {
                draw(item, None);
            }
        }
    }
}

enum Texels {
    // The glyph atlas contains equal premultiplied R, G, B and A channels.
    Mask(Vec<u8>),
    Rgba(Arc<ColorImage>),
}

struct Texture {
    w: usize,
    h: usize,
    options: TextureOptions,
    data: Texels,
}

impl Texture {
    fn valid(image: &ImageData) -> bool {
        let [w, h] = image.size();
        let count = match image {
            ImageData::Color(c) => c.pixels.len(),
            ImageData::Font(f) => f.pixels.len(),
        };
        count > 0 && count <= MAX_PIXELS && w.checked_mul(h) == Some(count)
    }

    fn new(change: &ImageDelta) -> Option<Self> {
        let image = &change.image;
        if !Self::valid(image) {
            return None;
        }
        let [w, h] = image.size();
        let data = match image {
            ImageData::Color(c) => Texels::Rgba(c.clone()),
            ImageData::Font(f) => Texels::Mask(f.srgba_pixels(None).map(|c| c.a()).collect()),
        };
        Some(Self {
            w,
            h,
            options: change.options,
            data,
        })
    }

    fn patch(&mut self, [x, y]: [usize; 2], change: &ImageDelta) -> bool {
        let [w, h] = change.image.size();
        if !Self::valid(&change.image)
            || w > self.w
            || h > self.h
            || x > self.w - w
            || y > self.h - h
        {
            return false;
        }
        self.options = change.options;
        if let (Texels::Mask(mask), ImageData::Color(_)) = (&self.data, &change.image) {
            let pixels = mask
                .iter()
                .map(|&a| Color32::from_rgba_premultiplied(a, a, a, a))
                .collect();
            self.data = Texels::Rgba(Arc::new(ColorImage {
                size: [self.w, self.h],
                pixels,
            }));
        }
        let stride = self.w;
        let rows = (y..y + h).map(|r| r * stride + x);
        match (&mut self.data, &change.image) {
            (Texels::Mask(mask), ImageData::Font(f)) => {
                let mut src = f.srgba_pixels(None);
                for offset in rows {
                    for (dst, c) in mask[offset..offset + w].iter_mut().zip(&mut src) {
                        *dst = c.a();
                    }
                }
            }
            (Texels::Rgba(tex), ImageData::Color(img)) => {
                let dst = &mut Arc::make_mut(tex).pixels;
                for (offset, src) in rows.zip(img.pixels.chunks_exact(w)) {
                    dst[offset..offset + w].copy_from_slice(src);
                }
            }
            (Texels::Rgba(tex), ImageData::Font(f)) => {
                let dst = &mut Arc::make_mut(tex).pixels;
                let mut src = f.srgba_pixels(None);
                for offset in rows {
                    for (d, c) in dst[offset..offset + w].iter_mut().zip(&mut src) {
                        *d = c;
                    }
                }
            }
            _ => return false,
        }
        true
    }

    #[inline]
    fn texel(&self, x: i64, y: i64) -> Color {
        let index = |i: i64, size: usize| {
            let n = size as i64;
            if (0..n).contains(&i) {
                return i as usize;
            }
            let j = match self.options.wrap_mode {
                TextureWrapMode::ClampToEdge => i.clamp(0, n - 1),
                TextureWrapMode::Repeat => i.rem_euclid(n),
                TextureWrapMode::MirroredRepeat => {
                    let t = i.rem_euclid(2 * n);
                    t.min(2 * n - 1 - t)
                }
            };
            j as usize
        };
        let k = index(y, self.h) * self.w + index(x, self.w);
        match &self.data {
            Texels::Mask(m) => [m[k]; 4],
            Texels::Rgba(c) => c.pixels[k].to_array(),
        }
    }

    // Coordinates here are in texels, with (0.5, 0.5) at the first texel center.
    fn sample(&self, [u, v]: [f32; 2], filter: TextureFilter) -> Color {
        if filter == TextureFilter::Nearest {
            return self.texel(u.floor() as i64, v.floor() as i64);
        }
        if u == 0.0 && v == 0.0 && self.options.wrap_mode == TextureWrapMode::ClampToEdge {
            return self.texel(0, 0);
        }
        let (s, t) = (u - 0.5, v - 0.5);
        let (x, y) = (s.floor() as i64, t.floor() as i64);
        let a = self.texel(x, y);
        let (fx, fy) = (s - s.floor(), t - t.floor());
        if fx == 0.0 && fy == 0.0 {
            return a;
        }
        let (x1, y1) = (x.saturating_add(1), y.saturating_add(1));
        let b = self.texel(x1, y);
        let c = self.texel(x, y1);
        let d = self.texel(x1, y1);
        if a == b && a == c && a == d {
            return a;
        }
        // Desktop glow's SRGB8_ALPHA8 sampler filters RGB in linear light.
        // Alpha, vertex interpolation, tinting and the final blend stay uncorrected.
        static LINEAR: OnceLock<[f32; 256]> = OnceLock::new();
        static GAMMA: OnceLock<[u8; 4097]> = OnceLock::new();
        let lin = LINEAR.get_or_init(|| std::array::from_fn(|i| linear_f32_from_gamma_u8(i as u8)));
        let gamma = GAMMA
            .get_or_init(|| std::array::from_fn(|i| gamma_u8_from_linear_f32(i as f32 / 4096.)));
        let mix = |a, b, c, d| lerp(lerp(a, b, fx), lerp(c, d, fx), fy);
        let alpha = byte(mix(a[3] as f32, b[3] as f32, c[3] as f32, d[3] as f32));
        let rgb = |i: usize| {
            let l = mix(
                lin[a[i] as usize],
                lin[b[i] as usize],
                lin[c[i] as usize],
                lin[d[i] as usize],
            );
            gamma[((l * 4096. + 0.5) as usize).min(4096)]
        };
        let red = rgb(0);
        if matches!(self.data, Texels::Mask(_)) {
            [red, red, red, alpha]
        } else {
            [red, rgb(1), rgb(2), alpha]
        }
    }
}

#[inline]
fn packed([r, g, b, a]: Color) -> u32 {
    u32::from_le_bytes([b, g, r, a])
}

#[inline]
fn byte(v: f32) -> u8 {
    (v + 0.5) as u8
}

#[inline]
fn mul(x: u8, y: u8) -> u8 {
    let v = u32::from(x) * u32::from(y) + 128;
    ((v + (v >> 8)) >> 8) as u8
}

#[inline]
fn tint(a: Color, b: Color) -> Color {
    std::array::from_fn(|i| mul(a[i], b[i]))
}

#[inline]
fn blend(dst: &mut u32, src: Color) {
    if src[3] == 255 {
        *dst = packed(src);
    } else if src != [0; 4] {
        // Additive egui colors may have nonzero RGB with zero alpha.
        let [b, g, r, a] = dst.to_le_bytes();
        let background = [r, g, b, a];
        *dst = packed(std::array::from_fn(|i| {
            src[i].saturating_add(mul(background[i], 255 - src[3]))
        }));
    }
}

#[inline]
fn lerp(x: f32, y: f32, t: f32) -> f32 {
    x + (y - x) * t
}

#[derive(Clone, Copy)]
struct Point {
    x: f32,
    y: f32,
    uv: [f32; 2],
    color: Color,
}

impl Point {
    fn from(v: &Vertex, p: f32, tex: &Texture) -> Option<Self> {
        let x = v.pos.x * p;
        let y = v.pos.y * p;
        let uv = [v.uv.x * tex.w as f32, v.uv.y * tex.h as f32];
        (x.is_finite() && y.is_finite() && uv.iter().all(|t| t.is_finite())).then(|| Self {
            x,
            y,
            uv,
            color: v.color.to_array(),
        })
    }
}

struct Surface<'a> {
    pixels: &'a mut [u32],
    width: usize,
    top: usize,
    bottom: usize,
    x0: usize,
    x1: usize,
    y0: usize,
    y1: usize,
}

// Pixel centers on top/left edges belong to this shape. Bottom/right do not.
#[inline]
fn first(x: f32) -> usize {
    (x - 0.5).ceil() as usize
}

impl Surface<'_> {
    fn mesh(&mut self, mesh: &Mesh, mut indices: &[u32], tex: &Texture, p: f32) {
        let vertex = |i: u32| Point::from(mesh.vertices.get(i as usize)?, p, tex);
        while let [i, j, k, rest @ ..] = indices {
            indices = rest;
            let (Some(a), Some(b), Some(c)) = (vertex(*i), vertex(*j), vertex(*k)) else {
                continue;
            };
            if let [l, m, n, tail @ ..] = rest {
                if l == k && m == j {
                    if let Some(d) = vertex(*n) {
                        if self.glyph(tex, a, b, c, d) {
                            indices = tail;
                            continue;
                        }
                    }
                }
            }
            self.triangle(tex, a, b, c);
        }
    }

    // Mesh::add_rect_with_uv emits these quads for text. Aligned glyphs
    // need no barycentric interpolation, texture filtering or UV clamps.
    fn glyph(&mut self, tex: &Texture, a: Point, b: Point, c: Point, d: Point) -> bool {
        let Texels::Mask(mask) = &tex.data else {
            return false;
        };
        if a.color != b.color
            || a.color != c.color
            || a.color != d.color
            || a.x != c.x
            || b.x != d.x
            || a.y != b.y
            || c.y != d.y
            || a.x >= b.x
            || a.y >= c.y
            || a.uv[0] != c.uv[0]
            || b.uv[0] != d.uv[0]
            || a.uv[1] != b.uv[1]
            || c.uv[1] != d.uv[1]
        {
            return false;
        }
        let dx = a.uv[0] - a.x;
        let dy = a.uv[1] - a.y;
        if (dx - dx.round()).abs() > 0.001
            || (dy - dy.round()).abs() > 0.001
            || (b.uv[0] - b.x - dx).abs() > 0.001
            || (c.uv[1] - c.y - dy).abs() > 0.001
        {
            return false;
        }
        let x0 = first(a.x).max(self.x0);
        let y0 = first(a.y).max(self.y0);
        let x1 = first(b.x).min(self.x1);
        let y1 = first(c.y).min(self.y1);
        if x0 >= x1 || y0 >= y1 {
            return true;
        }
        let u = (x0 as i64).saturating_add(dx.round() as i64);
        let v = (y0 as i64).saturating_add(dy.round() as i64);
        if u < 0
            || v < 0
            || u > tex.w as i64 - (x1 - x0) as i64
            || v > tex.h as i64 - (y1 - y0) as i64
        {
            return false;
        }
        // Check the entire clipped glyph above before choosing this fast
        // path. A UV overflow in another band must also force this band to
        // use triangles. Only the destination row is relative to the DIB.
        for y in y0.max(self.top)..y1.min(self.bottom) {
            let source = (v as usize + y - y0) * tex.w + u as usize;
            let dest = (y - self.top) * self.width + x0;
            let row = &mut self.pixels[dest..dest + (x1 - x0)];
            for (dst, &alpha) in row.iter_mut().zip(&mask[source..]) {
                if alpha == 255 {
                    blend(dst, a.color);
                } else if alpha != 0 {
                    blend(dst, tint(a.color, [alpha; 4]));
                }
            }
        }
        true
    }

    fn triangle(&mut self, tex: &Texture, mut a: Point, mut b: Point, mut c: Point) {
        if a.y > b.y {
            std::mem::swap(&mut a, &mut b);
        }
        if b.y > c.y {
            std::mem::swap(&mut b, &mut c);
        }
        if a.y > b.y {
            std::mem::swap(&mut a, &mut b);
        }
        let y0 = first(a.y).max(self.y0).max(self.top);
        let y1 = first(c.y).min(self.y1).min(self.bottom);
        if y0 >= y1 {
            return;
        }
        let (bx, by, cx, cy) = (b.x - a.x, b.y - a.y, c.x - a.x, c.y - a.y);
        let area = bx * cy - cx * by;
        if area == 0.0 || !area.is_finite() {
            return;
        }
        let same_color = a.color == b.color && a.color == c.color;
        let same_uv = a.uv == b.uv && a.uv == c.uv;
        let filter = if !same_uv && tex.options.magnification != tex.options.minification {
            let [u, v] = [b.uv[0] - a.uv[0], b.uv[1] - a.uv[1]];
            let [s, t] = [c.uv[0] - a.uv[0], c.uv[1] - a.uv[1]];
            let sq = |x: f32| x * x;
            let dx = sq(u * cy - s * by) + sq(v * cy - t * by);
            let dy = sq(s * bx - u * cx) + sq(t * bx - v * cx);
            if dx.max(dy) > sq(area) {
                tex.options.minification
            } else {
                tex.options.magnification
            }
        } else {
            tex.options.magnification
        };
        let sample = if same_uv {
            tex.sample(a.uv, filter)
        } else {
            WHITE
        };
        let flat = tint(a.color, sample);
        let solid = same_uv && same_color;
        if solid && flat == [0; 4] {
            return;
        }
        let inv = 1.0 / area;
        for y in y0..y1 {
            let py = y as f32 + 0.5;
            // Always evaluate shared edges in increasing y order, including
            // oppositely wound neighbors, to avoid cracks and double blends.
            let edge = |v: Point, w: Point| lerp(v.x, w.x, (py - v.y) / (w.y - v.y));
            let x = edge(a, c);
            let z = if py < b.y { edge(a, b) } else { edge(b, c) };
            let lo = first(x.min(z)).max(self.x0);
            let hi = first(x.max(z)).min(self.x1);
            if lo >= hi {
                continue;
            }
            let start = (y - self.top) * self.width;
            let row = &mut self.pixels[start + lo..start + hi];
            if solid {
                if flat[3] == 255 {
                    row.fill(packed(flat));
                } else {
                    for dst in row {
                        blend(dst, flat);
                    }
                }
                continue;
            }
            let dy = py - a.y;
            for (x, dst) in (lo..hi).zip(row) {
                let dx = x as f32 + 0.5 - a.x;
                let wb = (dx * cy - cx * dy) * inv;
                let wc = (bx * dy - dx * by) * inv;
                let mix = |a, b, c| a + (b - a) * wb + (c - a) * wc;
                let color = if same_color {
                    a.color
                } else {
                    std::array::from_fn(|i| {
                        byte(mix(a.color[i] as f32, b.color[i] as f32, c.color[i] as f32))
                    })
                };
                let texel = if same_uv {
                    sample
                } else {
                    let uv = std::array::from_fn(|i| mix(a.uv[i], b.uv[i], c.uv[i]));
                    tex.sample(uv, filter)
                };
                blend(
                    dst,
                    if texel == WHITE {
                        color
                    } else {
                        tint(color, texel)
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{pos2, FontImage, Rect};

    const ID: TextureId = TextureId::Managed(0);

    fn rect(width: f32, height: f32) -> Rect {
        Rect::from_min_max(pos2(0., 0.), pos2(width, height))
    }

    fn item(mesh: Mesh) -> ClippedPrimitive {
        ClippedPrimitive {
            clip_rect: Rect::EVERYTHING,
            primitive: Primitive::Mesh(mesh),
        }
    }

    fn full(image: impl Into<ImageData>) -> TexturesDelta {
        TexturesDelta {
            set: vec![(ID, ImageDelta::full(image, TextureOptions::LINEAR))],
            free: vec![],
        }
    }

    fn white() -> TexturesDelta {
        full(ColorImage::new([1, 1], Color32::WHITE))
    }

    #[test]
    fn premultiplied_bgra_shared_edges_clip_and_dpi() {
        let mut p = Painter::default();
        let mut mesh = Mesh::default();
        let tint = Color32::from_rgba_premultiplied(128, 40, 0, 128);
        mesh.add_colored_rect(rect(2., 2.), tint);
        let mut m = item(mesh);
        m.clip_rect = Rect::from_min_max(pos2(0.4, -3.), pos2(3., 1.7));
        let pixels = p.draw(4, 3, 1.5, &[m], &white(), Color32::BLUE);
        for y in 0..3 {
            for x in 0..4 {
                let expected = if x == 1 || x == 2 {
                    0xff80_287f
                } else {
                    0xff00_00ff
                };
                assert_eq!(pixels[y * 4 + x], expected, "x={x} y={y}");
            }
        }
    }

    #[test]
    fn reverse_winding_interpolates_rgba_at_centers() {
        let mut mesh = Mesh::default();
        mesh.colored_vertex(pos2(0., 0.), Color32::RED);
        mesh.colored_vertex(pos2(2., 0.), Color32::GREEN);
        mesh.colored_vertex(pos2(0., 2.), Color32::BLUE);
        mesh.add_triangle(0, 2, 1);
        let mut p = Painter::default();
        assert_eq!(
            p.draw(2, 2, 1., &[item(mesh)], &white(), Color32::BLACK),
            &[0xff80_4040, 0xff00_0000, 0xff00_0000, 0xff00_0000]
        );
    }

    #[test]
    fn clipped_glyph_patch_free_and_gamma() {
        let mut p = Painter::default();
        let mut mesh = Mesh::default();
        mesh.add_rect_with_uv(rect(3., 2.), rect(1., 1.), Color32::RED);
        let mut m = item(mesh);
        m.clip_rect.min.x = 1.;
        let meshes = [m];
        let bg = Color32::BLACK;
        let black = packed(bg.to_array());
        let red = packed(Color32::RED.to_array());
        let mut font = FontImage::new([3, 2]);
        font.pixels.fill(1.);
        let full = full(font);
        assert_eq!(
            p.draw(3, 2, 1., &meshes, &full, bg),
            &[black, red, red, black, red, red]
        );
        let mut patch = FontImage::new([1, 2]);
        patch.pixels[1] = 0.5;
        let coverage = patch.srgba_pixels(None).nth(1).unwrap().a() as u32;
        let delta = TexturesDelta {
            set: vec![(
                ID,
                ImageDelta::partial([1, 0], patch, TextureOptions::LINEAR),
            )],
            free: vec![ID],
        };
        assert_eq!(
            p.draw(3, 2, 1., &meshes, &delta, bg),
            &[black, black, red, black, black | (coverage << 16), red]
        );
        assert!(p.textures.is_empty());
        assert_eq!(
            p.draw(3, 2, 1., &meshes, &TexturesDelta::default(), bg),
            &[black; 6]
        );
    }

    #[test]
    fn bilinear_srgb_and_color_delta() {
        let mut p = Painter::default();
        let mut mesh = Mesh::default();
        mesh.add_rect_with_uv(rect(1., 1.), rect(1., 1.), Color32::WHITE);
        let meshes = [item(mesh)];
        let image = full(ColorImage::new([2, 1], Color32::BLACK));
        p.draw(0, 0, 1., &[], &image, Color32::BLACK);
        let patch = TexturesDelta {
            set: vec![(
                ID,
                ImageDelta::partial(
                    [1, 0],
                    ColorImage::new([1, 1], Color32::WHITE),
                    TextureOptions::LINEAR,
                ),
            )],
            free: vec![],
        };
        let pixels = p.draw(1, 1, 1., &meshes, &patch, Color32::BLACK);
        assert_eq!(pixels, &[0xffbc_bcbc]);
    }

    #[test]
    fn nearest_repeat_and_mirrored_repeat_with_negative_uvs() {
        let mut image = ColorImage::new([2, 1], Color32::RED);
        image.pixels[1] = Color32::GREEN;
        let mut texture =
            Texture::new(&ImageDelta::full(image, TextureOptions::NEAREST_REPEAT)).unwrap();
        let red = Color32::RED.to_array();
        let green = Color32::GREEN.to_array();
        assert_eq!(texture.sample([-0.5, 0.5], TextureFilter::Nearest), green);
        assert_eq!(texture.sample([2.5, 0.5], TextureFilter::Nearest), red);
        texture.options = TextureOptions::NEAREST_MIRRORED_REPEAT;
        assert_eq!(texture.sample([-0.5, 0.5], TextureFilter::Nearest), red);
        assert_eq!(texture.sample([2.5, 0.5], TextureFilter::Nearest), green);
    }

    #[test]
    fn restore_and_minimize_discard_unused_pixels() {
        let mut p = Painter::default();
        let normal = 1022 * 712;
        let mut draw = |w, h| {
            p.draw(w, h, 1., &[], &TexturesDelta::default(), Color32::BLACK);
            p.frame.capacity()
        };
        assert!(draw(1536, 930) > normal);
        assert_eq!(draw(1022, 712), normal);
        assert_eq!(draw(1010, 701), normal);
        p.release_frame();
        assert_eq!(p.frame.capacity(), 0);
        assert_eq!(
            p.draw(
                1022,
                712,
                1.,
                &[],
                &TexturesDelta::default(),
                Color32::WHITE
            )
            .len(),
            normal
        );
    }

    #[test]
    fn invalid_input_is_bounded_and_large_surfaces_are_released() {
        let mut p = Painter::default();
        let mut mesh = Mesh::default();
        mesh.indices = vec![0, u32::MAX, 0, 2];
        let mut delta = white();
        delta.set.push((
            ID,
            ImageDelta::partial(
                [usize::MAX, 0],
                FontImage::new([1, 1]),
                TextureOptions::LINEAR,
            ),
        ));
        let bg = Color32::BLACK;
        let pixels = p.draw(320, 240, 1., &[item(mesh)], &delta, bg);
        assert!(pixels.iter().all(|&v| v == 0xff00_0000));
        p.draw(8, 8, 1., &[], &delta, bg);
        assert!(p.frame.capacity() < 1024);
        assert!(p.draw(usize::MAX, 2, 1., &[], &delta, bg).is_empty());
        assert!(p.draw(1, 1, f32::NAN, &[], &delta, bg).is_empty());
    }
}
