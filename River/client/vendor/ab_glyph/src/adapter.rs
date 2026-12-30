//! Default-instance, horizontal desktop text for River. Font bytes remain
//! immutable. Only the index and metrics are cached, never pointers into Vec.
use crate::{CodepointIdIter, Font, GlyphId, InvalidFont, Outline, outliner::Pen, v2};
use skrifa::{
    FontRef as Face, GlyphId as Id, MetadataProvider,
    charmap::MappingIndex,
    instance::{LocationRef, Size},
    metrics::Metrics,
    outline::DrawSettings,
    raw::{TableProvider, tables::kern::SubtableKind},
};
use std::fmt;

pub struct Source<T> {
    data: T,
    index: u32,
    metrics: Metrics,
    mapping: MappingIndex,
    has_kern: bool,
}

pub type FontRef<'a> = Source<&'a [u8]>;
pub type FontVec = Source<Vec<u8>>;

impl<T> fmt::Debug for Source<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Font").field("index", &self.index).finish_non_exhaustive()
    }
}

impl<'a> FontRef<'a> {
    pub fn try_from_slice(data: &'a [u8]) -> Result<Self, InvalidFont> {
        Self::try_from_slice_and_index(data, 0)
    }

    pub fn try_from_slice_and_index(data: &'a [u8], index: u32) -> Result<Self, InvalidFont> {
        Self::load(data, index)
    }
}

impl FontVec {
    pub fn try_from_vec(data: Vec<u8>) -> Result<Self, InvalidFont> {
        Self::try_from_vec_and_index(data, 0)
    }

    pub fn try_from_vec_and_index(data: Vec<u8>, index: u32) -> Result<Self, InvalidFont> {
        Self::load(data, index)
    }

    pub fn as_slice(&self) -> &[u8] { &self.data }
    pub fn into_vec(self) -> Vec<u8> { self.data }
}

impl<T: AsRef<[u8]>> Source<T> {
    fn load(data: T, index: u32) -> Result<Self, InvalidFont> {
        let face = Face::from_index(data.as_ref(), index).map_err(|_| InvalidFont)?;
        let metrics = face.metrics(Size::unscaled(), LocationRef::default());
        let mapping = MappingIndex::new(&face);
        let has_kern = face.kern().is_ok();
        if !(16..=16384).contains(&metrics.units_per_em)
            || !(1..=65535).contains(&metrics.glyph_count)
            || metrics.ascent <= metrics.descent
            || !mapping.charmap(&face).has_map()
            || face.hmtx().is_err()
        {
            return Err(InvalidFont);
        }
        Ok(Self { data, index, metrics, mapping, has_kern })
    }

    fn face(&self) -> Option<Face<'_>> {
        Face::from_index(self.data.as_ref(), self.index).ok()
    }
}

fn id(glyph: GlyphId) -> Id { Id::new(u32::from(glyph.0)) }

fn as_small(glyph: Id) -> Option<GlyphId> {
    u16::try_from(glyph.to_u32()).ok().map(GlyphId)
}

impl<T: AsRef<[u8]>> Font for Source<T> {
    fn units_per_em(&self) -> Option<f32> { Some(self.metrics.units_per_em.into()) }
    fn ascent_unscaled(&self) -> f32 { self.metrics.ascent }
    fn descent_unscaled(&self) -> f32 { self.metrics.descent }
    fn line_gap_unscaled(&self) -> f32 { self.metrics.leading }
    fn italic_angle(&self) -> f32 { self.metrics.italic_angle }
    fn glyph_count(&self) -> usize { self.metrics.glyph_count as usize }
    fn font_data(&self) -> &[u8] { self.data.as_ref() }

    fn glyph_id(&self, c: char) -> GlyphId {
        self.face().and_then(|face| self.mapping.charmap(&face).map(c))
            .and_then(as_small).unwrap_or(GlyphId(0))
    }

    fn codepoint_ids(&self) -> CodepointIdIter<'_> {
        let mapped = self.face().into_iter()
            .flat_map(|face| self.mapping.charmap(&face).mappings())
            .filter_map(|(code, glyph)| Some((as_small(glyph)?, char::from_u32(code)?)))
            .filter(|(glyph, _)| glyph.0 != 0)
            .fuse();
        CodepointIdIter { inner: Box::new(mapped) }
    }

    fn h_advance_unscaled(&self, glyph: GlyphId) -> f32 {
        self.face().and_then(|f| f.hmtx().ok()?.advance(id(glyph))).unwrap_or_default().into()
    }

    fn h_side_bearing_unscaled(&self, glyph: GlyphId) -> f32 {
        self.face().and_then(|f| f.hmtx().ok()?.side_bearing(id(glyph))).unwrap_or_default().into()
    }

    fn v_advance_unscaled(&self, glyph: GlyphId) -> f32 {
        self.face().and_then(|f| f.vmtx().ok()?.advance(id(glyph))).unwrap_or_default().into()
    }

    fn v_side_bearing_unscaled(&self, glyph: GlyphId) -> f32 {
        self.face().and_then(|f| f.vmtx().ok()?.side_bearing(id(glyph))).unwrap_or_default().into()
    }

    fn kern_unscaled(&self, first: GlyphId, second: GlyphId) -> f32 {
        if !self.has_kern { return 0.0; }
        let Some(kern) = self.face().and_then(|f| f.kern().ok()) else { return 0.0; };
        let (left, right) = (id(first), id(second));
        for table in kern.subtables().take(128).flatten() {
            if !table.is_horizontal() || table.is_variable() || table.is_cross_stream() { continue; }
            let amount = match table.kind() {
                Ok(SubtableKind::Format0(t)) => t.kerning(left, right),
                Ok(SubtableKind::Format2(t)) => t.kerning(left, right),
                Ok(SubtableKind::Format3(t)) => t.kerning(left, right),
                _ => None,
            };
            if let Some(value) = amount { return value as f32; }
        }
        0.0
    }

    fn outline(&self, glyph: GlyphId) -> Option<Outline> {
        let mut pen = Pen::default();
        let settings = DrawSettings::unhinted(Size::unscaled(), LocationRef::default());
        self.face()?.outline_glyphs().get(id(glyph))?.draw(settings, &mut pen).ok()?;
        pen.finish(self.metrics.units_per_em.into())
    }

    // epaint 0.31 uses only vector outlines for text, not embedded bitmaps.
    fn glyph_raster_image2(&self, _: GlyphId, _: u16) -> Option<v2::GlyphImage<'_>> { None }
}
