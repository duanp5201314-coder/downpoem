//! Convert the unscaled default instance to ab_glyph's y-up curves.
use crate::{Outline, OutlineCurve, Point, Rect, point};
use skrifa::outline::OutlinePen;

#[derive(Default)]
pub(crate) struct Pen {
    current: Point,
    start: Option<Point>,
    limits: Option<Rect>,
    curves: Vec<OutlineCurve>,
    invalid: bool,
}

impl Pen {
    fn vertex(&mut self, x: f32, y: f32) -> Point {
        let p = point(x, y);
        if !x.is_finite() || !y.is_finite() || x.abs() > 32768.0 || y.abs() > 32768.0 {
            self.invalid = true;
            return p;
        }
        // Include all control points, not just the endpoints of the curve.
        let r = self.limits.get_or_insert(Rect { min: p, max: p });
        r.min.x = r.min.x.min(x);
        r.min.y = r.min.y.max(y);
        r.max.x = r.max.x.max(x);
        r.max.y = r.max.y.min(y);
        p
    }

    pub(crate) fn finish(mut self, em: f32) -> Option<Outline> {
        self.close();
        let bounds = self.limits?;
        let width = bounds.max.x - bounds.min.x;
        let height = bounds.min.y - bounds.max.y;
        if self.invalid || self.curves.is_empty() || width <= 0.0 || height <= 0.0
            || width > 8.0 * em || height > 8.0 * em
        {
            return None;
        }
        Some(Outline { bounds, curves: self.curves })
    }
}

impl OutlinePen for Pen {
    fn move_to(&mut self, x: f32, y: f32) {
        self.close();
        self.current = self.vertex(x, y);
        self.start = Some(self.current);
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let end = self.vertex(x, y);
        self.curves.push(OutlineCurve::Line(self.current, end));
        self.current = end;
    }

    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let control = self.vertex(x1, y1);
        let end = self.vertex(x, y);
        self.curves.push(OutlineCurve::Quad(self.current, control, end));
        self.current = end;
    }

    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let first = self.vertex(x1, y1);
        let second = self.vertex(x2, y2);
        let end = self.vertex(x, y);
        self.curves.push(OutlineCurve::Cubic(self.current, first, second, end));
        self.current = end;
    }

    fn close(&mut self) {
        if let Some(start) = self.start.take() {
            if self.current != start {
                self.curves.push(OutlineCurve::Line(self.current, start));
            }
            self.current = start;
        }
    }
}
