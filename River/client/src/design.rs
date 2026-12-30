use egui::*;
use memmap2::Mmap;
use std::{
    ffi::OsString,
    fs::File,
    io::Read,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::OnceLock,
};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ},
    System::SystemInformation::GetSystemWindowsDirectoryW,
};

pub const LOGO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/river.rgba"));
pub fn icon_data() -> IconData {
    IconData {
        rgba: LOGO.to_vec(),
        width: 64,
        height: 64,
    }
}
#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub panel: Color32,
    pub line: Color32,
    pub title: Color32,
    pub dim: Color32,
    pub active: Color32,
    pub tint: Color32,
    pub accent: Color32,
    pub alt: Color32,
    pub error: Color32,
}
fn c(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}
impl Palette {
    pub fn new(dark: bool) -> Self {
        let [bg, panel, line, title, dim, active, tint, accent, alt, error] = if dark {
            [
                0x10161e, 0x19232e, 0x2b3947, 0xedf3f7, 0xa0b3c5, 0x5ce1c3, 0x193d3d, 0x087d70,
                0x85afff, 0xff9689,
            ]
        } else {
            [
                0xf4f7fa, 0xffffff, 0xe0e7ed, 0x162c40, 0x617587, 0x007c6d, 0xe3f5ef, 0x007d70,
                0x4575d9, 0xbf4336,
            ]
        }
        .map(c);
        Self {
            bg,
            panel,
            line,
            title,
            dim,
            active,
            tint,
            accent,
            alt,
            error,
        }
    }
}
/// Fixed, OS-managed files only. No downloaded or profile-provided fonts.
enum SystemFont {
    Mapped { data: Mmap, _guard: File },
    Copied(Vec<u8>),
}

impl SystemFont {
    fn load(path: &Path) -> Option<Self> {
        const LIMIT: u64 = 64 * 1024 * 1024;
        if let Ok(file) = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(path)
        {
            if !(1..=LIMIT).contains(&file.metadata().ok()?.len()) {
                return None;
            }
            // SAFETY: Only built-in fonts under the real Windows directory.
            // The retained read handle denies concurrent writes to this file
            // while allowing Windows to replace it with another file by name.
            if let Ok(data) = unsafe { Mmap::map(&file) } {
                return Some(Self::Mapped { data, _guard: file });
            }
        }
        let mut bytes = Vec::new();
        File::open(path).ok()?.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
        (1..=LIMIT).contains(&(bytes.len() as u64)).then_some(Self::Copied(bytes))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Mapped { data, .. } => data,
            Self::Copied(data) => data,
        }
    }
}

fn font_files() -> &'static [(&'static str, SystemFont)] {
    static FILES: OnceLock<Vec<(&'static str, SystemFont)>> = OnceLock::new();
    FILES.get_or_init(|| {
        let mut buf = [0u16; 32768];
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return Vec::new();
        }
        let dir = PathBuf::from(OsString::from_wide(&buf[..n])).join("Fonts");
        [
            ("cn", "msyh.ttc"),
            ("symbols", "seguisym.ttf"),
            ("emoji", "seguiemj.ttf"),
            ("icons", "segmdl2.ttf"),
        ]
        .into_iter()
        .filter_map(|(name, file)| SystemFont::load(&dir.join(file)).map(|font| (name, font)))
        .collect()
    })
}

pub fn fonts(ctx: &Context) {
    // Rasterize only glyphs actually used at each point size. The font
    // definitions and fallback order are unchanged.
    ctx.options_mut(|o| o.preload_font_glyphs = false);
    let mut f = FontDefinitions::default();
    for &(name, ref font) in font_files() {
        f.font_data
            .insert(name.into(), FontData::from_static(font.bytes()).into());
        if name == "icons" {
            f.families
                .insert(FontFamily::Name("icons".into()), vec!["icons".to_string()]);
        } else {
            for family in [FontFamily::Proportional, FontFamily::Monospace] {
                f.families.entry(family).or_default().push(name.to_string());
            }
        }
    }
    if !f.families.contains_key(&FontFamily::Name("icons".into())) {
        f.families.insert(
            FontFamily::Name("icons".into()),
            f.families[&FontFamily::Proportional].clone(),
        );
    }
    ctx.set_fonts(f);
}

#[cfg(not(feature = "preview"))]
pub(crate) fn verify_fonts() -> anyhow::Result<serde_json::Value> {
    use ab_glyph::{Font, FontRef};
    use anyhow::ensure;
    // Two painters can agree on a blank glyph. Exercise the actual outlines
    // separately, including TTC selection and invalid input rejection.
    let draws = |font: &FontRef<'_>, c: char| {
        let id = font.glyph_id(c);
        if id.0 == 0 || !(font.h_advance_unscaled(id) > 0.0) { return false; }
        let Some(outline) = font.outline_glyph(id.with_scale(32.0)) else { return false };
        let mut pixels = 0;
        outline.draw(|_, _, alpha| { if alpha > 0.1 { pixels += 1; } });
        pixels >= 8
    };
    let embedded = FontDefinitions::default();
    let mut latin = false;
    for data in embedded.font_data.values() {
        let font = FontRef::try_from_slice(&data.font)
            .map_err(|_| anyhow::anyhow!("embedded font"))?;
        latin |= draws(&font, 'R') && draws(&font, '5');
        ensure!(FontRef::try_from_slice(&data.font[..8]).is_err());
    }
    ensure!(latin && FontRef::try_from_slice(&[]).is_err());
    let mut cjk = false;
    let mut icons = false;
    for (name, file) in font_files() {
        let font = FontRef::try_from_slice(file.bytes())
            .map_err(|_| anyhow::anyhow!("system font"))?;
        match *name {
            "cn" => {
                ensure!(draws(&font, '河') && draws(&font, '流'), "CJK outlines");
                cjk = true;
            }
            "icons" => {
                ensure!(draws(&font, '\u{e8c8}') && draws(&font, '\u{e74d}'), "icon outlines");
                icons = true;
            }
            _ => {}
        }
    }
    Ok(serde_json::json!({"latin":latin, "cjk":cjk, "icons":icons,
        "embedded":embedded.font_data.len(), "truncated_rejected":embedded.font_data.len()}))
}

#[test]
fn reopened_windows_borrow_the_same_font_bytes() {
    let first = font_files();
    let second = font_files();
    assert!(!first.is_empty());
    for ((name, a), (again, b)) in first.iter().zip(second) {
        assert_eq!(name, again);
        assert_eq!(a.bytes().as_ptr(), b.bytes().as_ptr());
        assert!(a.bytes().len() > 4);
        let data = FontData::from_static(a.bytes());
        assert!(matches!(data.font, std::borrow::Cow::Borrowed(_)));
    }
}
pub fn style(ctx: &Context, dark: bool) {
    let p = Palette::new(dark);
    let mut st = Style {
        visuals: if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        },
        ..Default::default()
    };
    st.spacing.item_spacing = vec2(10., 10.);
    st.spacing.button_padding = vec2(13., 7.);
    st.spacing.interact_size.y = 32.;
    st.spacing.text_edit_width = 320.;
    st.visuals.text_cursor.stroke = Stroke::new(1.5_f32, p.active);
    st.text_styles
        .insert(TextStyle::Body, FontId::proportional(14.));
    st.text_styles
        .insert(TextStyle::Button, FontId::proportional(14.));
    st.text_styles
        .insert(TextStyle::Heading, FontId::proportional(23.));
    st.visuals.panel_fill = p.bg;
    st.visuals.window_fill = p.panel;
    st.visuals.extreme_bg_color = p.bg;
    st.visuals.window_stroke = Stroke::new(1_f32, p.line);
    st.visuals.hyperlink_color = p.active;
    st.visuals.selection.bg_fill = p.accent;
    st.visuals.selection.stroke = Stroke::new(1_f32, Color32::WHITE);
    st.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1_f32, p.title);
    st.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, p.line);
    st.visuals.widgets.inactive.fg_stroke = Stroke::new(1_f32, p.title);
    st.visuals.widgets.inactive.weak_bg_fill = p.bg;
    st.visuals.widgets.inactive.bg_stroke = Stroke::new(1_f32, p.line);
    st.visuals.widgets.inactive.bg_fill = p.bg;
    st.visuals.widgets.active.fg_stroke = Stroke::new(1_f32, p.title);
    st.visuals.widgets.hovered.weak_bg_fill = p.tint;
    st.visuals.widgets.hovered.bg_stroke = Stroke::new(1_f32, p.active);
    st.visuals.widgets.active.bg_stroke = Stroke::new(1_f32, p.active);
    for w in [
        &mut st.visuals.widgets.inactive,
        &mut st.visuals.widgets.active,
        &mut st.visuals.widgets.hovered,
        &mut st.visuals.widgets.open,
    ] {
        w.corner_radius = 7.into();
    }
    let theme = if dark { Theme::Dark } else { Theme::Light };
    ctx.set_theme(theme);
    ctx.set_style_of(theme, st);
}
pub fn glyph(icon: &str, size: f32) -> RichText {
    RichText::new(icon).font(FontId::new(size, FontFamily::Name("icons".into())))
}
pub fn card(p: Palette) -> Frame {
    Frame::new()
        .fill(p.panel)
        .inner_margin(Margin::symmetric(20, 17))
        .stroke(Stroke::new(1_f32, p.line))
        .corner_radius(14)
}
pub fn button(text: &str, p: Palette, primary: bool) -> Button<'static> {
    let t = RichText::new(text.to_owned()).size(14.).color(if primary {
        Color32::WHITE
    } else {
        p.title
    });
    let b = Button::new(t).min_size(vec2(78., 34.)).corner_radius(8);
    if primary {
        b.fill(p.accent).stroke(Stroke::NONE)
    } else {
        b.fill(p.panel).stroke(Stroke::new(1_f32, p.line))
    }
}
pub fn opt(text: &str, p: Palette, on: bool) -> Button<'static> {
    Button::new(RichText::new(text.to_owned()).color(if on { p.active } else { p.dim }))
        .fill(if on { p.tint } else { Color32::TRANSPARENT })
        .stroke(Stroke::NONE)
        .corner_radius(7)
}
pub fn dim(ui: &mut Ui, p: Palette, t: impl Into<String>) {
    ui.label(RichText::new(t.into()).color(p.dim).size(13.));
}
pub fn head(ui: &mut Ui, t: &str) {
    ui.label(RichText::new(t).size(16.).strong());
}
pub fn cut(ui: &mut Ui, s: &str, width: f32, strong: bool) -> Response {
    let t = RichText::new(s);
    let t = if strong { t.size(16.).strong() } else { t };
    ui.allocate_ui_with_layout(
        vec2(width.max(45.), 25.),
        Layout::left_to_right(Align::Center),
        |u| {
            u.set_width(width.max(45.));
            u.add(Label::new(t).truncate().halign(Align::Min))
                .on_hover_text(s)
        },
    )
    .inner
}
pub fn switch(ui: &mut Ui, p: Palette, value: bool) -> Response {
    let (rect, r) = ui.allocate_exact_size(vec2(39., 22.), Sense::click());
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    let t = ui.ctx().animate_bool(r.id, value);
    let fill = if value {
        p.accent
    } else if ui.visuals().dark_mode {
        c(0x425666)
    } else {
        c(0xb4c1cc)
    };
    ui.painter().rect_filled(rect, 11, fill);
    ui.painter().circle_filled(
        pos2(rect.left() + 11. + 17. * t, rect.center().y),
        8.,
        Color32::WHITE,
    );
    r
}
pub fn fmt_bytes(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if v < 1024. || unit == "EiB" {
            return if unit == "B" {
                format!("{n} B")
            } else {
                format!("{v:.1} {unit}")
            };
        }
        v /= 1024.;
    }
    unreachable!()
}

#[test]
fn byte_labels_match_binary_units() {
    for (n, label) in [
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (1536, "1.5 KiB"),
        (1 << 20, "1.0 MiB"),
        (1 << 30, "1.0 GiB"),
        (1 << 40, "1.0 TiB"),
        (1 << 50, "1.0 PiB"),
        (1 << 60, "1.0 EiB"),
        (u64::MAX, "16.0 EiB"),
    ] {
        assert_eq!(fmt_bytes(n), label);
    }
}
pub fn elapsed(s: u64) -> String {
    if s >= 86400 {
        format!("{} 天前", s / 86400)
    } else if s >= 3600 {
        format!("{} 小时前", s / 3600)
    } else if s >= 60 {
        format!("{} 分钟前", s / 60)
    } else {
        "刚刚".to_owned()
    }
}
pub fn chart(
    ui: &mut Ui,
    p: Palette,
    values: &std::collections::VecDeque<[u64; 2]>,
    running: bool,
    meter: Option<&crate::meter::Monitor>,
) {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 148.), Sense::hover());
    let graph = Rect::from_min_max(rect.min + vec2(0., 11.), rect.max - vec2(0., 23.));
    let paint = ui.painter();
    let max = values
        .iter()
        .flatten()
        .max()
        .copied()
        .unwrap_or(0)
        .max(1024) as f32
        * 1.12;
    for i in 0..=3 {
        let y = graph.top() + graph.height() * i as f32 / 3.;
        paint.hline(graph.x_range(), y, Stroke::new(1_f32, p.line));
    }
    for (at, label) in [(0., "较早"), (0.5, "约每秒一次"), (1., "最新")] {
        let a = if at == 0. {
            Align2::LEFT_BOTTOM
        } else if at == 1. {
            Align2::RIGHT_BOTTOM
        } else {
            Align2::CENTER_BOTTOM
        };
        paint.text(
            pos2(graph.left() + graph.width() * at, rect.bottom()),
            a,
            label,
            FontId::proportional(12.),
            p.dim,
        );
    }
    let dx = graph.width() / 59.;
    for (ch, col) in [p.active, p.alt].into_iter().enumerate() {
        let mut points = vec![];
        for (i, sample) in values.iter().enumerate() {
            let x = graph.right() - (values.len() - 1 - i) as f32 * dx;
            let y = graph.bottom() - graph.height() * sample[ch] as f32 / max;
            points.push(pos2(x, y));
        }
        if points.len() > 1 {
            let mut fill = Mesh::default();
            for v in &points {
                let i = fill.vertices.len() as u32;
                fill.colored_vertex(*v, col.gamma_multiply(0.20));
                fill.colored_vertex(pos2(v.x, graph.bottom()), col.gamma_multiply(0.01));
                if i > 0 {
                    fill.add_triangle(i - 2, i - 1, i);
                    fill.add_triangle(i - 1, i, i + 1);
                }
            }
            paint.add(Shape::mesh(fill));
            paint.add(Shape::line(points, Stroke::new(2_f32, col)));
        }
    }
    if !running || values.is_empty() {
        let msg = if meter.is_some_and(|m| m.unavailable) {
            "网卡计数暂不可读，可在设置中切回内核统计"
        } else if running {
            "正在采集流量…"
        } else {
            "内核启动后显示实时流量"
        };
        paint.text(
            graph.center(),
            Align2::CENTER_CENTER,
            msg,
            FontId::proportional(14.),
            p.dim,
        );
    } else if let Some(pos) = response.hover_pos() {
        let offset = ((graph.right() - pos.x) / dx).round() as usize;
        if offset < values.len() {
            let x = graph.right() - offset as f32 * dx;
            paint.vline(x, graph.y_range(), Stroke::new(1_f32, p.dim));
            let [down, up] = values[values.len() - offset - 1];
            let (a, b) = if meter.is_some() {
                ("接收", "发送")
            } else {
                ("下载", "上传")
            };
            response.on_hover_text(format!(
                "{a} {}/s    {b} {}/s",
                fmt_bytes(down),
                fmt_bytes(up)
            ));
        }
    }
}
