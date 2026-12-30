//! User-started counters for the visible desktop. No extra thread, timer,
//! service request, file, recorded input, profile name or destination.
use crate::design::{button, card, dim, head, Palette};
use anyhow::{ensure, Result};
use egui::{RichText, ScrollArea, Ui};
use std::{
    cmp::Reverse,
    mem,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::{
    ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX2},
    Threading::{GetCurrentProcess, GetCurrentThread},
    WindowsProgramming::QueryThreadCycleTime,
};

const SECONDS: usize = 180;
pub(crate) fn current() -> (usize, usize) {
    // SAFETY: process pseudo handle, writable local EX2 with exact length.
    unsafe {
        let mut m: PROCESS_MEMORY_COUNTERS_EX2 = mem::zeroed();
        let size = mem::size_of_val(&m) as u32;
        m.cb = size;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), (&raw mut m).cast(), size) == 0 {
            return (0, 0);
        }
        (m.PrivateWorkingSetSize, m.PrivateUsage)
    }
}
pub(crate) fn cycles() -> Option<u64> {
    let mut n = 0;
    // SAFETY: query only the thread making this call.
    (unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut n) } != 0).then_some(n)
}

#[derive(Clone, Default)]
struct Bin {
    cycles: u64,
    paint: u64,
    pws: usize,
    frames: u32,
    native: u32,
    moves: u32,
    other: u32,
    traffic: u32,
    focus: u32,
    full: u32,
    skipped: u32,
    failed: u32,
}
#[derive(Default)]
pub(crate) struct Stats {
    start: Option<Instant>,
    bins: Vec<Bin>,
    traffic: bool,
    focus: bool,
    unavailable: bool,
}
pub(crate) struct Mark {
    start: Instant,
    index: usize,
    before: u64,
    layout: Option<u64>,
}
impl Mark {
    pub(crate) fn laid_out(&mut self) {
        self.layout = cycles();
    }
}
#[derive(Default)]
pub(crate) struct Flags {
    pub native: bool,
    pub moved: bool,
    pub other: bool,
    pub full: bool,
    pub skipped: bool,
    pub failed: bool,
}

impl Stats {
    fn record(&mut self, now: Instant) {
        self.bins.clear();
        self.bins.resize(SECONDS, Bin::default());
        self.start = Some(now);
        self.unavailable = false;
        self.traffic = false;
        self.focus = false;
    }
    pub(crate) fn stop(&mut self) {
        self.start = None;
        self.traffic = false;
        self.focus = false;
    }
    pub(crate) fn focus_changed(&mut self) {
        if self.start.is_some() {
            self.focus = true;
        }
    }
    pub(crate) fn received_traffic(&mut self) {
        if self.start.is_some() {
            self.traffic = true;
        }
    }
    fn index(&mut self, now: Instant) -> Option<(Instant, usize)> {
        let t = self.start?;
        let elapsed = now.saturating_duration_since(t).as_secs();
        if elapsed >= SECONDS as u64 {
            self.stop();
            return None;
        }
        Some((t, elapsed as usize))
    }
    fn failed(&mut self) {
        self.stop();
        self.unavailable = true;
    }
    pub(crate) fn begin(&mut self) -> Option<Mark> {
        self.start?;
        let (start, index) = self.index(Instant::now())?;
        let Some(before) = cycles() else {
            self.failed();
            return None;
        };
        Some(Mark {
            start,
            index,
            before,
            layout: None,
        })
    }
    pub(crate) fn submit(&mut self, m: Mark, f: Flags) {
        if self.start != Some(m.start) {
            return;
        }
        let (Some(layout), Some(end)) = (m.layout, cycles()) else {
            self.failed();
            return;
        };
        if m.before > layout || layout > end {
            self.failed();
            return;
        }
        self.add(
            m.index,
            layout - m.before,
            end - layout,
            f,
            if self.bins[m.index].frames == 0 {
                current().0
            } else {
                0
            },
        );
    }
    fn add(&mut self, i: usize, layout: u64, paint: u64, f: Flags, pws: usize) {
        let b = &mut self.bins[i];
        if b.frames == 0 {
            b.pws = pws;
        }
        b.frames += 1;
        b.cycles = b.cycles.saturating_add(layout).saturating_add(paint);
        b.paint = b.paint.saturating_add(paint);
        b.native += u32::from(f.native);
        b.moves += u32::from(f.moved);
        b.other += u32::from(f.other);
        b.traffic += u32::from(std::mem::take(&mut self.traffic));
        b.focus += u32::from(std::mem::take(&mut self.focus));
        b.full += u32::from(f.full);
        b.skipped += u32::from(f.skipped);
        b.failed += u32::from(f.failed);
    }
    fn ordered(&self) -> Vec<(usize, &Bin)> {
        let mut rows: Vec<_> = self
            .bins
            .iter()
            .enumerate()
            .filter(|(_, b)| b.frames != 0)
            .collect();
        rows.sort_unstable_by_key(|(i, b)| (Reverse(b.cycles), *i));
        rows
    }
    #[cfg(not(feature = "preview"))]
    pub(crate) fn illustrate(&mut self) {
        self.record(Instant::now());
        for i in 0..SECONDS {
            self.add(
                i,
                100_000 + (i as u64) * 8,
                200_000 + (i as u64) * 41,
                Flags {
                    native: i % 2 == 0,
                    moved: i % 3 == 0,
                    full: i % 7 == 0,
                    ..Default::default()
                },
                5 * 1048576,
            );
        }
        self.stop();
    }
    pub(crate) fn show(&mut self, ui: &mut Ui, p: Palette) {
        self.index(Instant::now());
        let active = self.start.is_some();
        card(p).show(ui,|ui|{
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui|{
                head(ui,"前台绘制");
                if ui.add(button(if active {"停止记录"} else if self.bins.is_empty(){"记录 180 秒"}else{"重新记录"},p,!active)).clicked(){
                    if active {self.stop();}else{ self.record(Instant::now()); }
                }
                if self.start.is_some(){ui.label("记录中 · 可切换页面");}
            });
            if self.unavailable { ui.colored_label(p.error,"无法读取线程周期，已停止记录。"); }
            dim(ui,p,"收起窗口即停止。仅在内存保留本次结果，重新记录会覆盖。无帧的秒数省略。");
            dim(ui,p,"按帧开始时刻分秒，列出界面线程渲染周期最高的 12 秒。绘制占比含提交，内存取该秒首帧结束时的客户端私有工作集。");
            dim(ui,p,"事件按帧计，同一帧可有多种事件。周期仅覆盖界面渲染，不能换算为整机 CPU 占用或据此判定尖峰原因。");
            ui.separator();
            if let Some(t)=self.start{
                // Updating the ranking every frame measures its own sort,
                // number formatting and repaint. Show it after recording.
                ui.ctx().request_repaint_after(Duration::from_secs(SECONDS as u64).saturating_sub(t.elapsed()));
                dim(ui,p,"为减少测量开销，停止记录后再显示排行。");
                return;
            }
            let rows=self.ordered();
            if rows.is_empty(){
                dim(ui,p,"开始记录后，按平时习惯操作，再回到这里查看记录。");
                return;
            }
            ScrollArea::vertical().id_salt("draw_records").show(ui,|ui|{
                for (i,b)in rows.into_iter().take(12){
                    let mem=if b.pws==0{"不可读".to_owned()}else{format!("{:.2} MiB",b.pws as f64/1048576.)};
                    ui.label(RichText::new(format!("第 {} 秒　{:.1} 百万周期　绘制 {:.0}%　{} 帧　{}",i+1,
                        b.cycles as f64/1e6,b.paint as f64*100./b.cycles.max(1)as f64,b.frames,mem)).strong());
                    dim(ui,p,format!("原生重绘 {}　移动 {}　其他输入 {}　流量事件 {}　焦点 {}",
                        b.native,b.moves,b.other,b.traffic,b.focus));
                    dim(ui,p,format!("整帧 {}　局部 {}　画面未变 {}　提交不完整 {}",
                        b.full,b.frames-b.full-b.skipped,b.skipped,b.failed));
                    ui.separator();
                }
            });
        });
    }
}

pub(crate) fn offline_check() -> Result<()> {
    let t = Instant::now();
    let mut s = Stats::default();
    ensure!(s.bins.is_empty() && s.begin().is_none());
    s.record(t);
    ensure!(s.index(t + Duration::from_millis(179999)) == Some((t, 179)));
    s.focus_changed();
    s.received_traffic();
    s.add(
        179,
        11,
        19,
        Flags {
            full: true,
            native: true,
            ..Default::default()
        },
        4096,
    );
    s.add(
        179,
        1,
        1,
        Flags {
            skipped: true,
            ..Default::default()
        },
        8192,
    );
    s.add(8, 30, 2, Flags::default(), 0);
    s.add(0, 29, 2, Flags::default(), 0);
    ensure!(s.ordered().iter().map(|x| x.0).collect::<Vec<_>>() == [8, 179, 0]);
    let b = &s.bins[179];
    ensure!(
        (b.frames, b.paint, b.full, b.skipped, b.traffic, b.focus, b.pws)
            == (2, 20, 1, 1, 1, 1, 4096)
    );
    ensure!(s.index(t + Duration::from_secs(180)).is_none() && s.start.is_none());
    s.record(Instant::now());
    let Some(mut mark) = s.begin() else {
        anyhow::bail!("cycle timer")
    };
    let measured = mark.index;
    mark.laid_out();
    s.submit(mark, Flags::default());
    ensure!(s.ordered().len() == 1 && s.bins[measured].pws != 0);
    let Some(mark) = s.begin() else {
        anyhow::bail!("cycle timer")
    };
    s.stop();
    s.submit(mark, Flags::default());
    ensure!(s.ordered().len() == 1 && s.bins[measured].frames == 1 && s.start.is_none());
    s.record(t);
    s.received_traffic();
    s.received_traffic();
    s.focus_changed();
    s.focus_changed();
    s.add(
        0,
        8,
        2,
        Flags {
            failed: true,
            moved: true,
            ..Default::default()
        },
        4096,
    );
    s.add(0, 4, 3, Flags::default(), 8192);
    let sample = &s.bins[0];
    ensure!(
        (
            sample.frames,
            sample.traffic,
            sample.focus,
            sample.moves,
            sample.failed
        ) == (2, 1, 1, 1, 1)
    );
    ensure!((sample.cycles, sample.paint, sample.pws) == (17, 5, 4096));
    s.stop();
    Ok(())
}
