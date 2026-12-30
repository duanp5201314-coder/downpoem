//! Synthetic release check for --check-render (plain compare mode only).
//! No real library, download, controller, worker, service or profile write.
use super::super::Inspection;
use super::*;
use anyhow::{ensure, Result};
use egui::epaint::Shape;

const MARKER: &str = "HEALTH_PRIVATE_MARKER";
const REMOTE: &str = r#"
proxy-providers:
  HEALTH_PRIVATE_MARKER: {type: http, url: 'https://unit.invalid/nodes'}
rule-providers:
  r: {type: http, url: 'http://unit.invalid/HEALTH_PRIVATE_MARKER', format: mrs, behavior: domain}
  t: {type: http, url: 'https://unit.invalid/list', format: mrs, behavior: classical}
rules: ['RULE-SET,r,DIRECT', 'MATCH,DIRECT']
"#;

fn sample(id: usize, yaml: &str) -> Profile {
    Profile {
        name: format!("{MARKER}-{id}"),
        url: None,
        yaml: yaml.into(),
        updated: 0,
        refresh: Default::default(),
        choices: Default::default(),
        snapshots: Vec::new(),
        enhancement: Default::default(),
        schedule: Default::default(),
        usage: None,
        overrides: Vec::new(),
    }
}

fn channel() -> (Task, Receiver<Input>, SyncSender<Row>, Arc<AtomicBool>) {
    let (send, input) = mpsc::sync_channel(1);
    let (output, receive) = mpsc::sync_channel(1);
    let cancelled = Arc::new(AtomicBool::new(false));
    let task = Task {
        send,
        receive,
        cancelled: Arc::clone(&cancelled),
        sent: 0,
    };
    (task, input, output, cancelled)
}

fn visible_text(shape: &Shape, out: &mut String) {
    match shape {
        Shape::Text(t) => out.push_str(t.galley.text()),
        Shape::Vec(shapes) => {
            for child in shapes {
                visible_text(child, out);
            }
        }
        _ => {}
    }
}

fn check_view(panel: &mut Panel) -> Result<()> {
    let ctx = egui::Context::default();
    let p = Palette::new(false);
    for detail in std::iter::once(None).chain((0..panel.report.rows.len()).map(Some)) {
        panel.detail = detail;
        let mut text = String::new();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(870., 640.),
            )),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.set_width(465.);
                let _ = panel.body(ui, p);
            });
        });
        for item in &output.shapes {
            visible_text(&item.shape, &mut text);
        }
        ensure!(
            text.contains("整库体检") && !text.contains(MARKER) && !text.contains("unit.invalid"),
            "library health redaction"
        );
        if let Some(i) = detail {
            ensure!(
                text.contains(&format!("配置 {} ", i + 1)),
                "library health item number"
            );
        }
    }
    Ok(())
}

pub(crate) fn verify_panel() -> Result<()> {
    use crate::profiles::DIRECT;
    let mut hidden = sample(1, REMOTE);
    hidden.url = Some("https://unit.invalid/HEALTH_PRIVATE_MARKER".into());
    hidden.enhancement.script = "throw 'HEALTH_PRIVATE_MARKER'".into();
    hidden.enhancement.rendered = Some(DIRECT.into());
    hidden.schedule.pending = Some("[HEALTH_PRIVATE_MARKER".into());
    hidden.schedule.minutes = 60;
    let mut broken = sample(4, DIRECT);
    broken
        .overrides
        .push("AND,((DOMAIN,unit.invalid),(RULE-SET,missing)),REJECT".into());
    let cycle = "rules: ['SUB-RULE,(DOMAIN,a.invalid),a','MATCH,DIRECT']\nsub-rules:\n  a: ['SUB-RULE,(DOMAIN,a.invalid),a']";
    let mut lib = Library {
        profiles: vec![
            sample(1, DIRECT),
            hidden,
            sample(3, REMOTE),
            broken,
            sample(5, cycle),
            sample(6, "hosts: {ca: 127.0.0.1}\nrules: ['MATCH,DIRECT']"),
        ],
        selected: 1,
        port: 80,
        exe: MARKER.into(),
        use_bundle: false,
        dark: false,
        follow_system: false,
        default_by_latency: false,
        core_on_tun_home: false,
        hide_on_close: true,
        ..Library::default()
    };
    // Compare the same inputs against the two CLI aggregation paths. The
    // archive validator clears schedules, so it gets its own synthetic copy.
    let mut copy = lib.profiles.clone();
    let cli =
        Inspection::library(&mut copy).map_err(|_| anyhow::anyhow!("library health input"))?;
    let backup = Inspection::backup(&copy).map_err(|_| anyhow::anyhow!("library health backup"))?;
    let s = &cli.summary;
    ensure!(
        cli.audit.ok == 6
            && cli.audit.remote == 3
            && cli.audit.tun == 2
            && s.blocked_scripts == 1
            && s.hidden == 1
            && s.pending == 1
            && s.repeated == 1
            && s.bad_references == 1
            && s.possible_recursion == 1
            && s.service_only == 1
            && s.mrs == 2
            && s.unsupported_mrs == 1
            && backup.audit.tun == cli.audit.tun
            && backup.summary.pending == 0
            && backup.summary.hidden == s.hidden,
        "library health CLI counts"
    );

    // A failed row must leave later rows visible and exclude partial counts.
    lib.profiles.insert(6, sample(7, "[HEALTH_PRIVATE_MARKER"));
    lib.profiles.push(sample(8, DIRECT));
    let (task, input, output, _) = channel();
    let mut panel = Panel::new(&lib, Some(task));
    let mut seen = HashMap::new();
    let advance = |panel: &mut Panel| {
        panel
            .advance(&lib.profiles)
            .map_err(|()| anyhow::anyhow!("library health transfer"))
    };
    advance(&mut panel)?;
    for (i, _) in lib.profiles.iter().enumerate() {
        let job = input
            .try_recv()
            .map_err(|_| anyhow::anyhow!("library health missing row"))?;
        ensure!(job.row.number == i + 1, "library health order");
        if i == 1 {
            ensure!(
                job.base
                    .as_ref()
                    .is_some_and(|p| p.schedule.pending.is_none()
                        && p.url.is_none()
                        && p.enhancement.script.is_empty()
                        && p.snapshots.is_empty()
                        && p.yaml == DIRECT),
                "library health private fields"
            );
        }
        advance(&mut panel)?;
        ensure!(
            matches!(input.try_recv(), Err(TryRecvError::Empty)),
            "library health queue bound"
        );
        output
            .try_send(job.inspect(&mut seen))
            .map_err(|_| anyhow::anyhow!("library health output"))?;
        advance(&mut panel)?;
    }
    let r = &panel.report;
    ensure!(
        panel.task.is_none()
            && !panel.bundled
            && !panel.service_port
            && r.rows.len() == 8
            && r.invalid == 1
            && r.updates == 1
            && r.schedules == 1
            && r.pending == 1
            && r.nodes == 1
            && r.rules == 2
            && r.http == 1
            && r.mrs == 2
            && r.unsupported == 1
            && r.blocked == [1, 2, 3, 5, 6]
            && r.review == [4]
            && !r.rows[1].passed
            && r.rows[1].reason().contains("旧脚本已停用")
            && r.rows[1].first == 1
            && r.rows[1].details.hidden == 1
            && r.rows[3].details.bad_references == 1
            && r.rows[4].details.possible_recursion == 1
            && r.rows[5].details.service_only == 1
            && r.rows[7].passed
            && lib.profiles[1].schedule.pending.is_some()
            && lib.profiles[1].schedule.minutes == 60
            && lib.selected == 1,
        "library health panel counts"
    );
    check_view(&mut panel)?;

    // Dropping a hidden/cancelled panel closes both directions. A late reply
    // cannot be consumed by a subsequent panel, even at the same row number.
    let (old, _, late, cancelled) = channel();
    drop(Panel::new(&lib, Some(old)));
    let (new, _, _new_output, _) = channel();
    ensure!(
        cancelled.load(Ordering::Acquire)
            && late.try_send(Row::default()).is_err()
            && matches!(new.receive.try_recv(), Err(TryRecvError::Empty)),
        "library health cancellation"
    );
    Ok(())
}
