// Test-only desktop snapshots with an isolated library and loopback-only routes.
use crate::{
    app::{Dialog, Page, River},
    profiles::{self, Source},
};
use egui::*;
use std::{fs, path::PathBuf, time::Duration};
pub fn dir() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../work/visual-{}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}
#[derive(Default)]
pub struct Preview {
    step: u8,
    wait: u8,
    requested: bool,
}
pub fn drive(app: &mut River, ctx: &Context) {
    use Page::*;
    let file = |i: u8| dir().join(format!("screen{i}.png"));
    if app.preview.requested {
        ctx.input(|i| {
            for ev in &i.events {
                if let Event::Screenshot { image, .. } = ev {
                    image::save_buffer(
                        file(app.preview.step),
                        image.as_raw(),
                        image.width() as u32,
                        image.height() as u32,
                        image::ColorType::Rgba8,
                    )
                    .unwrap();
                    app.preview.requested = false;
                    app.preview.step += 1;
                    app.preview.wait = 0;
                }
            }
        });
    }
    if !app.preview.requested && app.preview.wait == 0 {
        match app.preview.step {
            0 => {}
            1 => {
                app.page = Profiles;
                app.dialog = Some(Dialog::Import);
            }
            2 => {
                app.dialog = None;
                let sample="proxies:\n  - { name: 本机直连, type: direct }\n  - { name: 备用线路, type: direct }\nproxy-groups:\n  - name: 节点选择\n    type: select\n    proxies: [本机直连, 备用线路, DIRECT, REJECT]\nrules:\n  - DOMAIN,example.org,REJECT\n  - MATCH,节点选择\n";
                let profile =
                    profiles::import("本地测试配置".into(), Source::Text(sample.into())).unwrap();
                app.lib.profiles.push(profile);
                app.lib.selected = app.lib.profiles.len();
                app.tun = false;
                app.lib.port = std::net::TcpListener::bind(("127.0.0.1", 0))
                    .unwrap()
                    .local_addr()
                    .unwrap()
                    .port();
                app.start();
            }
            3 => {
                app.page = Nodes;
            }
            4 => {
                app.page = Rules;
            }
            5 => {
                app.page = Settings;
                app.theme(ctx);
            }
            6 => {
                app.page = Home;
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(870., 640.)));
            }
            _ => {
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
        }
    }
    app.preview.wait = app.preview.wait.saturating_add(1);
    if !app.preview.requested && app.preview.wait > 6 && !app.busy {
        ctx.send_viewport_cmd(ViewportCommand::Screenshot(Default::default()));
        app.preview.requested = true;
    }
    ctx.request_repaint_after(Duration::from_millis(60));
}
