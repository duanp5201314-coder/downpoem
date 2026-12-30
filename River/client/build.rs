use std::{env, fs, path::PathBuf};

fn pixel(x: f32, y: f32) -> [u8; 4] {
    let r = (x.abs() - 0.5 + 0.24)
        .max(0.)
        .hypot((y.abs() - 0.5 + 0.24).max(0.));
    if r > 0.239 {
        return [0; 4];
    }
    let t = (x + y + 1.) * 0.5;
    let mut color = [
        (42. - 34. * t) as u8,
        (97. + 72. * t) as u8,
        (202. - 63. * t) as u8,
        255,
    ];
    for (offset, alpha) in [(-0.116, 255), (0.095, 175)] {
        let dx = x.clamp(-0.272, 0.272);
        if (y - offset + 0.085 * (dx * 10.).sin()).hypot(x - dx) < 0.052 {
            for c in &mut color[0..3] {
                *c = (*c as u32 + (255 - *c as u32) * alpha / 255) as u8;
            }
        }
    }
    color
}
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Source copies can have timestamps older than a different checkout in
    // the same target directory. A fresh staging label invalidates this crate.
    println!("cargo:rerun-if-env-changed=RIVER_BUILD_SOURCE");
    println!("cargo:rustc-check-cfg=cfg(river_scm_payload)");
    println!("cargo:rerun-if-env-changed=RIVER_SCM_PAYLOAD");
    println!("cargo:rerun-if-env-changed=RIVER_SCM_DIGEST");
    let dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    // A portable release must not silently grow an installer or an SCM payload.
    assert!(env::var_os("RIVER_SCM_PAYLOAD").is_none());
    assert!(env::var_os("RIVER_SCM_DIGEST").is_none());
    println!("cargo:rerun-if-changed=river.manifest");
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    println!("cargo:rustc-link-arg-bins=/GUARD:CF");
    println!("cargo:rustc-link-arg-bins=/DYNAMICBASE");
    println!("cargo:rustc-link-arg-bins=/NXCOMPAT");
    let n = 64usize;
    let mut rgba = Vec::new();
    for y in 0..n {
        for x in 0..n {
            let mut c = [0u32; 4];
            for k in 0..16 {
                let px = pixel(
                    (x as f32 + ((k % 4) as f32 + 0.5) / 4.) / n as f32 - 0.5,
                    (y as f32 + ((k / 4) as f32 + 0.5) / 4.) / n as f32 - 0.5,
                );
                for i in 0..4 {
                    c[i] += px[i] as u32
                }
            }
            rgba.extend(c.map(|v| (v / 16) as u8));
        }
    }
    fs::write(dir.join("river.rgba"), &rgba).unwrap();
    let size = (n * n * 4 + n * n / 8) as u32;
    let mut ico = vec![0, 0, 1, 0, 1, 0, n as u8, n as u8, 0, 0, 1, 0, 32, 0];
    for v in [
        size + 40,
        22,
        40,
        n as u32,
        n as u32 * 2,
        0x200001,
        0,
        size,
        0,
        0,
        0,
        0,
    ] {
        ico.extend(v.to_le_bytes())
    }
    for line in rgba.chunks_exact(n * 4).rev() {
        for p in line.chunks_exact(4) {
            ico.extend([p[2], p[1], p[0], p[3]])
        }
    }
    ico.resize(ico.len() + n * n / 8, 0);
    let path = dir.join("river.ico");
    fs::write(&path, ico).unwrap();
    winres::WindowsResource::new()
        .set_manifest_file("river.manifest")
        .set_icon(path.to_str().unwrap())
        .set("FileDescription", "River - Mihomo (security candidate)")
        .set("ProductName", "River")
        .compile()
        .unwrap();
}
