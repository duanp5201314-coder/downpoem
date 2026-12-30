//! Invoked only by the existing non-series release render comparison.
//! Dummy basenames and an injected reader. No filesystem, converter or app.
use super::{
    dialog, yaml_input, Path, PathBuf, Selection, Source, ValueAndSize, LIMIT, PROXIES, RULES,
};
use anyhow::{bail, ensure, Result};
use serde_yaml::Value;

const MIXED: &str = r#"rule-providers:
  first: {type: http, url: 'https://unit.invalid/list', behavior: domain, format: text}
  shared: {type: file, path: 'implicit-never.mrs', format: mrs, behavior: domain}
  text: {type: file, path: orig/words.txt, format: text, behavior: domain}
  keep: {type: inline, behavior: domain, payload: [keep.invalid]}
  end: {type: http, url: 'https://unit.invalid/other', format: mrs, behavior: ipcidr}
proxy-providers:
  shared: {type: file, path: 'ignored.yaml'}
  next: {type: http, url: 'https://unit.invalid/node'}
rules: ['RULE-SET,shared,DIRECT','MATCH,DIRECT']"#;

fn must_block(plan: &Selection) -> Result<()> {
    let mut read = false;
    let out = plan.resolve(|_, _, _, _| {
        read = true;
        bail!("unexpected read")
    });
    ensure!(out.is_err() && !read, "selected preflight");
    Ok(())
}

pub(crate) fn offline_check() -> Result<()> {
    dialog::check_drop()?;
    let mut plan = Selection::plan("demo".into(), MIXED.into())?;
    let files = [
        (PROXIES, "shared", Source::LocalYaml, "nodes.yaml"),
        (PROXIES, "next", Source::Remote, "chosen.yml"),
        (RULES, "first", Source::Remote, "first.list"),
        (RULES, "shared", Source::LocalMrs, "chosen.MRS"),
        (RULES, "text", Source::LocalText, "picked.txt"),
        (RULES, "end", Source::Remote, "final.yaml"),
    ];
    ensure!(plan.choices.len() == files.len(), "selected count");
    for (c, &(section, key, source, file)) in plan.choices.iter_mut().zip(&files) {
        ensure!(
            c.slot.path.is_none()
                && c.slot.section == section
                && c.slot.key == key
                && c.source == source,
            "selected slot binding"
        );
        c.slot.path = Some(PathBuf::from(file));
    }
    must_block(&plan)?; // no acknowledgement
    plan.reviewed = true;
    plan.choices[3].slot.path = None;
    must_block(&plan)?;
    plan.choices[3].slot.path = Some("wrong.yml".into());
    must_block(&plan)?;
    plan.choices[3].slot.path = Some(files[3].3.into());
    ensure!(
        plan.binary_count() == 1 && plan.ready(),
        "selected binary count"
    );
    ensure!(
        !plan.choices[2].accepts(Path::new("bad.mrs"))
            && !plan.choices[0].accepts(Path::new("bad.txt"))
            && plan.choices[5].accepts(Path::new("ok.mrs")),
        "selected format"
    );
    let mut seq = Vec::new();
    let yaml = plan.resolve(|path, slot, entry, left| {
        let Some(i) = files
            .iter()
            .position(|&(_, _, _, file)| path == Path::new(file))
        else {
            bail!("unexpected path");
        };
        ensure!(
            slot.section == files[i].0 && slot.key == files[i].1,
            "selected mapping"
        );
        seq.push(i);
        match i {
            0 => yaml_input("proxies: [{name: One, type: direct}]", true, left),
            1 => yaml_input("proxies: [{name: Two, type: direct}]", true, left),
            5 => yaml_input("payload: ['192.0.2.0/24']", false, left),
            _ => {
                if i == 3 {
                    ensure!(
                        entry["behavior"] == "domain" && slot.binary,
                        "selected behavior"
                    );
                }
                Ok(ValueAndSize(
                    Value::Sequence(vec![Value::from("safe.invalid")]),
                    12,
                ))
            }
        }
    })?;
    ensure!(seq == [0, 1, 2, 4, 5, 3], "selected conversion order");
    let doc = crate::merge::parse_mapping(&yaml)?;
    ensure!(
        !yaml.contains("unit.invalid")
            && !yaml.contains("implicit-never")
            && !yaml.contains("ignored.yaml")
            && !yaml.contains("orig/words")
            && doc[PROXIES]["shared"]["payload"][0]["name"] == "One"
            && doc[RULES]["shared"]["type"] == "inline"
            && doc[RULES]["shared"]["behavior"] == "domain"
            && doc[RULES]["end"]["payload"][0] == "192.0.2.0/24"
            && doc[RULES]["keep"]["payload"][0] == "keep.invalid",
        "selected output"
    );
    ensure!(
        plan.resolve(|_, _, _, _| Ok(ValueAndSize(Value::Null, LIMIT)))
            .is_err(),
        "selected input budget"
    );
    ensure!(
        yaml_input("payload: [!tag bad]", false, LIMIT).is_err()
            && yaml_input("payload: [too-large]", false, 1).is_err(),
        "selected payload limits"
    );
    let inherited = r#"preset: &preset {type: file, path: inherited.mrs, format: mrs, behavior: domain}
rule-providers:
  one: {<<: *preset, path: overridden.mrs}
rules: ['RULE-SET,one,DIRECT','MATCH,DIRECT']"#;
    let mut merged = Selection::plan("demo".into(), inherited.into())?;
    ensure!(
        merged.choices.len() == 1 && merged.choices[0].source == Source::LocalMrs,
        "selected inherited declaration"
    );
    merged.choices[0].slot.path = Some("manual.mrs".into());
    merged.reviewed = true;
    let output = merged.resolve(|path, _, entry, _| {
        ensure!(
            path == Path::new("manual.mrs") && entry["path"] == "overridden.mrs",
            "selected explicit override"
        );
        Ok(ValueAndSize(
            Value::Sequence(vec![Value::from("merged.invalid")]),
            14,
        ))
    })?;
    ensure!(
        output.contains("merged.invalid") && !output.contains(".mrs"),
        "selected inherited path"
    );
    for invalid in [
        MIXED.replace("implicit-never.mrs", "../adjacent.mrs"),
        MIXED.replace("implicit-never.mrs", "A:/adjacent.mrs"),
        MIXED.replace(
            "format: mrs, behavior: domain",
            "format: mrs, behavior: classical",
        ),
        MIXED.replace("RULE-SET,shared", "RULE-SET,unknown"),
        MIXED.replace("ignored.yaml", "NUL.yaml"),
        MIXED.replace("type: file", "type: !tag file"),
    ] {
        ensure!(
            Selection::plan("demo".into(), invalid).is_err(),
            "selected declaration"
        );
    }

    let mut many = String::from("rule-providers:\n");
    for i in 0..=crate::provider_mrs::MAX_FILES {
        many.push_str(&format!("  r{i}: {{type: http, url: 'https://unit.invalid/r', behavior: domain, format: mrs}}\n"));
    }
    let mut large = Selection::plan("demo".into(), many)?;
    for c in &mut large.choices {
        c.slot.path = Some("chosen.mrs".into());
    }
    large.reviewed = true;
    must_block(&large)?;
    large.choices[0].slot.path = Some("fallback.list".into());
    ensure!(large.ready(), "selected optional binary");
    Ok(())
}
