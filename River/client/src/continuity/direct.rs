//! A new window is admitted on private pipes by the existing network owner.
//! Nothing transfers the service pipe, job object, proxy lease or profile lock.
//! Both installations stay pinned through admission and the new desktop lifetime.
use super::*;
use crate::{profiles::Library, release_update::cross};

const MAX_REQUEST: usize = 128 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectoryRequest {
    pub(crate) target: PathBuf,
    pub(crate) image: String,
    pub(crate) library: String,
    pub(crate) tun: bool,
}

pub(super) fn digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Bundled paths are relative to each image. A custom executable, selected
// slot, URLs, rules, preferences and subscription metadata must all agree.
// Only this equality tag travels over the private handover control channel.
pub(crate) fn library_id(lib: &Library) -> Result<String> {
    let mut canonical = serde_json::to_value(lib)?;
    if lib.use_bundle {
        ensure!(crate::bundle::bundled(&lib.exe));
        canonical["exe"] = serde_json::Value::Null;
    }
    if lib.follow_system {
        canonical["dark"] = serde_json::Value::Null;
    }
    canonical.sort_all_objects();
    crate::core_pin::sha256(serde_json::to_vec(&canonical)?.as_slice())
}

impl DirectoryRequest {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let message = serde_json::to_vec(self)?;
        ensure!(message.len() <= MAX_REQUEST);
        Ok(message)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!((1..=MAX_REQUEST).contains(&bytes.len()));
        let request: Self = serde_json::from_slice(bytes)?;
        ensure!(digest(&request.image) && digest(&request.library));
        ensure!(request.target.is_absolute());
        Ok(request)
    }
}

pub(super) fn guest_allowed(boot: &Boot) -> bool {
    boot.resume
        && boot.after_update
        && !boot.silent
        && !boot.uri
        && !boot.login_tun
        && !boot.directory_v1
        && boot.receiving_v1.as_deref().is_some_and(digest)
}

// Parent and candidate both authenticate the other's installation. The QA
// branch cannot select a different executable even if someone supplies a path.
pub(super) fn stage(
    source: &Path,
    source_hash: &str,
    boot: &Boot,
    body: &[u8],
    state: &owner::Snapshot,
    mode: &str,
) -> Result<(owner::Desktop, String)> {
    let request = DirectoryRequest::decode(body)?;
    ensure!(boot.directory_v1 && boot.receiving_v1.is_none() && !owner::shutting_down());
    let stamp = state.admission().context("本次会话无法交接")?;
    ensure!(stamp.tun == request.tun);
    let pins = cross::verify(source, &request.target)?;
    pins.source_matches(source_hash)?;
    ensure!(pins.hash == request.image, "目标程序已变化");
    if mode != DESKTOP {
        ensure!(mode == "--check-cross-target" && pins.hash == source_hash);
    }
    let mut next = boot.next();
    next.receiving_v1 = Some(request.library);
    ensure!(guest_allowed(&next));
    pins.recheck()?;
    ensure!(!owner::shutting_down());
    let mut desktop = owner::Desktop::open(&request.target, mode, &next, Duration::from_secs(20))?;
    desktop.arm(state)?;
    pins.recheck()?;
    ensure!(!owner::shutting_down() && desktop.child.try_wait()?.is_none());
    desktop.direct = Some((pins, stamp, next.receiving_v1.context("缺少配置校验")?));
    // Recovery always launches the original, already verified image. The
    // new directory never becomes a journal entry or a cold-start command.
    Ok((desktop, source_hash.to_owned()))
}

#[cfg(not(feature = "preview"))]
pub(super) fn check() -> Result<()> {
    for bad in [b"".as_slice(), b"null", b"{}", b"[]", b"not-a-request"] {
        ensure!(DirectoryRequest::decode(bad).is_err());
    }
    ensure!(DirectoryRequest::decode(&vec![0; MAX_REQUEST + 1]).is_err());
    let mut example = DirectoryRequest {
        target: PathBuf::from(r"C:\Offline B\River.exe"),
        image: "a".repeat(64),
        library: "0".repeat(64),
        tun: true,
    };
    ensure!(DirectoryRequest::decode(&example.encode()?)?.tun);
    example.target = PathBuf::from("relative/River.exe");
    ensure!(DirectoryRequest::decode(&example.encode()?).is_err());
    example.target = PathBuf::from(r"C:\Offline B\River.exe");
    example.library = "invalid".into();
    ensure!(DirectoryRequest::decode(&example.encode()?).is_err());
    Ok(())
}
