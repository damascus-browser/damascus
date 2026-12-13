//! External EME/DRM handoff launcher and testable command seam (ADR 0001).

use anyhow::{Context, Result, bail};
use browser_core::{DrmDetectionInfo, DrmHandoffTarget};
use std::process::{Command, Stdio};
#[cfg(test)]
use std::sync::{Arc, Mutex};
use url::Url;

/// Concrete external browser launch command constructed from a [`DrmDetectionInfo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrmLaunchCommand {
    pub program: String,
    pub args: Vec<String>,
    pub target: DrmHandoffTarget,
    pub url: String,
}

impl DrmLaunchCommand {
    /// Human-readable button label for the DRM handoff banner.
    #[must_use]
    pub const fn button_label(target: DrmHandoffTarget) -> &'static str {
        match target {
            DrmHandoffTarget::SafariWebApp => "Open in Safari",
            DrmHandoffTarget::FirefoxApp => "Open in Firefox",
            DrmHandoffTarget::ChromiumApp => "Open in Chromium",
        }
    }
}

/// Validates that a DRM handoff URL uses `http` or `https` and builds the OS launch command.
pub fn build_drm_launch_command(info: &DrmDetectionInfo) -> Result<DrmLaunchCommand> {
    let parsed = Url::parse(&info.url)
        .with_context(|| format!("invalid DRM handoff URL '{}'", info.url))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "refusing DRM handoff for non-HTTP(S) scheme '{}'",
            parsed.scheme()
        );
    }
    let normalized_url = parsed.to_string();

    let (program, args) = match info.recommended_target {
        DrmHandoffTarget::SafariWebApp => (
            "open".to_owned(),
            vec!["-a".to_owned(), "Safari".to_owned(), normalized_url.clone()],
        ),
        DrmHandoffTarget::FirefoxApp => (
            "firefox".to_owned(),
            vec!["--new-window".to_owned(), normalized_url.clone()],
        ),
        DrmHandoffTarget::ChromiumApp => (
            "chromium".to_owned(),
            vec![format!("--app={normalized_url}")],
        ),
    };

    Ok(DrmLaunchCommand {
        program,
        args,
        target: info.recommended_target,
        url: normalized_url,
    })
}

/// Abstraction over external DRM browser spawning so unit tests can inspect exact commands
/// without launching external GUI applications.
pub trait DrmLauncher: Send + Sync {
    fn launch(&self, info: &DrmDetectionInfo) -> Result<DrmLaunchCommand>;
}

/// Production launcher that spawns the external DRM browser detached.
#[derive(Debug, Default)]
pub struct SystemDrmLauncher;

impl DrmLauncher for SystemDrmLauncher {
    fn launch(&self, info: &DrmDetectionInfo) -> Result<DrmLaunchCommand> {
        let cmd_spec = build_drm_launch_command(info)?;
        let mut cmd = Command::new(&cmd_spec.program);
        cmd.args(&cmd_spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().with_context(|| {
            format!(
                "failed to launch external DRM target '{}' with {:?}",
                cmd_spec.program, cmd_spec.args
            )
        })?;
        Ok(cmd_spec)
    }
}

/// Test double recording launched DRM commands in memory.
#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct RecordingDrmLauncher {
    pub launched: Arc<Mutex<Vec<DrmLaunchCommand>>>,
}

#[cfg(test)]
impl RecordingDrmLauncher {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn take_recorded(&self) -> Vec<DrmLaunchCommand> {
        let mut guard = self
            .launched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

#[cfg(test)]
impl DrmLauncher for RecordingDrmLauncher {
    fn launch(&self, info: &DrmDetectionInfo) -> Result<DrmLaunchCommand> {
        let cmd_spec = build_drm_launch_command(info)?;
        self.launched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(cmd_spec.clone());
        Ok(cmd_spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{DrmTrigger, TabId};

    #[test]
    fn builds_exact_safari_firefox_and_chromium_commands() {
        let launcher = RecordingDrmLauncher::new();

        let safari_info = DrmDetectionInfo {
            tab_id: TabId::new(),
            url: "https://video.example.org/watch?id=42".to_owned(),
            key_system: "com.apple.fps.1_0".to_owned(),
            trigger: DrmTrigger::RequestMediaKeySystemAccess,
            recommended_target: DrmHandoffTarget::SafariWebApp,
        };
        let safari_cmd = launcher.launch(&safari_info).expect("safari command");
        assert_eq!(safari_cmd.program, "open");
        assert_eq!(
            safari_cmd.args,
            vec!["-a", "Safari", "https://video.example.org/watch?id=42"]
        );

        let firefox_info = DrmDetectionInfo {
            recommended_target: DrmHandoffTarget::FirefoxApp,
            key_system: "com.widevine.alpha".to_owned(),
            ..safari_info.clone()
        };
        let ff_cmd = launcher.launch(&firefox_info).expect("firefox command");
        assert_eq!(ff_cmd.program, "firefox");
        assert_eq!(
            ff_cmd.args,
            vec!["--new-window", "https://video.example.org/watch?id=42"]
        );

        let chromium_info = DrmDetectionInfo {
            recommended_target: DrmHandoffTarget::ChromiumApp,
            ..safari_info
        };
        let chr_cmd = launcher.launch(&chromium_info).expect("chromium command");
        assert_eq!(chr_cmd.program, "chromium");
        assert_eq!(
            chr_cmd.args,
            vec!["--app=https://video.example.org/watch?id=42"]
        );

        assert_eq!(launcher.take_recorded().len(), 3);
    }

    #[test]
    fn rejects_non_http_schemes_for_drm_handoff() {
        let launcher = RecordingDrmLauncher::new();
        let bad = DrmDetectionInfo {
            tab_id: TabId::new(),
            url: "file:///etc/passwd".to_owned(),
            key_system: "com.widevine.alpha".to_owned(),
            trigger: DrmTrigger::RequestMediaKeySystemAccess,
            recommended_target: DrmHandoffTarget::SafariWebApp,
        };
        assert!(launcher.launch(&bad).is_err());
        assert!(launcher.take_recorded().is_empty());
    }
}
