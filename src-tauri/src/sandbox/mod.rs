#[cfg(unix)]
pub mod linux_bwrap;
pub mod windows_sandbox;

use crate::os_adapter::SandboxBackend;
use std::sync::Arc;

pub fn default_sandbox_backend() -> Arc<dyn SandboxBackend> {
    #[cfg(windows)]
    {
        Arc::new(windows_sandbox::WindowsSandboxBackend::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(linux_bwrap::LinuxBwrapSandbox::new())
    }
}
