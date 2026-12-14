pub mod linux_bwrap;

use crate::os_adapter::SandboxBackend;
use std::sync::Arc;

pub fn default_sandbox_backend() -> Arc<dyn SandboxBackend> {
    Arc::new(linux_bwrap::LinuxBwrapSandbox::new())
}
