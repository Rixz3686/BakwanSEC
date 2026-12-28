pub mod audit;
pub mod leases;
pub mod maintenance;
pub mod security;
pub mod settings;

use crate::db::Database;
use crate::os::{PermissionProvider, ProcessMonitor};
use std::sync::Arc;

pub struct AppState {
    pub db: Arc<Database>,
    pub provider: Arc<dyn PermissionProvider>,
    pub processes: Arc<dyn ProcessMonitor>,
}
