pub mod appx;
pub mod elevation;
pub mod process;
pub mod registry;
pub mod single_instance;

use crate::models::permission::{AppType, RegistryHive};
use crate::os::{OsError, PermissionProvider, RawConsentEntry};
use std::path::Path;

pub struct WindowsPermissionProvider;

impl PermissionProvider for WindowsPermissionProvider {
    fn list_consent_entries(&self) -> Result<Vec<RawConsentEntry>, OsError> {
        registry::list_consent_entries()
    }

    fn revoke_permission(
        &self,
        capability: &str,
        app_type: AppType,
        hive: RegistryHive,
        registry_key_name: &str,
    ) -> Result<(), OsError> {
        registry::revoke_permission(capability, app_type, hive, registry_key_name)
    }

    fn delete_permission_key(
        &self,
        capability: &str,
        app_type: AppType,
        hive: RegistryHive,
        registry_key_name: &str,
    ) -> Result<(), OsError> {
        registry::delete_permission_key(capability, app_type, hive, registry_key_name)
    }

    fn is_uwp_package_installed(&self, package_family_name: &str) -> Result<bool, OsError> {
        appx::is_uwp_package_installed(package_family_name)
    }

    fn is_drive_mounted(&self, drive_letter: char) -> bool {
        registry::is_drive_mounted(drive_letter)
    }

    fn file_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }
}
