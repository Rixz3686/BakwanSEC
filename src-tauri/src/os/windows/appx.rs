use crate::os::OsError;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::Storage::Packaging::Appx::GetPackagesByPackageFamily;

pub fn is_uwp_package_installed(package_family_name: &str) -> Result<bool, OsError> {
    let wide: Vec<u16> = package_family_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut count = 0u32;
    let mut buffer_length = 0u32;
    let status = unsafe {
        GetPackagesByPackageFamily(
            PCWSTR(wide.as_ptr()),
            &mut count,
            None,
            &mut buffer_length,
            PWSTR::null(),
        )
    };
    if status == ERROR_INSUFFICIENT_BUFFER {
        return Ok(true);
    }
    if status == ERROR_SUCCESS {
        return Ok(count > 0);
    }
    Err(OsError::Appx(format!(
        "GetPackagesByPackageFamily({package_family_name}) failed: {}",
        status.0
    )))
}
