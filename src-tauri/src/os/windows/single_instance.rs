use crate::collectors::winreg_util::to_wide;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tauri::AppHandle;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, ReleaseMutex, SetEvent, WaitForSingleObject,
    EVENT_MODIFY_STATE, INFINITE,
};

#[cfg(debug_assertions)]
const MUTEX_NAME: &str = "Local\\BakwanSEC_SingleInstance_Mutex_Dev";
#[cfg(not(debug_assertions))]
const MUTEX_NAME: &str = "Local\\BakwanSEC_SingleInstance_Mutex";

#[cfg(debug_assertions)]
const ACTIVATE_EVENT_NAME: &str = "Local\\BakwanSEC_Activate_Event_Dev";
#[cfg(not(debug_assertions))]
const ACTIVATE_EVENT_NAME: &str = "Local\\BakwanSEC_Activate_Event";

struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}

pub struct SingleInstanceGuard {
    mutex_handle: HANDLE,
    event_handle: HANDLE,
    shutdown: Arc<AtomicBool>,
}

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        unsafe {
            if !self.event_handle.is_invalid() {
                let _ = SetEvent(self.event_handle);
                let _ = CloseHandle(self.event_handle);
            }
            if !self.mutex_handle.is_invalid() {
                let _ = ReleaseMutex(self.mutex_handle);
                let _ = CloseHandle(self.mutex_handle);
            }
        }
    }
}

impl SingleInstanceGuard {
    pub fn spawn_activation_listener(&self, app: AppHandle) {
        let ev = SendHandle(self.event_handle);
        let shutdown = Arc::clone(&self.shutdown);
        std::thread::Builder::new()
            .name("bakwansec-single-instance".to_string())
            .spawn(move || {
                let ev = ev;
                loop {
                    let wait = unsafe { WaitForSingleObject(ev.0, INFINITE) };
                    if shutdown.load(Ordering::SeqCst) || wait != WAIT_OBJECT_0 {
                        break;
                    }
                    let _ = crate::tray::open_or_recreate_main_window(&app);
                }
            })
            .ok();
    }
}

pub struct SingleInstanceState(pub Arc<Mutex<Option<SingleInstanceGuard>>>);

pub fn acquire(is_elevated_relaunch: bool) -> Result<Option<SingleInstanceGuard>, String> {
    let mutex_w = to_wide(MUTEX_NAME);
    let event_w = to_wide(ACTIVATE_EVENT_NAME);

    let mutex_handle = unsafe { CreateMutexW(None, true, PCWSTR(mutex_w.as_ptr())) }
        .map_err(|e| format!("CreateMutexW failed: {e}"))?;

    let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if already_exists {
        if is_elevated_relaunch {
            let wait = unsafe { WaitForSingleObject(mutex_handle, 3000) };
            if wait != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CloseHandle(mutex_handle);
                }
                return Err("Timed out waiting for previous instance to release lock".to_string());
            }
        } else {
            if let Ok(ev) =
                unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(event_w.as_ptr())) }
            {
                unsafe {
                    let _ = SetEvent(ev);
                    let _ = CloseHandle(ev);
                }
            }
            unsafe {
                let _ = CloseHandle(mutex_handle);
            }
            return Ok(None);
        }
    }

    let event_handle = unsafe { CreateEventW(None, false, false, PCWSTR(event_w.as_ptr())) }
        .map_err(|e| {
            unsafe {
                let _ = ReleaseMutex(mutex_handle);
                let _ = CloseHandle(mutex_handle);
            }
            format!("CreateEventW failed: {e}")
        })?;

    Ok(Some(SingleInstanceGuard {
        mutex_handle,
        event_handle,
        shutdown: Arc::new(AtomicBool::new(false)),
    }))
}
