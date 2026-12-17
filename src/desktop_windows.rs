use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{
    env,
    ffi::OsStr,
    io,
    mem::size_of,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    ptr,
};
use windows::Win32::{
    Foundation::HWND as ComHwnd,
    System::Com::*,
    UI::Shell::{
        FOS_DONTADDTORECENT, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog,
        SIGDN_FILESYSPATH,
    },
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HWND},
    System::{
        LibraryLoader::GetModuleHandleW,
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
    UI::{
        Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::*,
    },
};

pub fn hwnd(window: &slint::Window) -> HWND {
    let handle = window.window_handle();
    match handle.window_handle().ok().map(|h| h.as_raw()) {
        Some(RawWindowHandle::Win32(h)) => h.hwnd.get() as HWND,
        _ => ptr::null_mut(),
    }
}

pub fn known_folder(id: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    use windows_sys::Win32::{System::Com::CoTaskMemFree, UI::Shell::SHGetKnownFolderPath};
    unsafe {
        let mut value = ptr::null_mut();
        let status = SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut value);
        if status < 0 {
            return Err(io::Error::other(format!(
                "Không tìm thấy thư mục Windows: {status:#x}"
            )));
        }
        let len = (0..).take_while(|&i| *value.add(i) != 0).count();
        let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(value, len));
        CoTaskMemFree(value.cast());
        Ok(path.into())
    }
}

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

pub fn confirm(owner: HWND, text: &str) -> bool {
    unsafe {
        MessageBoxW(
            owner,
            wide(text).as_ptr(),
            wide("RELAY / Xác nhận").as_ptr(),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
        ) == IDYES
    }
}

pub fn motion_enabled() -> bool {
    let mut enabled = 0i32;
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&mut enabled as *mut i32).cast(),
            0,
        ) != 0
            && enabled != 0
    }
}

pub fn icon(owner: HWND) {
    unsafe {
        let module = GetModuleHandleW(ptr::null());
        let icon = LoadIconW(module, 1usize as *const u16);
        if !icon.is_null() {
            SendMessageW(owner, WM_SETICON, ICON_BIG as usize, icon as isize);
            SendMessageW(owner, WM_SETICON, ICON_SMALL as usize, icon as isize);
        }
    }
}

pub fn folder(owner: HWND) -> windows::core::Result<Option<PathBuf>> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _apt = Apartment;
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        dialog.SetOptions(
            dialog.GetOptions()? | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT,
        )?;
        if let Err(err) = dialog.Show(Some(ComHwnd(owner))) {
            return if err.code().0 as u32 == 0x800704C7 {
                Ok(None)
            } else {
                Err(err)
            };
        }
        let value = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let path = std::ffi::OsString::from_wide(value.as_wide());
        CoTaskMemFree(Some(value.0.cast()));
        Ok(Some(path.into()))
    }
}

pub fn elevated_repair(id: &str, root: &Path) -> io::Result<()> {
    let executable = wide(env::current_exe()?);
    // A validated Windows path cannot contain quotes; double final separators for argv parsing.
    let mut args = std::ffi::OsString::from(format!("--repair {id} \""));
    args.push(root);
    let trailing = root
        .as_os_str()
        .to_string_lossy()
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\' || b == b'/')
        .count();
    args.push("\\".repeat(trailing));
    args.push("\"");
    let args = wide(args);
    let verb = wide("runas");
    unsafe {
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb.as_ptr(),
            lpFile: executable.as_ptr(),
            lpParameters: args.as_ptr(),
            nShow: SW_HIDE,
            ..std::mem::zeroed()
        };
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut result = 1;
        let waited = WaitForSingleObject(info.hProcess, u32::MAX);
        let read = GetExitCodeProcess(info.hProcess, &mut result);
        let error = io::Error::last_os_error();
        CloseHandle(info.hProcess);
        if waited != 0 || read == 0 {
            return Err(error);
        }
        if result != 0 {
            return Err(io::Error::other(
                "Windows không áp đủ rule. Xem thông báo trong cửa sổ quản trị.",
            ));
        }
    }
    Ok(())
}
