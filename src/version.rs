use std::{io, mem::size_of, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};

pub fn validate_local_path(path: &Path) -> io::Result<()> {
    use std::{
        fs,
        os::windows::fs::MetadataExt,
        path::{Component, Prefix},
    };
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Chỉ dùng đường dẫn trên ổ cứng cục bộ, không qua liên kết.",
        )
    };
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid());
    };
    let Prefix::Disk(drive) = prefix.kind() else {
        return Err(invalid());
    };
    if parts.next() != Some(Component::RootDir)
        || !parts.all(|part| match part {
            Component::Normal(name) => name.to_str().is_some_and(crate::valid_archive_entry),
            _ => false,
        })
    {
        return Err(invalid());
    }
    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // A four-unit, nul-terminated drive root; DRIVE_FIXED = 3.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return Err(invalid());
    }
    for part in path.ancestors() {
        if !part.has_root() {
            break;
        }
        match fs::symlink_metadata(part) {
            Ok(info) if info.file_attributes() & 0x400 != 0 => return Err(invalid()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn rejects_paths_outside_a_fixed_drive_namespace() {
        for path in [
            r"RELAY.exe",
            r"C:RELAY.exe",
            r"\\server\share\RELAY.exe",
            r"\\?\C:\RELAY.exe",
            r"C:\cache\..\RELAY.exe",
            r"C:\cache\RELAY.exe:alternate",
        ] {
            assert_eq!(
                validate_local_path(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{path}"
            );
        }
        validate_local_path(&std::env::temp_dir().join("RELAY-local-test.exe")).unwrap();
    }
}
pub fn product_version(path: &Path) -> io::Result<[u16; 4]> {
    if path.as_os_str().encode_wide().any(|unit| unit == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Đường dẫn không hợp lệ.",
        ));
    }
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let root = [b'\\' as u16, 0];
    // The Win32 version block owns the data pointed to by `out`.
    unsafe {
        let bytes = GetFileVersionInfoSizeW(path.as_ptr(), ptr::null_mut());
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut block = vec![0u32; (bytes as usize).div_ceil(4)];
        if GetFileVersionInfoW(path.as_ptr(), 0, bytes, block.as_mut_ptr().cast()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = ptr::null_mut();
        let mut len = 0;
        if VerQueryValueW(block.as_ptr().cast(), root.as_ptr(), &mut out, &mut len) == 0
            || out.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Thiếu phiên bản tệp.",
            ));
        }
        let version = out.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        if version.dwSignature != 0xFEEF04BD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Phiên bản tệp không hợp lệ.",
            ));
        }
        let ms = version.dwProductVersionMS;
        let ls = version.dwProductVersionLS;
        Ok([(ms >> 16) as u16, ms as u16, (ls >> 16) as u16, ls as u16])
    }
}
