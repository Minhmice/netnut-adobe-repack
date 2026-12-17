use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    error::Error,
    ffi::{OsStr, OsString, c_void},
    fs::{self, File, OpenOptions},
    io::{self, Read},
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE, WAIT_OBJECT_0},
    Globalization::{CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal},
    Storage::{
        FileSystem::{
            BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose,
            GetFileInformationByHandle, GetFileVersionInfoSizeW, GetFileVersionInfoW,
            GetVolumePathNamesForVolumeNameW, OPEN_EXISTING, VerQueryValueW,
        },
        Vhd::{
            ATTACH_VIRTUAL_DISK_FLAG_NO_SECURITY_DESCRIPTOR, ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY,
            ATTACH_VIRTUAL_DISK_PARAMETERS, ATTACH_VIRTUAL_DISK_VERSION_1, AttachVirtualDisk,
            GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE, OpenVirtualDisk,
            VIRTUAL_DISK_ACCESS_READ, VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_ISO,
            VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        },
    },
    System::{
        Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoTaskMemFree,
            CoUninitialize,
        },
        IO::DeviceIoControl,
        Ioctl::{IOCTL_STORAGE_GET_DEVICE_NUMBER, STORAGE_DEVICE_NUMBER},
        Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    },
    UI::Shell::{
        FOLDERID_ProgramFiles, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        SHGetKnownFolderPath, ShellExecuteExW,
    },
};

type Result<T, E = Box<dyn Error + Send + Sync>> = std::result::Result<T, E>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

// CompareStringOrdinal follows the same ordinal, case-insensitive rule as the WPF code.
#[derive(Clone)]
struct Name(Vec<u16>);
impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Name {}
impl Name {
    fn new(value: &str) -> Self {
        Self(
            value
                .replace('/', "\\")
                .trim_end_matches('\\')
                .encode_utf16()
                .collect(),
        )
    }
}
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        let result = unsafe {
            CompareStringOrdinal(
                self.0.as_ptr(),
                self.0.len() as i32,
                other.0.as_ptr(),
                other.0.len() as i32,
                1,
            )
        };
        match result {
            CSTR_LESS_THAN => Ordering::Less,
            CSTR_EQUAL => Ordering::Equal,
            CSTR_GREATER_THAN => Ordering::Greater,
            _ => self.0.cmp(&other.0),
        }
    }
}
impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Directory,
}

#[derive(Default)]
struct ListingEntry {
    name: String,
    kind: String,
    ratio: Option<String>,
}

struct Listing {
    members: BTreeMap<Name, Kind>,
    pending: Option<(Name, u32)>,
    volume: u32,
    entry: Name,
}

impl Listing {
    fn add(&mut self, current: ListingEntry) -> io::Result<()> {
        if current.name.is_empty() || current.kind.is_empty() {
            return Err(invalid("Thiếu tên hoặc kiểu thành phần archive."));
        }
        if current.kind == "Service" && current.name == "QO" {
            return Ok(());
        }
        let kind = match current.kind.as_str() {
            "File" => Kind::File,
            "Directory" => Kind::Directory,
            _ => {
                return Err(invalid(
                    "Archive chứa liên kết, stream hoặc kiểu không hỗ trợ.",
                ));
            }
        };
        if !crate::valid_archive_entry(&current.name) || current.name.len() > 32767 {
            return Err(invalid("Tên thành phần archive không hợp lệ."));
        }
        if kind == Kind::File && current.name.ends_with(['/', '\\']) {
            return Err(invalid("Tên tệp archive không hợp lệ."));
        }
        let normalized = current.name.replace('/', "\\");
        let normalized = normalized.trim_end_matches('\\');
        let mut components = normalized.split('\\');
        if Name::new(components.next().unwrap_or_default()) != self.entry {
            return Err(invalid("Thành phần archive nằm ngoài thư mục sản phẩm."));
        }
        let name = Name::new(normalized);
        let ratio = current.ratio.as_deref().unwrap_or("");
        let from_previous = matches!(ratio, "<--" | "<->");
        let to_next = matches!(ratio, "-->" | "<->");
        if kind == Kind::Directory && (from_previous || to_next) {
            return Err(invalid("Thư mục archive bị chia volume."));
        }
        if from_previous {
            if !self.pending.as_ref().is_some_and(|(pending, volume)| {
                pending == &name && volume.checked_add(1) == Some(self.volume)
            }) || self.members.get(&name) != Some(&Kind::File)
            {
                return Err(invalid("Volume archive nối tiếp không hợp lệ."));
            }
        } else if self.pending.is_some() || self.members.insert(name.clone(), kind).is_some() {
            return Err(invalid("Thành phần archive bị trùng hoặc thiếu volume."));
        }
        self.pending = to_next.then_some((name, self.volume));
        Ok(())
    }
}

// RAR `lta -v` exposes hard links, symlinks and NTFS streams before extraction.
fn validate_listing(
    text: &str,
    entry: &str,
    allow_volumes: bool,
) -> io::Result<BTreeMap<Name, Kind>> {
    let mut listing = Listing {
        members: BTreeMap::new(),
        pending: None,
        volume: 0,
        entry: Name::new(entry),
    };
    let mut record: Option<ListingEntry> = None;
    let mut archive_seen = false;
    let mut details_seen = false;
    for line in text.lines() {
        if line.starts_with("Archive: ") {
            if let Some(current) = record.take() {
                listing.add(current)?;
            }
            if archive_seen && !details_seen {
                return Err(invalid("Thiếu thông tin archive."));
            }
            archive_seen = true;
            details_seen = false;
        } else if let Some(details) = line.strip_prefix("Details: ") {
            if !archive_seen
                || details_seen
                || !(details == "RAR 4"
                    || details.starts_with("RAR 4,")
                    || details == "RAR 5"
                    || details.starts_with("RAR 5,"))
            {
                return Err(invalid("Định dạng archive không phải RAR được hỗ trợ."));
            }
            let volume_field = details
                .split(',')
                .find_map(|part| part.trim().strip_prefix("volume "));
            if !allow_volumes && volume_field.is_some() {
                return Err(invalid("Gói EXE phải nằm trong một tệp đã xác minh."));
            }
            let volume = volume_field
                .map(|part| part.parse::<u32>())
                .transpose()
                .map_err(|_| invalid("Volume archive không hợp lệ."))?
                .unwrap_or(1);
            if listing.volume.checked_add(1) != Some(volume) {
                return Err(invalid("Thứ tự volume archive không hợp lệ."));
            }
            listing.volume = volume;
            details_seen = true;
        } else if let Some(name) = line.strip_prefix("        Name: ") {
            if !details_seen {
                return Err(invalid("Thiếu thông tin archive."));
            }
            if let Some(current) = record.take() {
                listing.add(current)?;
            }
            record = Some(ListingEntry {
                name: name.to_owned(),
                ..Default::default()
            });
        } else if let Some(kind) = line.strip_prefix("        Type: ") {
            let current = record
                .as_mut()
                .ok_or_else(|| invalid("Thiếu tên thành phần archive."))?;
            if !current.kind.is_empty() {
                return Err(invalid("Kiểu thành phần bị lặp."));
            }
            current.kind = kind.to_owned();
        } else if let Some(ratio) = line.strip_prefix("       Ratio: ") {
            let current = record
                .as_mut()
                .ok_or_else(|| invalid("Thiếu tên thành phần archive."))?;
            if current.ratio.replace(ratio.to_owned()).is_some() {
                return Err(invalid("Tỷ lệ thành phần bị lặp."));
            }
        } else if line.starts_with("      Target: ") {
            return Err(invalid("Archive chứa liên kết hoặc stream."));
        } else if line.starts_with("     Service: ") {
            if let Some(current) = record.take() {
                listing.add(current)?;
            }
        }
    }
    if let Some(current) = record {
        listing.add(current)?;
    }
    if !details_seen || listing.pending.is_some() {
        return Err(invalid("Archive thiếu volume hoặc không hợp lệ."));
    }
    for required in [
        "AUTORUN.exe",
        r"install\config.ini",
        r"install\products\Driver.xml",
    ] {
        if listing
            .members
            .get(&Name::new(&format!("{entry}\\{required}")))
            != Some(&Kind::File)
        {
            return Err(invalid("Archive thiếu thành phần cài đặt bắt buộc."));
        }
    }
    for name in listing.members.keys() {
        for (index, unit) in name.0.iter().enumerate() {
            if *unit == b'\\' as u16
                && listing.members.get(&Name(name.0[..index].to_vec())) == Some(&Kind::File)
            {
                return Err(invalid("Tệp archive là thư mục cha của thành phần khác."));
            }
        }
    }
    Ok(listing.members)
}

fn product_details(
    product: &crate::Product,
) -> io::Result<(&'static str, &'static str, &'static str)> {
    match (product.id, product.filename) {
        ("Photoshop", "Adobe.Photoshop.2027.v28.0.1.8.iso") => {
            Ok(("Photoshop2027", "Adobe Photoshop 2027", "28.0"))
        }
        ("Illustrator", "Adobe.Illustrator.2027.v31.0.1.8.exe") => {
            Ok(("Illustrator2027", "Adobe Illustrator 2027", "31.0.1"))
        }
        ("Premiere", "Adobe.Premiere.Pro.2027.v27.0.1.7.exe") => {
            Ok(("PremierePro2027", "Adobe Premiere 2027", "27.0.1"))
        }
        ("AfterEffects", "Adobe.After.Effects.2027.v27.0.1.10.exe") => {
            Ok(("AfterEffects2027", "Adobe After Effects 2027", "27.0.1"))
        }
        _ => Err(invalid("Sản phẩm hoặc tên gói không được hỗ trợ.")),
    }
}

fn program_files() -> io::Result<PathBuf> {
    let mut path = ptr::null_mut();
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut path) };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if path.is_null() {
        return Err(invalid("Không tìm thấy Program Files."));
    }
    let len = unsafe { (0..).take_while(|&i| *path.add(i) != 0).count() };
    let root = PathBuf::from(OsString::from_wide(unsafe {
        std::slice::from_raw_parts(path, len)
    }));
    unsafe {
        CoTaskMemFree(path.cast());
    }
    Ok(root)
}

pub fn rar_in(folder: &Path) -> io::Result<PathBuf> {
    let rar = folder.join("Rar.exe");
    verify_entry(&rar)?;
    if !version_strings(&rar)?
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("WinRAR"))
    {
        return Err(invalid("Rar.exe không có thông tin sản phẩm WinRAR."));
    }
    Ok(rar)
}

fn winrar_directory(value: &str) -> Option<PathBuf> {
    let path = Path::new(value.trim().trim_matches('"'));
    if !path.is_absolute() || path.to_str()?.contains('/') {
        return None;
    }
    if path.file_name()?.eq_ignore_ascii_case("WinRAR.exe") {
        return path.parent().map(Path::to_owned);
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    Some(path.to_owned())
}

fn registered_winrar(key: &str, name: &str, view: u32) -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key = wide(OsStr::new(key));
    let name = wide(OsStr::new(name));
    let mut value = [0u16; 1024];
    let mut bytes = std::mem::size_of_val(&value) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | view,
            ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return None;
    }
    let end = value.iter().position(|&unit| unit == 0)?;
    winrar_directory(&String::from_utf16(&value[..end]).ok()?)
}

pub fn winrar() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY};
    let default = program_files().ok().map(|dir| dir.join("WinRAR"));
    let registered = [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY]
        .into_iter()
        .flat_map(|view| {
            [
                (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\WinRAR.exe",
                    "",
                ),
                (r"SOFTWARE\WinRAR", "exe64"),
                (r"SOFTWARE\WinRAR", "exe32"),
                (
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WinRAR archiver",
                    "InstallLocation",
                ),
            ]
            .into_iter()
            .filter_map(move |(key, name)| registered_winrar(key, name, view))
        });
    default
        .into_iter()
        .chain(registered)
        .find(|dir| rar_in(dir).is_ok())
}

struct Stage(PathBuf, bool);
impl Stage {
    fn new() -> io::Result<Self> {
        let parent = std::env::temp_dir();
        crate::version::validate_local_path(&parent)?;
        let random = ring::rand::SystemRandom::new();
        for _ in 0..16 {
            let mut nonce = [0u8; 16];
            ring::rand::SecureRandom::fill(&random, &mut nonce)
                .map_err(|_| io::Error::other("Không tạo được tên thư mục tạm."))?;
            let suffix: String = nonce.iter().map(|v| format!("{v:02x}")).collect();
            let path = parent.join(format!("RELAY-{suffix}"));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path, false)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Không tạo được thư mục tạm duy nhất.",
        ))
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.1 {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

struct VolumeSearch(*mut c_void);
impl Drop for VolumeSearch {
    fn drop(&mut self) {
        unsafe {
            FindVolumeClose(self.0);
        }
    }
}

struct Mounted {
    _handle: OwnedHandle,
    root: PathBuf,
}
impl Mounted {
    fn open(source: &Path) -> io::Result<Self> {
        let storage = VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_ISO,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let path = wide(source.as_os_str());
        let mut raw = ptr::null_mut();
        let status = unsafe {
            OpenVirtualDisk(
                &storage,
                path.as_ptr(),
                VIRTUAL_DISK_ACCESS_READ,
                OPEN_VIRTUAL_DISK_FLAG_NONE,
                ptr::null(),
                &mut raw,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let params = ATTACH_VIRTUAL_DISK_PARAMETERS {
            Version: ATTACH_VIRTUAL_DISK_VERSION_1,
            ..Default::default()
        };
        let status = unsafe {
            AttachVirtualDisk(
                handle.as_raw_handle(),
                ptr::null_mut(),
                ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
                    | ATTACH_VIRTUAL_DISK_FLAG_NO_SECURITY_DESCRIPTOR,
                0,
                &params,
                ptr::null(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut physical = [0u16; 512];
        let mut bytes = (physical.len() * size_of::<u16>()) as u32;
        let status = unsafe {
            GetVirtualDiskPhysicalPath(handle.as_raw_handle(), &mut bytes, physical.as_mut_ptr())
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let physical = OsString::from_wide(
            &physical[..physical
                .iter()
                .position(|v| *v == 0)
                .ok_or_else(|| invalid("Đường dẫn thiết bị ISO không hợp lệ."))?],
        );
        let target = device_number(&physical)?;
        let mut volume = [0u16; 512];
        let search = unsafe { FindFirstVolumeW(volume.as_mut_ptr(), volume.len() as u32) };
        if search == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _search = VolumeSearch(search);
        let mut found = None;
        loop {
            let len = volume
                .iter()
                .position(|v| *v == 0)
                .ok_or_else(|| invalid("Đường dẫn volume không hợp lệ."))?;
            if len > 1 {
                let raw_volume = OsString::from_wide(&volume[..len - 1]);
                if let Ok(number) = device_number(&raw_volume) {
                    if number.DeviceType == target.DeviceType
                        && number.DeviceNumber == target.DeviceNumber
                    {
                        if found
                            .replace(PathBuf::from(OsString::from_wide(&volume[..len])))
                            .is_some()
                        {
                            return Err(invalid("ISO chứa nhiều volume."));
                        }
                    }
                }
            }
            if unsafe { FindNextVolumeW(search, volume.as_mut_ptr(), volume.len() as u32) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                    return Err(error);
                }
                break;
            }
        }
        let volume = found.ok_or_else(|| invalid("Không tìm thấy volume ISO."))?;
        let volume = wide(volume.as_os_str());
        let mut required = 0u32;
        let mut paths = vec![0u16; 1024];
        if unsafe {
            GetVolumePathNamesForVolumeNameW(
                volume.as_ptr(),
                paths.as_mut_ptr(),
                paths.len() as u32,
                &mut required,
            )
        } == 0
        {
            if required as usize <= paths.len() {
                return Err(io::Error::last_os_error());
            }
            paths.resize(required as usize, 0);
            if unsafe {
                GetVolumePathNamesForVolumeNameW(
                    volume.as_ptr(),
                    paths.as_mut_ptr(),
                    paths.len() as u32,
                    &mut required,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        // WinRAR does not accept volume-GUID paths; use the one DOS drive root.
        let mut drives = paths.split(|unit| *unit == 0).filter(|part| {
            part.len() == 3
                && (part[0] as u8).is_ascii_alphabetic()
                && part[0] <= 127
                && part[1] == b':' as u16
                && part[2] == b'\\' as u16
        });
        let root = PathBuf::from(OsString::from_wide(
            drives
                .next()
                .ok_or_else(|| invalid("ISO không có ký tự ổ đĩa."))?,
        ));
        if drives.next().is_some() {
            return Err(invalid("ISO có nhiều ký tự ổ đĩa."));
        }
        Ok(Self {
            _handle: handle,
            root,
        })
    }
}

fn device_number(path: &OsStr) -> io::Result<STORAGE_DEVICE_NUMBER> {
    let path = wide(path);
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut number = STORAGE_DEVICE_NUMBER::default();
    let mut returned = 0;
    if unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            ptr::null(),
            0,
            (&mut number as *mut STORAGE_DEVICE_NUMBER).cast(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if returned < size_of::<STORAGE_DEVICE_NUMBER>() as u32 {
        return Err(invalid("Thông tin thiết bị ISO không đầy đủ."));
    }
    Ok(number)
}

fn regular(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("Tệp cài đặt không hợp lệ hoặc là liên kết."));
    }
    Ok(())
}

fn verify_tree(
    stage: &Path,
    expected: &BTreeMap<Name, Kind>,
    entry: &str,
) -> io::Result<Vec<File>> {
    let mut dirs = vec![stage.to_path_buf()];
    let mut files = BTreeSet::new();
    let mut locks = Vec::new();
    while let Some(directory) = dirs.pop() {
        for item in fs::read_dir(directory)? {
            let item = item?;
            let path = item.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(invalid("Thư mục tạm chứa reparse point."));
            }
            let relative = path
                .strip_prefix(stage)
                .map_err(|_| invalid("Đường dẫn trích xuất không hợp lệ."))?;
            let text = relative
                .to_str()
                .ok_or_else(|| invalid("Tên tệp trích xuất không hợp lệ."))?;
            if !crate::valid_archive_entry(text) {
                return Err(invalid("Tên tệp trích xuất không hợp lệ."));
            }
            let name = Name::new(text);
            let top = text.split(['/', '\\']).next().unwrap_or_default();
            if Name::new(top) != Name::new(entry) {
                return Err(invalid("Tệp trích xuất ngoài thư mục sản phẩm."));
            }
            if meta.is_dir() {
                if expected.get(&name) == Some(&Kind::File) {
                    return Err(invalid("Kiểu tệp trích xuất không khớp."));
                }
                dirs.push(path);
            } else if meta.is_file() && expected.get(&name) == Some(&Kind::File) {
                if !files.insert(name) {
                    return Err(invalid("Tệp trích xuất bị trùng."));
                }
                let file = OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(&path)?;
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    || info.nNumberOfLinks != 1
                {
                    return Err(invalid("Tệp trích xuất là liên kết hoặc reparse point."));
                }
                locks.push(file);
            } else {
                return Err(invalid("Thành phần trích xuất không có trong archive."));
            }
        }
    }
    if expected
        .iter()
        .any(|(name, kind)| *kind == Kind::File && !files.contains(name))
    {
        return Err(invalid("Trích xuất thiếu thành phần archive."));
    }
    Ok(locks)
}

pub struct Prepared {
    entry: PathBuf,
    folder: PathBuf,
    _file_locks: Vec<File>,
    _stage: Stage,
}

/// The caller must hold `trust::verified`'s read-only source handle throughout preparation.
pub fn prepare(product: &crate::Product, source: &Path, winrar: &Path) -> Result<Prepared> {
    let (entry, _, _) = product_details(product)?;
    crate::version::validate_local_path(source)?;
    if source.file_name() != Some(OsStr::new(product.filename)) {
        return Err(invalid("Tên gói cài đặt không khớp sản phẩm.").into());
    }
    regular(source)?;
    let rar = rar_in(winrar)?;
    let mount = if product.id == "Photoshop" {
        Some(Mounted::open(source)?)
    } else {
        None
    };
    let archive = match &mount {
        Some(mount) => {
            let stem = product
                .filename
                .strip_suffix(".iso")
                .ok_or_else(|| invalid("Tên ISO không hợp lệ."))?;
            let first = mount.root.join(format!("{stem}.part1.exe"));
            let second = mount.root.join(format!("{stem}.part2.rar"));
            regular(&first)?;
            regular(&second)?;
            // Volumes are sibling files in the signed, read-only image. Reject
            // reparse points before RAR can discover any additional part.
            for item in fs::read_dir(&mount.root)? {
                let item = item?;
                let meta = fs::symlink_metadata(item.path())?;
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    return Err(invalid("ISO chứa reparse point.").into());
                }
            }
            first
        }
        None => source.to_path_buf(),
    };
    let mut child = Command::new(&rar)
        .args(["lta", "-v", "-cfg-", "-scfr", "-c-", "-p-", "-idc"])
        .arg(&archive)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or_else(|| invalid("Không đọc được danh sách archive."))?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut output);
    if let Err(error) = read {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }
    if output.len() > 64 * 1024 * 1024 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(invalid("Danh sách archive quá lớn.").into());
    }
    if !child.wait()?.success() {
        return Err(invalid("Không thể liệt kê archive.").into());
    }
    let listing =
        std::str::from_utf8(&output).map_err(|_| invalid("Danh sách archive không phải UTF-8."))?;
    let members = validate_listing(listing, entry, mount.is_some())?;
    let stage = Stage::new()?;
    let mut destination = stage.0.as_os_str().to_os_string();
    destination.push("\\");
    let status = Command::new(&rar)
        .args(["x", "-cfg-", "-c-", "-p-", "-o-", "-ol-", "-ai", "-idq"])
        .arg(&archive)
        .arg(destination)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(invalid("Không thể giải nén archive.").into());
    }
    let folder = stage.0.join(entry);
    let executable = folder.join("AUTORUN.exe");
    regular(&executable)?;
    let locks = verify_tree(&stage.0, &members, entry)?;
    Ok(Prepared {
        entry: executable,
        folder,
        _file_locks: locks,
        _stage: stage,
    })
}

impl Prepared {
    /// Keep staged files when a child installer may still be running.
    pub fn retain(mut self) -> PathBuf {
        self._stage.1 = true;
        self._stage.0.clone()
    }

    pub fn run(&self) -> Result<()> {
        verify_entry(&self.entry)?;
        match Command::new(&self.entry).current_dir(&self.folder).status() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(io::Error::other(format!(
                "Trình cài kết thúc với mã {status}. Cài đặt chưa được xác nhận."
            ))
            .into()),
            Err(error) if error.raw_os_error() == Some(740) => {
                // ShellExecuteEx invokes the normal UAC prompt; it does not approve it.
                // A dedicated STA avoids changing the caller's COM apartment.
                let entry = self.entry.clone();
                let folder = self.folder.clone();
                std::thread::spawn(move || run_elevated(&entry, &folder))
                    .join()
                    .map_err(|_| io::Error::other("Không khởi động được trình cài."))??;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }
}

fn run_elevated(entry: &Path, folder: &Path) -> io::Result<()> {
    let status = unsafe {
        CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
    let _com = Com;
    let entry = wide(entry.as_os_str());
    let folder = wide(folder.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: entry.as_ptr(),
        lpDirectory: folder.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut request) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if request.hProcess.is_null() {
        return Err(invalid("Không lấy được tiến trình trình cài."));
    }
    let process = unsafe { OwnedHandle::from_raw_handle(request.hProcess) };
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut code = 0;
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if code != 0 {
        return Err(io::Error::other(format!(
            "Trình cài kết thúc với mã {code}. Cài đặt chưa được xác nhận."
        )));
    }
    Ok(())
}

fn verify_entry(path: &Path) -> io::Result<()> {
    crate::version::validate_local_path(path)?;
    regular(path)
}

fn version_strings(path: &Path) -> io::Result<Vec<(String, String)>> {
    let path = wide(path.as_os_str());
    let bytes = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), ptr::null_mut()) };
    if bytes == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut block = vec![0u32; (bytes as usize).div_ceil(4)];
    if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, bytes, block.as_mut_ptr().cast()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let query = |key: &str| -> Option<(*mut c_void, u32)> {
        let key = wide(OsStr::new(key));
        let mut out = ptr::null_mut();
        let mut len = 0;
        if unsafe { VerQueryValueW(block.as_ptr().cast(), key.as_ptr(), &mut out, &mut len) } == 0
            || out.is_null()
        {
            None
        } else {
            Some((out, len))
        }
    };
    let (translation, len) = query(r"\VarFileInfo\Translation")
        .ok_or_else(|| invalid("Thiếu bản dịch version resource."))?;
    if len == 0 || len % 4 != 0 {
        return Err(invalid("Bản dịch version resource không hợp lệ."));
    }
    let start = block.as_ptr() as usize;
    let end = start
        .checked_add(block.len() * size_of::<u32>())
        .ok_or_else(|| invalid("Version resource không hợp lệ."))?;
    let within = |ptr: *mut c_void, bytes: usize| {
        (ptr as usize) >= start
            && (ptr as usize)
                .checked_add(bytes)
                .is_some_and(|last| last <= end)
    };
    if !within(translation, len as usize) {
        return Err(invalid("Bản dịch version resource không hợp lệ."));
    }
    let mut versions = Vec::new();
    for index in 0..(len as usize / 4) {
        let pair = unsafe {
            (translation as *const u8)
                .add(index * 4)
                .cast::<[u16; 2]>()
                .read_unaligned()
        };
        let string = |name: &str| -> Option<String> {
            let key = format!(r"\StringFileInfo\{:04x}{:04x}\{name}", pair[0], pair[1]);
            let (value, len) = query(&key)?;
            if (value as usize) % std::mem::align_of::<u16>() != 0
                || !within(value, (len as usize).checked_mul(2)?)
            {
                return None;
            }
            let units = unsafe { std::slice::from_raw_parts(value.cast::<u16>(), len as usize) };
            String::from_utf16(units.strip_suffix(&[0]).unwrap_or(units)).ok()
        };
        if let (Some(name), Some(version)) = (string("ProductName"), string("ProductVersion")) {
            versions.push((name, version));
        }
    }
    Ok(versions)
}

pub fn installed(product: &crate::Product) -> Result<bool> {
    let (_, name, version) = product_details(product)?;
    if product.required.is_empty() {
        return Err(invalid("Thiếu đường dẫn executable sản phẩm.").into());
    }
    for path in &product.required {
        crate::version::validate_local_path(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta)
                if meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {
            }
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    let versions = match version_strings(&product.required[0]) {
        Ok(versions) => versions,
        Err(error)
            if error.kind() == io::ErrorKind::InvalidData
                || matches!(error.raw_os_error(), Some(193 | 1812..=1815)) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error.into()),
    };
    Ok(versions.iter().any(|(found, actual)| {
        found.eq_ignore_ascii_case(name)
            && actual.strip_prefix(version).is_some_and(|tail| {
                tail.is_empty()
                    || tail.starts_with('.')
                    || tail.chars().next().is_some_and(char::is_whitespace)
            })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "Archive: fixture.exe\nDetails: RAR 5, SFX\n";
    const REQUIRED: &str = "        Name: Fixture\\AUTORUN.exe\n        Type: File\n       Ratio: 100%\n\n        Name: Fixture\\install\\config.ini\n        Type: File\n       Ratio: 100%\n\n        Name: Fixture\\install\\products\\Driver.xml\n        Type: File\n       Ratio: 100%\n";

    #[test]
    fn winrar_locations_accept_custom_directories_and_executable_entries() {
        let expected = Path::new(r"D:\Tools Suite\WinRAR");
        for value in [
            r#""D:\Tools Suite\WinRAR\WinRAR.exe""#,
            r"D:\Tools Suite\WinRAR\",
            r"D:\Tools Suite\WinRAR\WinRAR.exe",
        ] {
            assert_eq!(winrar_directory(value).as_deref(), Some(expected));
        }
        for value in [
            "",
            "WinRAR.exe",
            r"Tools\WinRAR",
            r"D:\Apps\WinRAR.exe /foo",
            r"D:\Apps\Other.exe",
        ] {
            assert!(winrar_directory(value).is_none(), "{value}");
        }
        let dir = Stage::new().unwrap();
        assert!(rar_in(&dir.0).is_err());
        fs::write(dir.0.join("Rar.exe"), b"not an executable").unwrap();
        assert!(rar_in(&dir.0).is_err());
    }

    #[test]
    fn rejects_unsafe_archive_members() {
        let good = format!("{HEADER}{REQUIRED}");
        assert!(validate_listing(&good, "Fixture", false).is_ok());
        for extra in [
            "        Name: Fixture\\autorun.EXE\n        Type: File\n       Ratio: 100%\n",
            "        Name: Fixture\\..\\escape.exe\n        Type: File\n       Ratio: 100%\n",
            "        Name: Other\\file.exe\n        Type: File\n       Ratio: 100%\n",
            "        Name: Fixture\\link\n        Type: Symbolic link\n       Ratio: 100%\n",
            "        Name: Fixture\\link\n        Type: Hard link\n       Ratio: 100%\n",
            "        Name: STM\n        Type: NTFS alternate data stream\n       Ratio: 100%\n",
            "        Name: Fixture\\link\n        Type: NTFS junction point\n      Target: C:\\outside\n",
            "        Name: Fixture\\É.exe\n        Type: File\n       Ratio: 100%\n        Name: Fixture\\é.EXE\n        Type: File\n       Ratio: 100%\n",
            "        Name: fixture\\INSTALL\n        Type: File\n       Ratio: 100%\n",
        ] {
            assert!(
                validate_listing(&format!("{good}\n{extra}"), "Fixture", false).is_err(),
                "{extra}"
            );
        }
        assert!(validate_listing(HEADER, "Fixture", false).is_err());
    }

    #[test]
    fn retention_preserves_staging_for_unconfirmed_child() {
        let stage = Stage::new().unwrap();
        let entry = stage.0.join("AUTORUN.exe");
        fs::write(&entry, b"fixture").unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&entry)
            .unwrap();
        let prepared = Prepared {
            entry,
            folder: stage.0.clone(),
            _file_locks: vec![lock],
            _stage: stage,
        };
        let retained = prepared.retain();
        assert_eq!(fs::read(retained.join("AUTORUN.exe")).unwrap(), b"fixture");
        fs::remove_dir_all(retained).unwrap();
    }

    #[test]
    fn executable_without_version_resource_is_not_installed() {
        let stage = Stage::new().unwrap();
        let executable = stage.0.join("Photoshop.exe");
        fs::write(&executable, b"not an executable").unwrap();
        let mut product = crate::products(
            Path::new(r"C:\Program Files"),
            Path::new(r"C:\Program Files\Common Files"),
        )[0]
        .clone();
        product.required = vec![executable];
        assert!(!installed(&product).unwrap());
    }

    #[test]
    fn multipart_continuations_are_not_duplicate_files() {
        let listing = format!(
            "Archive: fixture.part1.exe\nDetails: RAR 5, SFX, volume 1\n        Name: Fixture\\AUTORUN.exe\n        Type: File\n       Ratio: -->\n\nArchive: fixture.part2.rar\nDetails: RAR 5, volume 2\n        Name: Fixture\\AUTORUN.exe\n        Type: File\n       Ratio: <--\n\n        Name: Fixture\\install\\config.ini\n        Type: File\n       Ratio: 100%\n\n        Name: Fixture\\install\\products\\Driver.xml\n        Type: File\n       Ratio: 100%\n"
        );
        assert!(validate_listing(&listing, "Fixture", true).is_ok());
        assert!(validate_listing(&listing, "Fixture", false).is_err());
        assert!(
            validate_listing(
                &listing.replace("Ratio: <--", "Ratio: 100%"),
                "Fixture",
                true
            )
            .is_err()
        );
        assert!(
            validate_listing(&listing.replace("volume 2", "volume 1"), "Fixture", true).is_err()
        );
    }
}
