use crate::trust::{Package, matching_file};
use reqwest::{StatusCode, Url, blocking::Client, header, redirect::Policy};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

type Result<T, E = Box<dyn Error + Send + Sync>> = std::result::Result<T, E>;

fn allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some("drive.google.com" | "drive.usercontent.google.com")
        )
}

fn strong_tag(tag: &str) -> bool {
    tag.len() >= 2
        && tag.starts_with('"')
        && tag.ends_with('"')
        && tag[1..tag.len() - 1]
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b))
}

// Destination must be in RELAY's own download directory, not a user-selected filename.
pub fn fetch(
    package: &Package,
    destination: &Path,
    cancel: &AtomicBool,
    progress: impl Fn(u64, u64, f64),
) -> Result<()> {
    let client = Client::builder()
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() <= 5 && allowed(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("Drive redirect rejected")
            }
        }))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .build()?;
    let mut url = Url::parse("https://drive.usercontent.google.com/download")?;
    url.query_pairs_mut()
        .append_pair("id", &package.drive_id)
        .append_pair("export", "download")
        .append_pair("confirm", "t");
    if let Some(key) = &package.resource_key {
        url.query_pairs_mut().append_pair("resourcekey", key);
    }
    fetch_from(&client, url, package, destination, cancel, progress)
}

fn fetch_from(
    client: &Client,
    url: Url,
    package: &Package,
    destination: &Path,
    cancel: &AtomicBool,
    progress: impl Fn(u64, u64, f64),
) -> Result<()> {
    let partial = destination.with_extension("partial");
    let validator = destination.with_extension("etag");
    #[cfg(windows)]
    for path in [destination, partial.as_path(), validator.as_path()] {
        crate::version::validate_local_path(path)?;
    }
    let interrupted = || io::Error::new(io::ErrorKind::Interrupted, "Đã hủy tải.");
    if cancel.load(Ordering::Relaxed) {
        return Err(interrupted().into());
    }
    if destination.try_exists()? {
        if matching_file(package, destination)?.is_some() {
            return Ok(());
        }
        fs::remove_file(destination)?;
    }
    let publish = || -> io::Result<()> {
        if cancel.load(Ordering::Relaxed) {
            return Err(interrupted());
        }
        fs::hard_link(&partial, destination)?;
        fs::remove_file(&partial)?;
        fs::remove_file(&validator).or_else(ignore_missing)
    };
    let mut start = match fs::metadata(&partial) {
        Ok(info) => info.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    if start == package.size {
        progress(start, package.size, 0.0);
        if matching_file(package, &partial)?.is_some() {
            return Ok(publish()?);
        }
        fs::remove_file(&partial)?;
        fs::remove_file(&validator).or_else(ignore_missing)?;
        start = 0;
    }
    let tag = match fs::metadata(&validator) {
        Ok(info) if info.len() <= 512 => fs::read_to_string(&validator)
            .ok()
            .filter(|s| strong_tag(s)),
        _ => None,
    };
    if start > package.size || tag.is_none() {
        start = 0;
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(interrupted().into());
    }
    let mut request = client.get(url).header(header::ACCEPT_ENCODING, "identity");
    if start != 0 {
        request = request
            .header(header::RANGE, format!("bytes={start}-"))
            .header(header::IF_RANGE, tag.as_deref().unwrap());
    }
    let mut response = request.send().map_err(|e| e.without_url())?;
    let headers = response.headers();
    let header_text = |key| headers.get(key).and_then(|value| value.to_str().ok());
    let etag = header_text(header::ETAG).filter(|s| strong_tag(s));
    if header_text(header::CONTENT_TYPE).is_some_and(|s| {
        let s = s.to_ascii_lowercase();
        s.starts_with("text/") || s.starts_with("application/json")
    }) {
        return Err("Drive trả trang web thay vì bộ cài.".into());
    }
    match response.status() {
        StatusCode::OK => start = 0,
        StatusCode::PARTIAL_CONTENT
            if start != 0
                && etag == tag.as_deref()
                && header_text(header::CONTENT_RANGE)
                    == Some(
                        format!("bytes {start}-{}/{}", package.size - 1, package.size).as_str(),
                    ) => {}
        StatusCode::PARTIAL_CONTENT => {
            fs::remove_file(&validator).or_else(ignore_missing)?;
            return Err("Phản hồi tải tiếp không hợp lệ.".into());
        }
        status => return Err(format!("Drive trả HTTP {status}.").into()),
    }
    if response
        .content_length()
        .is_some_and(|len| len > package.size - start)
    {
        return Err("Dung lượng vượt danh mục.".into());
    }
    #[cfg(windows)]
    check_space(destination, package.size - start)?;
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&partial)?;
    output.set_len(start)?;
    output.seek(SeekFrom::Start(start))?;
    if let Some(etag) = etag {
        fs::write(&validator, etag)?;
    } else {
        fs::remove_file(&validator).or_else(ignore_missing)?;
    }
    let mut received = start;
    let clock = Instant::now();
    let mut last = None;
    let mut buffer = [0; 65536];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(interrupted().into());
        }
        let count = response.read(&mut buffer).map_err(|error| {
            io::Error::new(
                error.kind(),
                "Kết nối tải bị gián đoạn. Thử lại để tiếp tục.",
            )
        })?;
        if count == 0 {
            break;
        }
        if count as u64 > package.size - received {
            return Err("Dung lượng vượt danh mục.".into());
        }
        output.write_all(&buffer[..count])?;
        received += count as u64;
        if last.is_none_or(|at: Instant| at.elapsed() >= Duration::from_millis(200)) {
            progress(
                received,
                package.size,
                (received - start) as f64 / clock.elapsed().as_secs_f64().max(0.01),
            );
            last = Some(Instant::now());
        }
    }
    drop(output);
    if cancel.load(Ordering::Relaxed) {
        return Err(interrupted().into());
    }
    if received != package.size {
        return Err("Tải chưa đủ. Thử lại để tiếp tục.".into());
    }
    progress(received, package.size, 0.0);
    if matching_file(package, &partial)?.is_none() {
        fs::remove_file(&validator).or_else(ignore_missing)?;
        fs::remove_file(&partial)?;
        return Err("Kích thước hoặc SHA-256 không khớp.".into());
    }
    Ok(publish()?)
}

#[cfg(windows)]
fn check_space(path: &Path, needed: u64) -> io::Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent: Vec<u16> = parent.as_os_str().encode_wide().chain([0]).collect();
    let mut available = 0;
    // The directory string and output pointer stay valid for this synchronous call.
    if unsafe {
        GetDiskFreeSpaceExW(
            parent.as_ptr(),
            &mut available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if available < needed {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!("Cần {needed} byte trống; hiện còn {available} byte."),
        ));
    }
    Ok(())
}

fn ignore_missing(error: io::Error) -> io::Result<()> {
    if error.kind() == io::ErrorKind::NotFound {
        Ok(())
    } else {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_complete_partial_and_corrupt_cache() {
        use std::{net::TcpListener, thread};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "netnut-cache-{}-{}",
            std::process::id(),
            addr.port()
        ));
        fs::create_dir(&dir).unwrap();
        let dest = dir.join("setup.exe");
        let partial = dest.with_extension("partial");
        let tag = dest.with_extension("etag");
        let p = Package {
            id: "Photoshop".into(),
            version: "28.0.1.8".into(),
            drive_id: String::new(),
            size: 3,
            hash: "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into(),
            resource_key: None,
        };
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let cancel = AtomicBool::new(true);
        let fetch = || fetch_from(&client, url.clone(), &p, &dest, &cancel, |_, _, _| {});
        fs::write(&partial, b"abc").unwrap();
        assert!(fetch().unwrap_err().to_string().contains("hủy"));
        assert_eq!(fs::read(&partial).unwrap(), b"abc");
        cancel.store(false, Ordering::Relaxed);
        // No server is accepting requests yet: both recoveries must be entirely local.
        fetch().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(!partial.exists());
        fs::write(&dest, b"xyz").unwrap();
        fs::write(&partial, b"abc").unwrap();
        fs::write(&tag, b"\"v1\"").unwrap();
        fetch().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(!partial.exists() && !tag.exists());
        let worker = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                assert!(
                    !String::from_utf8(request)
                        .unwrap()
                        .to_lowercase()
                        .contains("range:")
                );
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
                    )
                    .unwrap();
            }
        });
        for damaged in [b"xy".as_slice(), b"xyz"] {
            fs::write(&dest, damaged).unwrap();
            fetch().unwrap();
            assert_eq!(fs::read(&dest).unwrap(), b"abc");
        }
        fs::remove_file(&dest).unwrap();
        fs::write(&partial, b"xyz").unwrap();
        fs::write(&tag, b"\"v1\"").unwrap();
        fetch().unwrap();
        worker.join().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(!partial.exists() && !tag.exists());
        fs::remove_file(&dest).unwrap();
        fs::create_dir(&dest).unwrap();
        assert!(fetch().is_err());
        assert!(dest.is_dir());
        fs::remove_dir(&dest).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn resumes_interrupted_download_and_rejects_wrong_digest() {
        use std::{net::TcpListener, path::PathBuf, thread};
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let root = Scratch(std::env::temp_dir().join(format!(
            "relay-resume-{}-{}",
            std::process::id(),
            addr.port()
        )));
        fs::create_dir(&root.0).unwrap();
        let dest = root.0.join("data.exe");
        let worker = thread::spawn(move || {
            for (i, response) in [
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nETag: \"v1\"\r\nConnection: close\r\n\r\na",
                "HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 1-2/3\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nbc",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nxyz",
            ].into_iter().enumerate() {
                let (mut sock, _) = server.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") { let mut b=[0]; sock.read_exact(&mut b).unwrap(); req.push(b[0]); }
                let req = String::from_utf8(req).unwrap().to_ascii_lowercase();
                assert_eq!(req.contains("range: bytes=1-"), i == 1);
                assert_eq!(req.contains("if-range: \"v1\""), i == 1);
                sock.write_all(response.as_bytes()).unwrap();
            }
        });
        let p = Package {
            id: "Photoshop".into(),
            version: "28.0.1.8".into(),
            drive_id: String::new(),
            size: 3,
            hash: "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into(),
            resource_key: None,
        };
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = Url::parse(&format!("http://{addr}/")).unwrap();
        let cancelled = AtomicBool::new(true);
        assert!(
            fetch_from(&client, url.clone(), &p, &dest, &cancelled, |_, _, _| {})
                .unwrap_err()
                .to_string()
                .contains("hủy")
        );
        cancelled.store(false, Ordering::Relaxed);
        assert!(fetch_from(&client, url.clone(), &p, &dest, &cancelled, |_, _, _| {}).is_err());
        assert_eq!(fs::read(dest.with_extension("partial")).unwrap(), b"a");
        fetch_from(&client, url.clone(), &p, &dest, &cancelled, |_, _, _| {}).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(!dest.with_extension("partial").exists());
        assert!(!dest.with_extension("etag").exists());
        let other = root.0.join("wrong.exe");
        assert!(
            fetch_from(&client, url, &p, &other, &cancelled, |_, _, _| {})
                .unwrap_err()
                .to_string()
                .contains("SHA-256")
        );
        assert!(!other.exists());
        assert!(!other.with_extension("partial").exists());
        worker.join().unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn rejects_download_larger_than_free_space() {
        let destination = std::env::temp_dir().join("relay-space-check.exe");
        assert_eq!(
            check_space(&destination, u64::MAX).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        check_space(&destination, 0).unwrap();
    }
    #[test]
    fn only_accepts_google_drive_https_endpoints() {
        for url in [
            "http://drive.google.com",
            "https://drive.google.com.example.org",
            "https://user@drive.google.com",
            "https://drive.google.com:444",
        ] {
            assert!(!allowed(&Url::parse(url).unwrap()), "{url}");
        }
        assert!(allowed(
            &Url::parse("https://drive.usercontent.google.com/download").unwrap()
        ));
    }
    #[test]
    fn resume_requires_a_strong_validator() {
        assert!(strong_tag("\"file-v1\""));
        for tag in ["W/\"file-v1\"", "*", "\"a\"b\"", "\"a\n\""] {
            assert!(!strong_tag(tag));
        }
    }
}
