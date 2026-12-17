use crate::desktop_windows;
use relay_inventory::{
    Product, download, firewall, setup,
    trust::{self, Package},
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::BTreeSet,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

pub type Result<T, E = Box<dyn Error + Send + Sync>> = std::result::Result<T, E>;

pub fn apps() -> io::Result<[Product; 4]> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesCommonX86};
    Ok(relay_inventory::products(
        &desktop_windows::known_folder(&FOLDERID_ProgramFiles)?,
        &desktop_windows::known_folder(&FOLDERID_ProgramFilesCommonX86)?,
    ))
}

fn exists(path: &Path) -> Result<bool> {
    relay_inventory::version::validate_local_path(path)?;
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(format!("Không phải tệp: {}", path.display()).into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn checked_paths(app: &Product) -> Result<Vec<&Path>> {
    let mut paths = Vec::new();
    for path in &app.required {
        if !exists(path)? {
            return Err(format!("Thiếu {}", path.display()).into());
        }
        paths.push(path.as_path());
    }
    for path in app.helpers.iter().chain(&app.shared) {
        if exists(path)? {
            paths.push(path.as_path());
        }
    }
    Ok(paths)
}

pub struct Status {
    pub installed: Option<bool>,
    pub gap: bool,
    pub label: String,
}

pub struct HelperStatus {
    pub group: &'static str,
    pub name: String,
    pub path: String,
    pub inbound: String,
    pub outbound: String,
}

pub struct Snapshot {
    pub statuses: Vec<Status>,
    pub helpers: Vec<HelperStatus>,
    pub count: usize,
    pub elapsed: std::time::Duration,
    pub problem: Option<String>,
    pub winrar: Option<PathBuf>,
}

pub fn scan(products: &[Product]) -> Result<Snapshot> {
    let start = Instant::now();
    let mut all = BTreeSet::new();
    let mut helper_rows = Vec::new();
    let mut statuses = Vec::new();
    let mut targets = Vec::new();
    let mut failures = Vec::new();
    for app in products {
        let verified = setup::installed(app);
        let (state, paths) = match verified {
            Ok(true) => match checked_paths(app) {
                Ok(paths) => (
                    Status {
                        installed: Some(true),
                        gap: false,
                        label: String::new(),
                    },
                    paths,
                ),
                Err(err) => (
                    Status {
                        installed: None,
                        gap: false,
                        label: err.to_string(),
                    },
                    Vec::new(),
                ),
            },
            Ok(false) => (
                Status {
                    installed: Some(false),
                    gap: false,
                    label: "Chưa cài đúng phiên bản".into(),
                },
                Vec::new(),
            ),
            Err(err) => (
                Status {
                    installed: None,
                    gap: false,
                    label: err.to_string(),
                },
                Vec::new(),
            ),
        };
        all.extend(paths.iter().copied());
        targets.push(paths);
        statuses.push(state);
    }
    let paths: Vec<_> = all.into_iter().collect();
    let active = if paths.is_empty() {
        Ok(Vec::new())
    } else {
        firewall::scan(&paths)
    };
    let gaps = match &active {
        Ok(gaps) => gaps.as_slice(),
        Err(err) => {
            failures.push(err.to_string());
            &[]
        }
    };
    for (status, app_paths) in statuses.iter_mut().zip(&targets) {
        if status.installed != Some(true) {
            continue;
        }
        if active.is_err() {
            status.label = "Đã cài · Chưa xác minh rule".into();
        } else {
            status.gap = gaps.iter().any(|gap| app_paths.contains(&gap.path));
            status.label = if status.gap {
                "Đã cài · Thiếu rule".into()
            } else {
                format!("Đã cài · {} tệp · Chặn hai chiều", app_paths.len())
            };
        }
    }
    let display = |path: &Path, direction| -> String {
        if active.is_err() || !paths.contains(&path) {
            return "Chưa xác minh".into();
        }
        let Some(gap) = gaps
            .iter()
            .find(|gap| gap.path == path && gap.direction == direction)
        else {
            return "Đã chặn".into();
        };
        let missing = [(1, "Domain"), (2, "Private"), (4, "Public")]
            .into_iter()
            .filter(|(bit, _)| gap.profiles & bit != 0)
            .map(|(_, name)| name)
            .collect::<Vec<_>>()
            .join(", ");
        format!("Thiếu {missing}")
    };
    let mut emitted = BTreeSet::new();
    for (owner, helpers) in products
        .iter()
        .map(|p| (p.name, p.helpers.as_slice()))
        .chain(
            products
                .first()
                .map(|p| ("Dùng chung", p.shared.as_slice())),
        )
    {
        let mut group = owner;
        for path in helpers {
            if !emitted.insert(path) {
                continue;
            }
            let (inbound, outbound) = match exists(path) {
                Ok(true) => (
                    display(path, firewall::Direction::Inbound),
                    display(path, firewall::Direction::Outbound),
                ),
                Ok(false) => ("Chưa có tệp".into(), "Chưa có tệp".into()),
                Err(_) => ("Không đọc được tệp".into(), "Không đọc được tệp".into()),
            };
            helper_rows.push(HelperStatus {
                group: std::mem::take(&mut group),
                name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                path: path.to_string_lossy().into_owned(),
                inbound,
                outbound,
            });
        }
    }
    let winrar = statuses
        .iter()
        .any(|s| s.installed == Some(false))
        .then(setup::winrar)
        .flatten();
    Ok(Snapshot {
        winrar,
        statuses,
        helpers: helper_rows,
        count: paths.len(),
        elapsed: start.elapsed(),
        problem: failures.pop(),
    })
}

struct Download {
    file: PathBuf,
    record: PathBuf,
}

fn download_path(product: &Product, package: &Package, create: bool) -> Result<Option<Download>> {
    let cache =
        desktop_windows::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)?
            .join("netnut-adobe-repack")
            .join("Downloads");
    let record = cache.join(format!("{}.job", package.hash));
    relay_inventory::version::validate_local_path(&record)?;
    let mut id = String::new();
    match File::open(&record) {
        Ok(file) => {
            file.take(33).read_to_string(&mut id)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            let mut random = [0u8; 16];
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| "Không tạo được thư mục riêng.")?;
            for byte in random {
                use std::fmt::Write;
                write!(id, "{byte:02x}")?;
            }
            fs::create_dir_all(&cache)?;
            fs::create_dir(cache.join(&id))?;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&record)?
                .write_all(id.as_bytes())?;
        }
        Err(err) => return Err(err.into()),
    }
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Phiên tải không hợp lệ.".into());
    }
    let file = cache.join(id).join(product.filename);
    relay_inventory::version::validate_local_path(&file)?;
    Ok(Some(Download { file, record }))
}

impl Download {
    fn cleanup(self, package: &Package) -> Result<()> {
        if !self.file.try_exists()? {
            return Ok(());
        }
        relay_inventory::version::validate_local_path(&self.record)?;
        trust::verified(package, &self.file)?;
        fs::remove_file(&self.file)?;
        fs::remove_file(self.record)?;
        fs::remove_dir(self.file.parent().expect("owned cache subfolder"))?;
        Ok(())
    }
}

pub fn repair_worker(id: &str, root: PathBuf) -> Result<()> {
    let mut target = apps()?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or("Ứng dụng không hợp lệ.")?;
    target.set_root(root)?;
    if !setup::installed(&target)? {
        return Err("Không xác minh được ứng dụng đã cài.".into());
    }
    let paths = checked_paths(&target)?;
    if !firewall::repair(&paths)?.is_empty() {
        return Err("Chưa đủ rule hai chiều.".into());
    }
    Ok(())
}

pub struct Progress {
    pub stage: String,
    pub detail: String,
    pub ratio: f32,
    pub log: bool,
}

pub fn run(
    products: &[(usize, bool)],
    winrar: Option<&Path>,
    repair_only: bool,
    apps: &[Product],
    cancel: Arc<AtomicBool>,
    update: impl Fn(Progress),
    confirm_install: impl Fn(&Product) -> bool,
) -> Result<()> {
    let catalog_result = trust::load_catalog(apps);
    let ensure_running = || {
        if cancel.load(Ordering::Relaxed) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Đã dừng tại bước an toàn.",
            ))
        } else {
            Ok(())
        }
    };
    let count = products.len();
    for (i, &(index, allow_install)) in products.iter().enumerate() {
        let product = &apps[index];
        let publish = |stage: &str, detail: String, ratio: f32, log: bool| {
            update(Progress {
                stage: format!("{}/{}  /  {}", i + 1, count, stage),
                detail,
                ratio,
                log,
            })
        };
        ensure_running()?;
        publish("Kiểm tra", product.name.into(), 0.0, true);
        let package = catalog_result
            .as_ref()
            .ok()
            .and_then(|packages| packages.iter().find(|pkg| pkg.id == product.id));
        let mut owned = None;
        if !setup::installed(product)? {
            if !allow_install || repair_only {
                return Err("Ứng dụng đã thay đổi. Quét lại trước khi cài đặt.".into());
            }
            if let Err(err) = &catalog_result {
                return Err(format!("Không đọc được danh mục tải: {err}").into());
            }
            let package = package.ok_or("Chưa có nguồn tải đã ký cho ứng dụng này.")?;
            let path = download_path(product, package, true)?.ok_or("Không tạo được phiên tải.")?;
            download::fetch(package, &path.file, &cancel, |received, total, rate| {
                let detail = if rate > 0.0 {
                    format!(
                        "{:.2} / {:.2} GiB · {:.1} MiB/s · Còn ~{:.0} giây",
                        received as f64 / 1073741824.0,
                        total as f64 / 1073741824.0,
                        rate / 1048576.0,
                        (total - received) as f64 / rate
                    )
                } else {
                    product.name.into()
                };
                publish(
                    if rate > 0.0 {
                        "Đang tải"
                    } else {
                        "Kiểm tra SHA-256"
                    },
                    detail,
                    0.72 * received as f32 / total as f32,
                    false,
                );
            })?;
            ensure_running()?;
            publish(
                "Chuẩn bị bộ cài",
                product.root.display().to_string(),
                0.76,
                true,
            );
            let verification = trust::verified(package, &path.file)?;
            let prepared = setup::prepare(
                product,
                &path.file,
                winrar.ok_or("Chưa chọn thư mục WinRAR.")?,
            )?;
            ensure_running()?;
            publish(
                "Đang cài",
                format!("Chọn đúng thư mục: {}", product.root.display()),
                0.8,
                true,
            );
            if let Err(error) = prepared.run() {
                let staging = prepared.retain();
                return Err(
                    format!("{error} Giữ bộ cài và staging tại {}.", staging.display()).into(),
                );
            }
            if !confirm_install(product) {
                let staging = prepared.retain();
                return Err(format!(
                    "Chưa xác nhận cài đặt. Giữ bộ cài và staging tại {}.",
                    staging.display()
                )
                .into());
            }
            if !setup::installed(product)? {
                return Err("Không tìm thấy ứng dụng đúng phiên bản ở đích đã chọn.".into());
            }
            drop(prepared);
            drop(verification);
            owned = Some(path);
        } else if !repair_only && let Some(package) = package {
            owned = download_path(product, package, false)?;
        }
        // Complete protection for the current installation before honoring a queue stop.
        let paths = checked_paths(product)?;
        if !firewall::scan(&paths)?.is_empty() {
            publish(
                "Bổ sung rule",
                "Windows có thể yêu cầu quyền quản trị.".into(),
                0.9,
                true,
            );
            desktop_windows::elevated_repair(product.id, &product.root)?;
            if !firewall::scan(&paths)?.is_empty() {
                return Err("Chưa xác minh đủ rule; giữ nguyên bộ cài.".into());
            }
        }
        if let (Some(path), Some(package)) = (owned, package) {
            path.cleanup(package)?;
        }
        publish(
            "Đã xử lý",
            format!("{} · Đã xác minh hai chiều", product.name),
            1.0,
            true,
        );
    }
    Ok(())
}
