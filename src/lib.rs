use std::path::{Path, PathBuf};

pub mod download;
pub mod firewall;
#[cfg(windows)]
pub mod setup;
pub mod trust;
#[cfg(windows)]
pub mod version;

pub fn valid_archive_entry(name: &str) -> bool {
    if name
        .chars()
        .any(|c| c.is_control() || ":<>\"|?*".contains(c))
    {
        return false;
    }
    let name = name.strip_suffix(['/', '\\']).unwrap_or(name);
    name.split(['/', '\\']).all(|part| {
        if part.is_empty() || part.ends_with([' ', '.']) {
            return false;
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ');
        let stem = stem.to_ascii_uppercase();
        !matches!(
            stem.as_str(),
            "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
        ) && !matches!(
            stem.strip_prefix("COM")
                .or_else(|| stem.strip_prefix("LPT")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
    })
}

#[derive(Clone, Debug)]
pub struct Product {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub filename: &'static str,
    pub root: PathBuf,
    pub required: Vec<PathBuf>,
    pub helpers: Vec<PathBuf>,
    pub shared: Vec<PathBuf>,
}

impl Product {
    #[cfg(windows)]
    pub fn set_root(&mut self, root: PathBuf) -> std::io::Result<()> {
        version::validate_local_path(&root)?;
        if root.parent().is_none() {
            return Err(std::io::Error::other("Không dùng thư mục gốc ổ đĩa."));
        }
        for path in self.required.iter_mut().chain(&mut self.helpers) {
            *path = root.join(
                path.strip_prefix(&self.root)
                    .expect("product-relative path"),
            );
        }
        self.root = root;
        Ok(())
    }
}
pub fn products(program_files: &Path, common_files: &Path) -> [Product; 4] {
    let common = common_files.join("Adobe");
    let shared = [
        r"Adobe Desktop Common\HDBox\CRLogTransport.exe",
        r"Adobe Desktop Common\HDBox\CRWindowsClientService.exe",
        r"Adobe Desktop Common\HDBox\Adobe Update Helper.exe",
        r"Adobe Desktop Common\IPCBox\CRLogTransport.exe",
        r"Adobe Desktop Common\IPCBox\CRWindowsClientService.exe",
        r"Adobe Desktop Common\IPCBox\AdobeIPCBroker.exe",
        r"OOBE\PDApp\IPC\AdobeIPCBroker.exe",
    ]
    .map(|path| common.join(path));
    [
        (
            "Photoshop",
            "Photoshop",
            "28.0.1.8",
            "Adobe.Photoshop.2027.v28.0.1.8.iso",
            "",
            "Photoshop.exe",
        ),
        (
            "Illustrator",
            "Illustrator",
            "31.0.1.8",
            "Adobe.Illustrator.2027.v31.0.1.8.exe",
            r"Support Files\Contents\Windows",
            "Illustrator.exe",
        ),
        (
            "Premiere",
            "Premiere Pro",
            "27.0.1.7",
            "Adobe.Premiere.Pro.2027.v27.0.1.7.exe",
            "",
            "Adobe Premiere Pro.exe",
        ),
        (
            "AfterEffects",
            "After Effects",
            "27.0.1.10",
            "Adobe.After.Effects.2027.v27.0.1.10.exe",
            "Support Files",
            "AfterFX.exe",
        ),
    ]
    .map(|(id, name, version, filename, subdir, executable)| {
        let root = program_files
            .join("Adobe")
            .join(format!("Adobe {name} 2027"));
        let bin = root.join(subdir);
        let mut required = vec![bin.join(executable)];
        if id == "AfterEffects" {
            required.push(bin.join("aerender.exe"));
        }
        let cep = if id == "Photoshop" {
            bin.join(r"Required\CEP")
        } else {
            bin.clone()
        };
        let mut helpers = vec![cep.join(r"CEPHtmlEngine\CEPHtmlEngine.exe")];
        match id {
            "Photoshop" => helpers.extend(
                [
                    "Adobe Crash Processor.exe",
                    "CRLogTransport.exe",
                    "CRWindowsClientService.exe",
                    "LogTransport2.exe",
                    "node.exe",
                ]
                .map(|path| bin.join(path)),
            ),
            "Premiere" | "AfterEffects" => {
                let plugins = if id == "Premiere" {
                    r"PlugIns\(AfterEffectsLib)"
                } else {
                    "Plug-ins"
                };
                helpers.push(bin.join("TeamProjectsLocalHub.exe"));
                helpers.push(
                    bin.join(plugins)
                        .join(r"Effects\mochaAE\Resources\mochaui\bin\crashpad_handler.exe"),
                );
                if id == "Premiere" {
                    helpers
                        .push(bin.join(r"CEP\extensions\com.adobe.frameio\bin\FrameioHelper.exe"));
                }
            }
            _ => {}
        }
        Product {
            id,
            name,
            version,
            filename,
            root,
            required,
            helpers,
            shared: shared.to_vec(),
        }
    })
}
