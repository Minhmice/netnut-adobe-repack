use relay_inventory::{
    firewall::{Direction, Rule, coverage_gaps},
    products,
};
use std::{collections::HashSet, path::Path};

#[test]
fn rejects_same_size_file_with_wrong_hash() {
    use relay_inventory::trust::{Package, verified};
    use std::{fs, io::Read};
    let path = std::env::temp_dir().join(format!("relay-rust-verified-{}.bin", std::process::id()));
    fs::write(&path, b"abc").unwrap();
    let mut package = Package {
        id: "Photoshop".into(),
        version: "28.0.1.8".into(),
        drive_id: String::new(),
        size: 3,
        hash: "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".into(),
        resource_key: None,
    };
    let mut actual = Vec::new();
    verified(&package, &path)
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, b"abc");
    package.hash.replace_range(..1, "0");
    let rejected = verified(&package, &path).unwrap_err().kind();
    fs::remove_file(&path).unwrap();
    assert_eq!(rejected, std::io::ErrorKind::InvalidData);
}

#[test]
fn embedded_downloads_cover_each_product_once() {
    let apps = products(Path::new(""), Path::new(""));
    let packages = relay_inventory::trust::load_catalog(&apps).unwrap();
    let ids: HashSet<_> = packages.iter().map(|p| &p.drive_id).collect();
    assert_eq!(ids.len(), apps.len());
    for app in apps {
        assert!(packages.iter().any(|p| p.id == app.id));
    }
}

#[test]
fn rejects_unsigned_catalog() {
    let apps = products(Path::new(""), Path::new(""));
    let catalog = br#"{"Data":"W10=","Signature":"AA=="}"#;
    assert_eq!(
        relay_inventory::trust::verify_catalog(catalog, &apps),
        Err("Chữ ký không hợp lệ.")
    );
}

#[test]
fn archive_paths_cannot_escape_or_alias_windows_devices() {
    use relay_inventory::valid_archive_entry;
    for name in ["Photoshop2027/AUTORUN.exe", "Photoshop2027/"] {
        assert!(valid_archive_entry(name), "{name}");
    }
    for name in [
        "../AUTORUN.exe",
        r"C:\AUTORUN.exe",
        "a//b",
        "NUL.txt",
        "a/COM¹.log",
        "a/file:stream",
        "a/dir. /b",
        "a/../b",
        "a//",
        "a/CON .txt",
    ] {
        assert!(!valid_archive_entry(name), "{name}");
    }
}

#[test]
fn combines_profiles_but_ignores_restricted_rules() {
    let path = Path::new(r"C:\Apps\Photoshop.exe");
    let rule = |direction, profiles, unrestricted| Rule {
        path,
        direction,
        profiles,
        unrestricted,
    };
    let gaps = coverage_gaps(
        &[path],
        &[
            rule(Direction::Inbound, 1, true),
            rule(Direction::Inbound, 6, true),
            rule(Direction::Outbound, 2, true),
            rule(Direction::Outbound, 7, false),
        ],
    );
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].direction, Direction::Outbound);
    assert_eq!(gaps[0].profiles, 5);
}

#[test]
fn matches_relay_firewall_inventory() {
    let products = products(
        Path::new(r"C:\Program Files"),
        Path::new(r"C:\Program Files (x86)\Common Files"),
    );
    assert_eq!(
        products.iter().map(|p| p.id).collect::<Vec<_>>(),
        ["Photoshop", "Illustrator", "Premiere", "AfterEffects"]
    );
    assert!(products[3].required[1].ends_with(r"Support Files\aerender.exe"));
    assert!(
        products[0]
            .helpers
            .iter()
            .any(|p| p.ends_with(r"Required\CEP\CEPHtmlEngine\CEPHtmlEngine.exe"))
    );
    assert!(
        products[2]
            .helpers
            .iter()
            .any(|p| p.ends_with("FrameioHelper.exe"))
    );
    let unique: HashSet<_> = products
        .iter()
        .flat_map(|p| p.required.iter().chain(&p.helpers).chain(&p.shared))
        .collect();
    assert_eq!(unique.len(), 26);
}
