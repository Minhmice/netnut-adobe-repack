fn main() -> std::io::Result<()> {
    use std::{env, io, path::PathBuf};
    let folder = |name| {
        env::var_os(name)
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Missing {name}")))
    };
    let program = folder("ProgramFiles")?;
    let common = folder("CommonProgramFiles(x86)").or_else(|_| folder("CommonProgramFiles"))?;
    let products = relay_inventory::products(&program, &common);
    for app in &products {
        match relay_inventory::version::product_version(&app.required[0]) {
            Ok([a, b, c, d]) => println!("{}: {a}.{b}.{c}.{d}", app.id),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                println!("{}: not installed", app.id)
            }
            Err(error) => return Err(error),
        }
    }
    let paths: std::collections::BTreeSet<_> = products
        .iter()
        .flat_map(|app| app.required.iter().chain(&app.helpers).chain(&app.shared))
        .filter(|path| path.is_file())
        .map(|path| path.as_path())
        .collect();
    let paths: Vec<_> = paths.into_iter().collect();
    let start = std::time::Instant::now();
    let gaps = relay_inventory::firewall::scan(&paths)
        .map_err(|error| io::Error::other(error.to_string()))?;
    println!(
        "ActiveStore inventory: {} paths, {} gaps, {:?}",
        paths.len(),
        gaps.len(),
        start.elapsed()
    );
    for gap in gaps {
        println!("{gap:?}");
    }
    Ok(())
}
