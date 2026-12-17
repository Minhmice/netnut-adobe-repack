fn main() {
    #[cfg(windows)]
    {
        slint_build::compile("src/ui.slint").expect("compile RELAY UI");
        println!("cargo:rerun-if-changed=assets/relay.ico");
        println!("cargo:rerun-if-changed=relay.rc");
        embed_resource::compile_for("relay.rc", &["netnut-adobe-repack"], embed_resource::NONE)
            .manifest_required()
            .expect("compile RELAY icon");
    }
}
