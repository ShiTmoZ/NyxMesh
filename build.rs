use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(embedded_wintun)");
    println!("cargo:rerun-if-env-changed=NYXMESH_EMBED_WINTUN");

    if env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }

    if let Ok(src) = env::var("NYXMESH_EMBED_WINTUN") {
        let src_path = Path::new(&src);
        if src_path.is_file() {
            println!("cargo:rerun-if-changed={}", src_path.display());
            let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by Cargo"));
            let dest = out_dir.join("wintun.dll");
            std::fs::copy(src_path, &dest)
                .expect("failed to copy NYXMESH_EMBED_WINTUN into OUT_DIR");
            println!("cargo:rustc-cfg=embedded_wintun");
        } else {
            panic!(
                "NYXMESH_EMBED_WINTUN points to missing file: {}",
                src_path.display()
            );
        }
    }
}
