fn main() {
    // Workaround for Arch Linux packaging quirk where /usr/lib/aws-lc/libcrypto.so
    // (from system aws-lc) shadows OpenSSL's /usr/lib/libcrypto.so when both rustls (aws-lc-sys)
    // and openssl-sys are linked in the same binary.
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        if Path::new("/usr/lib/aws-lc/libcrypto.so").exists()
            && Path::new("/usr/lib/libcrypto.so").exists()
        {
            println!("cargo:rustc-link-arg=-Wl,/usr/lib/libcrypto.so");
        }
    }
    tauri_build::build()
}
