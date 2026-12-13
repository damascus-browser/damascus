fn main() {
    println!("cargo:rerun-if-env-changed=GST_PLUGIN_SYSTEM_PATH_1_0");
    if let Ok(path) = std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0")
        && !path.trim().is_empty()
    {
        println!("cargo:rustc-env=SERVO_HOST_DEFAULT_GST_PLUGIN_PATH={path}");
    }
}
