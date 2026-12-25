fn main() {
    // Generates the cxx bridge glue for the `#[cxx::bridge]` module in lib.rs.
    let _ = cxx_build::bridge("src/lib.rs");
    println!("cargo:rerun-if-changed=src");
}
