//! Lambda takes this crate by git, so a dependency on a path or on another
//! git repository does not resolve there. Every package in `Cargo.lock`,
//! direct or not, except this crate, comes from crates.io.

const CRATES_IO: &str = "source = \"registry+https://github.com/rust-lang/crates.io-index\"";

#[test]
fn every_dependency_comes_from_crates_io() {
    let lock = include_str!("../Cargo.lock");
    for package in lock.split("[[package]]").skip(1) {
        let name = package
            .lines()
            .find_map(|line| line.strip_prefix("name = "))
            .unwrap_or_default();
        if name != "\"quanta-aes67\"" {
            assert!(
                package.contains(CRATES_IO),
                "{name} does not come from crates.io"
            );
        }
    }
}
