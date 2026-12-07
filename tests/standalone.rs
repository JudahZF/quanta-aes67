//! Lambda takes this crate by git, so a dependency on a path or on another
//! git repository does not resolve there. The crate depends on crates.io only.

#[test]
fn every_dependency_comes_from_crates_io() {
    let manifest = include_str!("../Cargo.toml");
    for source in ["path =", "git ="] {
        assert!(
            !manifest.contains(source),
            "Cargo.toml has a `{source}` dependency"
        );
    }
}
