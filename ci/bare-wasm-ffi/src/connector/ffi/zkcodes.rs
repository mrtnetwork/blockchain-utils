/// API version (legacy `Version()` answered 1).
pub const ZK_API_VERSION: u32 = 1;
/// API version.
#[no_mangle]
pub extern "C" fn bu_zk_version() -> u32 {
    ZK_API_VERSION
}
/// Backend interface version (see `connector::BU_BUILD_VERSION`).
#[no_mangle]
pub extern "C" fn bu_build_version() -> u32 {
    crate::connector::BU_BUILD_VERSION
}
/// Cargo feature bitmask of this `.so` (see `connector::build_features`).
#[no_mangle]
pub extern "C" fn bu_build_features() -> u32 {
    crate::connector::build_features()
}
