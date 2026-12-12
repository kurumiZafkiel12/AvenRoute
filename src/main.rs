mod target;
mod redir;
#[cfg(feature="full")]
include!("full.rs");
#[cfg(all(feature="lite", not(feature="full")))]
include!("lite.rs");
#[cfg(not(any(feature="full",feature="lite")))]
compile_error!("Select full or lite");
