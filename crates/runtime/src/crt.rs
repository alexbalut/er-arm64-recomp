//! CRT startup hook.
//!
//! Records the image's TLS callback addresses and then calls the host `main`
//! closure. Guest callback bytes are not executed.

use crate::loader::MappedImage;
use crate::teb;

#[derive(Debug)]
pub struct Startup {
    pub tls_callbacks: Vec<u64>,
    pub guest_tls_executed: bool,
    pub exit_code: i32,
}

pub fn startup(image: &MappedImage, main: impl FnOnce() -> i32) -> Startup {
    let _ = teb::with_current(|current| current.self_va);
    Startup {
        tls_callbacks: image.tls_callbacks.clone(),
        guest_tls_executed: false,
        exit_code: main(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{demo_image, load};

    #[test]
    fn startup_records_callbacks_and_runs_main() {
        let image = load(&demo_image(), None).unwrap();
        let started = startup(&image, || 42);
        assert_eq!(started.exit_code, 42);
        assert!(!started.guest_tls_executed);
        assert_eq!(started.tls_callbacks, image.tls_callbacks);
        assert_eq!(started.tls_callbacks.len(), 1);
    }
}
