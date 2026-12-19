//! Offline single-player stand-in for the few Steamworks calls startup needs.
//!
//! `api_init` returns true. `is_steam_running` returns false.
//! `restart_app_if_necessary` returns false. There is no socket, no process
//! launch, and no ownership check. Online features are not implemented.

#[derive(Debug, Default)]
pub struct OfflineSteam {
    inited: bool,
    app_id: u32,
}

impl OfflineSteam {
    pub fn new(app_id: u32) -> Self {
        Self { inited: false, app_id }
    }

    pub fn api_init(&mut self) -> bool {
        self.inited = true;
        true
    }

    pub fn is_inited(&self) -> bool {
        self.inited
    }

    pub fn is_steam_running(&self) -> bool {
        false
    }

    pub fn restart_app_if_necessary(&self, _app_id: u32) -> bool {
        false
    }

    pub fn app_id(&self) -> u32 {
        self.app_id
    }

    pub fn network_enabled(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_succeeds_without_a_running_client() {
        let mut steam = OfflineSteam::new(0);
        assert!(steam.api_init());
        assert!(steam.is_inited());
        assert!(!steam.is_steam_running());
        assert!(!steam.restart_app_if_necessary(0));
        assert!(!steam.network_enabled());
    }
}
