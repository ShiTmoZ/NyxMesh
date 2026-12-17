use anyhow::Result;
use std::net::SocketAddr;
use tracing::info;

const BYPASS_LIST: &str = "localhost;127.*;10.*;192.168.*;172.16.*;*.ir;<local>";

/// RAII guard that enables OS HTTP system proxy and automatically restores previous settings on drop.
pub struct SystemProxyGuard {
    #[cfg(windows)]
    prev_enable: u32,
    #[cfg(windows)]
    prev_server: Option<String>,
    #[cfg(windows)]
    prev_override: Option<String>,
    active: bool,
}

impl SystemProxyGuard {
    #[cfg(windows)]
    pub fn enable(http_addr: SocketAddr) -> Result<Self> {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let inet = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_READ | KEY_WRITE,
        )?;

        let prev_enable: u32 = inet.get_value("ProxyEnable").unwrap_or(0);
        let prev_server: Option<String> = inet.get_value("ProxyServer").ok();
        let prev_override: Option<String> = inet.get_value("ProxyOverride").ok();

        let server_str = format!("127.0.0.1:{}", http_addr.port());
        inet.set_value("ProxyEnable", &1u32)?;
        inet.set_value("ProxyServer", &server_str)?;
        inet.set_value("ProxyOverride", &BYPASS_LIST)?;
        refresh_wininet();

        info!(
            proxy = %server_str,
            bypass = BYPASS_LIST,
            "Enabled Windows System Proxy (will restore cleanly on exit)"
        );

        Ok(Self {
            prev_enable,
            prev_server,
            prev_override,
            active: true,
        })
    }

    #[cfg(not(windows))]
    pub fn enable(http_addr: SocketAddr) -> Result<Self> {
        info!(
            "Non-Windows OS: export HTTP_PROXY=http://{} ALL_PROXY=socks5h://{}",
            http_addr, http_addr
        );
        Ok(Self { active: true })
    }

    pub fn restore(mut self) {
        self.restore_inner();
    }

    fn restore_inner(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;

        #[cfg(windows)]
        {
            use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
            use winreg::RegKey;

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            if let Ok(inet) = hkcu.open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                KEY_WRITE,
            ) {
                let _ = inet.set_value("ProxyEnable", &self.prev_enable);
                match &self.prev_server {
                    Some(s) => {
                        let _ = inet.set_value("ProxyServer", s);
                    }
                    None => {
                        let _ = inet.delete_value("ProxyServer");
                    }
                }
                match &self.prev_override {
                    Some(o) => {
                        let _ = inet.set_value("ProxyOverride", o);
                    }
                    None => {
                        let _ = inet.delete_value("ProxyOverride");
                    }
                }
                refresh_wininet();
                info!("Restored original Windows System Proxy settings");
            }
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.restore_inner();
    }
}

#[cfg(windows)]
fn refresh_wininet() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}
