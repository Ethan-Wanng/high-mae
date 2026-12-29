use crate::models::*;
use rand::RngCore;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub enum CoreEvent {
    Status(WingStatus),
    Speed(SpeedTick),
    NodeSwitched(NodeSwitchedEvent),
    NodesChanged,
    FullBootstrap {
        status: WingStatus,
        config: SystemConfig,
        nodes: Vec<GlobalNodeInfo>,
        suppliers: Vec<SupplierInfo>,
        aggregates: Vec<AggregateGroup>,
        auto_config: AutoSelectConfig,
        site_targets: Vec<SiteTestTarget>,
    },
    NodesRefreshed {
        nodes: Vec<GlobalNodeInfo>,
        suppliers: Vec<SupplierInfo>,
        aggregates: Vec<AggregateGroup>,
    },
    SingleLatency {
        file_name: String,
        sub_index: i32,
        latency: i64,
    },
    SingleSpeed {
        file_name: String,
        sub_index: i32,
        speed: i64,
    },
    StatsLoaded {
        stats: StatsPayload,
        node_traffic: Vec<NodeTrafficStats>,
    },
    PrivacyChanged(bool),
    SiteTestResults(Vec<SiteTestResult>),
    SiteTargetsLoaded(Vec<SiteTestTarget>),
    RulesLoaded {
        groups: Vec<RuleGroup>,
        cmd_rules: Vec<CmdRule>,
    },
    DnsLoaded(DNSConfig),
    AllSubNodesLoaded {
        sources: Vec<SubGroupWithNodes>,
        existing: Vec<serde_json::Value>,
    },
    SupplierUrlLoaded(String),
    ShareReady {
        title: String,
        text: String,
    },
    UpdateChecked(AppUpdateInfo),
    SwitchFinished(SwitchResponse),
    ActionFeedback {
        ok: bool,
        requires_admin: bool,
        msg: String,
    },
    Toast {
        level: ToastLevel,
        text: String,
    },
    TestAllFinished,
    SiteTestFinished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

pub struct CoreManager {
    pub addr: String,
    pub token: String,
    child: Mutex<Option<Child>>,
    #[cfg(windows)]
    job_handle: Mutex<Option<usize>>,
    stop_sse: AtomicBool,
}

impl CoreManager {
    pub fn new(addr: impl Into<String>) -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

        Self {
            addr: addr.into(),
            token,
            child: Mutex::new(None),
            #[cfg(windows)]
            job_handle: Mutex::new(None),
            stop_sse: AtomicBool::new(false),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn start(&self) -> Result<(), String> {
        let core_exe = find_core_executable().ok_or_else(|| {
            "未找到 wing-core.exe，请先运行 .\\scripts\\mk.ps1 build 构建核心。".to_string()
        })?;

        let current_exe = std::env::current_exe().ok();
        let mut cmd = Command::new(&core_exe);
        cmd.arg("--addr")
            .arg(&self.addr)
            .env("WING_CORE_TOKEN", &self.token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if let Some(dir) = core_exe.parent() {
            cmd.current_dir(dir);
        }
        if let Some(exe) = current_exe {
            cmd.env("WING_APP_EXE", exe);
        }

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("无法启动 wing-core ({}): {e}", core_exe.display()))?;

        #[cfg(windows)]
        {
            if let Some(job) = attach_kill_on_close_job(&child) {
                if let Ok(mut guard) = self.job_handle.lock() {
                    *guard = Some(job);
                }
            }
        }

        if let Ok(mut guard) = self.child.lock() {
            *guard = Some(child);
        }
        Ok(())
    }

    pub fn wait_ready(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let url = format!("{}/healthz", self.base_url());
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_millis(200))
            .timeout_read(Duration::from_millis(250))
            .build();
        while Instant::now() < deadline {
            if let Ok(resp) = agent.get(&url).call() {
                if resp.status() == 204 || resp.status() == 200 {
                    return true;
                }
            }
            std::thread::sleep(Duration::from_millis(35));
        }
        false
    }

    fn agent(&self, timeout_secs: u64) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(3))
            .timeout_read(Duration::from_secs(timeout_secs))
            .build()
    }

    pub fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let url = format!("{}{}", self.base_url(), path);
        let resp = self
            .agent(15)
            .get(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .call()
            .map_err(|e| e.to_string())?;
        resp.into_json::<T>().map_err(|e| e.to_string())
    }

    pub fn post_empty<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        timeout_secs: u64,
    ) -> Result<T, String> {
        let url = format!("{}{}", self.base_url(), path);
        let resp = self
            .agent(timeout_secs)
            .post(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .call()
            .map_err(|e| e.to_string())?;
        resp.into_json::<T>().map_err(|e| e.to_string())
    }

    pub fn post_void(&self, path: &str, timeout_secs: u64) -> Result<(), String> {
        let url = format!("{}{}", self.base_url(), path);
        self.agent(timeout_secs)
            .post(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .call()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        timeout_secs: u64,
    ) -> Result<T, String> {
        let url = format!("{}{}", self.base_url(), path);
        let resp = self
            .agent(timeout_secs)
            .post(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .send_json(serde_json::to_value(body).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        resp.into_json::<T>().map_err(|e| e.to_string())
    }

    pub fn delete_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let url = format!("{}{}", self.base_url(), path);
        let resp = self
            .agent(10)
            .delete(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .call()
            .map_err(|e| e.to_string())?;
        resp.into_json::<T>().map_err(|e| e.to_string())
    }

    pub fn set_preset(&self, preset: NetworkPreset) {
        match preset {
            NetworkPreset::Direct => {
                let _ = self.post_void("/api/action?type=proxy&enable=0", 5);
                let _ = self.post_void("/api/action?type=tun&enable=0", 5);
            }
            NetworkPreset::Proxy => {
                let _ = self.post_void("/api/action?type=tun&enable=0", 5);
                let _ = self.post_void("/api/action?type=proxy&enable=1", 5);
            }
            NetworkPreset::Tun => {
                let _ = self.post_void("/api/action?type=proxy&enable=0", 5);
                let _ = self.post_void("/api/action?type=tun&enable=1", 8);
            }
            NetworkPreset::ProxyTun => {
                let _ = self.post_void("/api/action?type=proxy&enable=1", 5);
                let _ = self.post_void("/api/action?type=tun&enable=1", 8);
            }
        }
    }

    pub fn spawn_sse_loop(self: &Arc<Self>, tx: Sender<CoreEvent>, ctx: egui::Context) {
        let core = Arc::clone(self);
        std::thread::spawn(move || {
            while !core.stop_sse.load(Ordering::Relaxed) {
                let url = format!("{}/api/events?token={}", core.base_url(), core.token);
                let agent = ureq::AgentBuilder::new()
                    .timeout_connect(Duration::from_secs(3))
                    .build();
                if let Ok(resp) = agent.get(&url).call() {
                    let reader = BufReader::new(resp.into_reader());
                    let mut event_name = String::new();
                    for line in reader.lines() {
                        if core.stop_sse.load(Ordering::Relaxed) {
                            return;
                        }
                        let Ok(line) = line else { break };
                        if let Some(ev) = line.strip_prefix("event:") {
                            event_name = ev.trim().to_string();
                        } else if let Some(data) = line.strip_prefix("data:") {
                            let data = data.trim();
                            match event_name.as_str() {
                                "status" => {
                                    if let Ok(st) = serde_json::from_str::<WingStatus>(data) {
                                        let _ = tx.send(CoreEvent::Status(st));
                                        ctx.request_repaint();
                                    }
                                }
                                "speed" => {
                                    if let Ok(spd) = serde_json::from_str::<SpeedTick>(data) {
                                        let _ = tx.send(CoreEvent::Speed(spd));
                                        ctx.request_repaint();
                                    }
                                }
                                "node_switched" => {
                                    if let Ok(ev) = serde_json::from_str::<NodeSwitchedEvent>(data) {
                                        let _ = tx.send(CoreEvent::NodeSwitched(ev));
                                        ctx.request_repaint();
                                    }
                                }
                                "nodes_changed" => {
                                    let _ = tx.send(CoreEvent::NodesChanged);
                                    ctx.request_repaint();
                                }
                                _ => {}
                            }
                        } else if line.is_empty() {
                            event_name.clear();
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(900));
            }
        });
    }

    pub fn graceful_shutdown(&self) {
        self.stop_sse.store(true, Ordering::Relaxed);
        let _ = self.post_void("/api/shutdown", 2);

        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                let deadline = Instant::now() + Duration::from_millis(2500);
                while Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) => {
                            *guard = None;
                            return;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                        Err(_) => break,
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                *guard = None;
            }
        }
    }
}

impl Drop for CoreManager {
    fn drop(&mut self) {
        self.graceful_shutdown();
        #[cfg(windows)]
        {
            if let Ok(mut guard) = self.job_handle.lock() {
                if let Some(handle) = guard.take() {
                    unsafe {
                        windows_sys::Win32::Foundation::CloseHandle(handle as *mut _);
                    }
                }
            }
        }
    }
}

pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn find_core_executable() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("WING_CORE_EXE") {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let binary_name = if cfg!(windows) {
        "wing-core.exe"
    } else {
        "wing-core"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(binary_name));
            if let Some(p1) = dir.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                candidates.push(p1.join("build").join("bin").join(binary_name));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(binary_name));
        candidates.push(cwd.join("build").join("bin").join(binary_name));
        if let Some(parent) = cwd.parent() {
            candidates.push(parent.join("build").join("bin").join(binary_name));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Option<usize> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            windows_sys::Win32::Foundation::CloseHandle(job);
            return None;
        }
        let assigned = AssignProcessToJobObject(job, child.as_raw_handle() as *mut _);
        if assigned == 0 {
            windows_sys::Win32::Foundation::CloseHandle(job);
            return None;
        }
        Some(job as usize)
    }
}

#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: usize,
}

#[cfg(windows)]
impl SingleInstanceGuard {
    pub fn acquire() -> Option<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = OsStr::new("Local\\WingNativeDesktopMutex")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if handle.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                windows_sys::Win32::Foundation::CloseHandle(handle);
                focus_existing_wing_window();
                return None;
            }
            Some(Self {
                handle: handle as usize,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle as *mut _);
        }
    }
}

#[cfg(windows)]
pub fn focus_existing_wing_window() {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let title: Vec<u16> = OsStr::new("wing")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(windows)]
pub fn is_windows_light_theme() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ,
    };

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };
    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let value_name = to_wide("AppsUseLightTheme");
    unsafe {
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut data: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let res = RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        res == 0 && data != 0
    }
}

#[cfg(not(windows))]
pub fn is_windows_light_theme() -> bool {
    false
}

#[cfg(windows)]
pub fn apply_dwm_window_style(is_dark: bool) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

    let title: Vec<u16> = OsStr::new("wing")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if hwnd.is_null() {
            return;
        }
        let dark_val: i32 = if is_dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark_val as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        let corner: i32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &corner as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

#[cfg(not(windows))]
pub fn apply_dwm_window_style(_is_dark: bool) {}

pub fn relaunch_current_app(as_admin: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let cwd = exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    #[cfg(windows)]
    if as_admin {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let to_wide = |s: &OsStr| -> Vec<u16> {
            s.encode_wide().chain(std::iter::once(0)).collect()
        };
        let verb = to_wide(OsStr::new("runas"));
        let file = to_wide(exe.as_os_str());
        let dir = to_wide(cwd.as_os_str());
        let ret = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                dir.as_ptr(),
                SW_SHOWNORMAL,
            )
        };
        if (ret as isize) <= 32 {
            return Err(format!("管理员提权失败 ({})", ret as isize));
        }
        return Ok(());
    }

    let _ = as_admin;
    Command::new(&exe)
        .current_dir(cwd)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}
