use rand::RngCore;
use serde::Serialize;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Serialize)]
pub struct CoreConnection {
    pub base_url: String,
    pub token: String,
}

pub struct CoreManager {
    pub addr: String,
    pub token: String,
    child: Mutex<Option<Child>>,
    #[cfg(windows)]
    job_handle: Mutex<Option<usize>>,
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
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn connection(&self) -> CoreConnection {
        CoreConnection {
            base_url: self.base_url(),
            token: self.token.clone(),
        }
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
            .map_err(|e| format!("无法启动 wing-core ({}): {}", core_exe.display(), e))?;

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

    pub fn post_api(&self, path: &str) -> Result<(), String> {
        let url = format!("{}{}", self.base_url(), path);
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(5))
            .build();

        agent
            .post(&url)
            .set("X-Wing-Request", "webui")
            .set("X-Wing-Token", &self.token)
            .call()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn set_preset(&self, preset: &str) {
        match preset {
            "direct" => {
                let _ = self.post_api("/api/action?type=proxy&enable=0");
                let _ = self.post_api("/api/action?type=tun&enable=0");
            }
            "proxy" => {
                let _ = self.post_api("/api/action?type=tun&enable=0");
                let _ = self.post_api("/api/action?type=proxy&enable=1");
            }
            "tun" => {
                let _ = self.post_api("/api/action?type=proxy&enable=0");
                let _ = self.post_api("/api/action?type=tun&enable=1");
            }
            "proxy_tun" => {
                let _ = self.post_api("/api/action?type=proxy&enable=1");
                let _ = self.post_api("/api/action?type=tun&enable=1");
            }
            _ => {}
        }
    }

    pub fn graceful_shutdown(&self) {
        let _ = self.post_api("/api/shutdown");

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

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(binary_name));
            candidates.push(dir.join("core").join(binary_name));
            // Dev mode: target/debug/wing.exe -> repo_root/build/bin/wing-core.exe
            if let Some(p1) = dir.parent().and_then(|p| p.parent()).and_then(|p| p.parent()).and_then(|p| p.parent()) {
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

pub fn relaunch_current_app(as_admin: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let cwd = exe.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));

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
            return Err(format!("UAC 提权请求被取消或失败 ({})", ret as isize));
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
