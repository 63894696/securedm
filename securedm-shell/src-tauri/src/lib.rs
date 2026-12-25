//! SecureDM 桌面壳 — Tauri WebView + 本机 daemon 拉起
//!
//! 壳加载 `http://127.0.0.1:18801` 上的 securedm_web UI；若后端未运行，
//! 则在同机拉起 `ws_signal_server.py` 与 `securedm_web.py`（与 start-securedm.* 同职责）。

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

struct BackendChildren {
    _ws: Option<Child>,
    _web: Option<Child>,
    _chat: Option<Child>,
}

static BACKEND: Mutex<Option<BackendChildren>> = Mutex::new(None);

/// 原生「打开文件」对话框 → 绝对路径（取消返回空串）。
#[tauri::command]
fn pick_file() -> String {
    rfd::FileDialog::new()
        .set_title("选择要发送的文件")
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 原生「选择文件夹」对话框 → 绝对路径（取消返回空串）。
#[tauri::command]
fn pick_folder() -> String {
    rfd::FileDialog::new()
        .set_title("选择下载保存目录")
        .pick_folder()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 供前端探测：后端是否已就绪、根目录、base URL。
#[tauri::command]
fn backend_status() -> serde_json::Value {
    let base = base_url();
    let port = port_from_base(&base).unwrap_or(18801);
    serde_json::json!({
        "ready": port_open("127.0.0.1", port),
        "base": base,
        "root": find_backend_root().map(|p| p.to_string_lossy().into_owned()),
    })
}

/// 未读数 → 托盘 tooltip（前端会话角标同步调用）。
#[tauri::command]
fn set_tray_hint(app: tauri::AppHandle, unread: u32) -> Result<(), String> {
    let tip = if unread == 0 {
        "密信".to_string()
    } else {
        format!("密信 · {} 条未读", unread)
    };
    if let Some(tray) = app.tray_by_id("main") {
        tray.set_tooltip(Some(&tip)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// 来信时请求任务栏/窗口注意（窗口在托盘或后台时）。
#[tauri::command]
fn flash_for_attention(app: tauri::AppHandle) -> Result<(), String> {
    use tauri::UserAttentionType;
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.request_user_attention(Some(UserAttentionType::Informational));
    }
    Ok(())
}

/// 用系统默认浏览器打开 http(s) 链接（WebView 内 target=_blank 无反应）。
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let url = url.trim().to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("仅允许 http(s) 链接".into());
    }
    // 拒绝夹带 shell 元字符的异常串
    if url.chars().any(|c| matches!(c, '\n' | '\r' | '"' | '\'' | '|' | '&' | ';')) {
        return Err("链接含非法字符".into());
    }
    #[cfg(target_os = "windows")]
    {
        // ShellExecuteW：无 cmd 黑窗闪烁（cmd /C start 会闪一下）
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut std::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = std::ffi::OsStr::new(&url)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let op: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        if rc as usize <= 32 {
            return Err(format!("打开浏览器失败: ShellExecuteW={rc}"));
        }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err("当前平台未实现 open_url".into())
}

fn token_path() -> PathBuf {
    if let Ok(p) = std::env::var("SECUREDM_TOKEN_FILE") {
        return PathBuf::from(p);
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("aureon")
        .join("l4_token")
}

/// 便携客户端首次启动：若无本机令牌则自动生成，避免依赖网站共享 gate token。
fn ensure_local_token() -> String {
    if let Ok(t) = std::env::var("SECUREDM_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    let path = token_path();
    if let Ok(s) = std::fs::read_to_string(&path) {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tok = format!("8x_local{:016x}{:08x}", nanos, std::process::id());
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&path, &tok) {
        eprintln!("[securedm-shell] 写本机 token 失败 {:?}: {}", path, e);
    } else {
        eprintln!("[securedm-shell] 已生成本机 token → {}", path.display());
    }
    tok
}

fn read_token() -> String {
    ensure_local_token()
}

fn base_url() -> String {
    std::env::var("SECUREDM_BASE").unwrap_or_else(|_| "http://127.0.0.1:18801".to_string())
}

fn port_from_base(base: &str) -> Option<u16> {
    let url = base.trim().trim_end_matches('/');
    url.rsplit(':').next()?.parse().ok()
}

fn port_open(host: &str, port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("{host}:{port}").parse().unwrap(),
        Duration::from_millis(200),
    )
    .is_ok()
}

fn wait_port(host: &str, port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if port_open(host, port) {
            return true;
        }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

/// 定位含 securedm_web.py 的目录。
/// 优先 SECUREDM_ROOT；否则从可执行文件向上找；再试常见开发路径。
fn find_backend_root() -> Option<PathBuf> {
    if let Ok(r) = std::env::var("SECUREDM_ROOT") {
        let p = PathBuf::from(r);
        if p.join("securedm_web.py").is_file() {
            return Some(p);
        }
    }

    // Linux deb / AppImage: resources live in <prefix>/usr/lib/securedm/backend.
    let mut bundled: Vec<PathBuf> = Vec::new();
    if let Ok(appdir) = std::env::var("APPDIR") {
        bundled.push(PathBuf::from(appdir).join("usr/lib/securedm/backend"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            bundled.push(dir.join("../lib/securedm/backend"));
            // old bundle name compatibility
            bundled.push(dir.join("../lib/密信/backend"));
        }
    }
    bundled.push(PathBuf::from("/usr/lib/securedm/backend"));
    for p in bundled {
        if p.join("securedm_web.py").is_file() {
            return Some(p.canonicalize().unwrap_or(p));
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(|p| p.to_path_buf());
        for _ in 0..8 {
            let Some(dir) = cur else { break };
            // portable: <root>/securedm_web.py 或 <root>/backend/securedm_web.py
            if dir.join("securedm_web.py").is_file() {
                return Some(dir);
            }
            if dir.join("backend").join("securedm_web.py").is_file() {
                return Some(dir.join("backend"));
            }
            // cargo: .../securedm-shell/src-tauri/target/release → 上到仓库根目录
            if dir.join("securedm-shell").join("src-tauri").is_dir()
                && dir.join("securedm_web.py").is_file()
            {
                return Some(dir);
            }
            cur = dir.parent().map(|p| p.to_path_buf());
        }
    }

    None
}

fn python_cmd() -> String {
    if let Ok(p) = std::env::var("SECUREDM_PYTHON") {
        if Path::new(&p).is_file() {
            return p;
        }
    }
    // 便携包：优先 <root>/runtime/python/bin/python3 (Linux standalone)
    // 以及 Windows embeddable / 旧布局 python3、python。
    if let Some(root) = find_backend_root() {
        let py_root = root.join("runtime").join("python");
        let cands = [
            py_root.join("bin").join("python3"),
            py_root.join("bin").join("python3.13"),
            py_root.join("bin").join("python"),
            py_root.join("pythonw.exe"),
            py_root.join("python.exe"),
            py_root.join("python3"),
            py_root.join("python"),
            root.join("venv").join("bin").join("python"),
        ];
        for c in cands {
            if c.is_file() {
                return c.to_string_lossy().into_owned();
            }
        }
    }
    if cfg!(windows) {
        which_pythonw().unwrap_or_else(|| "python".into())
    } else {
        "python3".into()
    }
}

#[cfg(windows)]
fn which_pythonw() -> Option<String> {
    // 不调用 where.exe，避免再闪控制台。
    let mut cands: Vec<PathBuf> = Vec::new();
    cands.push(PathBuf::from(r"C:\Program Files\Python312\pythonw.exe"));
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(la).join(r"Programs\Python\Python312\pythonw.exe"));
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(';') {
            if dir.is_empty() {
                continue;
            }
            cands.push(PathBuf::from(dir).join("pythonw.exe"));
        }
    }
    for p in cands {
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(not(windows))]
fn which_pythonw() -> Option<String> {
    None
}

fn apply_default_env() {
    // 与 start-securedm.cmd / start-securedm.sh 对齐的缺省；已有环境变量不覆盖。
    let defaults: &[(&str, &str)] = &[
        ("DM_HOST", "127.0.0.1"),
        ("DM_PORT", "18801"),
        // 桌面客户端独立身份，不与网页 hub 的 win-dm 共用库
        ("DM_IDENTITY", "mixin"),
        ("WS_SIGNAL_HOST", "127.0.0.1"),
        ("WS_SIGNAL_PORT", "18810"),
        // 跨地群/信令默认公网中继；本机仍可起 18810/18811 本地回退
        ("WS_SIGNAL_PUBLIC_HOST", "wss://signal.dreamproject.qzz.io/ws"),
        ("SECUREDM_HOSTED", "0"),
        ("SECUREDM_ALLOW_FILES", "1"),
        ("SECUREDM_INSTANCE", "mixin-client"),
        ("CHATROOM_HOST", "127.0.0.1"),
        ("CHATROOM_PORT", "18811"),
        ("CHATROOM_PUBLIC_HOST", "wss://signal.dreamproject.qzz.io/chat"),
        ("CHATROOM_MAX_HISTORY", "500"),
        // 群语音最小计费(私信免费); VOICE_BILLING_ENABLED=0 可关
        ("VOICE_BILLING_ENABLED", "1"),
        ("VOICE_TRIAL_MINUTES", "120"),
        ("VOICE_BILLING_TICK_SEC", "60"),
        ("VOICE_REDEEM_REMOTE_URL", "https://www.babelspan.com/voice-pay"),
        ("VOICE_CAMPAIGN_END", "2026-12-31"),
    ];
    if std::env::var_os("CHATROOM_STATE").is_none() {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            // 客户端与网页 hub 的 chatroom_state.json 分开，首启群列表干净
            let p = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("aureon")
                .join("chatroom_state_mixin.json");
            std::env::set_var("CHATROOM_STATE", p);
        }
    }
    if std::env::var_os("VOICE_BILLING_PATH").is_none() {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let p = PathBuf::from(&home)
                .join(".local")
                .join("share")
                .join("aureon")
                .join("voice_billing.json");
            std::env::set_var("VOICE_BILLING_PATH", p);
            let a = PathBuf::from(&home)
                .join(".local")
                .join("share")
                .join("aureon")
                .join("voice_billing_audit.jsonl");
            if std::env::var_os("VOICE_BILLING_AUDIT").is_none() {
                std::env::set_var("VOICE_BILLING_AUDIT", a);
            }
        }
    }
    for (k, v) in defaults {
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
    if std::env::var_os("SIMPLEX_LIBS_DIR").is_none() {
        if let Some(root) = find_backend_root() {
            let bundled = root.join("libs");
            if bundled.join("libsimplex.dll").is_file() || bundled.join("libsimplex.so").is_file() {
                std::env::set_var("SIMPLEX_LIBS_DIR", bundled);
            }
        }
        if std::env::var_os("SIMPLEX_LIBS_DIR").is_none() && cfg!(windows) {
            let win_libs = PathBuf::from(r"D:\Projects\RIVO\data\simplex-chat\v6.5.1\sqlite\libs");
            if win_libs.is_dir() {
                std::env::set_var("SIMPLEX_LIBS_DIR", win_libs);
            }
        }
    }
    if std::env::var_os("DM_DB_PREFIX").is_none() {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            // 独立于网页 hub 的 securedm-db\win，保证客户端首启干净
            let p = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("aureon")
                .join("securedm-db")
                .join("mixin-client");
            let _ = std::fs::create_dir_all(&p);
            std::env::set_var("DM_DB_PREFIX", p);
        }
    }
    // 便携 vendor + 根目录进 PYTHONPATH（simplex_chat / securedm_*）
    if let Some(root) = find_backend_root() {
        let vendor = root.join("vendor");
        let mut parts: Vec<String> = Vec::new();
        if vendor.is_dir() {
            parts.push(vendor.to_string_lossy().into_owned());
        }
        parts.push(root.to_string_lossy().into_owned());
        if let Ok(existing) = std::env::var("PYTHONPATH") {
            if !existing.is_empty() {
                parts.push(existing);
            }
        }
        let joined = parts.join(if cfg!(windows) { ";" } else { ":" });
        std::env::set_var("PYTHONPATH", joined);
        // DLL 搜索：把 libs 放进 PATH 前缀
        if let Ok(libs) = std::env::var("SIMPLEX_LIBS_DIR") {
            if let Ok(path) = std::env::var("PATH") {
                let sep = if cfg!(windows) { ";" } else { ":" };
                std::env::set_var("PATH", format!("{libs}{sep}{path}"));
            } else {
                std::env::set_var("PATH", libs.clone());
            }
            // Linux: libsimplex 的 GHC 库与运行库随包放在 libs/，用 LD_LIBRARY_PATH 兜底。
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                let prev = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
                let val = if prev.is_empty() {
                    libs.clone()
                } else if prev.split(':').any(|p| p == libs) {
                    prev
                } else {
                    format!("{libs}:{prev}")
                };
                std::env::set_var("LD_LIBRARY_PATH", val);
            }
            if let Some(pybin) = Path::new(&libs)
                .parent()
                .map(|r| r.join("runtime").join("python").join("bin"))
            {
                if pybin.is_dir() {
                    if let Ok(path) = std::env::var("PATH") {
                        let sep = if cfg!(windows) { ";" } else { ":" };
                        std::env::set_var("PATH", format!("{}{sep}{path}", pybin.display()));
                    }
                }
            }
        }
    }
    // AppImage 运行时会注入 PYTHONHOME=$APPDIR/usr，与自带独立 CPython 冲突，
    // 使用随包 Python 时清除它（必要时也清掉 AppImage 的 pyshared 路径）。
    if std::env::var_os("SECUREDM_PYTHON").is_none() {
        if let Some(root) = find_backend_root() {
            let pybin = root.join("runtime").join("python").join("bin");
            if pybin.join("python3").is_file() || pybin.join("python3.13").is_file() {
                std::env::remove_var("PYTHONHOME");
                if let Ok(appdir) = std::env::var("APPDIR") {
                    if let Ok(pp) = std::env::var("PYTHONPATH") {
                        let app_pyshared = Path::new(&appdir).join("usr/share/pyshared");
                        let cleaned: Vec<&str> = pp
                            .split(':')
                            .filter(|p| {
                                !p.is_empty()
                                    && Path::new(p) != app_pyshared.as_path()
                                    && *p != "/usr/share/pyshared/"
                                    && *p != "/usr/share/pyshared"
                            })
                            .collect();
                        if cleaned.is_empty() {
                            std::env::remove_var("PYTHONPATH");
                        } else {
                            std::env::set_var("PYTHONPATH", cleaned.join(":"));
                        }
                    }
                }
            }
        }
    }
    if std::env::var_os("PYTHONNOUSERSITE").is_none() {
        std::env::set_var("PYTHONNOUSERSITE", "1");
    }
    if std::env::var_os("PYTHONDONTWRITEBYTECODE").is_none() {
        std::env::set_var("PYTHONDONTWRITEBYTECODE", "1");
    }
    let _ = ensure_local_token();
}

fn spawn_python(root: &Path, script: &str, extra_args: &[&str]) -> std::io::Result<Child> {
    let mut cmd = Command::new(python_cmd());
    cmd.arg(script).args(extra_args).current_dir(root);
    // 继承已在 apply_default_env 设好的 PYTHONPATH / SIMPLEX_LIBS_DIR / PATH
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NO_WINDOW：不挂控制台、不闪黑窗
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    cmd.spawn()
}

fn ws_signal_port() -> u16 {
    std::env::var("WS_SIGNAL_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18810)
}

fn chatroom_port() -> u16 {
    std::env::var("CHATROOM_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18811)
}

/// 确保 ws_signal 在跑（18801 已起但信令挂了时单独补）。
fn ensure_ws_signal(root: &Path) -> Result<Option<Child>, String> {
    let wsp = ws_signal_port();
    if port_open("127.0.0.1", wsp) {
        eprintln!("[securedm-shell] ws_signal 已在 :{wsp} 运行");
        return Ok(None);
    }
    if !root.join("ws_signal_server.py").is_file() {
        return Err(format!("缺少 ws_signal_server.py: {}", root.display()));
    }
    eprintln!("[securedm-shell] 拉起 ws_signal :{wsp}");
    let child = spawn_python(root, "ws_signal_server.py", &[])
        .map_err(|e| format!("启动 ws_signal 失败: {e}"))?;
    if !wait_port("127.0.0.1", wsp, Duration::from_secs(8)) {
        return Err(format!("ws_signal 启动后 :{wsp} 未就绪"));
    }
    Ok(Some(child))
}

fn ensure_chatroom(root: &Path) -> Result<Option<Child>, String> {
    let cp = chatroom_port();
    if port_open("127.0.0.1", cp) {
        eprintln!("[securedm-shell] chatroom 已在 :{cp} 运行");
        return Ok(None);
    }
    if !root.join("chatroom_relay.py").is_file() {
        eprintln!("[securedm-shell] 无 chatroom_relay.py，跳过群聊中继");
        return Ok(None);
    }
    eprintln!("[securedm-shell] 拉起 chatroom_relay :{cp}");
    let child = spawn_python(root, "chatroom_relay.py", &[])
        .map_err(|e| format!("启动 chatroom_relay 失败: {e}"))?;
    let _ = wait_port("127.0.0.1", cp, Duration::from_secs(8));
    Ok(Some(child))
}

/// 启动前检查后端文件与 Python 依赖；失败时给出可操作的说明。
fn check_backend_deps(root: &Path) -> Result<(), String> {
    let mut missing: Vec<String> = Vec::new();
    for f in ["securedm_web.py", "ws_signal_server.py"] {
        if !root.join(f).is_file() {
            missing.push(f.to_string());
        }
    }
    let libname = if cfg!(windows) {
        "libsimplex.dll"
    } else if cfg!(target_os = "macos") {
        "libsimplex.dylib"
    } else {
        "libsimplex.so"
    };
    match std::env::var("SIMPLEX_LIBS_DIR") {
        Ok(libs) => {
            if !Path::new(&libs).join(libname).is_file() {
                missing.push(format!("{libname} ({libs}/{libname})"));
            }
        }
        Err(_) => missing.push(libname.to_string()),
    }
    if !missing.is_empty() {
        return Err(format!(
            "后端文件不完整，缺少: {}。\n\n请重新安装 SecureDM 安装包；从源码运行时请设置 SECUREDM_ROOT 指向源码目录，并设置 SIMPLEX_LIBS_DIR 指向含 libsimplex.so 的目录。",
            missing.join(", ")
        ));
    }

    let py = python_cmd();
    let code = "import ssl, sqlite3, cryptography, websockets, websocket, sqlcipher3, simplex_chat";
    match Command::new(&py)
        .arg("-c")
        .arg(code)
        .current_dir(root)
        .output()
    {
        Err(e) => Err(format!(
            "无法运行 Python 解释器 {py}: {e}\n\nLinux 安装包应自带 Python 运行时。若从源码运行，请安装 Python 3，并执行: python3 -m pip install -r requirements.txt；也可设置 SECUREDM_PYTHON 指定解释器。"
        )),
        Ok(o) if !o.status.success() => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            let tail: Vec<&str> = stderr.lines().rev().take(3).collect();
            let tail = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
            Err(format!(
                "Python 后端依赖不完整（{py} 无法导入依赖）。\n{tail}\n\n安装包可能损坏，请重新安装。从源码运行时请执行: python3 -m pip install -r requirements.txt，并设置 SIMPLEX_LIBS_DIR 指向含 libsimplex.so 的目录。"
            ))
        }
        Ok(_) => Ok(()),
    }
}

/// 启动失败时打印到 stderr，并在非探针模式下弹出原生说明框（不阻塞窗口创建）。
fn show_backend_error(msg: &str) {
    eprintln!("[securedm-shell][!] {msg}");
    if std::env::var("SECUREDM_NO_DIALOG").is_ok() {
        return;
    }
    let text = msg.to_string();
    let _ = std::thread::Builder::new()
        .name("securedm-dialog".into())
        .spawn(move || {
            let _ = rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("密信：后端无法启动")
                .set_description(&text)
                .show();
        });
}

/// 若 18801 未监听则拉起 ws_signal + securedm_web；已监听则只补 ws_signal / chatroom。
fn ensure_backend() -> Result<(), String> {
    apply_default_env();
    let base = base_url();
    let port = port_from_base(&base).unwrap_or(18801);

    let root = find_backend_root()
        .ok_or_else(|| {
            "找不到 securedm_web.py。\n\nLinux 安装包应自带后端资源目录；若从源码运行，请设置环境变量 SECUREDM_ROOT 指向 SecureDM 源码目录（或 backend 目录）。"
                .to_string()
        })?;

    if port_open("127.0.0.1", port) {
        eprintln!("[securedm-shell] 后端已在 :{port} 运行");
        let ws = ensure_ws_signal(&root)?;
        let chat = ensure_chatroom(&root)?;
        if ws.is_some() || chat.is_some() {
            if let Ok(mut g) = BACKEND.lock() {
                *g = Some(BackendChildren {
                    _ws: ws,
                    _web: None,
                    _chat: chat,
                });
            }
        }
        return Ok(());
    }

    eprintln!("[securedm-shell] 拉起后端 root={}", root.display());

    check_backend_deps(&root)?;

    let ws = ensure_ws_signal(&root)?;
    let chat = ensure_chatroom(&root)?;
    thread::sleep(Duration::from_millis(400));

    let identity = std::env::var("DM_IDENTITY").unwrap_or_else(|_| "win-dm".into());
    let db = std::env::var("DM_DB_PREFIX").unwrap_or_default();
    let port_owned = port.to_string();
    let arg_refs: Vec<&str> = if db.is_empty() {
        vec![&port_owned, &identity]
    } else {
        vec![&port_owned, &identity, &db]
    };

    let web = spawn_python(&root, "securedm_web.py", &arg_refs)
        .map_err(|e| format!("启动 securedm_web 失败: {e}"))?;

    if let Ok(mut g) = BACKEND.lock() {
        *g = Some(BackendChildren {
            _ws: ws,
            _web: Some(web),
            _chat: chat,
        });
    }

    if !wait_port("127.0.0.1", port, Duration::from_secs(20)) {
        return Err(format!(
            "已尝试启动后端，但 20s 内 :{port} 未就绪。请检查 Python 依赖与 SIMPLEX_LIBS_DIR。"
        ));
    }
    eprintln!("[securedm-shell] 后端就绪 :{port}");
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let probe = std::env::var("SECUREDM_PROBE").is_ok();
    let instance = std::env::var("SECUREDM_INSTANCE").unwrap_or_else(|_| "default".to_string());

    if !probe {
        if let Err(e) = ensure_backend() {
            show_backend_error(&e);
            // 仍打开窗口；页面可能 401/连不上，用户可见失败态。
        }
    }

    let (url, title) = if probe {
        println!("[securedm-shell][{}] 能力探针模式 → probe.html", instance);
        (
            WebviewUrl::App("probe.html".into()),
            format!("SecureDM 探针·{}", instance),
        )
    } else {
        let token = read_token();
        let base = base_url();
        let s = if token.is_empty() {
            eprintln!("[securedm-shell][{}] 警告:无 token,页面可能 401。", instance);
            base.clone()
        } else {
            format!("{}/?token={}", base.trim_end_matches('/'), token)
        };
        println!("[securedm-shell][{}] 加载 {}", instance, base);
        (
            WebviewUrl::External(s.parse().expect("无效起始 URL")),
            format!("密信·{}", instance),
        )
    };

    let data_base = if cfg!(windows) {
        std::env::var("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
    };
    let data_dir = data_base
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("securedm-shell")
        .join(&instance);
    let _ = std::fs::create_dir_all(&data_dir);
    println!("[securedm-shell][{}] 数据目录 {:?}", instance, data_dir);

    // 禁止右键菜单 / F5 / Ctrl(+Shift)+R：刷新会丢掉 URL token。
    // 若仍被强制刷新，服务端会回 AUTH_RECOVER_HTML 用 localStorage 自救。
    const NO_RELOAD_JS: &str = r#"
        document.addEventListener('contextmenu', function (e) { e.preventDefault(); }, true);
        document.addEventListener('keydown', function (e) {
          var k = e.key || '';
          if (k === 'F5' || k === 'BrowserRefresh' ||
              ((e.ctrlKey || e.metaKey) && (k === 'r' || k === 'R'))) {
            e.preventDefault();
            e.stopPropagation();
          }
        }, true);
    "#;

    let window_title = title.clone();
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            pick_file,
            pick_folder,
            backend_status,
            set_tray_hint,
            flash_for_attention,
            open_url
        ])
        .setup(move |app| {
            WebviewWindowBuilder::new(app, "main", url.clone())
                .title(&title)
                .data_directory(data_dir.clone())
                .inner_size(980.0, 720.0)
                .min_inner_size(680.0, 480.0)
                .initialization_script(NO_RELOAD_JS)
                .build()?;

            // 托盘：关窗隐藏到托盘，左键/「打开」恢复；「退出」才真正结束。
            let show_i = MenuItem::with_id(app, "show", "打开密信", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &quit_i])?;
            let mut tray = TrayIconBuilder::with_id("main")
                .menu(&menu)
                .tooltip(&window_title)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            let _ = tray.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // 点 X = 藏到托盘，后端继续收信
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("运行 SecureDM 壳出错");
}

/// 进程退出钩子：仅当 SECUREDM_KILL_BACKEND=1 时结束由壳拉起的子进程。
impl Drop for BackendChildren {
    fn drop(&mut self) {
        if std::env::var("SECUREDM_KILL_BACKEND").ok().as_deref() != Some("1") {
            // 泄漏句柄，让子进程在壳退出后继续收信。
            let _ = self._ws.take().map(|c| std::mem::forget(c));
            let _ = self._web.take().map(|c| std::mem::forget(c));
            let _ = self._chat.take().map(|c| std::mem::forget(c));
            return;
        }
        if let Some(mut c) = self._web.take() {
            let _ = c.kill();
        }
        if let Some(mut c) = self._ws.take() {
            let _ = c.kill();
        }
        if let Some(mut c) = self._chat.take() {
            let _ = c.kill();
        }
    }
}
