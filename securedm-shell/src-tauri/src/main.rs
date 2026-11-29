// 桌面端入口:调用 lib 的 run()
// GUI 子系统：避免双击/start 时多出一个黑色 cmd 窗口。
#![windows_subsystem = "windows"]

fn main() {
    securedm_shell_lib::run();
}
