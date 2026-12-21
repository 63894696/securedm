# Linux 部署/打包

现状（2026-12-22 Linux PoC 实测，WSL Ubuntu 24.04）：
- 核心三服务（securedm_web / chatroom_relay / ws_signal_server）跨平台运行 OK
- Python 依赖：websockets / websocket-client / cryptography / tzdata 常规 wheel 可装
- SQLCipher：pip `sqlcipher3` 官方 manylinux wheel 可直接用（无需从 Windows 移植 .pyd）
- libsimplex：需 Linux `.so`（SF01 已有 /home/debianuser/securedm/libs/libs/libsimplex.so）
- Tauri Linux 打包（deb/AppImage）尚未做：WSL 有 cargo 1.97，可后续构建

待办：start.sh、desktop entry、deb/AppImage 打包脚本。
