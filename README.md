<p align="center">
  <img src="pkg/webui/ui/logo-mark-app.png" width="148" alt="wing 彩色渐变软件图标">
</p>

<h1 align="center">wing</h1>

<p align="center">
  <img src="pkg/webui/ui/logo-mark-direct-light.png" width="54" alt="浅色直连图标">
  <img src="pkg/webui/ui/logo-mark-direct-dark.png" width="54" alt="深色直连图标">
  <img src="pkg/webui/ui/logo-mark-proxy.png" width="54" alt="代理模式图标">
  <img src="pkg/webui/ui/logo-mark-tun.png" width="54" alt="TUN 模式图标">
  <img src="pkg/webui/ui/logo-mark-proxy-tun.png" width="54" alt="代理加 TUN 模式图标">
</p>

wing 是一款基于 Flutter + Go 的跨平台代理客户端。它集成 sing-box、Mieru Client、本地 HTTP 代理服务与 Web 控制面板，把节点订阅、测速、网站可用性测试、自动选点、规则分流、隧道连接、DNS 分流、WebRTC 防泄漏和命令行进程规则收进一个轻量桌面入口。界面采用扁平化布局，随网络状态切换直连、代理、TUN、代理 + TUN 四套配色；安装包、桌面窗口和搜索入口使用彩色渐变 wing 图标，首页、自动选择入口和托盘图标会按当前模式自动换成对应图标。

## 1.0.8 更新

- 纯原生 Rust GPU 桌面端重构与减重：Windows 桌面端全面迁移为纯原生 Rust OpenGL 客户端（`eframe`/`egui` GPU 渲染、原生托盘、单实例守护、Win11 DWM 深浅标题栏、Windows Job Object 子进程防孤儿，彻底告别 WebView/Edge/浏览器套壳与 Flutter Windows 运行时），Go 核心拆分为瘦身无头版 `wing-core.exe`（`-s -w -trimpath` 裁切、去除内嵌旧 WebUI 与 Windows 无用 gVisor、`libcronet.dll` 按需懒加载），保持所有 10+ 代理协议与 Android 构建兼容。
- 毫秒级节点热切换：新增 LRU 预热出站池（`warm_pool`）、测速后自动预热 Top 3 低延迟节点、内存态订阅解析缓存与 Stale-While-Revalidate DNS 缓存；TUN 模式下切节点不再销毁重建 Wintun 虚拟网卡，改由 Win32 IP Helper API 毫秒级热更新 `/32` 旁路路由；新增 `/api/events` SSE 实时推送替代高频轮询。
- 极简原生液态玻璃质感：严格剔除冗余说明文案，原生 GPU 绘制四模式联动极光流体背景、鼠标聚光灯边框、液态玻璃滑块胶囊、原生矢量二维码分享与平滑数字翻牌器。
- 版本统一升级至 `1.0.8`。

## 1.0.7.3 更新

- 修复 Android 版 VPN 稳定性与断连问题：服务声明 `stopWithTask="false"` 与 `START_STICKY` 持久意图恢复，抽离 `WingBackendManager` 统一守护 `libwing_backend.so` 并在核心失活时自动重启重绑 TUN FD 而不断开 VPN 接口；接入 `ConnectivityManager.NetworkCallback` 自动追踪已验证的底层网络切换（Wi-Fi/蜂窝）并清理过期连接池；移除 Android 启动时误关 TUN 的竞态。
- 修复 Android 版系统与客户端崩溃：补齐 API 34+ `FOREGROUND_SERVICE_TYPE_SPECIAL_USE` 及 API 21–35 兼容保护，使用显式启动 Intent 构造通知，引入 `SafeMethodResult` 与 `vpnGeneration` 状态锁，修复订阅下拉筛选异常与弹窗控制器提前释放崩溃。
- 修复 Android 版卡顿与内存/FD 异常：TUN SOCKS5 流量改为进程内直连转发消除本地双环回与非 DNS UDP 握手风暴，默认 MTU 调至 `1400`；`/api/stats?summary=1` 跳过 `ReadMemStats` 全局停顿，Flutter 轮询改用长连接池并在后台或非连接页自动暂停；路由编辑器支持搜索与虚拟化懒加载；在启动环境变量和运行时严格启用 `64 MiB` Go 内存上限、并发/缓存收敛、`RLIMIT_NOFILE` 抬升及空载内存归还；工具页新增电池优化保活入口。
- Windows 分发优化：新增应用内直连更新下载与校验（绕开 Edge 标记拦截），补全 `wing.exe` PE 版本/图标/清单资源并保留符号表，安装包清理隐式 PowerShell 调用并提供 `.zip` 与 `SHA256SUMS.txt`。
- 版本统一升级至 `1.0.7.3`。

## 1.0.7.2 更新

- 修复 TUN + 代理模式下刷抖音等国内应用卡顿、被错误代理的问题：匹配直连规则的域名与国内 DNS 服务器改为绑定物理网卡通过国内 DoH/UDP 直接解析，不再经由代理节点转发 DNS，避免解析超时或拿到海外 CDN 节点。
- 修复短 TTL CDN 域名在 TUN 模式下退回走代理的问题：延长 TUN `IP -> 域名` 映射缓存保底时间至 30 分钟并支持提取 `HTTPS`/`SVCB` 记录中的 IP 提示；直连拨号复用已解析目标 IP 与进程内直连 DNS 缓存，避免重复触发系统 DNS 回环。
- 补充抖音、字节跳动与火山引擎 CDN 直连规则，并在启动加载现有规则配置时自动合并新增内置直连域名。
- 版本统一升级至 `1.0.7.2`。

## 1.0.7.1 更新

- 延迟测试改为与 Clash Party（mihomo URLTest + unified-delay）一致：经节点代理向 `https://www.gstatic.com/generate_204` 发送 HEAD 请求，超时 5 秒，以复用连接后的第二次请求耗时为准，不再用直连节点服务器的 TCP/QUIC 探测代替；全量测速并发提升到 50。
- 节点多 IP 选择：节点域名解析出多个地址时，并发探测（TCP 握手或 QUIC 版本协商）并使用最先连通的地址，避免轮换 IP 池中已下线的地址导致测速 Timeout 或连接失败；测速、连接、TUN 路由和 Mieru 均生效。
- 控制面板“极速测速”更名为“延迟测试”。
- 修复开启“优先 IPv6”但本机无可用公网 IPv6 时节点全部 Timeout：优先族全部不可达时自动回退到另一地址族（与 mihomo 的 Happy Eyeballs 一致）；统一延迟第二次请求失败时不再显示接近超时的虚高延迟。
- 修复节点搜索：输入后不再失去焦点，中文等输入法组字期间不再被重绘打断。
- 修复 Hysteria2 节点全部失效：订阅改用同时带 `mihomo` 与 `clash.meta` 标识的客户端名获取完整 Clash 配置，节点数相同时优先结构化配置而非分享链接；Hysteria2 链接支持 `pinSHA256` 与 `insecure=true`，带证书指纹的自签名节点不再因证书校验失败而不可用。已导入的订阅需刷新一次。
- 版本统一升级至 `1.0.7.1`。

## 1.0.7 更新

- 节点域名 DNS 修复：读取订阅中声明的节点专用 DoH（Clash `nameserver-policy`、sing-box `dns.rules` / `domain_resolver`），测速、连接、TUN 路由和 Mieru 均通过它解析节点地址，修复公共 DNS 返回占位 IP 导致整批节点 Timeout 的问题。
- 订阅完整性：订阅更新改为以 `mihomo` 与 `sing-box` 客户端标识并发获取并去重合并，同时拿到仅在各自格式中提供的 Mieru 与 Naive 节点；拒绝“客户端版本太老”一类的占位节点响应。
- 兼容性：解析 sing-box 订阅的 `disable_sni`、`alpn` 与 uTLS 指纹配置。
- 版本统一升级至 `1.0.7`。

## 1.0.6.2 更新

- Android 是独立原生客户端而非网页套壳：APK 内置 Go 代理核心，使用 Flutter 原生页面管理连接、节点、订阅切换/编辑/分享、自动选优、测速、网站测试、DNS/路由编辑与流量状态；系统 `VpnService` 会显示授权说明、常驻通知和 VPN 状态图标，并在 Go 核心确认接管 TUN 文件描述符后才报告连接成功。通用包强制包含 arm64-v8a、armeabi-v7a 与 x86_64（模拟器）核心。
- Android 稳定性与性能：TUN 改用带 gVisor 的移动端用户态网络栈；节点操作使用订阅文件与组内位置稳定寻址，核心重启后不会复用失效索引；各分页按需加载，首页仅轮询轻量流量摘要，并增加带正式 Logo 的启动画面。
- 订阅兼容性增强：验证并覆盖 Hysteria2 普通/端口跳跃节点，以及 VLESS WebSocket、Reality 和 TLS 节点；保留 Clash `fingerprint` 字段。
- 延迟优化：订阅更新由九路并发请求收敛为两路优先探测和按需回退，减少供应商限流；测速统一为一次快速探测加至多一次真实协议回退，并缩短 DNS 与真实握手超时。
- 安全与发布：控制面板继续仅监听本机回环地址，版本统一升级至 `1.0.6.2`，并补充 GitHub 可识别的 MIT 许可证文件。

## 核心特性

- 多协议支持：Hysteria2、TUIC、VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Naive、Mieru、HTTP/SOCKS 等。
- 多入口管理：Flutter 桌面窗口启动后自动显示，Go 系统托盘用于再次唤起窗口、快速切换代理模式、隧道连接和退出；Android 使用独立原生客户端，iOS 暂保留本地控制面板入口。
- 灵动岛导航：默认以收缩胶囊呈现，鼠标悬停后展开为纯图标标签；当前网络状态会改变界面配色，首屏以居中的节点入口卡片作为默认操作入口。
- 本地控制面板：默认运行在 `http://127.0.0.1:10809/`，用于订阅导入、节点管理、测速、网站测试、规则管理、DNS 管理、帮助中心和流量统计。
- 节点管理器：订阅组、聚合组、自定义节点、自动选择和自动节点集中在同一入口；“添加节点”位于“自定义节点”子标签，“导入订阅”位于“订阅组”子标签。
- 订阅管理：支持导入订阅、编辑订阅链接、调整自动更新时间间隔、分享订阅源、刷新订阅，并使用唯一订阅文件名避免多个订阅组冲突。
- 延迟测速：支持单节点、订阅组和聚合组测速；展开订阅组或聚合组时会自动测试组内节点延迟，节点管理器可一键忽略 Timeout 节点。
- 自动选点：支持全节点、指定订阅组和指定聚合组范围内按延迟自动选择节点；开启后会按规则和节点变化自动选择，也支持手动立即选择。
- 自动选点规则：用户可编辑排除关键字、只选地区、只选节点、只选订阅组、只选聚合组、使用/不使用协议和网站可用性规则；默认提供可删除的“不使用香港的节点”规则。
- 网站可用性测试：可检测当前节点对 ChatGPT、Gemini、Claude、TikTok、YouTube、Netflix、BBC News、ESPN 等网站的支持情况，支持一键全量测试和单点测试，也支持添加自定义测试网站。
- 规则分流：支持域名、域名后缀、域名关键字规则，也支持按命令行完整命令或前缀选择直连/代理。
- 隧道连接：基于内置 sing-box TUN + Wintun 接管不遵循系统代理设置的应用流量；需要管理员权限。
- DNS 分流：支持本地 DNS 服务和按域名规则选择 DNS 服务器。
- 隐私辅助：提供 WebRTC 防泄漏策略和连接日志隐私模式，订阅、DNS、路由、自动选择和聚合组等本地配置会通过项目安全存储层读写。
- 五平台发布：Release workflow 会生成 Windows、macOS、Linux、Android 和 iOS 产物；Windows 默认使用标准 Inno Setup 安装包，降低安全软件误报概率。

## 命令行规则说明

命令行进程规则用于本地 HTTP 代理入口收到连接时，根据发起连接的进程命令行改写路由动作。默认预设：

```text
go test -> 直连
```

该能力适用于会连接本地 HTTP 代理的 TCP 请求，例如浏览器、`curl -x http://127.0.0.1:10808 ...`、Go 模块下载等。

`ping` 使用 ICMP，不会进入本地 HTTP 代理，因此不能用 `ping youtube.com` 验证命令行规则是否生效。需要接管这类流量时请使用 TUN 模式。

## 帮助中心

### 网络状态颜色

浅色主题会按当前连接状态切换背景色：直连为白色，代理为浅蓝色，TUN 为浅黄色，代理 + TUN 为浅紫色。文字颜色会随背景一起调整，避免浅色背景下看不清。

### 图标对应关系

安装包、桌面快捷方式、开始菜单和窗口右上角使用彩色渐变 wing 图标。运行时图标会跟随模式切换：浅色直连使用黑灰 wing，深色直连使用白色 wing，代理模式使用蓝色 wing，TUN 模式使用黄色 wing，代理 + TUN 模式使用紫色 wing。首页、自动选择和系统托盘保持同一套映射。

### 安装后没有图标

Windows 有时会缓存旧快捷方式图标。标准安装包会把 `icon.ico` 安装到程序目录，并让开始菜单、桌面快捷方式和卸载项显式使用它；如果搜索结果仍显示旧图标，可退出 wing 后重新安装，或删除旧的开始菜单快捷方式后再安装一次。

### 开启 TUN 提示权限

TUN 会接管不遵循系统代理的应用流量，因此需要管理员权限安装或调用相关网络能力。普通系统代理、节点管理、测速和网站可用性测试不需要管理员权限。

### 控制面板打不开

确认 `wing.exe` 正在运行，并访问 `http://127.0.0.1:10809/`。如果端口被占用或安全软件拦截，请退出占用端口的程序后重启 wing。

### 节点管理器

节点管理器现在以来源子标签组织：订阅组用于导入、编辑、刷新和删除订阅；聚合组用于从多个订阅中组合节点；自定义节点用于添加单节点链接；自动选择用于维护候选范围和规则。节点来源标签下方的“忽略超时节点”会隐藏当前所有来源列表中延迟为 Timeout 的节点，适合测速后快速清理视图。

订阅组的“编辑”会同时保存订阅链接和自动更新时间。订阅地址变更时无需删除旧组，直接编辑原订阅组即可保留它在界面中的位置和关联习惯。

## 技术架构

- 桌面框架：Flutter Desktop + Windows WebView2
- 移动端壳：Flutter + webview_flutter
- 后端进程：Go 常驻服务与系统托盘
- 托盘菜单：getlantern/systray
- 代理核心：sing-box 与项目内适配层
- Mieru 支持：Mieru Client API
- 控制面板：Flutter WebView 承载 Go 标准库 `net/http` 内置静态页面
- 存储：bbolt、本地配置迁移兼容与安全存储封装
- 网络接管：内置 sing-box TUN + Wintun

## 快速开始

### 运行环境

- Windows 10/11、macOS、Linux、Android 或 iOS
- Flutter 3.29.2 或兼容版本
- Go 1.25.0 或兼容版本
- Visual Studio 2022 Build Tools，需安装 “Desktop development with C++” 工作负载，用于构建 Flutter Windows 桌面应用
- Inno Setup 6：使用 `./scripts/mk.ps1 package` 或 `installer` 生成 Windows 标准安装包时需要
- 管理员权限：仅开启 TUN、系统 DNS 覆写或部分系统策略时需要

### 使用方式

1. 运行 `wing.exe`。
2. 桌面控制面板会自动显示；也可以通过托盘菜单再次唤起。
3. 在“节点管理 / 订阅组”导入订阅；单节点链接请到“节点管理 / 自定义节点”添加。
4. 订阅地址或更新时间变化时，在订阅组详情里点击“编辑”保存新地址和更新间隔。
5. 测速后如需隐藏 Timeout 节点，打开节点来源标签下方的“忽略超时节点”。
6. 选择节点并开启系统代理；需要接管更多应用流量时开启隧道连接。
7. 在网站测试中检查当前节点对常用网站的支持情况。
8. 在节点管理的自动选择标签中按需开启自动选点，并维护自动选点过滤规则。
9. 在规则管理中配置域名规则或命令行进程规则。

### 本地构建

```powershell
go mod download
./scripts/mk.ps1 build
```

常用构建命令：

双击根目录的 `build-wing.bat` 可以一键构建 Flutter 控制面板与 Go 后端。

双击根目录的 `package-wing.bat` 可以构建并生成给最终用户使用的 Windows 标准安装包：

```text
dist/wing-1.0.8-windows-x64-setup.exe
```

命令行方式如下：

```powershell
./scripts/mk.ps1 build  # 构建 Flutter 控制面板与 Go 后端
./scripts/mk.ps1 package # 构建并生成 dist/wing-1.0.8-windows-x64-setup.exe 标准安装包
./scripts/mk.ps1 installer # 同 package
./scripts/mk.ps1 portable # 生成旧版自解压安装包，不建议作为公开 Release 资产
./scripts/mk.ps1 backend # 仅构建 Go 后端
./scripts/mk.ps1 run    # 构建 Flutter 控制面板后直接运行 Go 后端
./scripts/mk.ps1 test   # 运行 Go 测试
./scripts/mk.ps1 ui     # 仅构建 Flutter 控制面板
./scripts/mk.ps1 inno   # 使用 Inno Setup 生成标准安装包
```

构建产物：

- `wing.exe`：Go 后端、系统托盘、本地代理与本地 Web API。
- `build/bin/flutter_ui/wing_ui.exe`：Flutter 桌面控制面板，会加载 `http://127.0.0.1:10809/`。
- `dist/wing-1.0.8-windows-x64-setup.exe`：标准 Windows 安装包，用户双击后可选择安装目录。
- `dist/wing-installer.exe`：旧版自解压安装器，仅通过 `portable` 命令生成，公开分发时不推荐使用。

### 其他平台打包

以下脚本会在不满足平台条件时直接失败并给出原因，避免生成不可安装的伪产物：

```bash
# Linux: 需在 Linux 上执行，生成用户态 .run 安装器
bash scripts/package-linux.sh

# macOS: 需在 macOS 上执行，生成 /Applications/wing.app 的 pkg
bash scripts/package-macos.sh

# Android: 需配置 Flutter + Android SDK，生成可安装 APK
bash scripts/package-android.sh

# iOS: 需在 macOS + Xcode 上执行
# 未配置签名时生成 unsigned IPA；配置 IOS_EXPORT_OPTIONS_PLIST 后生成可安装签名 IPA
bash scripts/package-ios.sh
```

可通过环境变量覆盖版本与构建号：

```bash
WING_VERSION=1.0.8 FLUTTER_BUILD_NUMBER=10080 bash scripts/package-android.sh
```

### Release 资产

GitHub Actions 的 `release.yml` 会为 `v*` 标签生成并上传以下资产：

- `wing-1.0.8-windows-x64-setup.exe`
- `wing-1.0.8-windows-x64-setup.zip`
- `wing-1.0.8-linux-x64.run`
- `wing-1.0.8-macos-x64.pkg`
- `wing-1.0.8-android-universal.apk`
- `wing-1.0.8-ios-unsigned.ipa`
- `SHA256SUMS.txt`

iOS 默认 Release 资产是未签名 IPA，需要 Apple Developer 证书签名后才能真机分发；本地可通过 `IOS_EXPORT_OPTIONS_PLIST=/path/to/ExportOptions.plist bash scripts/package-ios.sh` 生成签名 IPA。Windows 代理软件未签名时仍可能被部分安全软件误报；仓库提供 `scripts/sign-windows.ps1`，在配置代码签名证书后可自动签名 Windows 可执行文件和安装包。

## 安全与隐私

- 控制面板默认只监听 `127.0.0.1:10809`，不会默认暴露到局域网。
- Web UI API 要求本地可信 Origin 与 `X-Wing-Request` 请求头，降低跨站调用风险。
- 移动端 WebView 只允许打开 localhost、Android 模拟器地址和私有局域网地址。
- DNS 泄漏防护、WebRTC 防泄漏、系统 DNS 覆写和 TUN 接管均需要用户显式开启或确认。
- 节点、订阅和网络配置属于敏感信息，公开 issue 或日志时请先脱敏。

## 开源协议

本项目采用 MIT 协议开源。第三方依赖遵循其各自许可证。

---

Created by Ethan-Wanng
