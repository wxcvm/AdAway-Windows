ADBlock 拦截服务器 - Windows 11 (x64) 独立版
================================================

这是什么：
  取自 ADBlock（AdAway 分支）项目中的 C 语言 Web 服务器组件
  （webserver/jni/webserver.c + mongoose + OpenSSL），打包为原生
  Windows 11 x64 可执行文件。功能：
    * 拦截占位图 / 空 JS / CSS / 字体 / 媒体 / API 请求（与 Android 相同的
      CORS 与缓存策略）；
    * 每个域名使用自有 CA 签发的 HTTPS(SNI) 证书；
    * 原生仪表盘：实时 KPI、按小时/按天柱状图、证书状态、"信任 CA"、
      "开机自启动"、"深色外观"；
    * "监听状态"卡片：每个端口是否绑定成功一目了然；
    * 热加载 block_config.json / allowlist.txt；
    * /internal-stats（JSON）、/internal-ws（实时）、/internal-test。

快速开始（双击即可）：
  1. 解压到任意目录（例如 C:\ADBlock），所有文件放在一起。
  2. 双击 start.bat。
     - 弹出仪表盘窗口，显示实时统计与图表。
     - 服务器监听 http://localhost:8080 与 https://localhost:8443
       （resources 目录位于 exe 同级，缺失时自动创建）。
  3. 在仪表盘中：
     - "信任 CA" - 按提示检查/导入本机 CA；HTTPS 能否被信任
       仍取决于客户端的证书库、浏览器设置和证书固定策略；
     - "打开测试页" - 打开当前实际响应监听的 /internal-test（默认
       HTTPS 127.0.0.1:8443；自定义地址使用 HTTP，HTTPS 严格检测见联动诊断）；
     - "开机自启动" - 注册 HKCU Run（无需管理员；命令行带 --minimized，
       开机后常驻托盘）；
     - "深色外观" - 立即切换深色主题并记住选择（未勾选时跟随 Windows）；
     - 关闭窗口 = 最小化到托盘（双击托盘图标恢复，右键菜单可退出）。
  4. 端口被占用时：仪表盘照常打开，"监听状态"卡片会标出失败的端口，
     点"改用备用端口 18080/18443"即可自动换端口并重启。

命令行：
  webserver.exe [选项]
    --resources <dir>  资源目录（img_*.webp、test.html、allowlist、
                       block_config.json）。默认 exe 同级的 resources。
    --http-port N      HTTP 端口（默认 8080）
    --https-port N     HTTPS 端口（默认 8443）
    --stats-port N     仅回环的管理端口（默认 8686）：提供 /internal-stats
                       与 /control。即使 8080/8443 被占用或绑定失败，
                       仪表盘仍能读取统计并控制服务器。
    --bind all         监听所有网卡（默认仅回环）
    --minimized        启动后直接进托盘（开机自启动使用）
    --debug            输出 mongoose 详细日志
    --no-gui           无界面运行（纯服务）
    --install-autostart / --uninstall-autostart   注册/移除开机自启动后退出

日志与配置：
  * webserver.log      与 exe 同目录（超过 1 MB 自动轮转）：绑定失败、
                       证书生成、配置重载等事件都会记录；
  * webserver.ini      保存 http/https 端口、bind_all、theme；
                       也可手工写 proxy=127.0.0.1:7890，优先于其他线路；
                       未设置时使用 HTTPS_PROXY/HTTP_PROXY 环境变量指定的
                       代理（仅支持 HTTP 代理 host:port，可带 http://）；
                       显式代理无效或不可达时停止，不回退直连。
                       Windows WinHTTP 可能绕过代理直连回环目标：显式代理模式
                       拒绝回环、链路本地和有歧义的本地/数字域名及其重定向，
                       不发送请求；非 ASCII 域名请使用 ASCII Punycode。
                       代理服务器本身仍可使用 127.0.0.1 或 [::1]。
                       都未设置时，请求才按直连 → 系统代理 → 本机常用代理端口尝试。
                       mirror=https://ghfast.top/ 可加速更新包（仅 HTTPS）；
                       清单/API 和 SHA-256 必须从官方 GitHub HTTPS 获取，
                       镜像不能提供摘要。官方元数据暂不可达时不提供自动更新，
                       不用旧磁盘缓存提供自动更新选项。订阅 HTTP(S) 链接及自定义
                       端口保持原意，不走更新镜像；HTTPS 不降级到 HTTP。
                       每次检查的线路、HTTP 状态码与耗时都会写进
                       webserver.log，失败时先看那几行就能知道卡在哪；
    证书信任：设置页“信任 CA”会同时写入“当前用户根”和（有管理员权限时的）
              “本机根”，装完会回读校验，状态栏直接显示“已信任（用户根 +
              本机根）”这类结果；只想覆盖当前账户时用普通权限运行即可；
    请求历史：服务端最多保留 4096 条历史，仪表盘的实时统计摘要最多
              展示 400 条；完整筛选与分页、导出请使用“请求日志”页。
              仅显示真正进入本服务的 HTTP/HTTPS 请求；AdGuard 的 DNS
              决策或 TLS 握手失败不一定产生可搜索的 HTTP 请求记录。
    拦截方式：设置页每个类型一个按钮，点击在 占位响应 → 空响应 → 204 →
              不拦截 之间循环，旁边的“恢复推荐默认”一键回到推荐值
              （看得见占位图的用占位；脚本/样式/字体用空响应；
              API/遥测/配置/WebSocket 用 204）。改完立即生效，不用重启，
              查询日志的“方式”列会显示实际用的哪一种。
    更新安全：便携版更新不再直接覆盖目录，而是“旧目录改名备份 → 新版本就位 →
              回填你的数据 → 启动观察 5 秒 → 失败自动回滚旧版本”；
    /control 控制接口需要 resources/control_token.txt 里的随机令牌
              （仪表盘自动带上，用 curl 时加 ?token=<令牌> 或
              -H "X-ADBlock-Token: <令牌>"）。
  * block_config.json  拦截策略（界面里勾选即时生效）。

AdGuard Home 协同向导（只给出建议，不改第三方设置）：
  * 在“设置”页点击“AdGuard Home 协同向导”，或右键托盘图标打开。
  * 先选择 AdGuard Home 的客户端是否包含其他设备；向导会给出候选 IPv4、
    检查 HTTP 80 / HTTPS 443、LAN 绑定、本地管理服务和当前用户 CA 信任。
  * 在 AdGuard Home 中手工选择 DNS 自定义阻断 IP 模式（custom_ip），
    再按验证结果设置 blocking_ipv4；其他设备不能使用本机的 127.0.0.1。
  * DNS 不带端口、IPv6 需单独验证；还要测试被拦域名是否实际连到
    本服务，以及目标客户端是否信任 CA。证书固定应用可能拒绝 HTTPS。
  * 这不是 AdGuard for Windows/Android 客户端的通用设置入口；
    不自动修改其配置，不自动启用全局路由或 TLS 中间人。

使用 80/443 端口：
  需要管理员权限：以管理员身份运行终端，并加 --http-port 80 --https-port 443。

性能说明：
  * 统计采集在独立线程中完成，界面不会因服务器无响应而卡顿；
  * 证书状态与受信任根查询有 30 秒缓存；
  * 统计 / SNI 缓存落盘做了节流（最多每 15 秒 / 60 秒一次），
    避免无意义的磁盘写入。

Windows SmartScreen / 智能应用控制：
  未签名的预览版安装器和 EXE 可能被 Windows 11
  Smart App Control、SmartScreen 或 Defender 直接拦截；某些拦截
  根本没有“更多信息”按钮，也不会生成 webserver.log。
  不要为了启动预览版关闭系统保护。检查 Windows 安全中心 →
  应用和浏览器控制 → 智能应用控制，以及“保护历史记录”。
  tools/diagnose-preview-installer.ps1 提供只读哈希、签名和日志检查。
  注意：不应仅凭版本号判断签名是否存在，应检查实际文件签名状态。
  正式签名版需由仓库维护者配置可信代码签名证书并重新构建，
  仅改快捷方式参数不能解决操作系统对未签名安装器的拦截。

平台差异：
  * 透明代理（--proxy-filter，依赖 iptables 重定向）只在 Android/Linux 上
    生效，Windows 上不会启用。
  * 当前 Windows 版本只有本地 HTTP/HTTPS 响应监听和接收到的请求过滤；
    还没有 TUN/WFP 全局流量接管、系统 DNS 自动配置或 UDP/QUIC 拦截。
  * AdGuard 显示已拦截、已重定向或返回自定义 DNS IP，不等于本服务
    一定收到了 HTTP 请求。DNS 返回 IP 不含端口：使用 DNS 自定义
    IP 模式时应核对目标 HTTP 80、HTTPS 443 与实际监听端口；当前
    程序默认监听 8080、8443，需要单独验证重定向后的连通性。
    若 TLS 在 HTTP 之前失败，同样可能只有 TLS 错误、没有请求行。
    不要把未记录直接视为正常放行，也不要从统计百分比推导整机覆盖率。
    “服务器运行中”“端口绑定正常”不等于“电脑全部流量已过滤”。
  * 已增加无副作用的流量模式决策器与 AdGuard 进程只读探测。
    检测到 AdGuard 进程不代表确认冲突，目前不会自动修改其配置
    或切换 Windows 系统代理、路由。实现进度见 docs/traffic-mode-foundation.md。

故障排查：
  * 更新很慢或者一直失败：这条线路到 GitHub 资源节点（release-assets.githubusercontent.com）
    的下载速度实测可能只有十几 KB/s，4 MB 的包需要四分钟左右。更新器现在会
    自动重试最多 5 次、并且断点续传（仪表盘状态栏显示百分比），请让它跑完；
    主包（安装器）实在取不回来时会自动改用体积更小的便携包。
  * "无法创建 resources 目录" / "CA 生成失败" - 目录不可写：换到用户目录，
    或用 --resources 指定其它位置。
  * 仪表盘一直显示"等待服务器 ..." - 等几秒；仍不行请查看 webserver.log，
    并看"监听状态"卡片（红色 = 该端口没有绑定成功）。
* 按应用统计：Windows 没有 /proc，改用 IP Helper 的 TCP 表（GetExtendedTcpTable）
  把每条连接映射到所属进程，再取进程名。侧边栏"应用日志"页显示
  「进程 / 连接数 / 请求数 / 拦截数」排行与最近请求（拦截 / 放行 / 代理 + 主机名）；
  查不到所属进程时显示 `id <PID>`。
* "应用日志"页的"方式"列回答"为什么被拦、怎么拦的"：命中的策略类型
  （图片/脚本/样式表/字体/媒体/页面结构/API/遥测/配置/WebSocket）+ 该类型当前的处理方式
  （占位 / 204 / 放行）。设置页的"检查更新"按钮在"导出诊断信息"下方。


许可证与第三方依赖：
  * 本仓库原创 Windows 代码的独立授权条款仍待权利人确认；本文不授予新的许可。
  * AdAway 上游代码及第三方组件各自保留原有版权与授权条件，详情见 THIRD_PARTY_LICENSES.md。
  * 目前 Mongoose GPL-2.0-only 与 GPLv3 派生服务端的组合存在待解决兼容风险；
    文档补齐并不代表已具备发行该组合程序的全部权利，发布前应完成许可复核或替换。
