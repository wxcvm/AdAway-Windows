# Windows 11 实际开机免 UAC 验收

此处不是安装教程，也不代表候选安装包已发布。只有候选安装包实装及普通用户 CI 通过后才在有备份的测试电脑进行以下操作。Windows Server hosted runner 的 SCM 重启、地址丢失模拟不能替代 Windows 11 整机重启。

## 准备

- 使用待验收的普通 Windows 安装包和独立管理员恢复服务安装包，记录两个版本、SHA256 与 commit。
- 复制现有监听授权，首次安装时明确确认管理员授权；在普通 ADBlock 中保存同一监听地址、端口并启用“启动时恢复缺失地址”和“开机自启动”。
- 确认现有 CA 信任及 AdGuard 联动配置；不为通过验收关闭 UAC、证书校验或系统安全策略。
- 不在测试中使用以管理员权限运行主程序、手动启动恢复服务或提前创建监听地址作为替代。

## 两次完整重启

1. 使用 Windows“重启”（不是睡眠、休眠或仅注销），登录原来的交互账号。观察从登录到 ADBlock 托盘出现是否要求管理员权限；不要手动启动 ADBlock 或批准额外 UAC。
2. 在普通 PowerShell 运行本仓库的只读证据采集工具。把路径替换为实际安装位置；如需要，明确传入该 Webserver 已知的 CA 公钥证书（不导入证书、不使用私钥）。
3. 保留第一份 JSON，并实际在 AdGuard 中发起 HTTP、HTTPS 测试请求，核对 ADBlock 收到请求和实际拦截状态。
4. 再完整重启一次，重复第 1–3 步并保留第二份 JSON。

    powershell -NoProfile -File .\tools\verify-listener-restore-boot.ps1 -Executable 'D:\ADBlock\webserver.exe'

也可以在普通 PowerShell 中直接执行脚本；如果执行策略阻止脚本，按组织策略使用可信签名或批准的方式执行，不要求关闭策略。可选参数 -CaFile 指向该安装实例的已知 CA 证书，以进行显式证书验证。

## 判定

两次 JSON 的 BootTime 必须不同；每次 ServiceState=Running、ServiceStartMode=Auto、WebserverElevated=false、SameInteractiveUser=true、HkcuAutostartPresent=true，授权 tuple 一致且每个已启用地址的 HTTP/HTTPS 新鲜 nonce 回执均通过。

每个 HTTP/HTTPS 回执还要求在请求前后读取 TCP 监听表：授权地址与端口必须由同一 Webserver PID 明确监听，不能把别的进程或通配监听算作通过。PID 检查是两次快照，不证明开机自启的来源。

还必须有人明确记录两次登录均没有自动 UAC，以及 AdGuard 实际请求通过。脚本不能证明安全桌面上未出现提示，也不验证 AdGuard 自身拦截效果。任何错误均为失败或未验收，不得用旧测试结果替代。

## 失败处理

保持原有设置，记录失败步骤、错误码、服务状态和候选版本；不要通过关闭 UAC、自动提权主程序或放宽文件权限掩盖问题。只读工具不安装、不启动或停止服务、不创建地址、不更改信任库。需要回退时，由管理员使用经过验证的独立卸载流程，普通 Adblock 继续按原版方式运行。

Windows curl 使用 Schannel 时，本地 CA 可能因撤销状态未知而拒绝 HTTPS；记录该失败，不关闭证书校验。CI 的显式 CA OpenSSL 回执只证明离线链和名称，不能替代用户客户端信任验收。

## 测试附件来源

仅在本仓库 #97 原候选分支或 #100 集成候选分支的 GitHub-hosted Windows 完整 CI 通过后生成 Actions 附件 `listener-restore-manual-acceptance`。其中包含独立候选安装器、普通 Webserver ZIP、验收脚本、文档、BUILD-INFO.json 和 SHA256SUMS.txt。先核对 Actions 来源、提交与 SHA256；哈希仅用于完整性核对，不等同于 Authenticode 签名。候选包未签名时应明确记录，限受控测试机，不分发到日常用户或自动更新源。附件不包含静默 CI fixture，不证明真实重启或 AdGuard 验收完成。

集成候选应优先使用 #100 对应的同一次运行附件，不混用 #97 的旧 Webserver 或独立恢复服务。下载并解压附件后，验收脚本位于附件根目录（仓库源码中的路径则是 `tools/verify-listener-restore-boot.ps1`）。请先保留现有配置、规则和 CA 的备份，并按受控测试机流程核对两个组件的来源；不要将未签名候选用于日常自动更新。
