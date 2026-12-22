# WinPortRadar

**Windows Server 端口占用、服务归属与实时流量监测服务**。

编译为单个自包含 `WinPortRadar.exe`（零外部依赖、零 CDN、无需安装 .NET/Node/Python/Npcap），支持作为 **Windows 服务**常驻运行，并通过内置 Web 面板供本机与局域网浏览器输入账号密码实时查看。

## 默认登录信息

- **默认账号**：`admin`
- **默认密码**：`admin`
- **安全机制**：首次登录使用默认密码时，系统会**强制要求重置为不少于 6 位的新密码（不能继续使用 `admin`）**，完成重置前禁止访问任何监测接口。
- **默认端口**：`19090`（`http://0.0.0.0:19090`）

## 核心功能

1. **全量端口采集（IPv4 + IPv6 / TCP + UDP）**：直接调用 Windows 原生 `iphlpapi.dll`（`OWNER_MODULE`），毫秒级获取全部监听/绑定端口与活动连接，自动识别暴露范围（对外监听 / 指定网卡 / 仅本机）。
2. **深度程序与服务归属**：
   - `svchost.exe` 内具体 Windows 服务精准识别（`OwnerModule` 标签）
   - Windows 服务 SCM 枚举映射（含 `NSSM`/`WinSW` 父进程托管服务识别）
   - 原生读取进程 PEB 完整启动命令行，自动提炼业务摘要（`java -jar`、`dotnet .dll`、`node`、`python`、`w3wp -ap` 等）
   - `PID 4 (System)` HTTP.sys / IIS URL 绑定反查
3. **内核级实时端口流量监测（ETW）**：
   - 使用私有会话 `WinPortRadar-NetTrace` 订阅内置 `Microsoft-Windows-Kernel-Network`，不与资源监视器冲突，无需安装任何驱动。
   - 实时计算每个端口的入站/出站速率（`RX/TX B/s`）、60 秒波形曲线、累计流量、最近活跃时间与静默时长，区分 **实时有流量 / 近期有流量 / 暂无流量**。
   - 非管理员控制台运行自动降级并提示。
4. **局域网安全访问**：PBKDF2-SHA256 哈希存密、HMAC-SHA256 签名 `HttpOnly` Cookie、IP 防爆破限流、修改密码自动使旧会话失效。
5. **一键导出**：支持导出 UTF-8 BOM 的 CSV（Excel 直接打开不乱码）和 JSON。

## 部署到 Windows Server

1. 运行 `scripts\publish.ps1`（或直接使用已生成的 `dist\` 目录）。
2. 将 `dist\` 目录复制到 Windows Server。
3. 右键 **以管理员身份运行** `install-service.bat`，按提示确认端口（默认 `19090`）、密码（可保留默认 `admin` 登录后重置）与防火墙放行规则。
4. 浏览器访问：
   - 本机：`http://127.0.0.1:19090`
   - 局域网：`http://<服务器IP>:19090`

卸载时以管理员身份运行 `uninstall-service.bat`。

## 命令行工具

```powershell
# 查看当前配置路径、监听端口、账号与服务状态
WinPortRadar.exe --status --service-config

# 直接修改密码与端口
WinPortRadar.exe --set-password "YourStrongPassword!" --port 19090 --service-config

# 重置回默认 admin / admin（下次登录强制重置密码）
WinPortRadar.exe --reset-default-password --service-config

# 以控制台模式直接测试运行
WinPortRadar.exe
```

## 配置文件位置

- **Windows 服务模式**：`%ProgramData%\WinPortRadar\config.json`
- **便携控制台模式**：`WinPortRadar.exe` 同目录 `config.json`
- 可通过 `--config <路径>` 显式指定。

## 构建与测试

```powershell
dotnet test tests\WinPortRadar.Tests\WinPortRadar.Tests.csproj
powershell -ExecutionPolicy Bypass -File scripts\publish.ps1
```
