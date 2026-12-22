@echo off
chcp 936 >nul
setlocal enabledelayedexpansion

title WinPortRadar Windows 服务安装向导

:: 检查管理员权限
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 请右键选择“以管理员身份运行”此脚本！
    pause
    exit /b 1
)

set "SRC_EXE=%~dp0WinPortRadar.exe"
if not exist "%SRC_EXE%" (
    echo [错误] 未在当前目录找到 WinPortRadar.exe！
    pause
    exit /b 1
)

set "INSTALL_DIR=%ProgramFiles%\WinPortRadar"
set "TARGET_EXE=%INSTALL_DIR%\WinPortRadar.exe"
set "CONFIG_PATH=%ProgramData%\WinPortRadar\config.json"

echo ========================================================
echo   WinPortRadar - Windows Server 端口与实时流量监测服务
echo ========================================================
echo.

set "PORT=19090"
set /p "INPUT_PORT=请输入 Web 控制台监听端口 (直接回车默认 19090): "
if not "!INPUT_PORT!"=="" set "PORT=!INPUT_PORT!"

set "INIT_PWD="
echo.
echo 登录账号默认: admin
echo 默认密码:     admin (首次登录浏览器时会强制要求重置为新密码)
set /p "INIT_PWD=如需现在直接设置自定义密码请输入 (至少6位，直接回车保留默认 admin): "

set "ADD_FW=Y"
echo.
set /p "INPUT_FW=是否自动添加 Windows 防火墙入站放行规则 TCP %PORT%？(Y/N，默认 Y): "
if /i "!INPUT_FW!"=="N" set "ADD_FW=N"

echo.
echo [1/4] 正在停止并清理旧服务（如存在）...
sc query WinPortRadar >nul 2>&1
if %errorlevel%==0 (
    sc stop WinPortRadar >nul 2>&1
    timeout /t 2 /nobreak >nul
    sc delete WinPortRadar >nul 2>&1
    timeout /t 1 /nobreak >nul
)

echo [2/4] 正在复制程序到 "%INSTALL_DIR%" ...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
copy /y "%SRC_EXE%" "%TARGET_EXE%" >nul
if %errorlevel% neq 0 (
    echo [错误] 复制文件失败，请确认旧进程已退出。
    pause
    exit /b 1
)

echo [3/4] 正在写入服务配置 (%CONFIG_PATH%) ...
if not "!INIT_PWD!"=="" (
    "%TARGET_EXE%" --set-password "!INIT_PWD!" --port !PORT! --bind 0.0.0.0 --service-config
    if %errorlevel% neq 0 (
        echo [错误] 设置密码失败，请检查密码长度是否不少于 6 位且不是 admin。
        pause
        exit /b 1
    )
) else (
    "%TARGET_EXE%" --set-port !PORT! --bind 0.0.0.0 --service-config
    if %errorlevel% neq 0 (
        echo [错误] 设置端口失败。
        pause
        exit /b 1
    )
)

echo [4/4] 正在注册并启动 Windows 服务 WinPortRadar ...
sc create WinPortRadar binPath= "\"%TARGET_EXE%\"" start= auto DisplayName= "WinPortRadar 端口与实时流量监测服务" >nul
if %errorlevel% neq 0 (
    echo [错误] 注册 Windows 服务失败！
    pause
    exit /b 1
)
sc description WinPortRadar "实时检测 Windows Server 占用端口、对应进程/Windows服务/HTTP.sys归属及内核级 ETW 流量，提供局域网密码保护的 Web 控制台。" >nul
sc failure WinPortRadar reset= 86400 actions= restart/5000/restart/10000/restart/30000 >nul
sc start WinPortRadar >nul

if /i "%ADD_FW%"=="Y" (
    netsh advfirewall firewall delete rule name="WinPortRadar Web" >nul 2>&1
    netsh advfirewall firewall add rule name="WinPortRadar Web" dir=in action=allow protocol=TCP localport=%PORT% >nul
    echo [防火墙] 已添加 TCP %PORT% 入站放行规则 "WinPortRadar Web"。
)

echo.
echo ========================================================
echo   安装成功！WinPortRadar 服务已启动（开机自启）。
echo ========================================================
echo 本机访问:   http://127.0.0.1:%PORT%
echo 局域网访问: http://^<本服务器IP^>:%PORT%
if "!INIT_PWD!"=="" (
    echo 默认账号:   admin
    echo 默认密码:   admin  （首次登录必须重置密码！）
) else (
    echo 登录账号:   admin  （已使用您设置的自定义密码）
)
echo 配置文件:   %CONFIG_PATH%
echo.
pause
