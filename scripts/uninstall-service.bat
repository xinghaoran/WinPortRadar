@echo off
chcp 936 >nul
setlocal enabledelayedexpansion

title WinPortRadar 服务卸载

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 请右键选择“以管理员身份运行”此脚本！
    pause
    exit /b 1
)

echo 正在停止并删除 Windows 服务 WinPortRadar ...
sc query WinPortRadar >nul 2>&1
if %errorlevel%==0 (
    sc stop WinPortRadar >nul 2>&1
    timeout /t 2 /nobreak >nul
    sc delete WinPortRadar >nul 2>&1
    echo [完成] 服务已卸载。
) else (
    echo [提示] 未检测到已安装的 WinPortRadar 服务。
)

netsh advfirewall firewall delete rule name="WinPortRadar Web" >nul 2>&1
echo [完成] 已清理防火墙规则 "WinPortRadar Web"（如存在）。

set "INSTALL_DIR=%ProgramFiles%\WinPortRadar"
if exist "%INSTALL_DIR%" (
    rmdir /s /q "%INSTALL_DIR%" >nul 2>&1
    echo [完成] 已移除程序目录 "%INSTALL_DIR%"。
)

set "DATA_DIR=%ProgramData%\WinPortRadar"
if exist "%DATA_DIR%" (
    set "DEL_CFG=N"
    set /p "DEL_CFG=是否同时删除配置文件目录 %DATA_DIR%？(Y/N，默认 N): "
    if /i "!DEL_CFG!"=="Y" (
        rmdir /s /q "%DATA_DIR%" >nul 2>&1
        echo [完成] 已删除配置目录。
    )
)

echo.
pause
