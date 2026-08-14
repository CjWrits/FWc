@echo off
echo ===================================================
echo Installing FWc Windows Firewall Engine
echo ===================================================

if not exist "..\logs" mkdir "..\logs"
if not exist "..\bin" mkdir "..\bin"

echo Building FWc executable...
cd ..
gcc -Wall -Wextra -Iinclude src/main.c src/firewall_engine.c src/packet_filter.c src/config.c src/logging.c src/network_monitor.c src/rule_manager.c -o bin/fwc.exe -lws2_32 -liphlpapi

if %ERRORLEVEL% EQU 0 (
    echo.
    echo Installation succeeded! Executable compiled to bin\fwc.exe
) else (
    echo.
    echo Compilation failed! Please ensure GCC is installed and on your PATH.
)
pause
