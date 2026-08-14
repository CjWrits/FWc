@echo off
echo ===================================================
echo Uninstalling FWc Windows Firewall Engine
echo ===================================================

cd ..
if exist "bin\fwc.exe" (
    echo Removing executable...
    del "bin\fwc.exe"
)

if exist "bin" rmdir "bin"

echo.
echo FWc has been uninstalled successfully.
pause
