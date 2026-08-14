@echo off
echo Building FWc Windows Firewall...

if not exist bin mkdir bin
if not exist logs mkdir logs

gcc -Wall -Wextra -Iinclude src/main.c src/firewall_engine.c src/packet_filter.c src/config.c src/logging.c src/network_monitor.c src/rule_manager.c -o bin/fwc.exe -lws2_32 -liphlpapi

if %ERRORLEVEL% EQU 0 (
    echo Build Successful: bin\fwc.exe
) else (
    echo Build Failed with Error Code %ERRORLEVEL%
)
