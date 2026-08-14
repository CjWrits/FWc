 ### 1. Building the Project

  You can compile the project using GCC (MinGW/MSYS2) via any of the following methods:

  • Using the build script:
    .\build.bat

  • Using Makefile:
    mingw32-make

  • Using the installation script:
  Double-click or run install.bat.

  This compiles the source code in src/ and generates the binary executable at bin/fwc.exe.
  ──────
  ### 2. Running in Interactive Shell Mode

  To launch the interactive control console, simply run:

    .\bin\fwc.exe

  This presents the interactive menu shell:

    ----------------------- FIREWALL CONTROL MENU -----------------------
      1. Start Firewall Engine
      2. Stop Firewall Engine
      3. View Firewall Status
      4. List Active Filtering Rules
      5. Add Custom Filter Rule
      6. Remove Filter Rule by ID
      7. Clear All Active Rules
      8. Import Rules from File
      9. Export Rules to File
     10. View Firewall Log File
      0. Exit
    ---------------------------------------------------------------------
    Select an option [0-10]:
    ──────
  ### 3. Running Command-Line Interface (CLI) Commands

  You can also run non-interactive single operations directly from your terminal:

  • Check Firewall Engine Status:
    .\bin\fwc.exe status

  • Display Active Filtering Rules:
    .\bin\fwc.exe rules

  • Start Firewall Monitoring (press Enter to exit):
    .\bin\fwc.exe start

  ──────
  ### 4. Rule Format & Customization

  Rules are loaded on startup from default_rules.conf.

  Rule Definition Syntax:

    ACTION DIRECTION PROTOCOL SRC_IP SRC_MASK SRC_PORT DST_IP DST_MASK DST_PORT DESCRIPTION

  Examples:

  • Block inbound HTTP on port 80:
    BLOCK IN TCP 0.0.0.0 0.0.0.0 0 0.0.0.0 0.0.0.0 80 Block HTTP Inbound

  • Allow outbound HTTPS on port 443:
    ALLOW OUT TCP 0.0.0.0 0.0.0.0 0 0.0.0.0 0.0.0.0 443 Allow HTTPS Outbound

  ──────
  ### 5. Administrator Privileges & Logging

  • Promiscuous Packet Capture: To capture real live network adapter traffic via Winsock Raw Sockets (SOCK_RAW), run Command Prompt or PowerShell as
  Administrator. If run without Admin rights, the engine automatically uses its built-in traffic sampler mode for testing.
  • Logs: Filtered packet logs and system status events are recorded to logs/firewall.log and can be inspected via Option 10 in the menu shell.
