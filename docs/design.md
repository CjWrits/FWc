# FWc Architecture & Technical Design Document

## 1. System Overview
**FWc** is a lightweight, high-performance Windows firewall engine written in C. It performs real-time IP packet filtering, rule set management, thread-safe event logging, and configurable default network security policies.

---

## 2. Component Architecture

```
                       +-------------------------+
                       |      main.c (CLI)       |
                       +------------+------------+
                                    |
                                    v
                       +-------------------------+
                       |  firewall_engine.c      |
                       +----+---------------+----+
                            |               |
              +-------------+               +-------------+
              |                                           |
              v                                           v
  +-----------------------+                   +-----------------------+
  |   config.c            |                   | network_monitor.c     |
  | (Config Load/Save)    |                   | (Capture & Filter)    |
  +-----------------------+                   +-----------+-----------+
              |                                           |
              v                                           v
  +-----------------------+                   +-----------------------+
  | rule_manager.c        |                   | packet_filter.c       |
  | (Rule File Parse/Mgt) |------------------>| (Matching Engine)     |
  +-----------------------+                   +-----------+-----------+
                                                          |
                                                          v
                                              +-----------------------+
                                              | logging.c             |
                                              | (Thread-Safe Logs)    |
                                              +-----------------------+
```

---

## 3. Core Modules

### 3.1 Firewall Engine (`src/firewall_engine.c` / `include/firewall.h`)
- Coordinates the lifecycle of the firewall system (`init`, `start`, `stop`, `cleanup`).
- Spawns background network monitoring threads via Win32 `CreateThread`.
- Maintains active firewall states (`FIREWALL_STATE_STOPPED`, `FIREWALL_STATE_RUNNING`, etc.).

### 3.2 Packet Filter (`src/packet_filter.c` / `include/packet_filter.h`)
- Evaluates incoming/outgoing packet headers against linked lists of `filter_rule_t`.
- Supports source/destination IP masking, source/destination ports, protocol matching (TCP/UDP/ICMP/ANY), and traffic direction (Inbound, Outbound, Both).
- Performs rule file persistence (`save_rules_to_file` and `load_rules_from_file`).

### 3.3 Rule Manager (`src/rule_manager.c` / `include/rule_manager.h`)
- Higher-level manager for adding rules from formatted strings or configuration files.
- Provides rule removal, listing, export, and import APIs.

### 3.4 Network Monitor (`src/network_monitor.c` / `include/network_monitor.h`)
- Utilizes Winsock Raw Sockets (`SOCK_RAW`, `SIO_RCVALL`) for capturing IPv4 packets on Windows adapters.
- Provides packet sampling/simulation fallback for non-administrator test environments.
- Feeds captured `packet_info_t` structures into `process_packet()` for rule evaluation and logging.

### 3.5 Configuration Manager (`src/config.c` / `include/config.h`)
- Manages `firewall_config_t` default values, configuration loading, and saving from `config/firewall.conf`.

### 3.6 Logging Engine (`src/logging.c` / `include/logging.h`)
- Thread-safe logging protected by Win32 `CRITICAL_SECTION`.
- Supports levels (`ERROR`, `WARNING`, `INFO`, `DEBUG`) and specialized packet event formatting.

---

## 4. Rule Evaluation Pipeline
1. For every captured packet, `packet_filter_apply()` traverses the rule list from head to tail (first-match policy).
2. If a rule matches `(src_ip & mask) == (rule_src_ip & mask)` AND `(dst_ip & mask) == (rule_dst_ip & mask)` AND ports AND protocol AND direction:
   - Evaluates to rule action (`0 = ALLOW`, `1 = BLOCK`).
3. If no rule matches (`-1`), falls back to the default policy defined in `firewall_config_t` (`default_allow_inbound`, `default_allow_outbound`).
