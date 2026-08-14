# FWc Function & Module API Reference

## 1. Firewall Engine API (`include/firewall.h`)

### `int firewall_init(firewall_t *fw)`
Initializes the firewall data structure, sets default configuration values, initializes logging, packet filtering, rule manager, and loads default rules.
- **Parameters**: `fw` - Pointer to `firewall_t` instance.
- **Returns**: `0` on success, `-1` on error.

### `int firewall_start(firewall_t *fw)`
Starts the network monitoring engine and background processing thread.
- **Parameters**: `fw` - Pointer to `firewall_t` instance.
- **Returns**: `0` on success, `-1` on error.

### `int firewall_stop(firewall_t *fw)`
Stops the firewall engine and waits for background thread termination.
- **Parameters**: `fw` - Pointer to `firewall_t` instance.
- **Returns**: `0` on success, `-1` on error.

### `int firewall_cleanup(firewall_t *fw)`
Frees active rule chains, saves updated configurations, and releases system resources.
- **Parameters**: `fw` - Pointer to `firewall_t` instance.
- **Returns**: `0` on success, `-1` on error.

### `void firewall_print_status(firewall_t *fw)`
Displays formatted engine status, rule counts, and configuration settings on standard output.

---

## 2. Packet Filter API (`include/packet_filter.h`)

### `int packet_filter_add_rule(filter_rule_t **rules, filter_rule_t *new_rule)`
Appends a copy of `new_rule` to the rule linked list.

### `int packet_filter_remove_rule(filter_rule_t **rules, int rule_id)`
Removes rule at 0-indexed `rule_id` from the list.

### `int packet_filter_apply(packet_info_t *packet, filter_rule_t *rules)`
Evaluates packet against rule chain. Returns `0` (ALLOW), `1` (BLOCK/DENY), or `-1` (No Match).

### `int packet_filter_load_rules_from_file(filter_rule_t **rules, const char *filename)`
Parses rule file and appends rules to list.

### `int packet_filter_save_rules_to_file(filter_rule_t *rules, const char *filename)`
Saves active rule chain to file in standard configuration format.

---

## 3. Rule Manager API (`include/rule_manager.h`)

### `int rule_manager_add_rule(filter_rule_t **rules, const char *rule_string)`
Parses a rule string (e.g. `"BLOCK IN TCP 192.168.1.100 255.255.255.255 80 0 0 0 Block HTTP"`) and adds it to the rule set.

---

## 4. Logging API (`include/logging.h`)

### `int logging_init(const char *log_file)`
Initializes thread-safe log file writing.

### `void logging_log(log_level_t level, const char *format, ...)`
Logs formatted system message with level and timestamp.

### `void logging_log_packet(packet_info_t *packet, int action, const char *rule_description)`
Logs packet filtering event details.
