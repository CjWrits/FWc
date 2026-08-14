#include "../include/firewall.h"
#include "../include/logging.h"
#include "../include/config.h"
#include "../include/packet_filter.h"
#include "../include/network_monitor.h"
#include "../include/rule_manager.h"
#include <stdio.h>
#include <stdlib.h>

// Initialize firewall
int firewall_init(firewall_t *fw) {
    if (!fw) return -1;
    
    // Set initial state
    fw->state = FIREWALL_STATE_STOPPED;
    fw->stop_flag = 1;
    fw->thread_handle = NULL;
    fw->rules = NULL;
    
    // Load default configuration
    config_set_defaults(&fw->config);
    
    // Try to load configuration from file if available
    config_load(&fw->config, "config/firewall.conf");
    
    // Initialize logging
    logging_init(fw->config.log_file);
    logging_set_level(LOG_LEVEL_INFO);
    
    // Initialize packet filter and rule manager
    packet_filter_init();
    rule_manager_init();
    
    // Load default rules if available
    packet_filter_load_rules_from_file((filter_rule_t **)&fw->rules, "config/default_rules.conf");
    
    // Initialize network monitor
    network_monitor_init(fw, (filter_rule_t *)fw->rules);
    
    logging_log(LOG_LEVEL_INFO, "Firewall engine initialized successfully");
    return 0;
}

// Start firewall
int firewall_start(firewall_t *fw) {
    if (!fw || fw->state != FIREWALL_STATE_STOPPED) return -1;
    
    fw->state = FIREWALL_STATE_STARTING;
    fw->stop_flag = 0;
    
    logging_log(LOG_LEVEL_INFO, "Starting firewall engine...");
    
    // Re-initialize monitor with updated rules pointer
    network_monitor_init(fw, (filter_rule_t *)fw->rules);
    
    if (network_monitor_start() != 0) {
        // Fallback: Create monitoring thread directly if network_monitor_start returns non-zero
        fw->thread_handle = CreateThread(
            NULL, 0, network_monitor_thread, fw, 0, NULL);
        
        if (!fw->thread_handle) {
            logging_log(LOG_LEVEL_ERROR, "Failed to create monitoring thread");
            fw->state = FIREWALL_STATE_STOPPED;
            fw->stop_flag = 1;
            return -1;
        }
    }
    
    fw->state = FIREWALL_STATE_RUNNING;
    logging_log(LOG_LEVEL_INFO, "Firewall started and active");
    return 0;
}

// Stop firewall
int firewall_stop(firewall_t *fw) {
    if (!fw || fw->state != FIREWALL_STATE_RUNNING) return -1;
    
    fw->state = FIREWALL_STATE_STOPPING;
    fw->stop_flag = 1;
    
    logging_log(LOG_LEVEL_INFO, "Stopping firewall engine...");
    
    network_monitor_stop();
    
    // Wait for thread to finish if running
    if (fw->thread_handle) {
        WaitForSingleObject(fw->thread_handle, 3000);
        CloseHandle(fw->thread_handle);
        fw->thread_handle = NULL;
    }
    
    fw->state = FIREWALL_STATE_STOPPED;
    logging_log(LOG_LEVEL_INFO, "Firewall engine stopped");
    return 0;
}

// Cleanup firewall resources
int firewall_cleanup(firewall_t *fw) {
    if (!fw) return -1;
    
    // Stop firewall if running
    if (fw->state == FIREWALL_STATE_RUNNING) {
        firewall_stop(fw);
    }
    
    // Save configuration
    config_save(&fw->config, "config/firewall.conf");
    
    // Save active rules
    if (fw->rules) {
        packet_filter_save_rules_to_file((filter_rule_t *)fw->rules, "config/default_rules.conf");
        packet_filter_clear_rules((filter_rule_t **)&fw->rules);
    }
    
    // Cleanup logging
    logging_cleanup();
    
    logging_log(LOG_LEVEL_INFO, "Firewall cleanup completed");
    return 0;
}

// Load configuration from specified file
void firewall_load_config(firewall_t *fw, const char *config_file) {
    if (!fw || !config_file) return;
    config_load(&fw->config, config_file);
    logging_log(LOG_LEVEL_INFO, "Loaded configuration from %s", config_file);
}

// Print firewall status
void firewall_print_status(firewall_t *fw) {
    if (!fw) return;
    
    printf("\n==================================================\n");
    printf("              FIREWALL SYSTEM STATUS              \n");
    printf("==================================================\n");
    printf("  State:                  ");
    
    switch (fw->state) {
        case FIREWALL_STATE_STOPPED:  printf("[ STOPPED ]\n"); break;
        case FIREWALL_STATE_STARTING: printf("[ STARTING... ]\n"); break;
        case FIREWALL_STATE_RUNNING:  printf("[ RUNNING / ACTIVE ]\n"); break;
        case FIREWALL_STATE_STOPPING: printf("[ STOPPING... ]\n"); break;
        default:                      printf("[ UNKNOWN ]\n"); break;
    }
    
    printf("  Default Inbound Action:  %s\n", 
           fw->config.default_allow_inbound ? "ALLOW" : "BLOCK (DENY)");
    printf("  Default Outbound Action: %s\n", 
           fw->config.default_allow_outbound ? "ALLOW" : "BLOCK (DENY)");
    printf("  Log Allowed Packets:    %s\n", 
           fw->config.log_allowed_packets ? "YES" : "NO");
    printf("  Log Blocked Packets:    %s\n", 
           fw->config.log_blocked_packets ? "YES" : "NO");
    printf("  Log File Target:        %s\n", fw->config.log_file);
    
    // Count active rules
    int rule_count = 0;
    filter_rule_t *curr = (filter_rule_t *)fw->rules;
    while (curr) {
        rule_count++;
        curr = curr->next;
    }
    printf("  Active Filtering Rules: %d\n", rule_count);
    printf("==================================================\n\n");
}