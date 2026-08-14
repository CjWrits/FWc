#include "../include/config.h"
#include "../include/logging.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

// Set default configuration parameters
void config_set_defaults(firewall_config_t *config) {
    if (!config) return;
    
    config->default_allow_inbound = 0;   // Default: Deny inbound traffic
    config->default_allow_outbound = 1;  // Default: Allow outbound traffic
    config->log_allowed_packets = 0;     // Log allowed packets: Off
    config->log_blocked_packets = 1;     // Log blocked packets: On
    
    strncpy(config->log_file, "logs/firewall.log", sizeof(config->log_file) - 1);
    config->log_file[sizeof(config->log_file) - 1] = '\0';
}

// Load configuration parameters from file
int config_load(firewall_config_t *config, const char *filename) {
    if (!config || !filename) return -1;
    
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        // File doesn't exist yet, keep default settings
        return -1;
    }
    
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        // Remove comment or newline
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';
        
        char *key = strtok(line, "=\r\n\t ");
        if (!key) continue;
        
        char *val = strtok(NULL, "\r\n\t ");
        if (!val) continue;
        
        if (stricmp(key, "default_allow_inbound") == 0) {
            config->default_allow_inbound = atoi(val);
        } else if (stricmp(key, "default_allow_outbound") == 0) {
            config->default_allow_outbound = atoi(val);
        } else if (stricmp(key, "log_allowed_packets") == 0) {
            config->log_allowed_packets = atoi(val);
        } else if (stricmp(key, "log_blocked_packets") == 0) {
            config->log_blocked_packets = atoi(val);
        } else if (stricmp(key, "log_file") == 0) {
            strncpy(config->log_file, val, sizeof(config->log_file) - 1);
            config->log_file[sizeof(config->log_file) - 1] = '\0';
        }
    }
    
    fclose(fp);
    return 0;
}

// Save configuration parameters to file
int config_save(firewall_config_t *config, const char *filename) {
    if (!config || !filename) return -1;
    
    // Ensure parent directory exists
    CreateDirectoryA("config", NULL);
    
    FILE *fp = fopen(filename, "w");
    if (!fp) {
        return -1;
    }
    
    fprintf(fp, "# Firewall System Configuration\n\n");
    fprintf(fp, "default_allow_inbound = %d\n", config->default_allow_inbound);
    fprintf(fp, "default_allow_outbound = %d\n", config->default_allow_outbound);
    fprintf(fp, "log_allowed_packets = %d\n", config->log_allowed_packets);
    fprintf(fp, "log_blocked_packets = %d\n", config->log_blocked_packets);
    fprintf(fp, "log_file = %s\n", config->log_file);
    
    fclose(fp);
    return 0;
}
