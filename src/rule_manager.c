#include "../include/rule_manager.h"
#include "../include/packet_filter.h"
#include "../include/logging.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Helper to convert IP string to host byte order uint32
static unsigned int parse_ip_str(const char *str) {
    if (!str || strcmp(str, "0") == 0 || strcmp(str, "0.0.0.0") == 0 || 
        stricmp(str, "any") == 0 || strcmp(str, "*") == 0) {
        return 0;
    }
    unsigned long addr = inet_addr(str);
    if (addr == INADDR_NONE) {
        return (unsigned int)strtoul(str, NULL, 10);
    }
    return ntohl(addr);
}

// Initialize rule manager module
int rule_manager_init(void) {
    logging_log(LOG_LEVEL_INFO, "Rule manager module initialized");
    return 0;
}

// Parse a rule string and add rule to the active chain
int rule_manager_add_rule(filter_rule_t **rules, const char *rule_string) {
    if (!rules || !rule_string || strlen(rule_string) == 0) return -1;
    
    filter_rule_t rule;
    memset(&rule, 0, sizeof(filter_rule_t));
    
    char action_str[32] = {0}, dir_str[32] = {0}, proto_str[32] = {0};
    char src_ip_str[64] = {0}, src_mask_str[64] = {0};
    char dst_ip_str[64] = {0}, dst_mask_str[64] = {0};
    int src_port = 0, dst_port = 0;
    char desc[128] = {0};
    
    // Check if comma-separated or space-separated
    int parsed = 0;
    if (strchr(rule_string, ',')) {
        parsed = sscanf(rule_string, "%31[^,],%31[^,],%31[^,],%63[^,],%63[^,],%d,%63[^,],%63[^,],%d,%127[^\r\n]",
                        action_str, dir_str, proto_str,
                        src_ip_str, src_mask_str, &src_port,
                        dst_ip_str, dst_mask_str, &dst_port,
                        desc);
    } else {
        parsed = sscanf(rule_string, "%31s %31s %31s %63s %63s %d %63s %63s %d %[^\r\n]",
                        action_str, dir_str, proto_str,
                        src_ip_str, src_mask_str, &src_port,
                        dst_ip_str, dst_mask_str, &dst_port,
                        desc);
    }
    
    if (parsed < 3) {
        logging_log(LOG_LEVEL_ERROR, "Failed to parse rule string: %s", rule_string);
        return -1;
    }
    
    // Parse Action
    if (stricmp(action_str, "BLOCK") == 0 || strcmp(action_str, "1") == 0 || stricmp(action_str, "DENY") == 0) {
        rule.action = 1;
    } else {
        rule.action = 0;
    }
    
    // Parse Direction
    if (stricmp(dir_str, "IN") == 0 || strcmp(dir_str, "0") == 0) {
        rule.direction = 0;
    } else if (stricmp(dir_str, "OUT") == 0 || strcmp(dir_str, "1") == 0) {
        rule.direction = 1;
    } else {
        rule.direction = 2;
    }
    
    // Parse Protocol
    if (stricmp(proto_str, "TCP") == 0) rule.protocol = 6;
    else if (stricmp(proto_str, "UDP") == 0) rule.protocol = 17;
    else if (stricmp(proto_str, "ICMP") == 0) rule.protocol = 1;
    else if (stricmp(proto_str, "ANY") == 0 || strcmp(proto_str, "*") == 0) rule.protocol = 0;
    else rule.protocol = (unsigned char)atoi(proto_str);
    
    if (parsed >= 4) rule.src_ip = parse_ip_str(src_ip_str);
    if (parsed >= 5) rule.src_mask = parse_ip_str(src_mask_str);
    if (rule.src_ip != 0 && rule.src_mask == 0) rule.src_mask = 0xFFFFFFFF;
    
    rule.src_port = (unsigned short)src_port;
    
    if (parsed >= 7) rule.dst_ip = parse_ip_str(dst_ip_str);
    if (parsed >= 8) rule.dst_mask = parse_ip_str(dst_mask_str);
    if (rule.dst_ip != 0 && rule.dst_mask == 0) rule.dst_mask = 0xFFFFFFFF;
    
    rule.dst_port = (unsigned short)dst_port;
    
    if (parsed >= 10 && strlen(desc) > 0) {
        strncpy(rule.description, desc, sizeof(rule.description) - 1);
    } else {
        snprintf(rule.description, sizeof(rule.description), "Custom rule");
    }
    
    return packet_filter_add_rule(rules, &rule);
}

// Remove rule by ID
int rule_manager_remove_rule(filter_rule_t **rules, int rule_id) {
    return packet_filter_remove_rule(rules, rule_id);
}

// List all active rules
int rule_manager_list_rules(filter_rule_t *rules) {
    packet_filter_print_rules(rules);
    return 0;
}

// Import rules from file
int rule_manager_import_rules(filter_rule_t **rules, const char *filename) {
    return packet_filter_load_rules_from_file(rules, filename);
}

// Export rules to file
int rule_manager_export_rules(filter_rule_t *rules, const char *filename) {
    return packet_filter_save_rules_to_file(rules, filename);
}
