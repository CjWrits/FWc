#include "../include/packet_filter.h"
#include "../include/logging.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Helper to convert dotted decimal IP string to uint32 (host byte order)
static unsigned int parse_ip(const char *str) {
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

// Helper to convert uint32 IP (host byte order) to string
static void format_ip(unsigned int ip, char *buffer, size_t buflen) {
    if (ip == 0) {
        strncpy(buffer, "Any", buflen);
        buffer[buflen - 1] = '\0';
        return;
    }
    struct in_addr addr;
    addr.s_addr = htonl(ip);
    char *ip_str = inet_ntoa(addr);
    if (ip_str) {
        strncpy(buffer, ip_str, buflen);
    } else {
        snprintf(buffer, buflen, "%u", ip);
    }
    buffer[buflen - 1] = '\0';
}

// Initialize packet filter
int packet_filter_init(void) {
    logging_log(LOG_LEVEL_INFO, "Packet filter initialized");
    return 0;
}

// Add a new rule to the rule list
int packet_filter_add_rule(filter_rule_t **rules, filter_rule_t *new_rule) {
    if (!rules || !new_rule) return -1;
    
    // Create a copy of the rule
    filter_rule_t *rule = (filter_rule_t *)malloc(sizeof(filter_rule_t));
    if (!rule) {
        logging_log(LOG_LEVEL_ERROR, "Failed to allocate memory for new rule");
        return -1;
    }
    
    // Copy rule data
    memcpy(rule, new_rule, sizeof(filter_rule_t));
    rule->next = NULL;
    
    // Add to the list
    if (!*rules) {
        *rules = rule;
    } else {
        filter_rule_t *current = *rules;
        while (current->next) {
            current = current->next;
        }
        current->next = rule;
    }
    
    logging_log(LOG_LEVEL_INFO, "Added new rule: %s", rule->description);
    return 0;
}

// Remove a rule by ID (0-indexed)
int packet_filter_remove_rule(filter_rule_t **rules, int rule_id) {
    if (!rules || !*rules) return -1;
    
    filter_rule_t *current = *rules;
    filter_rule_t *prev = NULL;
    int current_id = 0;
    
    while (current) {
        if (current_id == rule_id) {
            if (prev) {
                prev->next = current->next;
            } else {
                *rules = current->next;
            }
            
            logging_log(LOG_LEVEL_INFO, "Removed rule [%d]: %s", rule_id, current->description);
            free(current);
            return 0;
        }
        
        prev = current;
        current = current->next;
        current_id++;
    }
    
    logging_log(LOG_LEVEL_WARNING, "Rule with ID %d not found", rule_id);
    return -1;
}

// Clear all rules
int packet_filter_clear_rules(filter_rule_t **rules) {
    if (!rules || !*rules) return 0;
    
    filter_rule_t *current = *rules;
    filter_rule_t *next;
    
    while (current) {
        next = current->next;
        free(current);
        current = next;
    }
    
    *rules = NULL;
    logging_log(LOG_LEVEL_INFO, "Cleared all rules");
    return 0;
}

// Apply filter rules to a packet
int packet_filter_apply(packet_info_t *packet, filter_rule_t *rules) {
    if (!packet) return -1;
    
    filter_rule_t *current = rules;
    
    while (current) {
        // Check if rule matches packet
        int match = 1;
        
        // Check source IP
        if (current->src_ip != 0) {
            unsigned int mask = current->src_mask != 0 ? current->src_mask : 0xFFFFFFFF;
            if ((packet->src_ip & mask) != (current->src_ip & mask)) {
                match = 0;
            }
        }
        
        // Check destination IP
        if (match && current->dst_ip != 0) {
            unsigned int mask = current->dst_mask != 0 ? current->dst_mask : 0xFFFFFFFF;
            if ((packet->dst_ip & mask) != (current->dst_ip & mask)) {
                match = 0;
            }
        }
        
        // Check source port
        if (match && current->src_port != 0) {
            if (packet->src_port != current->src_port) {
                match = 0;
            }
        }
        
        // Check destination port
        if (match && current->dst_port != 0) {
            if (packet->dst_port != current->dst_port) {
                match = 0;
            }
        }
        
        // Check protocol (0 = ANY, 6 = TCP, 17 = UDP, 1 = ICMP)
        if (match && current->protocol != 0) {
            if (packet->protocol != current->protocol) {
                match = 0;
            }
        }
        
        // Check direction (0 = inbound, 1 = outbound, 2 = both)
        if (match && current->direction != 2) {
            if (packet->direction != current->direction) {
                match = 0;
            }
        }
        
        // If rule matches, return the action (0 = allow, 1 = deny)
        if (match) {
            return current->action;
        }
        
        current = current->next;
    }
    
    // No rule matched, return default action indicator
    return -1;
}

// Print all rules
void packet_filter_print_rules(filter_rule_t *rules) {
    if (!rules) {
        printf("No rules defined.\n");
        return;
    }
    
    printf("\n%-4s %-8s %-6s %-8s %-16s %-8s %-16s %-8s %s\n",
           "ID", "Action", "Dir", "Proto", "Source IP", "Src Port", "Dest IP", "Dst Port", "Description");
    printf("----------------------------------------------------------------------------------------------------\n");
    
    filter_rule_t *current = rules;
    int id = 0;
    char src_ip_str[32], dst_ip_str[32];
    
    while (current) {
        format_ip(current->src_ip, src_ip_str, sizeof(src_ip_str));
        format_ip(current->dst_ip, dst_ip_str, sizeof(dst_ip_str));
        
        char proto_str[16];
        if (current->protocol == 6) strcpy(proto_str, "TCP");
        else if (current->protocol == 17) strcpy(proto_str, "UDP");
        else if (current->protocol == 1) strcpy(proto_str, "ICMP");
        else if (current->protocol == 0) strcpy(proto_str, "ANY");
        else snprintf(proto_str, sizeof(proto_str), "%d", current->protocol);

        char src_port_str[16], dst_port_str[16];
        if (current->src_port == 0) strcpy(src_port_str, "Any");
        else snprintf(src_port_str, sizeof(src_port_str), "%d", current->src_port);
        
        if (current->dst_port == 0) strcpy(dst_port_str, "Any");
        else snprintf(dst_port_str, sizeof(dst_port_str), "%d", current->dst_port);

        printf("%-4d %-8s %-6s %-8s %-16s %-8s %-16s %-8s %s\n",
               id,
               current->action ? "BLOCK" : "ALLOW",
               current->direction == 0 ? "IN" : (current->direction == 1 ? "OUT" : "BOTH"),
               proto_str,
               src_ip_str,
               src_port_str,
               dst_ip_str,
               dst_port_str,
               current->description);

        current = current->next;
        id++;
    }
    printf("----------------------------------------------------------------------------------------------------\n\n");
}

// Load rules from a configuration file
int packet_filter_load_rules_from_file(filter_rule_t **rules, const char *filename) {
    if (!rules || !filename) return -1;
    
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        logging_log(LOG_LEVEL_WARNING, "Rule file not found: %s", filename);
        return -1;
    }
    
    char line[256];
    int loaded = 0;
    
    while (fgets(line, sizeof(line), fp)) {
        // Strip newline and comments
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';
        
        // Trim leading whitespace
        char *p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') continue;
        
        filter_rule_t rule;
        memset(&rule, 0, sizeof(filter_rule_t));
        
        char action_str[32] = {0}, dir_str[32] = {0}, proto_str[32] = {0};
        char src_ip_str[64] = {0}, src_mask_str[64] = {0};
        char dst_ip_str[64] = {0}, dst_mask_str[64] = {0};
        int src_port = 0, dst_port = 0;
        char desc[128] = {0};
        
        int parsed = sscanf(p, "%31s %31s %31s %63s %63s %d %63s %63s %d %[^\r\n]",
                           action_str, dir_str, proto_str,
                           src_ip_str, src_mask_str, &src_port,
                           dst_ip_str, dst_mask_str, &dst_port,
                           desc);
        
        if (parsed >= 9) {
            // Action: ALLOW/BLOCK or 0/1
            if (stricmp(action_str, "BLOCK") == 0 || strcmp(action_str, "1") == 0 || stricmp(action_str, "DENY") == 0) {
                rule.action = 1;
            } else {
                rule.action = 0;
            }
            
            // Direction: IN (0), OUT (1), BOTH (2)
            if (stricmp(dir_str, "IN") == 0 || strcmp(dir_str, "0") == 0) {
                rule.direction = 0;
            } else if (stricmp(dir_str, "OUT") == 0 || strcmp(dir_str, "1") == 0) {
                rule.direction = 1;
            } else {
                rule.direction = 2;
            }
            
            // Protocol: TCP (6), UDP (17), ICMP (1), ANY (0)
            if (stricmp(proto_str, "TCP") == 0) rule.protocol = 6;
            else if (stricmp(proto_str, "UDP") == 0) rule.protocol = 17;
            else if (stricmp(proto_str, "ICMP") == 0) rule.protocol = 1;
            else if (stricmp(proto_str, "ANY") == 0 || strcmp(proto_str, "*") == 0) rule.protocol = 0;
            else rule.protocol = (unsigned char)atoi(proto_str);
            
            rule.src_ip = parse_ip(src_ip_str);
            rule.src_mask = parse_ip(src_mask_str);
            if (rule.src_ip != 0 && rule.src_mask == 0) rule.src_mask = 0xFFFFFFFF;
            
            rule.dst_ip = parse_ip(dst_ip_str);
            rule.dst_mask = parse_ip(dst_mask_str);
            if (rule.dst_ip != 0 && rule.dst_mask == 0) rule.dst_mask = 0xFFFFFFFF;
            
            rule.src_port = (unsigned short)src_port;
            rule.dst_port = (unsigned short)dst_port;
            
            if (parsed >= 10) {
                strncpy(rule.description, desc, sizeof(rule.description) - 1);
            } else {
                snprintf(rule.description, sizeof(rule.description), "Rule loaded from file");
            }
            
            packet_filter_add_rule(rules, &rule);
            loaded++;
        }
    }
    
    fclose(fp);
    logging_log(LOG_LEVEL_INFO, "Loaded %d rule(s) from %s", loaded, filename);
    return loaded;
}

// Save rules to a configuration file
int packet_filter_save_rules_to_file(filter_rule_t *rules, const char *filename) {
    if (!filename) return -1;
    
    FILE *fp = fopen(filename, "w");
    if (!fp) {
        logging_log(LOG_LEVEL_ERROR, "Failed to open rule file for writing: %s", filename);
        return -1;
    }
    
    fprintf(fp, "# Firewall Rule Set Configuration\n");
    fprintf(fp, "# Action Direction Protocol SrcIP SrcMask SrcPort DstIP DstMask DstPort Description\n\n");
    
    filter_rule_t *current = rules;
    int saved = 0;
    char src_ip_str[32], src_mask_str[32], dst_ip_str[32], dst_mask_str[32];
    
    while (current) {
        format_ip(current->src_ip, src_ip_str, sizeof(src_ip_str));
        format_ip(current->src_mask, src_mask_str, sizeof(src_mask_str));
        format_ip(current->dst_ip, dst_ip_str, sizeof(dst_ip_str));
        format_ip(current->dst_mask, dst_mask_str, sizeof(dst_mask_str));
        
        const char *action_str = current->action ? "BLOCK" : "ALLOW";
        const char *dir_str = current->direction == 0 ? "IN" : (current->direction == 1 ? "OUT" : "BOTH");
        
        char proto_str[16];
        if (current->protocol == 6) strcpy(proto_str, "TCP");
        else if (current->protocol == 17) strcpy(proto_str, "UDP");
        else if (current->protocol == 1) strcpy(proto_str, "ICMP");
        else if (current->protocol == 0) strcpy(proto_str, "ANY");
        else snprintf(proto_str, sizeof(proto_str), "%d", current->protocol);
        
        fprintf(fp, "%s %s %s %s %s %d %s %s %d %s\n",
                action_str, dir_str, proto_str,
                src_ip_str, src_mask_str, current->src_port,
                dst_ip_str, dst_mask_str, current->dst_port,
                current->description);
        
        current = current->next;
        saved++;
    }
    
    fclose(fp);
    logging_log(LOG_LEVEL_INFO, "Saved %d rule(s) to %s", saved, filename);
    return saved;
}