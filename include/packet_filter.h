#ifndef PACKET_FILTER_H
#define PACKET_FILTER_H

#include <winsock2.h>
#include <windows.h>
#include "firewall.h"

// Packet information structure
typedef struct {
    unsigned int src_ip;
    unsigned int dst_ip;
    unsigned short src_port;
    unsigned short dst_port;
    unsigned char protocol;
    int direction; // 0 = inbound, 1 = outbound
    unsigned int size;
} packet_info_t;

// Filter rule structure
typedef struct filter_rule {
    unsigned int src_ip;
    unsigned int src_mask;
    unsigned int dst_ip;
    unsigned int dst_mask;
    unsigned short src_port;
    unsigned short dst_port;
    unsigned char protocol;
    int action; // 0 = allow, 1 = deny
    int direction; // 0 = inbound, 1 = outbound, 2 = both
    char description[128];
    struct filter_rule *next;
} filter_rule_t;

// Function prototypes
int packet_filter_init(void);
int packet_filter_add_rule(filter_rule_t **rules, filter_rule_t *new_rule);
int packet_filter_remove_rule(filter_rule_t **rules, int rule_id);
int packet_filter_clear_rules(filter_rule_t **rules);
int packet_filter_apply(packet_info_t *packet, filter_rule_t *rules);
void packet_filter_print_rules(filter_rule_t *rules);
int packet_filter_load_rules_from_file(filter_rule_t **rules, const char *filename);
int packet_filter_save_rules_to_file(filter_rule_t *rules, const char *filename);

#endif // PACKET_FILTER_H