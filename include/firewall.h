#ifndef FIREWALL_H
#define FIREWALL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <time.h>

// Firewall states
typedef enum {
    FIREWALL_STATE_STOPPED,
    FIREWALL_STATE_STARTING,
    FIREWALL_STATE_RUNNING,
    FIREWALL_STATE_STOPPING
} firewall_state_t;

// Firewall configuration
typedef struct {
    int default_allow_inbound;
    int default_allow_outbound;
    int log_allowed_packets;
    int log_blocked_packets;
    char log_file[256];
} firewall_config_t;

struct filter_rule;

// Main firewall structure
typedef struct {
    firewall_state_t state;
    firewall_config_t config;
    struct filter_rule *rules;
    HANDLE thread_handle;
    int stop_flag;
} firewall_t;

// Function prototypes
int firewall_init(firewall_t *fw);
int firewall_start(firewall_t *fw);
int firewall_stop(firewall_t *fw);
int firewall_cleanup(firewall_t *fw);
void firewall_load_config(firewall_t *fw, const char *config_file);
void firewall_print_status(firewall_t *fw);

#endif // FIREWALL_H