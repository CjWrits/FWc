#ifndef NETWORK_MONITOR_H
#define NETWORK_MONITOR_H

#include <winsock2.h>
#include <windows.h>
#include "firewall.h"
#include "packet_filter.h"

// Function prototypes
int network_monitor_init(firewall_t *fw, filter_rule_t *rules);
int network_monitor_start(void);
int network_monitor_stop(void);
DWORD WINAPI network_monitor_thread(LPVOID param);
int capture_packet(packet_info_t *packet);
int process_packet(packet_info_t *packet, filter_rule_t *rules);

#endif // NETWORK_MONITOR_H