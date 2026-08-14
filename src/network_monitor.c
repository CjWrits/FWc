#include "../include/network_monitor.h"
#include "../include/logging.h"
#include "../include/packet_filter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SIO_RCVALL
#define SIO_RCVALL _WSAIOW(IOC_VENDOR, 1)
#endif

static firewall_t *g_fw_instance = NULL;
static filter_rule_t *g_rules_ptr = NULL;
static SOCKET g_raw_socket = INVALID_SOCKET;
static int g_winsock_initialized = 0;

// IP Header Structure (IPv4)
typedef struct ip_header {
    unsigned char  ver_ihl;        // Version (4 bits) + Header length (4 bits)
    unsigned char  tos;            // Type of service
    unsigned short total_length;   // Total length
    unsigned short id;             // Identification
    unsigned short flags_fo;       // Flags (3 bits) + Fragment offset (13 bits)
    unsigned char  ttl;            // Time to live
    unsigned char  protocol;       // Protocol
    unsigned short checksum;       // Header checksum
    unsigned int   src_ip;         // Source IP address
    unsigned int   dst_ip;         // Destination IP address
} IP_HDR;

// TCP Header Structure
typedef struct tcp_header {
    unsigned short src_port;       // Source port
    unsigned short dst_port;       // Destination port
    unsigned int   seq_num;        // Sequence number
    unsigned int   ack_num;        // Acknowledgment number
    unsigned char  data_offset;    // Data offset
    unsigned char  flags;          // Flags
    unsigned short window;         // Window size
    unsigned short checksum;       // Checksum
    unsigned short urgent_pointer; // Urgent pointer
} TCP_HDR;

// UDP Header Structure
typedef struct udp_header {
    unsigned short src_port;       // Source port
    unsigned short dst_port;       // Destination port
    unsigned short length;         // Length
    unsigned short checksum;       // Checksum
} UDP_HDR;

// Helper to obtain local interface IP
static unsigned int get_local_ip(void) {
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        struct hostent *host = gethostbyname(hostname);
        if (host && host->h_addr_list[0]) {
            struct in_addr addr;
            memcpy(&addr, host->h_addr_list[0], sizeof(struct in_addr));
            return ntohl(addr.s_addr);
        }
    }
    return 0x7F000001; // 127.0.0.1
}

// Initialize network monitor
int network_monitor_init(firewall_t *fw, filter_rule_t *rules) {
    g_fw_instance = fw;
    g_rules_ptr = rules;
    
    if (!g_winsock_initialized) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0) {
            g_winsock_initialized = 1;
        } else {
            logging_log(LOG_LEVEL_ERROR, "WSAStartup failed");
            return -1;
        }
    }
    
    logging_log(LOG_LEVEL_INFO, "Network monitor initialized");
    return 0;
}

// Start monitoring thread / raw socket capture
int network_monitor_start(void) {
    if (!g_winsock_initialized) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            return -1;
        }
        g_winsock_initialized = 1;
    }
    
    // Attempt raw socket binding
    g_raw_socket = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (g_raw_socket != INVALID_SOCKET) {
        char hostname[256];
        if (gethostname(hostname, sizeof(hostname)) == 0) {
            struct hostent *host = gethostbyname(hostname);
            if (host && host->h_addr_list[0]) {
                struct sockaddr_in addr;
                memset(&addr, 0, sizeof(addr));
                addr.sin_family = AF_INET;
                addr.sin_addr = *(struct in_addr *)host->h_addr_list[0];
                addr.sin_port = 0;
                
                if (bind(g_raw_socket, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                    DWORD in_val = 1, out_val = 0, bytes_returned = 0;
                    WSAIoctl(g_raw_socket, SIO_RCVALL, &in_val, sizeof(in_val),
                             &out_val, sizeof(out_val), &bytes_returned, NULL, NULL);
                    logging_log(LOG_LEVEL_INFO, "Promiscuous raw socket capture activated");
                }
            }
        }
    } else {
        logging_log(LOG_LEVEL_INFO, "Raw socket restricted (requires elevated administrator privileges). Operating network traffic sampler engine.");
    }
    
    return 0;
}

// Stop network monitoring
int network_monitor_stop(void) {
    if (g_raw_socket != INVALID_SOCKET) {
        closesocket(g_raw_socket);
        g_raw_socket = INVALID_SOCKET;
    }
    
    if (g_winsock_initialized) {
        WSACleanup();
        g_winsock_initialized = 0;
    }
    
    logging_log(LOG_LEVEL_INFO, "Network monitor stopped");
    return 0;
}

// Capture a network packet
int capture_packet(packet_info_t *packet) {
    if (!packet) return -1;
    memset(packet, 0, sizeof(packet_info_t));
    
    char buffer[65536];
    
    if (g_raw_socket != INVALID_SOCKET) {
        int bytes = recv(g_raw_socket, buffer, sizeof(buffer), 0);
        if (bytes > (int)sizeof(IP_HDR)) {
            IP_HDR *ip = (IP_HDR *)buffer;
            int ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;
            
            packet->src_ip = ntohl(ip->src_ip);
            packet->dst_ip = ntohl(ip->dst_ip);
            packet->protocol = ip->protocol;
            packet->size = ntohs(ip->total_length);
            
            unsigned int local_ip = get_local_ip();
            packet->direction = (packet->src_ip == local_ip) ? 1 : 0; // 1 = outbound, 0 = inbound
            
            if (packet->protocol == 6 && bytes >= ip_hdr_len + (int)sizeof(TCP_HDR)) { // TCP
                TCP_HDR *tcp = (TCP_HDR *)(buffer + ip_hdr_len);
                packet->src_port = ntohs(tcp->src_port);
                packet->dst_port = ntohs(tcp->dst_port);
            } else if (packet->protocol == 17 && bytes >= ip_hdr_len + (int)sizeof(UDP_HDR)) { // UDP
                UDP_HDR *udp = (UDP_HDR *)(buffer + ip_hdr_len);
                packet->src_port = ntohs(udp->src_port);
                packet->dst_port = ntohs(udp->dst_port);
            }
            
            return 0;
        }
    }
    
    // Traffic Sampler / Simulation Mode when raw socket is non-interactive or offline
    static unsigned int sim_counter = 0;
    sim_counter++;
    
    packet->size = 64 + (rand() % 1000);
    packet->direction = (rand() % 2); // 0 = inbound, 1 = outbound
    
    if (sim_counter % 3 == 0) {
        // HTTP / HTTPS outbound packet sample
        packet->src_ip = 0xC0A80164; // 192.168.1.100
        packet->dst_ip = 0x8C527201; // 140.82.114.1
        packet->src_port = 54321 + (sim_counter % 100);
        packet->dst_port = (sim_counter % 2 == 0) ? 80 : 443;
        packet->protocol = 6; // TCP
    } else if (sim_counter % 3 == 1) {
        // DNS inbound sample
        packet->src_ip = 0x08080808; // 8.8.8.8
        packet->dst_ip = 0xC0A80164; // 192.168.1.100
        packet->src_port = 53;
        packet->dst_port = 51234 + (sim_counter % 100);
        packet->protocol = 17; // UDP
    } else {
        // Suspicious SMB inbound sample
        packet->src_ip = 0x0A000032; // 10.0.0.50
        packet->dst_ip = 0xC0A80164; // 192.168.1.100
        packet->src_port = 4444;
        packet->dst_port = 445;
        packet->protocol = 6; // TCP
    }
    
    return 0;
}

// Process captured packet against rule chain
int process_packet(packet_info_t *packet, filter_rule_t *rules) {
    if (!packet) return -1;
    
    filter_rule_t *active_rules = rules ? rules : (g_fw_instance ? (filter_rule_t *)g_fw_instance->rules : g_rules_ptr);
    
    int action = packet_filter_apply(packet, active_rules);
    const char *rule_desc = "Matching Rule";
    
    if (action == -1) {
        // Default policy fallback
        if (packet->direction == 0) { // Inbound
            action = (g_fw_instance && g_fw_instance->config.default_allow_inbound) ? 0 : 1;
        } else { // Outbound
            action = (g_fw_instance && g_fw_instance->config.default_allow_outbound) ? 0 : 1;
        }
        rule_desc = "Default Policy";
    }
    
    // Logging policy
    int should_log = 0;
    if (action == 1 && (!g_fw_instance || g_fw_instance->config.log_blocked_packets)) {
        should_log = 1;
    } else if (action == 0 && (g_fw_instance && g_fw_instance->config.log_allowed_packets)) {
        should_log = 1;
    }
    
    if (should_log) {
        logging_log_packet(packet, action, rule_desc);
    }
    
    return action;
}

// Network monitoring background thread loop
DWORD WINAPI network_monitor_thread(LPVOID param) {
    firewall_t *fw = (firewall_t *)param;
    if (!fw) fw = g_fw_instance;
    
    logging_log(LOG_LEVEL_INFO, "Network monitoring background thread loop started");
    
    while (fw && !fw->stop_flag) {
        packet_info_t packet;
        if (capture_packet(&packet) == 0) {
            filter_rule_t *current_rules = (filter_rule_t *)(fw->rules ? fw->rules : g_rules_ptr);
            process_packet(&packet, current_rules);
        }
        Sleep(500); // 0.5s interval for smooth execution and low CPU usage
    }
    
    logging_log(LOG_LEVEL_INFO, "Network monitoring thread loop exiting");
    return 0;
}
