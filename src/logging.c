#include "../include/logging.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>
#include <windows.h>

static FILE *g_log_fp = NULL;
static log_level_t g_current_log_level = LOG_LEVEL_INFO;
static CRITICAL_SECTION g_log_lock;
static int g_log_initialized = 0;

static const char *level_strings[] = {
    "ERROR",
    "WARNING",
    "INFO",
    "DEBUG"
};

// Helper to create directory path recursively
static void create_parent_directory(const char *path) {
    char temp[256];
    strncpy(temp, path, sizeof(temp) - 1);
    temp[sizeof(temp) - 1] = '\0';
    
    char *slash = strrchr(temp, '/');
    if (!slash) slash = strrchr(temp, '\\');
    
    if (slash) {
        *slash = '\0';
        CreateDirectoryA(temp, NULL);
    }
}

// Initialize logging system
int logging_init(const char *log_file) {
    if (!g_log_initialized) {
        InitializeCriticalSection(&g_log_lock);
        g_log_initialized = 1;
    }
    
    EnterCriticalSection(&g_log_lock);
    
    if (g_log_fp) {
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    
    const char *target = (log_file && strlen(log_file) > 0) ? log_file : "logs/firewall.log";
    create_parent_directory(target);
    
    g_log_fp = fopen(target, "a");
    if (!g_log_fp) {
        // Fallback to local firewall.log
        g_log_fp = fopen("firewall.log", "a");
    }
    
    LeaveCriticalSection(&g_log_lock);
    return g_log_fp ? 0 : -1;
}

// Cleanup logging system
void logging_cleanup(void) {
    if (!g_log_initialized) return;
    
    EnterCriticalSection(&g_log_lock);
    if (g_log_fp) {
        fflush(g_log_fp);
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    LeaveCriticalSection(&g_log_lock);
    
    DeleteCriticalSection(&g_log_lock);
    g_log_initialized = 0;
}

// Set global log level
void logging_set_level(log_level_t level) {
    g_current_log_level = level;
}

// Log general message with variadic formatting
void logging_log(log_level_t level, const char *format, ...) {
    if (level > g_current_log_level) return;
    
    if (!g_log_initialized) {
        InitializeCriticalSection(&g_log_lock);
        g_log_initialized = 1;
    }
    
    EnterCriticalSection(&g_log_lock);
    
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char time_buf[32];
    if (tm_info) {
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    } else {
        strcpy(time_buf, "0000-00-00 00:00:00");
    }
    
    const char *lvl_str = (level >= 0 && level <= LOG_LEVEL_DEBUG) ? level_strings[level] : "LOG";
    
    char msg_buf[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(msg_buf, sizeof(msg_buf), format, args);
    va_end(args);
    
    // Print to console
    printf("[%s] [%-7s] %s\n", time_buf, lvl_str, msg_buf);
    
    // Write to log file if open
    if (g_log_fp) {
        fprintf(g_log_fp, "[%s] [%-7s] %s\n", time_buf, lvl_str, msg_buf);
        fflush(g_log_fp);
    }
    
    LeaveCriticalSection(&g_log_lock);
}

// Log packet filter events
void logging_log_packet(packet_info_t *packet, int action, const char *rule_description) {
    if (!packet) return;
    
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char time_buf[32];
    if (tm_info) {
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    } else {
        strcpy(time_buf, "0000-00-00 00:00:00");
    }
    
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = htonl(packet->src_ip);
    dst_addr.s_addr = htonl(packet->dst_ip);
    
    char src_ip_str[32], dst_ip_str[32];
    strncpy(src_ip_str, inet_ntoa(src_addr), sizeof(src_ip_str));
    strncpy(dst_ip_str, inet_ntoa(dst_addr), sizeof(dst_ip_str));
    
    const char *action_str = action ? "BLOCK" : "ALLOW";
    const char *dir_str = packet->direction == 0 ? "INBOUND" : "OUTBOUND";
    
    char proto_str[16];
    if (packet->protocol == 6) strcpy(proto_str, "TCP");
    else if (packet->protocol == 17) strcpy(proto_str, "UDP");
    else if (packet->protocol == 1) strcpy(proto_str, "ICMP");
    else snprintf(proto_str, sizeof(proto_str), "PROTO_%d", packet->protocol);
    
    if (!g_log_initialized) {
        InitializeCriticalSection(&g_log_lock);
        g_log_initialized = 1;
    }
    
    EnterCriticalSection(&g_log_lock);
    
    printf("[%s] [PACKET ] ACTION=%-5s DIR=%-8s SRC=%s:%d DST=%s:%d PROTO=%s SIZE=%u RULE=\"%s\"\n",
           time_buf, action_str, dir_str, src_ip_str, packet->src_port,
           dst_ip_str, packet->dst_port, proto_str, packet->size,
           rule_description ? rule_description : "Default Policy");
           
    if (g_log_fp) {
        fprintf(g_log_fp, "[%s] [PACKET ] ACTION=%-5s DIR=%-8s SRC=%s:%d DST=%s:%d PROTO=%s SIZE=%u RULE=\"%s\"\n",
                time_buf, action_str, dir_str, src_ip_str, packet->src_port,
                dst_ip_str, packet->dst_port, proto_str, packet->size,
                rule_description ? rule_description : "Default Policy");
        fflush(g_log_fp);
    }
    
    LeaveCriticalSection(&g_log_lock);
}
