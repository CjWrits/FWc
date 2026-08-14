#ifndef LOGGING_H
#define LOGGING_H

#include <stdio.h>
#include <time.h>
#include "packet_filter.h"

// Log levels
typedef enum {
    LOG_LEVEL_ERROR,
    LOG_LEVEL_WARNING,
    LOG_LEVEL_INFO,
    LOG_LEVEL_DEBUG
} log_level_t;

// Function prototypes
int logging_init(const char *log_file);
void logging_cleanup(void);
void logging_log(log_level_t level, const char *format, ...);
void logging_log_packet(packet_info_t *packet, int action, const char *rule_description);
void logging_set_level(log_level_t level);

#endif // LOGGING_H