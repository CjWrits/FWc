#ifndef CONFIG_H
#define CONFIG_H

#include "firewall.h"

// Function prototypes
int config_load(firewall_config_t *config, const char *filename);
int config_save(firewall_config_t *config, const char *filename);
void config_set_defaults(firewall_config_t *config);

#endif // CONFIG_H