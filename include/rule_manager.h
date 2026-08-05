#ifndef RULE_MANAGER_H
#define RULE_MANAGER_H

#include "packet_filter.h"

// Function prototypes
int rule_manager_init(void);
int rule_manager_add_rule(filter_rule_t **rules, const char *rule_string);
int rule_manager_remove_rule(filter_rule_t **rules, int rule_id);
int rule_manager_list_rules(filter_rule_t *rules);
int rule_manager_import_rules(filter_rule_t **rules, const char *filename);
int rule_manager_export_rules(filter_rule_t *rules, const char *filename);

#endif // RULE_MANAGER_H