#include "../include/firewall.h"
#include "../include/logging.h"
#include "../include/config.h"
#include "../include/packet_filter.h"
#include "../include/network_monitor.h"
#include "../include/rule_manager.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_banner(void) {
    printf("======================================================================\n");
    printf("                  FWc - C WINDOWS FIREWALL ENGINE                     \n");
    printf("            High Performance Network Security Monitoring              \n");
    printf("======================================================================\n\n");
}

static void print_usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s                      Run in interactive console shell mode\n", prog);
    printf("  %s start                Start firewall monitoring engine\n", prog);
    printf("  %s status               Display current firewall engine status\n", prog);
    printf("  %s rules                List currently active firewall rules\n", prog);
    printf("  %s help                 Show usage instructions\n\n", prog);
}

static void print_menu(void) {
    printf("\n----------------------- FIREWALL CONTROL MENU -----------------------\n");
    printf("  1. Start Firewall Engine\n");
    printf("  2. Stop Firewall Engine\n");
    printf("  3. View Firewall Status\n");
    printf("  4. List Active Filtering Rules\n");
    printf("  5. Add Custom Filter Rule\n");
    printf("  6. Remove Filter Rule by ID\n");
    printf("  7. Clear All Active Rules\n");
    printf("  8. Import Rules from File\n");
    printf("  9. Export Rules to File\n");
    printf(" 10. View Firewall Log File\n");
    printf("  0. Exit\n");
    printf("---------------------------------------------------------------------\n");
    printf("Select an option [0-10]: ");
}

static void handle_add_rule_interactive(firewall_t *fw) {
    char input_str[512];
    printf("\nEnter rule definition:\n");
    printf("Format: ACTION DIR PROTO SRC_IP SRC_MASK SRC_PORT DST_IP DST_MASK DST_PORT DESCRIPTION\n");
    printf("Example: BLOCK IN TCP 192.168.1.100 255.255.255.255 80 0 0 0 Block HTTP from host\n");
    printf("Rule: ");
    
    if (fgets(input_str, sizeof(input_str), stdin)) {
        // Strip newline
        char *p = strchr(input_str, '\n');
        if (p) *p = '\0';
        p = strchr(input_str, '\r');
        if (p) *p = '\0';
        
        if (strlen(input_str) > 0) {
            if (rule_manager_add_rule((filter_rule_t **)&fw->rules, input_str) == 0) {
                printf("Rule added successfully.\n");
            } else {
                printf("Failed to add rule. Please check string format.\n");
            }
        }
    }
}

static void handle_remove_rule_interactive(firewall_t *fw) {
    int rule_id = -1;
    printf("Enter Rule ID to remove: ");
    if (scanf("%d", &rule_id) == 1) {
        // Consume remaining newline
        int c;
        while ((c = getchar()) != '\n' && c != EOF);
        
        if (rule_manager_remove_rule((filter_rule_t **)&fw->rules, rule_id) == 0) {
            printf("Rule [%d] removed successfully.\n", rule_id);
        } else {
            printf("Failed to remove rule [%d].\n", rule_id);
        }
    }
}

static void handle_view_logs(firewall_t *fw) {
    const char *log_path = fw->config.log_file[0] ? fw->config.log_file : "logs/firewall.log";
    FILE *fp = fopen(log_path, "r");
    if (!fp) {
        printf("Log file not found: %s\n", log_path);
        return;
    }
    
    printf("\n=== RECENT FIREWALL LOGS (%s) ===\n", log_path);
    char line[512];
    int line_count = 0;
    while (fgets(line, sizeof(line), fp)) {
        printf("%s", line);
        line_count++;
    }
    fclose(fp);
    if (line_count == 0) {
        printf("(Log file is empty)\n");
    }
    printf("==================================================\n\n");
}

int main(int argc, char *argv[]) {
    print_banner();
    
    firewall_t fw;
    if (firewall_init(&fw) != 0) {
        fprintf(stderr, "Failed to initialize firewall system.\n");
        return 1;
    }
    
    // Command line argument handling
    if (argc > 1) {
        if (stricmp(argv[1], "start") == 0) {
            firewall_start(&fw);
            printf("Press Enter to stop firewall...\n");
            getchar();
            firewall_stop(&fw);
        } else if (stricmp(argv[1], "status") == 0) {
            firewall_print_status(&fw);
        } else if (stricmp(argv[1], "rules") == 0) {
            rule_manager_list_rules((filter_rule_t *)fw.rules);
        } else if (stricmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
            print_usage(argv[0]);
        } else {
            printf("Unknown option: %s\n", argv[1]);
            print_usage(argv[0]);
        }
        
        firewall_cleanup(&fw);
        return 0;
    }
    
    // Interactive Menu Shell
    int running = 1;
    char choice_buf[64];
    
    while (running) {
        print_menu();
        if (!fgets(choice_buf, sizeof(choice_buf), stdin)) break;
        
        int choice = atoi(choice_buf);
        switch (choice) {
            case 1:
                if (fw.state == FIREWALL_STATE_RUNNING) {
                    printf("Firewall engine is already running!\n");
                } else {
                    firewall_start(&fw);
                }
                break;
            case 2:
                if (fw.state != FIREWALL_STATE_RUNNING) {
                    printf("Firewall engine is not running.\n");
                } else {
                    firewall_stop(&fw);
                }
                break;
            case 3:
                firewall_print_status(&fw);
                break;
            case 4:
                rule_manager_list_rules((filter_rule_t *)fw.rules);
                break;
            case 5:
                handle_add_rule_interactive(&fw);
                break;
            case 6:
                handle_remove_rule_interactive(&fw);
                break;
            case 7:
                packet_filter_clear_rules((filter_rule_t **)&fw.rules);
                printf("Cleared all rules.\n");
                break;
            case 8:
                rule_manager_import_rules((filter_rule_t **)&fw.rules, "config/default_rules.conf");
                printf("Imported rules from config/default_rules.conf\n");
                break;
            case 9:
                rule_manager_export_rules((filter_rule_t *)fw.rules, "config/default_rules.conf");
                printf("Exported rules to config/default_rules.conf\n");
                break;
            case 10:
                handle_view_logs(&fw);
                break;
            case 0:
                printf("Exiting firewall console...\n");
                running = 0;
                break;
            default:
                printf("Invalid selection. Please choose an option between 0 and 10.\n");
                break;
        }
    }
    
    firewall_cleanup(&fw);
    printf("Goodbye!\n");
    return 0;
}
