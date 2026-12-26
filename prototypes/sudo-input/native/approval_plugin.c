/* PROTOTYPE (AGT-362): an approval plugin for sudo.ws (the C sudo). sudo-rs has no plugins.
 * Writes what sudo hands to it, then approves unless /run/proto/deny exists.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <sudo_plugin.h>
#include <sys/stat.h>
#include <unistd.h>

static char *const *user_info;

static void list(FILE *f, const char *name, char *const v[]) {
    for (; v && *v; v++) fprintf(f, "%s %s\n", name, *v);
}

static int approval_open(unsigned int version, sudo_conv_t conversation, sudo_printf_t plugin_printf,
                         char *const settings[], char *const info[], int submit_optind,
                         char *const submit_argv[], char *const submit_envp[],
                         char *const plugin_options[], const char **errstr) {
    (void)version, (void)conversation, (void)plugin_printf, (void)settings, (void)submit_optind;
    (void)submit_argv, (void)submit_envp, (void)plugin_options, (void)errstr;
    user_info = info;
    return 1;
}

static int approval_check(char *const command_info[], char *const run_argv[], char *const run_envp[],
                          const char **errstr) {
    FILE *f = fopen("/run/proto/plugin.txt", "w");
    if (f) {
        struct stat st = {0};
        fstat(0, &st);
        list(f, "command_info", command_info);
        list(f, "user_info", user_info);
        list(f, "argv", run_argv);
        list(f, "env", run_envp);
        fprintf(f, "stdin mode=%o ino=%lu\n", st.st_mode, (unsigned long)st.st_ino);
        fprintf(f, "pam_ran_before %d\n", euidaccess("/run/proto/report.json", F_OK) == 0);
        fclose(f);
    }
    if (euidaccess("/run/proto/deny", F_OK) == 0) {
        *errstr = "denied by the prototype";
        return 0;
    }
    return 1;
}

struct approval_plugin alohomora_approval = {
    .type = SUDO_APPROVAL_PLUGIN,
    .version = SUDO_API_VERSION,
    .open = approval_open,
    .check = approval_check,
};
