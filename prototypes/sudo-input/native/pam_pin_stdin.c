/* PROTOTYPE (AGT-362): a PAM module that runs INSIDE sudo and freezes its standard input.
 *
 * If the whole input is already there (a file, or a pipe whose writers have all closed) and fits
 * LIMIT, it is moved to a sealed memfd that replaces descriptor 0. What is shown is then what the
 * command reads. Otherwise nothing is consumed and the input stays "unknown".
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define LIMIT (64 * 1024)
#define WAIT_MS 500
#define PAM_SUCCESS 0
typedef struct pam_handle pam_handle_t;

static int complete(int fd) {
    struct stat st;
    if (fstat(fd, &st)) return 0;
    if (S_ISREG(st.st_mode)) return st.st_size - lseek(fd, 0, SEEK_CUR) <= LIMIT;
    if (!S_ISFIFO(st.st_mode)) return 0;
    /* Wait for the last writer to close, without reading. */
    for (int waited = 0; waited < WAIT_MS; waited += 5) {
        struct pollfd p = {.fd = fd, .events = 0};
        if (poll(&p, 1, 0) > 0 && (p.revents & POLLHUP)) {
            int n = 0;
            return ioctl(fd, FIONREAD, &n) == 0 && n <= LIMIT;
        }
        usleep(5000);
    }
    return 0;
}

static int pin(void) {
    if (!complete(0)) return 0;
    static char buf[LIMIT + 1];
    size_t len = 0;
    ssize_t n = 0;
    while (len < sizeof buf && (n = read(0, buf + len, sizeof buf - len)) > 0) len += n;
    /* More than LIMIT after all: bytes are consumed, so sudo must not go on. */
    if (n < 0 || len > LIMIT) return -1;
    int fd = memfd_create("alohomora-stdin", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0 || write(fd, buf, len) != (ssize_t)len) return -1;
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)) return -1;
    if (lseek(fd, 0, SEEK_SET) || dup2(fd, 0) != 0) return -1;
    close(fd);
    return 1;
}

int pam_sm_authenticate(pam_handle_t *h, int flags, int argc, const char **argv) {
    (void)h, (void)flags, (void)argc, (void)argv;
    return pin() < 0 ? 4 /* PAM_SYSTEM_ERR */ : PAM_SUCCESS;
}
int pam_sm_setcred(pam_handle_t *h, int flags, int argc, const char **argv) {
    (void)h, (void)flags, (void)argc, (void)argv;
    return PAM_SUCCESS;
}
