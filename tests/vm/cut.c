/* For test_install.py: stops `alohomora` just before the CUT_AT-th time that it changes or syncs a name, as if
 * the power went at that moment. test_install.py waits for the file CUT_FILE, and then really cuts it.
 *
 *   cc -shared -fPIC -o cut.so cut.c
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void step(void) {
    static int count;
    const char *at = getenv("CUT_AT"), *file = getenv("CUT_FILE");
    if (!at || !file || strcmp(program_invocation_short_name, "alohomora") || ++count != atoi(at)) return;
    close(open(file, O_CREAT | O_WRONLY, 0600));
    for (;;) pause();
}

#define NEXT(name, type) ((type)dlsym(RTLD_NEXT, name))

int rename(const char *from, const char *to) {
    step();
    return NEXT("rename", int (*)(const char *, const char *))(from, to);
}

int unlink(const char *path) {
    step();
    return NEXT("unlink", int (*)(const char *))(path);
}

int fsync(int file) {
    step();
    return NEXT("fsync", int (*)(int))(file);
}
