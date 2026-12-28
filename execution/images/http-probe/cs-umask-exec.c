/* cs-umask-exec: set umask 022, then exec one absolute program with the remaining arguments.
 *
 * The baked entrypoint prefix of every flat-output tool image (ADR-020 U-1). A file the tool
 * creates is then 0644, which the reaper can harvest; a 0600 file is refused fail-closed.
 * It is not a shell, interprets nothing, and reads no environment. The program must be an absolute
 * path (no PATH search). Build: static, no libc extras, no network.
 */
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2 || argv[1][0] != '/') {
        return 126;
    }
    umask(022);
    execv(argv[1], argv + 1);
    return 127; /* exec failed */
}
