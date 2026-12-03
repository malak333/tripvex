/* tvxhelp — small static helper the lab scenarios run on targets, so the same
 * scenario works from CentOS 5 (python 2.4, no ctypes) to current distros.
 *
 *   tvxhelp listen <port> <ms>        listen on tcp/<port> for <ms> ms, then close
 *   tvxhelp ptrace <pid>              PTRACE_ATTACH to <pid>, wait, detach
 *   tvxhelp memfd <file> <arg0> [args...]
 *                                     run <file> from an anonymous memfd (fileless);
 *                                     exits 3 when the kernel has no memfd_create
 *
 * Build: zig cc -target x86_64-linux-musl -static -Os -o tvxhelp tvxhelp.c
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __WALL
#define __WALL 0x40000000
#endif

static int do_listen(int port, int ms) {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a;
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    if (s < 0) { perror("socket"); return 1; }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) { perror("bind/listen"); return 1; }
    nanosleep(&ts, NULL);
    close(s);
    return 0;
}

static int do_ptrace(int pid) {
    int st;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0)) { perror("ptrace"); return 1; }
    waitpid(pid, &st, __WALL);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    printf("attached to %d\n", pid);
    return 0;
}

static int do_memfd(const char *file, char **argv) {
#ifdef SYS_memfd_create
    char buf[65536], path[64];
    ssize_t n;
    int in = open(file, O_RDONLY), fd = (int)syscall(SYS_memfd_create, "x", 0);
    if (fd < 0) { if (errno == ENOSYS) { fprintf(stderr, "no memfd_create on this kernel\n"); return 3; } perror("memfd_create"); return 1; }
    if (in < 0) { perror(file); return 1; }
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(fd, buf, (size_t)n) != n) { perror("write"); return 1; }
    close(in);
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    execv(path, argv);
    perror("execv");
    return 1;
#else
    (void)file; (void)argv;
    return 3;
#endif
}

int main(int argc, char **argv) {
    if (argc >= 4 && !strcmp(argv[1], "listen")) return do_listen(atoi(argv[2]), atoi(argv[3]));
    if (argc >= 3 && !strcmp(argv[1], "ptrace")) return do_ptrace(atoi(argv[2]));
    if (argc >= 4 && !strcmp(argv[1], "memfd")) return do_memfd(argv[2], argv + 3);
    fprintf(stderr, "usage: tvxhelp listen <port> <ms> | ptrace <pid> | memfd <file> <arg0> [args...]\n");
    return 2;
}
