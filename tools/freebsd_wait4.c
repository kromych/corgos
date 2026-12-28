/* Compile with the FreeBSD guest's cc. See tools/test_freebsd_kernel.py --wait4. */
#include <sys/resource.h>
#include <sys/wait.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "wait4 check failed at line %d, errno %d\n", __LINE__, errno); \
        return 1; \
    } \
} while (0)

int main(void)
{
    _Static_assert(sizeof(struct rusage) == 144, "FreeBSD ELF64 rusage layout");
    const uint64_t sentinel = UINT64_C(0x5a5a5a5a5a5a5a5a);
    for (int retry = 0; retry < 2; ++retry) {
        int fd[2];
        CHECK(pipe(fd) == 0);
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            close(fd[1]);
            char byte;
            if (read(fd[0], &byte, 1) != 1 || byte != 'X')
                _exit(89);
            /* Do measurable work without relying on wall clock or sleeps. */
            for (volatile unsigned i = 0; i < 2000000; ++i) {}
            _exit(7);
        }

        close(fd[0]);
        struct {
            uint64_t before;
            struct rusage ru;
            uint64_t after;
        } r;
        memset(&r, 0x5a, sizeof(r));
        int status = -99;
        /* The blocked child cannot have exited. No output may change yet. */
        CHECK(wait4(pid, &status, WNOHANG, &r.ru) == 0);
        CHECK(status == -99 && (uint64_t)r.ru.ru_utime.tv_sec == sentinel);
        CHECK(write(fd[1], "X", 1) == 1);
        close(fd[1]);
        if (retry) {
            /* Both failed copyouts must leave the same child waitable. */
            CHECK(wait4(pid, &status, 0, (struct rusage *)1) == -1 && errno == EFAULT);
            CHECK(wait4(pid, (int *)1, 0, &r.ru) == -1 && errno == EFAULT);
        }
        CHECK(wait4(pid, &status, 0, &r.ru) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
        CHECK(r.before == sentinel && r.after == sentinel);
        CHECK(r.ru.ru_utime.tv_sec >= 0);
        CHECK(r.ru.ru_utime.tv_usec >= 0 && r.ru.ru_utime.tv_usec < 1000000);
        CHECK(r.ru.ru_utime.tv_sec > 0 || r.ru.ru_utime.tv_usec > 0);
        CHECK(r.ru.ru_stime.tv_sec == 0 && r.ru.ru_stime.tv_usec == 0);
        CHECK(r.ru.ru_nivcsw == 0);
        CHECK(wait4(pid, &status, 0, &r.ru) == -1 && errno == ECHILD);
        printf("WAIT4_OK retry=%d cpu=%ld.%06ld status=%d\n", retry,
               (long)r.ru.ru_utime.tv_sec, (long)r.ru.ru_utime.tv_usec,
               WEXITSTATUS(status));
    }
    return 0;
}
