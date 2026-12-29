// Host I/O for the pinned Linux sorttable tool, linked only into that tool.
// elf-parse.c maps one complete ELF file, closes the fd and unmaps after
// sorting. CorgOS lacks writable MAP_SHARED, so retain a descriptor for
// explicit write-back. The kernel sources and the sorting code stay intact.
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_munmap(void *, size_t);

static int output = -1;
static void *image;
static size_t length;

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

void *__wrap_mmap(void *addr, size_t size, int prot, int flags, int fd, off_t offset)
{
    if (output != -1 || addr || !size || offset || fd < 0 ||
        flags != MAP_SHARED || prot != (PROT_READ | PROT_WRITE)) {
        errno = EINVAL;
        fail("unexpected sorttable mapping");
    }
    output = dup(fd);
    if (output < 0)
        fail("sorttable dup");
    image = __real_mmap(NULL, size, prot, MAP_PRIVATE, fd, 0);
    if (image == MAP_FAILED)
        fail("sorttable mmap");
    length = size;
    return image;
}

int __wrap_munmap(void *addr, size_t size)
{
    if (output == -1 || addr != image || size != length) {
        errno = EINVAL;
        fail("unexpected sorttable unmap");
    }
    for (size_t pos = 0; pos < size; ) {
        ssize_t n = pwrite(output, (char *)image + pos, size - pos, pos);
        if (n < 0 && errno == EINTR)
            continue;
        if (!n)
            errno = EIO;
        if (n <= 0)
            fail("sorttable pwrite");
        pos += n;
    }
    if (close(output) || __real_munmap(addr, size))
        fail("sorttable close or unmap");
    output = -1;
    return 0;
}
