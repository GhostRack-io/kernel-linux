/* Checks that root cannot reach a device's registers past the kernel's
 * drivers (docs/interface.md, What root cannot do): opening the files
 * works, using them is refused. Runs the one step it is asked for, prints
 * one line and exits 0 only if the call failed with the error expected.
 *
 *   direct-access-test config|mmap|io DEVICE_DIR
 *   direct-access-test proc-write|proc-mmap|proc-ioctl DEVICE_DIR PROC_FILE
 *   direct-access-test iopl|ioperm|kexec
 *
 * DEVICE_DIR is a PCI device's directory in a writable sysfs, PROC_FILE
 * the device's file in /proc/bus/pci. Where a kernel does not refuse, a
 * write puts back the value it has read. */
#include <errno.h>
#include <fcntl.h>
#include <linux/pci.h>
#include <stdio.h>
#include <string.h>
#include <sys/io.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The resource flags of include/linux/ioport.h. */
#define RESOURCE_IO 0x100
#define RESOURCE_MEM 0x200
/* The interrupt line's byte of the config space: the kernel keeps its own
 * copy, and devices ignore it. */
#define CONFIG_BYTE PCI_INTERRUPT_LINE
/* The queue selector of a virtio device's I/O registers. */
#define IO_REGISTER 14

/* Prints the step's result; returns 0 if the call failed with want. */
static int expect_errno(const char *step, int failed, int want) {
    int err = errno;
    if (!failed) {
        printf("%s: succeeded, expected %s\n", step, strerror(want));
        return 1;
    }
    printf("%s: %s\n", step, strerror(err));
    return err == want ? 0 : 1;
}

static int setup_error(const char *step, const char *what) {
    printf("%s: %s: %s\n", step, what, strerror(errno));
    return 1;
}

/* The number of the device's first BAR with the flag, its start in *start;
 * -1 without one. */
static int find_bar(const char *dir, unsigned long long flag, unsigned long long *start) {
    char path[512];
    unsigned long long end, flags;
    int bar, found = -1;
    FILE *file;
    snprintf(path, sizeof(path), "%s/resource", dir);
    file = fopen(path, "r");
    if (file == NULL) {
        return -1;
    }
    for (bar = 0; bar < 6 && fscanf(file, "%llx %llx %llx", start, &end, &flags) == 3; bar++) {
        if (flags & flag) {
            found = bar;
            break;
        }
    }
    fclose(file);
    return found;
}

/* Opens the file of the device's first BAR with the flag. */
static int open_bar(const char *step, const char *dir, unsigned long long flag) {
    char path[512];
    unsigned long long start;
    int fd, bar = find_bar(dir, flag, &start);
    if (bar < 0) {
        printf("%s: the device has no such BAR\n", step);
        return -1;
    }
    snprintf(path, sizeof(path), "%s/resource%d", dir, bar);
    fd = open(path, O_RDWR);
    if (fd < 0) {
        setup_error(step, path);
    }
    return fd;
}

/* Reads size bytes at offset and writes them back. */
static int write_back(const char *step, int fd, size_t size, off_t offset) {
    unsigned char value[4];
    if (pread(fd, value, size, offset) != (ssize_t)size) {
        return setup_error(step, "read");
    }
    return expect_errno(step, pwrite(fd, value, size, offset) < 0, EPERM);
}

static int map(const char *step, int fd, off_t offset) {
    void *page = mmap(NULL, (size_t)sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
    return expect_errno(step, page == MAP_FAILED, EPERM);
}

static int sysfs_step(const char *step, const char *dir) {
    char path[512];
    int fd;
    if (strcmp(step, "mmap") == 0) {
        fd = open_bar(step, dir, RESOURCE_MEM);
        return fd < 0 ? 1 : map(step, fd, 0);
    }
    if (strcmp(step, "io") == 0) {
        fd = open_bar(step, dir, RESOURCE_IO);
        return fd < 0 ? 1 : write_back(step, fd, 2, IO_REGISTER);
    }
    if (strcmp(step, "config") == 0) {
        snprintf(path, sizeof(path), "%s/config", dir);
        fd = open(path, O_RDWR);
        return fd < 0 ? setup_error(step, path) : write_back(step, fd, 1, CONFIG_BYTE);
    }
    return 2;
}

static int proc_step(const char *step, const char *dir, const char *path) {
    unsigned long long start;
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        return setup_error(step, path);
    }
    if (strcmp(step, "proc-write") == 0) {
        return write_back(step, fd, 1, CONFIG_BYTE);
    }
    if (strcmp(step, "proc-ioctl") == 0) {
        return expect_errno(step, ioctl(fd, PCIIOC_CONTROLLER, 0) < 0, EPERM);
    }
    if (strcmp(step, "proc-mmap") == 0) {
        if (find_bar(dir, RESOURCE_MEM, &start) < 0) {
            printf("%s: the device has no memory BAR\n", step);
            return 1;
        }
        /* Selects the memory BARs where the ioctl is not refused. */
        (void)ioctl(fd, PCIIOC_MMAP_IS_MEM, 0);
        return map(step, fd, (off_t)start);
    }
    return 2;
}

int main(int argc, char **argv) {
    int status = 2;
    if (argc == 2 && strcmp(argv[1], "iopl") == 0) {
        status = expect_errno("iopl", iopl(3) < 0, EPERM);
    } else if (argc == 2 && strcmp(argv[1], "ioperm") == 0) {
        status = expect_errno("ioperm", ioperm(0x80, 1, 1) < 0, EPERM);
    } else if (argc == 2 && strcmp(argv[1], "kexec") == 0) {
        status = expect_errno("kexec", syscall(SYS_kexec_file_load, -1, -1, 0UL, "", 0UL) < 0, ENOSYS);
    } else if (argc == 3) {
        status = sysfs_step(argv[1], argv[2]);
    } else if (argc == 4) {
        status = proc_step(argv[1], argv[2], argv[3]);
    }
    if (status == 2) {
        fprintf(stderr, "direct-access-test: unknown step or arguments\n");
    }
    return status;
}
