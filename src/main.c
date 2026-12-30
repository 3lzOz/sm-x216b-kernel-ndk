#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifdef HAVE_KERNEL_INFO_H
#include "kernel_info.h"
#endif

#ifndef TARGET_DEVICE_MODEL
#define TARGET_DEVICE_MODEL "SM-X216B"
#endif

#ifndef TARGET_REGION_CSC
#define TARGET_REGION_CSC "EGY"
#endif

#ifndef TARGET_FIRMWARE_VERSION
#define TARGET_FIRMWARE_VERSION "X216BXXSEEZK3/X216BOJMEEZK3/X216BXXSEEZK2/X216BXXSEEZK3"
#endif

#ifndef TARGET_ANDROID_API
#define TARGET_ANDROID_API 36
#endif

static void print_file_first_line(const char *label, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        printf("  %-18s: <unreadable: %s>\n", label, strerror(errno));
        return;
    }
    char buf[512];
    if (fgets(buf, sizeof(buf), fp)) {
        buf[strcspn(buf, "\r\n")] = '\0';
        printf("  %-18s: %s\n", label, buf);
    }
    fclose(fp);
}

int main(void) {
    struct utsname uts;

    printf("============================================================\n");
    printf(" Samsung %s (%s) Native ARM64 Tool\n", TARGET_DEVICE_MODEL, TARGET_REGION_CSC);
    printf("============================================================\n");
    printf("Build Metadata:\n");
    printf("  %-18s: %s\n", "Target Model", TARGET_DEVICE_MODEL);
    printf("  %-18s: %s\n", "Region (CSC)", TARGET_REGION_CSC);
    printf("  %-18s: %s\n", "Firmware Build", TARGET_FIRMWARE_VERSION);
    printf("  %-18s: Android API %d (%zu-bit)\n", "ABI / API", TARGET_ANDROID_API, sizeof(void *) * 8);

#ifdef HAVE_KERNEL_INFO_H
    printf("\nAnalyzed Kernel Metadata (from kernel_info.h):\n");
    printf("  %-18s: %s\n", "Kernel Release", KERNEL_RELEASE_STR);
    printf("  %-18s: %s\n", "GKI / KMI", KERNEL_GKI_KMI_STR);
    printf("  %-18s: %s (Patch %s)\n", "Boot OS Version", KERNEL_OS_VERSION_STR, KERNEL_PATCH_LEVEL_STR);
    printf("  %-18s: %s (%llu bytes)\n", "Kernel Page/Size", KERNEL_PAGE_SIZE_STR,
           (unsigned long long)KERNEL_IMAGE_SIZE_BYTES);
#ifdef KSYM_ADDR__TEXT
    printf("  %-18s: 0x%016llx\n", "_text", (unsigned long long)KSYM_ADDR__TEXT);
#endif
#ifdef KSYM_OFF_INIT_TASK
    printf("  %-18s: +0x%llx\n", "init_task offset", (unsigned long long)KSYM_OFF_INIT_TASK);
#endif
#ifdef KSYM_OFF_SELINUX_STATE
    printf("  %-18s: +0x%llx\n", "selinux_state off", (unsigned long long)KSYM_OFF_SELINUX_STATE);
#endif
#else
    printf("\nAnalyzed Kernel Metadata: <built without kernel_info.h>\n");
#endif

    printf("\nRuntime Environment:\n");
    if (uname(&uts) == 0) {
        printf("  %-18s: %s %s (%s)\n", "uname", uts.sysname, uts.release, uts.machine);
    }
    printf("  %-18s: %ld bytes\n", "System Page Size", sysconf(_SC_PAGESIZE));
    printf("  %-18s: uid=%u gid=%u\n", "Process IDs", (unsigned)getuid(), (unsigned)getgid());
    print_file_first_line("/proc/version", "/proc/version");
    print_file_first_line("SELinux enforce", "/sys/fs/selinux/enforce");

    return 0;
}
