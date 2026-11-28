#ifndef DOCKER_BUILD_H
#define DOCKER_BUILD_H

#include <stdint.h>
#include <stddef.h>

extern long syscall(long number, ...);

#define SYS_IOCTL_NR       16L
#define SYS_CHROOT_NR      161L
#define SYS_SETHOSTNAME_NR 170L
#define FIPSOS_IOCTL_CONTAINER_CTL 0xC0105307UL

enum { CTR_STATUS_CREATED = 0, CTR_STATUS_RUNNING = 1, CTR_STATUS_EXITED = 2 };
enum {
    CTR_OP_CREATE = 1,
    CTR_OP_ATTACH_SELF = 2,
    CTR_OP_FINISH = 3,
    CTR_OP_LIST = 4,
    CTR_OP_INSPECT = 5,
    CTR_OP_REMOVE = 6,
    CTR_OP_IMAGE_REGISTER = 7,
    CTR_OP_IMAGE_LIST = 8,
    CTR_OP_CLONE_ROOTFS = 9
};

struct container_ctl_req {
    uint32_t op, id, mem_mb;
    int32_t exit_code;
    uint64_t data_ptr;
    char name[32], image[32], root_path[64], hostname[32];
};

struct container_info {
    uint32_t id, status, pid_count;
    int32_t last_exit_code;
    uint64_t init_pid, mem_limit_pages, used_pages, peak_pages;
    char name[32], image[32], root_path[64], hostname[32];
};

struct container_image_info {
    uint32_t id, default_mem_mb;
    char repo_tag[48];
    char root_path[64];
    char mode[24];
    char default_hostname[32];
    char default_cmd[64];
    char default_env[80];
};

_Static_assert(sizeof(struct container_ctl_req) == 184, "container_ctl_req ABI mismatch");
_Static_assert(sizeof(struct container_info) == 208, "container_info ABI mismatch");
_Static_assert(sizeof(struct container_image_info) == 320, "container_image_info ABI mismatch");

long ctl_call(struct container_ctl_req *req, uint32_t op, uint32_t id);
void copy_field(char *dst, size_t cap, const char *src);
int find_registered_image(const char *name, struct container_image_info *out);
int cmd_images(void);
int cmd_import(int argc, char **argv);
int cmd_build(int argc, char **argv);

#endif
