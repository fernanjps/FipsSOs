#ifndef DOCKER_BUILD_H
#define DOCKER_BUILD_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

extern long syscall(long number, ...);

#define SYS_IOCTL_NR       16L
#define SYS_CHROOT_NR      161L
#define SYS_SETHOSTNAME_NR 170L
#define FIPSOS_IOCTL_CONTAINER_CTL 0xC0105307UL
#define DOCKER_MAX_CONTAINERS 16
#define DOCKER_MAX_BINDS      4

enum {
    CTR_STATUS_CREATED = 0,
    CTR_STATUS_RUNNING = 1,
    CTR_STATUS_EXITED = 2,
    CTR_STATUS_STOPPED = 3
};

enum {
    CTR_OP_CREATE = 1,
    CTR_OP_ATTACH_SELF = 2,
    CTR_OP_FINISH = 3,
    CTR_OP_LIST = 4,
    CTR_OP_INSPECT = 5,
    CTR_OP_REMOVE = 6,
    CTR_OP_IMAGE_REGISTER = 7,
    CTR_OP_IMAGE_LIST = 8,
    CTR_OP_CLONE_ROOTFS = 9,
    CTR_OP_ADD_BIND = 10,
    CTR_OP_SET_META = 11,
    CTR_OP_STOP = 12,
    CTR_OP_LIST_EXT = 13,
    CTR_OP_INSPECT_EXT = 14,
    CTR_OP_GET_ENV = 15,
    CTR_OP_ATTACH_EXEC = 16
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

struct container_bind_req {
    char host_path[64];
    char container_path[64];
};

struct container_meta_req {
    char cmd[128];
    char log_path[96];
    char env_blob[256];
};

struct container_ext_info {
    uint32_t id, status, pid_count;
    int32_t last_exit_code;
    uint64_t init_pid, pgid, created_tick, finished_tick;
    uint64_t mem_limit_pages, used_pages, peak_pages;
    char short_id[16];
    char name[32];
    char image[32];
    char root_path[64];
    char hostname[32];
    char cmd[64];
    char log_path[64];
    uint32_t detached, _pad;
};

_Static_assert(sizeof(struct container_ctl_req) == 184, "container_ctl_req ABI mismatch");
_Static_assert(sizeof(struct container_info) == 208, "container_info ABI mismatch");
_Static_assert(sizeof(struct container_image_info) == 320, "container_image_info ABI mismatch");
_Static_assert(sizeof(struct container_bind_req) == 128, "container_bind_req ABI mismatch");
_Static_assert(sizeof(struct container_meta_req) == 480, "container_meta_req ABI mismatch");
_Static_assert(sizeof(struct container_ext_info) == 384, "container_ext_info ABI mismatch");

long ctl_call(struct container_ctl_req *req, uint32_t op, uint32_t id);
void copy_field(char *dst, size_t cap, const char *src);
int find_registered_image(const char *name, struct container_image_info *out);
int cmd_images(void);
int cmd_import(int argc, char **argv);
int cmd_build(int argc, char **argv);

/* docker_ops.c */
void docker_parse_target(struct container_ctl_req *req, const char *arg);
ssize_t read_host_resolv_conf(char *buf, size_t capacity);
void sync_container_resolv_conf(const char *buf, size_t len);
void docker_build_envp(char *env_buf, char *envp[24]);
int cmd_ps(int argc, char **argv);
int cmd_inspect(const char *target);
int cmd_logs(const char *target);
int cmd_exec(int argc, char **argv);
int cmd_stop(const char *target);
int cmd_rm(int argc, char **argv);

#endif
