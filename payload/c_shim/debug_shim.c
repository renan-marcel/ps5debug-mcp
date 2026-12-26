/*
 * ps5debugd C hardware shim for PS5_PayloadSDK.
 *
 * Standalone native debugger primitives:
 *   - ZERO SceShellCore injection
 *   - ZERO /dev/klog opens (leaves /dev/klog exclusively to ps5-log-mcp :9100)
 *   - ZERO dynamic heap allocations (static .bss scratch buffers)
 *   - Uses PS5_PayloadSDK kernel_proc_copyout/copyin (mdbg + 4-level PT/DMAP fallback)
 *   - Uses zero-padded 0xB8-byte PT_GETDBREGS/PT_SETDBREGS for PS5 AMD debug MSR safety
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#define SCE_AUTHID_DEBUGGER 0x4800000000010003ULL
#define KERN_DBREG_SIZE     0xB8
#define DBREG_USER_SIZE     0x80
#define KERN_FPREG_SIZE     0x340
#define FPREG_USER_SIZE     0x200

typedef struct {
    uint32_t app_id;
    uint64_t unknown1;
    uint32_t app_type;
    char     title_id[10];
    char     unknown2[0x3c];
} ps5_app_info_t;

extern int sceKernelGetAppInfo(pid_t pid, ps5_app_info_t *info);
extern int sceKernelUsleep(unsigned int usec);

/* Static .bss scratch buffers (0 bytes on disk, zero malloc). */
static uint8_t s_proc_buf[128 * 1024];
static uint8_t s_vmmap_buf[192 * 1024];

typedef struct {
    int32_t  pid;
    int32_t  ppid;
    uint32_t state;
    uint32_t app_id;
    uint64_t rss_bytes;
    char     name[32];
    char     title_id[12];
} Ps5ProcInfo;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint64_t offset;
    uint32_t prot;
    uint32_t _pad;
    char     name[48];
} Ps5VmMapInfo;

static int s_last_errno = 0;
static uint32_t s_fw_cache = 0;

/* FW 14.00+ XOM sigtramp_alias protection (reading this HV-enforced XOM
 * 16 KiB kernel-.text page triggers an immediate silent SoC reset). */
#define XOM_SIGTRAMP_DEFAULT_VA  0x800000000ULL
#define XOM_SIGTRAMP_DEFAULT_LEN 0x4000ULL
#define XOM_VA_CACHE_MAX         8

static struct {
    int32_t  pid;
    uint64_t start;
    uint64_t end;
} s_xom_va_cache[XOM_VA_CACHE_MAX];
static int s_xom_va_cache_next = 0;

static uint32_t fw_cached_major_minor(void) {
    if (s_fw_cache == 0) {
        s_fw_cache = kernel_get_fw_version();
    }
    return s_fw_cache & 0xffff0000u;
}

/* On FW 14.00+, Sony's hypervisor drops DR writes and faults AMD DR-mask MSRs
 * in cpu_switch whenever PCB_DBREGS is set (kernel panic). Never invoke
 * PT_SETDBREGS on FW >= 14.00. */
int32_t ps5_dbg_fw_hwdbg_unsupported(void) {
    return (fw_cached_major_minor() >= 0x14000000u) ? 1 : 0;
}

int32_t ps5_dbg_fw_has_xom_sigtramp(void) {
    return (fw_cached_major_minor() >= 0x14000000u) ? 1 : 0;
}

static int ranges_overlap(uint64_t a_start, uint64_t a_len,
                          uint64_t b_start, uint64_t b_len) {
    if (a_len == 0 || b_len == 0) return 0;
    uint64_t a_end = a_start + a_len;
    uint64_t b_end = b_start + b_len;
    if (a_end < a_start) a_end = ~0ULL;
    if (b_end < b_start) b_end = ~0ULL;
    return a_start < b_end && b_start < a_end;
}

static void xom_sigtramp_record(int32_t pid, uint64_t start, uint64_t end) {
    if (!ps5_dbg_fw_has_xom_sigtramp() || end <= start) return;
    for (int i = 0; i < XOM_VA_CACHE_MAX; i++) {
        if (s_xom_va_cache[i].pid == pid && s_xom_va_cache[i].start == start) {
            s_xom_va_cache[i].end = end;
            return;
        }
    }
    int slot = s_xom_va_cache_next;
    s_xom_va_cache_next = (s_xom_va_cache_next + 1) % XOM_VA_CACHE_MAX;
    s_xom_va_cache[slot].pid   = pid;
    s_xom_va_cache[slot].start = start;
    s_xom_va_cache[slot].end   = end;
}

int32_t ps5_dbg_xom_va_overlaps(int32_t pid, uint64_t addr, uint64_t len) {
    if (!ps5_dbg_fw_has_xom_sigtramp() || len == 0) return 0;
    if (ranges_overlap(addr, len, XOM_SIGTRAMP_DEFAULT_VA, XOM_SIGTRAMP_DEFAULT_LEN)) {
        return 1;
    }
    for (int i = 0; i < XOM_VA_CACHE_MAX; i++) {
        if (s_xom_va_cache[i].pid == pid && s_xom_va_cache[i].end > s_xom_va_cache[i].start) {
            if (ranges_overlap(addr, len, s_xom_va_cache[i].start,
                               s_xom_va_cache[i].end - s_xom_va_cache[i].start)) {
                return 1;
            }
        }
    }
    return 0;
}

int32_t ps5_dbg_last_errno(void) {
    return (int32_t)s_last_errno;
}

/*
 * Idempotent FW 3.00-14.42 kernel debug policy flag check (byte[1] |= 3).
 * Returns:
 *   0 = already enabled (by jailbreak or prior run)
 *   1 = enabled now
 *  -1 = unsupported FW or kernel read/write failed
 */
int32_t ps5_dbg_init_ptrace_policy(void) {
    intptr_t kbase = (intptr_t)KERNEL_ADDRESS_DATA_BASE;
    uint32_t raw   = kernel_get_fw_version();
    uint32_t fw    = raw & 0xffff0000u;
    intptr_t patch_addr = 0;

    switch (fw) {
    case 0x3000000u: case 0x3100000u: case 0x3200000u: case 0x3210000u:
        patch_addr = kbase + 0x6466498LL; break;
    case 0x4020000u:
        patch_addr = kbase + 0x6505498LL; break;
    case 0x4000000u: case 0x4030000u: case 0x4500000u: case 0x4510000u:
        patch_addr = kbase + 0x6506498LL; break;
    case 0x5000000u: case 0x5020000u: case 0x5100000u: case 0x5500000u:
        patch_addr = kbase + 0x6646710LL; break;
    case 0x6000000u: case 0x6020000u: case 0x6500000u:
        patch_addr = kbase + 0x6596910LL; break;
    case 0x7000000u: case 0x7010000u: case 0x7010100u: case 0x7200000u:
    case 0x7400000u: case 0x7600000u: case 0x7610000u:
        patch_addr = kbase + 0xAC8088LL; break;
    case 0x8000000u: case 0x8200000u: case 0x8400000u: case 0x8600000u:
        patch_addr = kbase + 0xAC3088LL; break;
    case 0x9000000u:
        patch_addr = kbase + 0xD72088LL; break;
    case 0x9050000u: case 0x9200000u: case 0x9400000u: case 0x9600000u:
        patch_addr = kbase + 0xD73088LL; break;
    case 0x10000000u: case 0x10010000u: case 0x10200000u:
    case 0x10400000u: case 0x10600000u:
        patch_addr = kbase + 0xD79088LL; break;
    case 0x11000000u: case 0x11200000u: case 0x11400000u: case 0x11600000u:
        patch_addr = kbase + 0xD8C088LL; break;
    case 0x12000000u: case 0x12020000u: case 0x12200000u:
    case 0x12400000u: case 0x12600000u: case 0x12700000u:
        patch_addr = kbase + 0xD83088LL; break;
    case 0x13000000u: case 0x13200000u: case 0x13400000u: case 0x13420000u:
        patch_addr = kbase + 0xD99088LL; break;
    case 0x13600000u:
        patch_addr = kbase + 0xD9C088LL; break;
    case 0x14000000u: case 0x14100000u: case 0x14200000u:
    case 0x14220000u: case 0x14230000u:
    case 0x14400000u: case 0x14420000u:
        patch_addr = kbase + 0xDA4088LL; break;
    default:
        return -1;
    }

    uint8_t scratch[16];
    if (kernel_copyout(patch_addr, scratch, sizeof(scratch)) != 0) {
        return -1;
    }
    if ((scratch[1] & 3u) == 3u) {
        return 0;
    }
    scratch[1] |= 3u;
    if (kernel_copyin(scratch, patch_addr, sizeof(scratch)) != 0) {
        return -1;
    }
    return 1;
}

static long ptrace_elevated(int req, pid_t pid, caddr_t addr, int data) {
    static const uint8_t all_caps[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    pid_t self = getpid();
    uint64_t saved_authid = kernel_get_ucred_authid(self);
    uint8_t  saved_caps[16];
    int has_caps = (kernel_get_ucred_caps(self, saved_caps) == 0);

    if (saved_authid != 0) {
        (void)kernel_set_ucred_authid(self, SCE_AUTHID_DEBUGGER);
    }
    if (has_caps) {
        (void)kernel_set_ucred_caps(self, all_caps);
    }

    errno = 0;
    long rc = ptrace(req, pid, addr, data);
    int err = errno;

    if (saved_authid != 0) {
        (void)kernel_set_ucred_authid(self, saved_authid);
    }
    if (has_caps) {
        (void)kernel_set_ucred_caps(self, saved_caps);
    }

    s_last_errno = err;
    errno = err;
    return rc;
}

static int wait4_bounded(pid_t pid, int *out_status, uint32_t timeout_ms) {
    uint32_t polls = (timeout_ms == 0) ? 1u : (timeout_ms * 2u);
    int status = 0;
    for (uint32_t i = 0; i < polls; i++) {
        errno = 0;
        pid_t rc = wait4(pid, &status, WNOHANG, NULL);
        if (rc > 0) {
            if (out_status) *out_status = status;
            s_last_errno = 0;
            return 1;
        }
        if (rc < 0) {
            s_last_errno = errno;
            return -1;
        }
        if (timeout_ms == 0) {
            return 0;
        }
        sceKernelUsleep(500);
    }
    return 0;
}

uint32_t ps5_dbg_list_procs(Ps5ProcInfo *out, uint32_t max_out, uint32_t *total_out) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t sz = sizeof(s_proc_buf);
    if (total_out) *total_out = 0;
    if (!out || max_out == 0) return 0;

    errno = 0;
    if (sysctl(mib, 4, s_proc_buf, &sz, NULL, 0) != 0) {
        s_last_errno = errno;
        return 0;
    }

    uint32_t written = 0;
    uint32_t total = 0;
    size_t off = 0;
    while (off + sizeof(int) <= sz) {
        struct kinfo_proc *ki = (struct kinfo_proc *)(s_proc_buf + off);
        if (ki->ki_structsize <= 0 || off + (size_t)ki->ki_structsize > sz) {
            break;
        }
        total++;
        if (written < max_out) {
            Ps5ProcInfo *dst = &out[written];
            memset(dst, 0, sizeof(*dst));
            dst->pid = (int32_t)ki->ki_pid;
            dst->ppid = (int32_t)ki->ki_ppid;
            dst->state = (uint32_t)ki->ki_stat;
            dst->rss_bytes = (uint64_t)ki->ki_rssize * (uint64_t)PAGE_SIZE;
            strncpy(dst->name, ki->ki_comm, sizeof(dst->name) - 1);

            ps5_app_info_t app;
            memset(&app, 0, sizeof(app));
            if (sceKernelGetAppInfo(ki->ki_pid, &app) == 0) {
                dst->app_id = app.app_id;
                memcpy(dst->title_id, app.title_id, 9);
                dst->title_id[9] = '\0';
            }
            written++;
        }
        off += (size_t)ki->ki_structsize;
    }
    if (total_out) *total_out = total;
    return written;
}

uint32_t ps5_dbg_proc_maps(int32_t pid, Ps5VmMapInfo *out, uint32_t max_out, uint32_t *total_out) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid };
    size_t sz = sizeof(s_vmmap_buf);
    if (total_out) *total_out = 0;
    if (pid <= 0 || !out || max_out == 0) return 0;

    errno = 0;
    if (sysctl(mib, 4, s_vmmap_buf, &sz, NULL, 0) != 0) {
        s_last_errno = errno;
        return 0;
    }

    uint32_t written = 0;
    uint32_t total = 0;
    size_t off = 0;
    while (off + sizeof(int) <= sz) {
        struct kinfo_vmentry *kve = (struct kinfo_vmentry *)(s_vmmap_buf + off);
        if (kve->kve_structsize <= 0 || off + (size_t)kve->kve_structsize > sz) {
            break;
        }
        total++;
        if (written < max_out) {
            Ps5VmMapInfo *dst = &out[written];
            memset(dst, 0, sizeof(*dst));
            dst->start = (uint64_t)kve->kve_start;
            dst->end = (uint64_t)kve->kve_end;
            dst->offset = (uint64_t)kve->kve_offset;
            dst->prot = (uint32_t)kve->kve_protection;
            strncpy(dst->name, kve->kve_path, sizeof(dst->name) - 1);
            if (ps5_dbg_fw_has_xom_sigtramp() &&
                (strncmp(dst->name, "sigtramp_alias", 14) == 0 ||
                 (dst->prot == 4u && dst->start == XOM_SIGTRAMP_DEFAULT_VA))) {
                xom_sigtramp_record(pid, dst->start, dst->end);
            }
            written++;
        }
        off += (size_t)kve->kve_structsize;
    }
    if (total_out) *total_out = total;
    return written;
}

int32_t ps5_dbg_read_mem(int32_t pid, uint64_t addr, uint8_t *buf, uint32_t len) {
    if (pid <= 0 || !buf || len == 0) return -1;
    if (ps5_dbg_xom_va_overlaps(pid, addr, (uint64_t)len)) {
        s_last_errno = EACCES;
        return -1;
    }
    int rc = kernel_proc_copyout((pid_t)pid, (intptr_t)addr, buf, (size_t)len);
    return (rc == 0) ? 0 : -1;
}

int32_t ps5_dbg_write_mem(int32_t pid, uint64_t addr, const uint8_t *buf, uint32_t len) {
    if (pid <= 0 || !buf || len == 0) return -1;
    if (ps5_dbg_xom_va_overlaps(pid, addr, (uint64_t)len)) {
        s_last_errno = EACCES;
        return -1;
    }
    int rc = kernel_proc_copyin((pid_t)pid, buf, (intptr_t)addr, (size_t)len);
    return (rc == 0) ? 0 : -1;
}

int32_t ps5_dbg_attach(int32_t pid, int32_t *out_status) {
    if (pid <= 0) return -1;
    if (ptrace_elevated(PT_ATTACH, (pid_t)pid, NULL, 0) != 0) {
        return -1;
    }
    int st = 0;
    int w = wait4_bounded((pid_t)pid, &st, 2000);
    if (out_status) *out_status = (int32_t)st;
    return (w == 1) ? 0 : -2;
}

int32_t ps5_dbg_detach(int32_t pid) {
    if (pid <= 0) return -1;
    return (ptrace_elevated(PT_DETACH, (pid_t)pid, NULL, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_continue(int32_t pid_or_lwp, int32_t sig) {
    if (pid_or_lwp <= 0) return -1;
    return (ptrace_elevated(PT_CONTINUE, (pid_t)pid_or_lwp, (caddr_t)1, sig) == 0) ? 0 : -1;
}

int32_t ps5_dbg_step(int32_t pid_or_lwp, int32_t pid_for_wait, int32_t *out_status) {
    if (pid_or_lwp <= 0) return -1;
    if (ptrace_elevated(PT_STEP, (pid_t)pid_or_lwp, (caddr_t)1, 0) != 0) {
        return -1;
    }
    int st = 0;
    int w = wait4_bounded((pid_t)pid_for_wait, &st, 1500);
    if (out_status) *out_status = (int32_t)st;
    return (w == 1) ? 0 : -2;
}

int32_t ps5_dbg_stop(int32_t pid, int32_t *out_status) {
    if (pid <= 0) return -1;
    if (kill((pid_t)pid, SIGSTOP) != 0) {
        s_last_errno = errno;
        return -1;
    }
    int st = 0;
    int w = wait4_bounded((pid_t)pid, &st, 1500);
    if (out_status) *out_status = (int32_t)st;
    return (w == 1) ? 0 : -2;
}

int32_t ps5_dbg_wait_nonblock(int32_t pid, int32_t *out_status) {
    if (pid <= 0) return -1;
    int st = 0;
    int w = wait4_bounded((pid_t)pid, &st, 0);
    if (out_status) *out_status = (int32_t)st;
    return (int32_t)w;
}

uint32_t ps5_dbg_list_lwps(int32_t pid, uint32_t *out_lwps, uint32_t max_out) {
    if (pid <= 0 || !out_lwps || max_out == 0) return 0;
    long n = ptrace_elevated(PT_GETNUMLWPS, (pid_t)pid, NULL, 0);
    if (n <= 0) return 0;
    int cap = (n > (long)max_out) ? (int)max_out : (int)n;
    long got = ptrace_elevated(PT_GETLWPLIST, (pid_t)pid, (caddr_t)out_lwps, cap);
    if (got <= 0) return 0;
    return (uint32_t)got;
}

int32_t ps5_dbg_suspend_lwp(uint32_t lwp) {
    return (ptrace_elevated(PT_SUSPEND, (pid_t)lwp, NULL, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_resume_lwp(uint32_t lwp) {
    return (ptrace_elevated(PT_RESUME, (pid_t)lwp, NULL, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_get_regs(uint32_t lwp, uint8_t *out176) {
    if (!out176) return -1;
    return (ptrace_elevated(PT_GETREGS, (pid_t)lwp, (caddr_t)out176, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_set_regs(uint32_t lwp, const uint8_t *in176) {
    if (!in176) return -1;
    return (ptrace_elevated(PT_SETREGS, (pid_t)lwp, (caddr_t)in176, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_get_fpregs(uint32_t lwp, uint8_t *out512) {
    if (!out512) return -1;
    uint8_t full[KERN_FPREG_SIZE] __attribute__((aligned(64)));
    memset(full, 0, sizeof(full));
    if (ptrace_elevated(PT_GETFPREGS, (pid_t)lwp, (caddr_t)full, 0) != 0) {
        return -1;
    }
    memcpy(out512, full, FPREG_USER_SIZE);
    return 0;
}

int32_t ps5_dbg_get_dbregs(uint32_t lwp, uint8_t *out128) {
    if (!out128) return -1;
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    if (ptrace_elevated(PT_GETDBREGS, (pid_t)lwp, (caddr_t)full, 0) != 0) {
        return -1;
    }
    memcpy(out128, full, DBREG_USER_SIZE);
    return 0;
}

int32_t ps5_dbg_set_dbregs(uint32_t lwp, const uint8_t *in128) {
    if (!in128) return -1;
    if (ps5_dbg_fw_hwdbg_unsupported()) {
        s_last_errno = ENOTSUP;
        return -2;
    }
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    memcpy(full, in128, DBREG_USER_SIZE);
    return (ptrace_elevated(PT_SETDBREGS, (pid_t)lwp, (caddr_t)full, 0) == 0) ? 0 : -1;
}

int32_t ps5_dbg_get_lwpinfo(uint32_t pid_or_lwp, uint32_t *out_lwpid, uint32_t *out_sig, uint64_t *out_fault_addr) {
    struct ptrace_lwpinfo li;
    memset(&li, 0, sizeof(li));
    if (ptrace_elevated(PT_LWPINFO, (pid_t)pid_or_lwp, (caddr_t)&li, (int)sizeof(li)) != 0) {
        return -1;
    }
    if (out_lwpid) *out_lwpid = (uint32_t)li.pl_lwpid;
    if (out_sig) *out_sig = (uint32_t)li.pl_siginfo.si_signo;
    if (out_fault_addr) *out_fault_addr = (uint64_t)(uintptr_t)li.pl_siginfo.si_addr;
    return 0;
}

/* ---- Non-blocking GDBServer TCP helpers (:2159) ---- */

static void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

int32_t ps5_gdb_listen(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    set_nonblocking(fd);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 2) != 0) {
        close(fd);
        return -1;
    }
    return (int32_t)fd;
}

int32_t ps5_gdb_accept_nb(int32_t listen_fd) {
    if (listen_fd < 0) return -1;
    struct pollfd pfd;
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLIN)) {
        return -1;
    }
    int cli = accept(listen_fd, NULL, NULL);
    if (cli >= 0) {
        set_nonblocking(cli);
    }
    return (int32_t)cli;
}

/* Returns >0 bytes read, 0 if no data ready (EAGAIN), -1 if peer closed or fatal error. */
int32_t ps5_gdb_recv_nb(int32_t fd, uint8_t *buf, uint32_t cap) {
    if (fd < 0 || !buf || cap == 0) return -1;
    errno = 0;
    ssize_t n = recv(fd, buf, (size_t)cap, MSG_DONTWAIT);
    if (n > 0) return (int32_t)n;
    if (n == 0) return -1;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    return -1;
}

int32_t ps5_gdb_send_all(int32_t fd, const uint8_t *buf, uint32_t len) {
    if (fd < 0 || !buf) return -1;
    uint32_t sent = 0;
    int retries = 0;
    while (sent < len) {
        errno = 0;
        ssize_t n = send(fd, buf + sent, (size_t)(len - sent), MSG_NOSIGNAL);
        if (n > 0) {
            sent += (uint32_t)n;
            retries = 0;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (++retries > 200) return -1;
            sceKernelUsleep(1000);
            continue;
        }
        return -1;
    }
    return 0;
}

void ps5_gdb_close(int32_t fd) {
    if (fd >= 0) {
        close(fd);
    }
}
