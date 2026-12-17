/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * hide_env.c - APatch KPM for hiding root environment (custom version)
 * Hooks faccessat, openat, fstatat, and statx to hide root-related files.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

KPM_NAME("kpm-hide-env");
KPM_VERSION("1.0.9");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Hide APatch & SuSFS environment via syscall hooks");

#define ENOENT 2
#define AID_APP_START 10000

/* Module enabled flag */
static int hide_enabled = 1;

/* Normalize path in-place: collapse '//' and '/./' */
static inline void normalize_path(char *path)
{
    char *src = path;
    char *dst = path;

    while (*src) {
        if (*src == '/') {
            *dst++ = '/';
            while (*src == '/') {
                src++;
            }
            if (src[0] == '.' && (src[1] == '/' || src[1] == '\0')) {
                src++;
                while (*src == '/') {
                    src++;
                }
                if (dst > path + 1) {
                    dst--;
                }
            }
        } else {
            *dst++ = *src++;
        }
    }
    if (dst > path + 1 && *(dst - 1) == '/') {
        dst--;
    }
    *dst = '\0';
}

/* Helper to check exact path OR anything inside that directory */
static inline int match_dir_or_subpath(const char *path, const char *dir, size_t dir_len)
{
    if (!strncmp(path, dir, dir_len)) {
        if (path[dir_len] == '\0' || path[dir_len] == '/') {
            return 1;
        }
    }
    return 0;
}

/* Check if path should be hidden - inline to avoid relocation issues */
static inline int path_is_hidden(const char *path)
{
    if (!path || !path[0]) return 0;

    /* Root ADB directory & everything inside (covers /data/adb/ap/su etc.) */
    if (match_dir_or_subpath(path, "/data/adb", 9)) return 1;

    /* APatch */
    if (!strcmp(path, "/data/adb/apd")) return 1;
    if (match_dir_or_subpath(path, "/data/adb/ap", 12)) return 1;

    /* SuSFS */
    if (match_dir_or_subpath(path, "/data/adb/susfs", 15)) return 1;

    /* Specific module & tool directories */
    if (match_dir_or_subpath(path, "/data/adb/bindhosts", 19)) return 1;
    if (match_dir_or_subpath(path, "/data/adb/lspd", 14)) return 1;
    if (match_dir_or_subpath(path, "/data/adb/modules", 17)) return 1;
    if (match_dir_or_subpath(path, "/data/adb/teesim", 16)) return 1;
    if (match_dir_or_subpath(path, "/data/adb/zygisksu", 18)) return 1;
    if (match_dir_or_subpath(path, "/data/adb/hide_developer_options", 32)) return 1;

    return 0;
}

/* Shared check logic for syscalls with filename at arg 1 */
static inline void check_and_hide_arg1(hook_fargs4_t *args)
{
    if (!hide_enabled) return;

    /* Skip root (0) and system services like system_server (1000) */
    if (current_uid() < AID_APP_START) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char buf[256];

    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;
    buf[sizeof(buf) - 1] = '\0';

    normalize_path(buf);

    if (path_is_hidden(buf)) {
        args->ret = -ENOENT;
        args->skip_origin = 1;
    }
}

/* faccessat hook */
static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    check_and_hide_arg1(args);
}

/* openat hook */
static void before_openat(hook_fargs4_t *args, void *udata)
{
    check_and_hide_arg1(args);
}

/* newfstatat hook */
static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    check_and_hide_arg1(args);
}

#ifdef __NR_statx
/* statx hook (5 args: dfd, filename, flags, mask, statxbuf) */
static void before_statx(hook_fargs6_t *args, void *udata)
{
    if (!hide_enabled) return;
    if (current_uid() < AID_APP_START) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char buf[256];

    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;
    buf[sizeof(buf) - 1] = '\0';

    normalize_path(buf);

    if (path_is_hidden(buf)) {
        args->ret = -ENOENT;
        args->skip_origin = 1;
    }
}
#endif

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("hide_env: init, kpver=0x%x\n", kpver);

    hook_err_t err;

    err = hook_syscalln(__NR_faccessat, 4, before_faccessat, 0, 0);
    if (err) {
        pr_err("hide_env: hook faccessat failed: %d\n", err);
        return err;
    }
    pr_info("hide_env: hooked faccessat\n");

    err = hook_syscalln(__NR_openat, 4, before_openat, 0, 0);
    if (err) {
        pr_err("hide_env: hook openat failed: %d\n", err);
        return err;
    }
    pr_info("hide_env: hooked openat\n");

    err = hook_syscalln(__NR3264_fstatat, 4, before_newfstatat, 0, 0);
    if (err) {
        pr_err("hide_env: hook fstatat failed: %d\n", err);
    } else {
        pr_info("hide_env: hooked fstatat\n");
    }

#ifdef __NR_statx
    err = hook_syscalln(__NR_statx, 5, before_statx, 0, 0);
    if (err) {
        pr_err("hide_env: hook statx failed: %d\n", err);
    } else {
        pr_info("hide_env: hooked statx\n");
    }
#endif

    pr_info("hide_env: loaded successfully\n");
    return 0;
}

static long hide_exit(void *__user reserved)
{
    pr_info("hide_env: unloading\n");
#ifdef __NR_statx
    unhook_syscalln(__NR_statx, before_statx, 0);
#endif
    unhook_syscalln(__NR3264_fstatat, before_newfstatat, 0);
    unhook_syscalln(__NR_openat, before_openat, 0);
    unhook_syscalln(__NR_faccessat, before_faccessat, 0);
    return 0;
}

static long hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    if (args && !strcmp(args, "disable")) {
        hide_enabled = 0;
        pr_info("hide_env: disabled\n");
    } else if (args && !strcmp(args, "enable")) {
        hide_enabled = 1;
        pr_info("hide_env: enabled\n");
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
