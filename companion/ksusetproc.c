// SPDX-License-Identifier: GPL-2.0
// ksusetproc: post-filter selinux_setprocattr for app UIDs using ROM stock
// policy as truth source.  Off the hot path (only writes to
// /proc/self/attr/current).  Test companion for ksuselhide.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/err.h>
#include <linux/atomic.h>

#define STOCK_POL_MAX (32u << 20)
static char *stock_pol;
static size_t stock_pol_len;
static int stock_pol_state;
static bool *hide_running;
static atomic_t dbg_left = ATOMIC_INIT(20);

static const char *const stock_pol_paths[] = {
    "/vendor/etc/selinux/precompiled_sepolicy",
    "/system_ext/etc/selinux/precompiled_sepolicy",
    "/product/etc/selinux/precompiled_sepolicy",
    "/system/etc/selinux/precompiled_sepolicy",
};

static void stock_policy_load(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(stock_pol_paths); i++) {
        struct file *f = filp_open(stock_pol_paths[i], O_RDONLY, 0);
        loff_t size, pos = 0;
        char *buf;
        size_t total = 0;

        if (IS_ERR(f))
            continue;
        size = i_size_read(file_inode(f));
        if (size < 65536 || size > (loff_t)STOCK_POL_MAX) {
            filp_close(f, NULL);
            continue;
        }
        buf = vmalloc((size_t)size);
        if (!buf) {
            filp_close(f, NULL);
            break;
        }
        while (total < (size_t)size) {
            ssize_t n = kernel_read(f, buf + total, (size_t)size - total, &pos);
            if (n <= 0)
                break;
            total += (size_t)n;
        }
        filp_close(f, NULL);
        if (total != (size_t)size) {
            vfree(buf);
            continue;
        }
        stock_pol = buf;
        stock_pol_len = (size_t)size;
        stock_pol_state = 1;
        pr_info("ksusetproc: stock policy loaded %zu bytes\n", stock_pol_len);
        return;
    }
    stock_pol_state = -1;
    pr_err("ksusetproc: stock policy not found\n");
}

static int stock_pol_name_char(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

static int stock_has_name(const char *t, size_t n)
{
    size_t i;

    if (!stock_pol || !n || n > 128)
        return -1;
    for (i = 0; i + n <= stock_pol_len; i++) {
        if (stock_pol[i] != t[0])
            continue;
        if (memcmp(stock_pol + i, t, n))
            continue;
        if (i > 0 && stock_pol_name_char((unsigned char)stock_pol[i - 1]))
            continue;
        if (i + n < stock_pol_len &&
            stock_pol_name_char((unsigned char)stock_pol[i + n]))
            continue;
        return 1;
    }
    return 0;
}

static int ctx_type_allowed(const char *ctx, size_t len)
{
    const char *end = ctx + len, *c1, *c2, *t, *e;
    size_t tn;

    c1 = memchr(ctx, ':', len);
    if (!c1)
        return 1;
    c2 = memchr(c1 + 1, ':', (size_t)(end - (c1 + 1)));
    if (!c2)
        return 1;
    t = c2 + 1;
    e = t;
    while (e < end && *e != ':' && *e != '\n' && *e != '\0' && *e != ' ')
        e++;
    tn = (size_t)(e - t);
    if (!tn || tn > 128)
        return 1;
    {
        int hit = stock_has_name(t, tn);
        if (hit >= 0)
            return hit;
    }
    return 1;
}

struct sp_args {
    const char *name;
    char *value;
    size_t size;
};

static struct kretprobe sp_krp;

static int sp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sp_args *a = (struct sp_args *)ri->data;

    a->name = (const char *)regs->regs[0];
    a->value = (char *)regs->regs[1];
    a->size = (size_t)regs->regs[2];
    if (current_uid().val >= 10000 &&
        atomic_dec_if_positive(&dbg_left) >= 0)
        pr_info("ksusetproc: ENTRY uid=%d name=%s value=%.*s size=%zu\n",
                current_uid().val, a->name ? a->name : "?",
                (int)(a->size > 40 ? 40 : a->size), a->value ? a->value : "",
                a->size);
    return 0;
}

static int sp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sp_args *a = (struct sp_args *)ri->data;
    char buf[256];
    size_t len;
    long ret;

    if (likely(current_uid().val < 10000))
        return 0;
    if (hide_running && !READ_ONCE(*hide_running))
        return 0;
    if (!a->name || strcmp(a->name, "current"))
        return 0;
    if (!a->value || a->size < 4 || a->size >= sizeof(buf))
        return 0;
    len = strnlen(a->value, a->size);
    if (len < 4 || len >= sizeof(buf))
        return 0;
    memcpy(buf, a->value, len);
    buf[len] = 0;
    ret = (long)regs_return_value(regs);
    if (ctx_type_allowed(buf, len)) {
        if (atomic_dec_if_positive(&dbg_left) >= 0)
            pr_info("ksusetproc: RET allow '%s' ret=%ld\n", buf, ret);
        return 0;
    }
    if (ret == -EINVAL)
        return 0;
    pr_info("ksusetproc: RET deny '%s' ret=%ld -> EINVAL\n", buf, ret);
    regs_set_return_value(regs, -EINVAL);
    return 0;
}

static int __init ksusetproc_init(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    unsigned long (*kln)(const char *name);
    int ret;

    ret = register_kprobe(&kp);
    if (ret) {
        pr_err("ksusetproc: kln kprobe failed %d\n", ret);
        return ret;
    }
    kln = (void *)kp.addr;
    unregister_kprobe(&kp);
    hide_running = (bool *)kln("ksu_selinux_hide_running");
    stock_policy_load();

    memset(&sp_krp, 0, sizeof(sp_krp));
    sp_krp.kp.symbol_name = "selinux_setprocattr";
    sp_krp.entry_handler = sp_entry;
    sp_krp.handler = sp_ret;
    sp_krp.data_size = sizeof(struct sp_args);
    sp_krp.maxactive = 32;
    ret = register_kretprobe(&sp_krp);
    if (ret) {
        pr_err("ksusetproc: register_kretprobe failed %d\n", ret);
        return ret;
    }
    pr_info("ksusetproc: kretprobe selinux_setprocattr OK running=%d\n",
            hide_running ? (int)READ_ONCE(*hide_running) : -1);
    __module_get(THIS_MODULE);
    return 0;
}

module_init(ksusetproc_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Post-filter selinux_setprocattr return via stock policy");
