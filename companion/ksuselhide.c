// SPDX-License-Identifier: GPL-2.0
//
// ksuselhide: install the two selinuxfs fops hooks that KSU's native
// selinux_hide feature fails to write on HONOR protected kernel pages,
// while keeping KSU's native selinux_hide handlers (my_write_context,
// my_write_access, my_sel_open_handle_status, my_setprocattr via LSM hook).
//
// Stock selinux_hide patches write_op[SEL_CONTEXT/SEL_ACCESS] and
// sel_handle_status_ops.open with ksu_patch_text().  On this kernel those
// writes silently return 0 without changing memory, so the feature appears
// enabled but does nothing.  inode->i_fop is heap memory and is writable:
// swap it to our copies whose ->write is a tiny transaction trampoline that
// calls the native 3-arg write_op handler with the same simple_transaction
// buffer protocol as selinux_transaction_write().
//
// Load after the manager LKM is live and after
//   ksud feature set selinux_hide 1
// (native handler state / orig_* pointers are initialized there).
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>

typedef ssize_t (*write_op3_fn)(struct file *file, char *buf, size_t size);
typedef int (*status_open_fn)(struct inode *inode, struct file *filp);
typedef void (*fake_status_init_fn)(void);
typedef char *(*simple_trans_get_fn)(struct file *file, const char __user *buf,
                                     size_t size);
typedef void (*simple_trans_set_fn)(struct file *file, size_t n);

static write_op3_fn native_ctx_write;
static write_op3_fn native_acc_write;
static status_open_fn native_status_open;
static fake_status_init_fn native_init_fake_status;
static simple_trans_get_fn simple_get_fn;
static simple_trans_set_fn simple_set_fn;
static bool *native_hide_running;
static struct page **native_fake_status_sym;

static struct file_operations ctx_ops;
static struct file_operations acc_ops;
static struct file_operations status_ops;
static const struct file_operations *ctx_orig;
static const struct file_operations *acc_orig;
static const struct file_operations *status_orig;
static bool ctx_hooked, acc_hooked, status_hooked;

static void *ksym(const char *name);

/* ROM stock policy (truth source for type existence).  Loaded once in the
 * workqueue; only consulted from the selinux_setprocattr kretprobe, which is
 * off the hot path (apps write /proc/self/attr/current rarely). */
#define STOCK_POL_MAX (32u << 20)
static char *stock_pol;
static size_t stock_pol_len;
static int stock_pol_state;
static const char *const stock_pol_paths[] = {
    "/vendor/etc/selinux/precompiled_sepolicy",
    "/system_ext/etc/selinux/precompiled_sepolicy",
    "/product/etc/selinux/precompiled_sepolicy",
    "/system/etc/selinux/precompiled_sepolicy",
};

static void stock_policy_load(void)
{
    size_t i;

    if (stock_pol_state)
        return;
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
        pr_info("ksuselhide: stock policy %s loaded %zu bytes\n",
                stock_pol_paths[i], stock_pol_len);
        return;
    }
    stock_pol_state = -1;
    pr_err("ksuselhide: stock policy not found\n");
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

/* Extract the type component from "u:role:type[:categories]". */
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
    return 1; /* no stock policy: don't break callers */
}

struct sp_args {
    const char *name;
    char *value;
    size_t size;
};

static struct kretprobe sp_krp;
static struct kretprobe sp_krp_native;
static bool sp_active;

static int sp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sp_args *a = (struct sp_args *)ri->data;

    a->name = (const char *)regs->regs[0];
    a->value = (char *)regs->regs[1];
    a->size = (size_t)regs->regs[2];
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
    if (native_hide_running && !READ_ONCE(*native_hide_running))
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
    if (ctx_type_allowed(buf, len))
        return 0;
    ret = (long)regs_return_value(regs);
    if (ret == -EINVAL)
        return 0;
    pr_info("ksuselhide: SETPROCATTR '%s' ret=%ld -> EINVAL\n", buf, ret);
    regs_set_return_value(regs, -EINVAL);
    return 0;
}

static int setproc_hook_install(void)
{
    void *addr;
    int ret;

    if (sp_active)
        return 0;
    /* On this kernel security_setprocattr still calls the stock
     * selinux_setprocattr even though ksu_lsm_hook reports patching the
     * hook slot, so the real entry point must be probed. */
    memset(&sp_krp, 0, sizeof(sp_krp));
    sp_krp.kp.symbol_name = "selinux_setprocattr";
    sp_krp.entry_handler = sp_entry;
    sp_krp.handler = sp_ret;
    sp_krp.data_size = sizeof(struct sp_args);
    sp_krp.maxactive = 32;
    ret = register_kretprobe(&sp_krp);
    if (ret) {
        pr_err("ksuselhide: register_kretprobe(selinux_setprocattr) failed %d\n",
               ret);
        return ret;
    }
    sp_active = true;
    pr_info("ksuselhide: kretprobe selinux_setprocattr OK\n");

    /* Optional: if a future KSU LSM hook really intercepts the call, filter
     * that path as well. */
    addr = ksym("my_setprocattr");
    if (addr) {
        memset(&sp_krp_native, 0, sizeof(sp_krp_native));
        sp_krp_native.kp.addr = (kprobe_opcode_t *)addr;
        sp_krp_native.entry_handler = sp_entry;
        sp_krp_native.handler = sp_ret;
        sp_krp_native.data_size = sizeof(struct sp_args);
        sp_krp_native.maxactive = 32;
        ret = register_kretprobe(&sp_krp_native);
        if (ret)
            pr_warn("ksuselhide: optional kretprobe(my_setprocattr) failed %d\n",
                    ret);
        else
            pr_info("ksuselhide: kretprobe my_setprocattr OK\n");
    }
    return 0;
}

static unsigned long (*kln_fn)(const char *name);
static int resolve_kln(void)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    int ret = register_kprobe(&kp);

    if (ret)
        return ret;
    kln_fn = (void *)kp.addr;
    unregister_kprobe(&kp);
    return 0;
}

static void *ksym(const char *name)
{
    if (!kln_fn)
        return NULL;
    return (void *)kln_fn(name);
}

static struct inode *lookup_inode(const char *path, struct file **out)
{
    struct file *f = filp_open(path, O_RDONLY, 0);
    struct inode *in;

    if (IS_ERR(f)) {
        pr_err("ksuselhide: open %s failed %ld\n", path, PTR_ERR(f));
        return NULL;
    }
    in = file_inode(f);
    if (!in || !in->i_fop) {
        filp_close(f, NULL);
        return NULL;
    }
    if (out)
        *out = f;
    else
        filp_close(f, NULL);
    return in;
}

static int swap_fops(const char *path, struct file_operations *copy,
                     const struct file_operations **orig, void *new_write,
                     void *new_open, bool *hooked)
{
    struct file *f = NULL;
    struct inode *in = lookup_inode(path, &f);
    const struct file_operations *cur;

    if (!in)
        return -ENOENT;
    cur = in->i_fop;
    if (cur == copy) {
        filp_close(f, NULL);
        return 0;
    }
    memcpy(copy, cur, sizeof(*copy));
    if (new_write) {
        union {
            void *p;
            ssize_t (*f4)(struct file *, const char __user *, size_t, loff_t *);
        } u;

        u.p = new_write;
        copy->write = u.f4;
    }
    if (new_open) {
        union {
            void *p;
            int (*f2)(struct inode *, struct file *);
        } u;

        u.p = new_open;
        copy->open = u.f2;
    }
    *orig = cur;
    WRITE_ONCE(in->i_fop, copy);
    filp_close(f, NULL);
    *hooked = true;
    pr_info("ksuselhide: fops %s inode=%px orig=%px ours=%px\n", path, in,
            cur, copy);
    return 0;
}

/* Reproduce selinux_transaction_write()'s buffer protocol around the
 * native 3-arg write_op handler. */
static ssize_t call_native_transaction(struct file *file,
                                       const char __user *ubuf, size_t size,
                                       write_op3_fn fn)
{
    char *kbuf;
    ssize_t ret;

    if (!fn || !simple_get_fn || !simple_set_fn)
        return -EINVAL;
    kbuf = simple_get_fn(file, ubuf, size);
    if (IS_ERR(kbuf))
        return PTR_ERR(kbuf);
    ret = fn(file, kbuf, size);
    if (ret > 0) {
        simple_set_fn(file, (size_t)ret);
        return (ssize_t)size;
    }
    return ret;
}

/* initialize_fake_status() is static and never address-taken in KSU, so it
 * has no KCFI type hash prefix; call it without CFI instrumentation. */
static __nocfi void call_init_fake_status(void)
{
    native_init_fake_status();
}

static ssize_t tramp_ctx_write(struct file *file, const char __user *ubuf,
                               size_t size, loff_t *ppos)
{
    if (!native_hide_running || !READ_ONCE(*native_hide_running))
        return (ctx_orig && ctx_orig->write)
                   ? ctx_orig->write(file, ubuf, size, ppos)
                   : -EINVAL;
    return call_native_transaction(file, ubuf, size, native_ctx_write);
}

static ssize_t tramp_acc_write(struct file *file, const char __user *ubuf,
                               size_t size, loff_t *ppos)
{
    if (!native_hide_running || !READ_ONCE(*native_hide_running))
        return (acc_orig && acc_orig->write)
                   ? acc_orig->write(file, ubuf, size, ppos)
                   : -EINVAL;
    return call_native_transaction(file, ubuf, size, native_acc_write);
}

static int tramp_status_open(struct inode *inode, struct file *filp)
{
    if (!native_hide_running || !READ_ONCE(*native_hide_running) ||
        likely(current_uid().val < 10000))
        return (status_orig && status_orig->open)
                   ? status_orig->open(inode, filp)
                   : 0;
    return native_status_open(inode, filp);
}

static void __nocfi ksuselhide_work_fn(struct work_struct *w);
static DECLARE_DELAYED_WORK(ksuselhide_work, ksuselhide_work_fn);

static void __nocfi ksuselhide_work_fn(struct work_struct *w)
{
    int rc, ra, rs, rsp;

    if (!native_ctx_write || !native_acc_write || !native_status_open ||
        !simple_get_fn || !simple_set_fn) {
        pr_err("ksuselhide: native selinux_hide symbols not resolved\n");
        return;
    }
    stock_policy_load();
    rsp = setproc_hook_install();
    if (native_init_fake_status &&
        (!native_fake_status_sym || !READ_ONCE(*native_fake_status_sym)))
        call_init_fake_status();

    rc = swap_fops("/sys/fs/selinux/context", &ctx_ops, &ctx_orig,
                   (void *)tramp_ctx_write, NULL, &ctx_hooked);
    ra = swap_fops("/sys/fs/selinux/access", &acc_ops, &acc_orig,
                   (void *)tramp_acc_write, NULL, &acc_hooked);
    rs = swap_fops("/sys/fs/selinux/status", &status_ops, &status_orig, NULL,
                   (void *)tramp_status_open, &status_hooked);
    pr_info("ksuselhide: done ctx=%d acc=%d status=%d sp=%d running=%d fake=%d\n",
            rc, ra, rs, rsp,
            native_hide_running ? (int)READ_ONCE(*native_hide_running) : -1,
            native_fake_status_sym ? (READ_ONCE(*native_fake_status_sym) != NULL) : -1);
}

static int __init ksuselhide_init(void)
{
    int ret = resolve_kln();

    if (ret) {
        pr_err("ksuselhide: kallsyms_lookup_name kprobe failed %d\n", ret);
        return ret;
    }
    native_ctx_write = (write_op3_fn)ksym("my_write_context");
    native_acc_write = (write_op3_fn)ksym("my_write_access");
    native_status_open = (status_open_fn)ksym("my_sel_open_handle_status");
    native_init_fake_status = (fake_status_init_fn)ksym("initialize_fake_status");
    simple_get_fn = (simple_trans_get_fn)ksym("simple_transaction_get");
    simple_set_fn = (simple_trans_set_fn)ksym("simple_transaction_set");
    native_hide_running = (bool *)ksym("ksu_selinux_hide_running");
    native_fake_status_sym = (struct page **)ksym("fake_status");

    pr_info("ksuselhide: symbols ctx=%d acc=%d status=%d init_fake=%d "
            "get=%d set=%d running=%d\n",
            !!native_ctx_write, !!native_acc_write, !!native_status_open,
            !!native_init_fake_status, !!simple_get_fn, !!simple_set_fn,
            !!native_hide_running);
    if (!native_ctx_write || !native_acc_write || !native_status_open ||
        !simple_get_fn || !simple_set_fn)
        return -ENOENT;

    schedule_delayed_work(&ksuselhide_work, HZ / 2);
    /* Keep the module pinned: open selinuxfs files may still reference the
     * fops copies in .bss, so unloading is inherently unsafe. */
    __module_get(THIS_MODULE);
    return 0;
}

/* No module_exit on purpose: rmmod cannot safely unload while selinuxfs
 * files opened with our fops copies may still exist. */
module_init(ksuselhide_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Install native KSU selinux_hide fops hooks on protected kernels");
MODULE_AUTHOR("Hermes");
