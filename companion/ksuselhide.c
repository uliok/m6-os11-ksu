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

static void restore_fops(const char *path, const struct file_operations *orig,
                         bool *hooked)
{
    struct file *f = NULL;
    struct inode *in;

    if (!*hooked || !orig)
        return;
    in = lookup_inode(path, &f);
    if (!in)
        return;
    WRITE_ONCE(in->i_fop, orig);
    filp_close(f, NULL);
    *hooked = false;
    pr_info("ksuselhide: fops %s restored\n", path);
}

/* Reproduce selinux_transaction_write()'s buffer protocol around the
 * native 3-arg write_op handler. */
static ssize_t call_native_transaction(struct file *file,
                                       const char __user *ubuf, size_t size,
                                       write_op3_fn fn, const char *tag)
{
    char *kbuf;
    ssize_t ret;
    static atomic_t dbg_left = ATOMIC_INIT(60);

    if (!fn || !simple_get_fn || !simple_set_fn)
        return -EINVAL;
    kbuf = simple_get_fn(file, ubuf, size);
    if (IS_ERR(kbuf))
        return PTR_ERR(kbuf);
    ret = fn(file, kbuf, size);
    if (atomic_dec_if_positive(&dbg_left) >= 0)
        pr_info("ksuselhide: %s uid=%d size=%zu in='%.*s' ret=%zd\n",
                tag, current_uid().val, size, (int)(size > 80 ? 80 : size),
                kbuf, ret);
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
    return call_native_transaction(file, ubuf, size, native_ctx_write, "CTX");
}

static ssize_t tramp_acc_write(struct file *file, const char __user *ubuf,
                               size_t size, loff_t *ppos)
{
    return call_native_transaction(file, ubuf, size, native_acc_write, "ACC");
}

static void __nocfi ksuselhide_work_fn(struct work_struct *w);
static DECLARE_DELAYED_WORK(ksuselhide_work, ksuselhide_work_fn);

static void __nocfi ksuselhide_work_fn(struct work_struct *w)
{
    int rc, ra, rs;

    if (!native_ctx_write || !native_acc_write || !native_status_open ||
        !simple_get_fn || !simple_set_fn) {
        pr_err("ksuselhide: native selinux_hide symbols not resolved\n");
        return;
    }
    if (native_init_fake_status &&
        (!native_fake_status_sym || !READ_ONCE(*native_fake_status_sym)))
        call_init_fake_status();

    rc = swap_fops("/sys/fs/selinux/context", &ctx_ops, &ctx_orig,
                   (void *)tramp_ctx_write, NULL, &ctx_hooked);
    ra = swap_fops("/sys/fs/selinux/access", &acc_ops, &acc_orig,
                   (void *)tramp_acc_write, NULL, &acc_hooked);
    rs = swap_fops("/sys/fs/selinux/status", &status_ops, &status_orig, NULL,
                   (void *)native_status_open, &status_hooked);
    pr_info("ksuselhide: done ctx=%d acc=%d status=%d running=%d fake=%d\n",
            rc, ra, rs,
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
    return 0;
}

static void __exit ksuselhide_exit(void)
{
    cancel_delayed_work_sync(&ksuselhide_work);
    restore_fops("/sys/fs/selinux/context", ctx_orig, &ctx_hooked);
    restore_fops("/sys/fs/selinux/access", acc_orig, &acc_hooked);
    restore_fops("/sys/fs/selinux/status", status_orig, &status_hooked);
    pr_info("ksuselhide: removed\n");
}

module_init(ksuselhide_init);
module_exit(ksuselhide_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Install native KSU selinux_hide fops hooks on protected kernels");
MODULE_AUTHOR("Hermes");
