// SPDX-License-Identifier: GPL-2.0
// ksufeature: repair feature-handler registrations that a late-loaded KSU LKM
// skipped when its syscall-dispatcher init failed (HONOR sys_call_table write
// protected).  FinaSU registers su_compat/kernel_umount only from
// ksu_syscall_hook_manager_init(), which returns early when
// ksu_dispatcher_nr < 0, leaving feature_handlers[0/1] NULL; the handler
// objects themselves live in persistent .rodata and the table in writable
// .bss, so bind the existing handlers into the table.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/compiler.h>

static unsigned long kln(const char *name)
{
    struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
    unsigned long (*fn)(const char *);
    unsigned long addr = 0;

    if (register_kprobe(&kp))
        return 0;
    fn = (void *)kp.addr;
    unregister_kprobe(&kp);
    addr = fn(name);
    return addr;
}

static int __init ksufeature_init(void)
{
    void **handlers;
    unsigned long su, ku;
    int fixed = 0;

    handlers = (void **)kln("feature_handlers");
    su = kln("su_compat_handler");
    ku = kln("kernel_umount_handler");
    pr_info("ksufeature: table=%lx su=%lx ku=%lx\n",
            (unsigned long)handlers, su, ku);
    if (!handlers) {
        pr_info("ksufeature: feature_handlers not found; skip\n");
        return 0;
    }
    if (su && !READ_ONCE(handlers[0])) {
        WRITE_ONCE(handlers[0], (void *)su);
        fixed++;
    }
    if (ku && !READ_ONCE(handlers[1])) {
        WRITE_ONCE(handlers[1], (void *)ku);
        fixed++;
    }
    smp_wmb();
    pr_info("ksufeature: done fixed=%d slots=%px/%px\n",
            fixed, READ_ONCE(handlers[0]), READ_ONCE(handlers[1]));
    __module_get(THIS_MODULE);
    return 0;
}

module_init(ksufeature_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Bind skipped KSU su_compat/kernel_umount feature handlers");
