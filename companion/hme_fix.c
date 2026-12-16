// SPDX-License-Identifier: GPL-2.0
// hme_fix: work around the HONOR hyperhold/zsmalloc panic.
//
// HONOR hyperhold_extent_destroy() calls:
//     handle = hyperhold_zsmalloc(zs_pool, size, extent->pool);
//     if (!handle) return -ENOMEM;
//     dst = zs_map_object(zs_pool, handle, ZS_MM_WO);
// When a zram slot's object size is 0 (same-filled page / race), HONOR's
// patched zs_malloc_internal() returns ERR_PTR(-EINVAL) (-22) instead of
// NULL.  The `!handle` check misses it and zs_map_object() dereferences
// the fake pointer -> "Unable to handle kernel paging request at
// ffffffffffffffea" -> panic_on_oops -> panic.
//
// A kretprobe on hyperhold_zsmalloc converts any negative (ERR_PTR) return
// value into 0 so the callers take their existing `!handle` error path.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/err.h>

static int hme_zh_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long v = regs_return_value(regs);

	if ((long)v < 0 && (long)v >= -MAX_ERRNO) {
		pr_warn_ratelimited("hme_fix: hyperhold_zsmalloc -> %ld, forcing NULL\n", (long)v);
		regs_set_return_value(regs, 0);
	}
	return 0;
}

static struct kretprobe hme_zh_krp = {
	.kp.symbol_name = "hyperhold_zsmalloc",
	.handler = hme_zh_ret,
	.maxactive = 32,
};

static int __init hme_fix_init(void)
{
	int ret = register_kretprobe(&hme_zh_krp);
	if (ret) {
		pr_err("hme_fix: register_kretprobe(hyperhold_zsmalloc) failed: %d\n", ret);
		return ret;
	}
	pr_info("hme_fix: kretprobe hyperhold_zsmalloc installed (ERR_PTR -> NULL)\n");
	__module_get(THIS_MODULE);
	return 0;
}

module_init(hme_fix_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HONOR hyperhold: coerce zs_malloc ERR_PTR to NULL (fix zs_map_object -22 panic)");
