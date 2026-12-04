// SPDX-License-Identifier: GPL-2.0
/* Test module for qfa: optionally dereferences NULL on load. */
#include <linux/init.h>
#include <linux/module.h>

static int boom;
module_param(boom, int, 0444);
MODULE_PARM_DESC(boom, "1 = NULL pointer dereference on load");

static int __init qfa_hello_init(void)
{
	pr_info("qfa_hello: loaded (boom=%d)\n", boom);
	if (boom) {
		int *volatile p = NULL;
		*p = 42;
	}
	return 0;
}

static void __exit qfa_hello_exit(void)
{
	pr_info("qfa_hello: unloaded\n");
}

module_init(qfa_hello_init);
module_exit(qfa_hello_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("qfa test module");

/*
 * An error-path bug for fault injection (fault_inject): writing to
 * /sys/module/qfa_hello/parameters/alloc_test allocates two buffers; if the
 * second allocation fails, the first is freed twice. Normal runs never take
 * that path.
 */
#include <linux/slab.h>

static int qfa_alloc_test(const char *val, const struct kernel_param *kp)
{
	char *a, *b;

	a = kmalloc(64, GFP_KERNEL);
	if (!a)
		return -ENOMEM;
	b = kmalloc(128, GFP_KERNEL);
	if (!b) {
		kfree(a);
		goto fail;
	}
	pr_info("qfa_hello: alloc_test ok\n");
	kfree(b);
	kfree(a);
	return 0;
fail:
	kfree(a); /* bug: already freed */
	return -ENOMEM;
}

static const struct kernel_param_ops qfa_alloc_ops = { .set = qfa_alloc_test };
module_param_cb(alloc_test, &qfa_alloc_ops, NULL, 0200);
MODULE_PARM_DESC(alloc_test, "write anything: two allocations (error path frees twice)");
