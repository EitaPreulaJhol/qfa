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
