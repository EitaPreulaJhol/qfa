// SPDX-License-Identifier: GPL-2.0
/*
 * A driver with bugs for fuzz_run to find: /dev/qfa_fuzz.
 *
 *  - ioctl QFA_COPY copies as many bytes as the caller says into a 64-byte
 *    buffer (KASAN: slab-out-of-bounds), once its magic number is right.
 *  - ioctl QFA_ARM, then write "go!", dereferences NULL.
 */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

struct qfa_req {
	__u32 magic;
	__u32 len;
	__u8 data[56];
};

#define QFA_COPY _IOW('q', 1, struct qfa_req)	/* 0x40407101 */
#define QFA_ARM _IO('q', 2)			/* 0x7102 */
#define QFA_MAGIC 0x51464121

struct qfa_file {
	int armed;
};

static int qfa_open(struct inode *inode, struct file *file)
{
	file->private_data = kzalloc(sizeof(struct qfa_file), GFP_KERNEL);
	return file->private_data ? 0 : -ENOMEM;
}

static int qfa_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static noinline long qfa_copy(const struct qfa_req *req)
{
	char *buf = kzalloc(64, GFP_KERNEL);
	u32 i;

	if (!buf)
		return -ENOMEM;
	for (i = 0; i < req->len && i < 128; i++) /* bug: 128, not 64 */
		WRITE_ONCE(buf[i], req->data[i % sizeof(req->data)]);
	kfree(buf);
	return 0;
}

static long qfa_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct qfa_file *f = file->private_data;
	struct qfa_req req;

	switch (cmd) {
	case QFA_COPY:
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (req.magic != QFA_MAGIC)
			return -EINVAL;
		return qfa_copy(&req);
	case QFA_ARM:
		f->armed = 1;
		return 0;
	}
	return -ENOTTY;
}

static ssize_t qfa_write(struct file *file, const char __user *ubuf, size_t len, loff_t *off)
{
	struct qfa_file *f = file->private_data;
	char b[3];

	if (len < sizeof(b))
		return -EINVAL;
	if (copy_from_user(b, ubuf, sizeof(b)))
		return -EFAULT;
	if (f->armed && b[0] == 'g' && b[1] == 'o' && b[2] == '!') {
		int *volatile p = NULL;
		*p = 1; /* bug */
	}
	return len;
}

static const struct file_operations qfa_fops = {
	.owner = THIS_MODULE,
	.open = qfa_open,
	.release = qfa_release,
	.unlocked_ioctl = qfa_ioctl,
	.write = qfa_write,
};

static struct miscdevice qfa_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "qfa_fuzz",
	.fops = &qfa_fops,
};

module_misc_device(qfa_dev);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("buggy driver for qfa's fuzz_run");
