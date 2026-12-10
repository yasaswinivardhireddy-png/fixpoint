// SPDX-License-Identifier: GPL-2.0
/*
 * fixpoint_demo: a misc character device with planted bugs, used to test static analysis on a real
 * Kbuild out-of-tree module build. It is built in CI but must never be loaded.
 */
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/jiffies.h>

#define DEMO_SLOTS 16
#define DEMO_SET_SLOT _IOW('f', 1, unsigned long)
#define DEMO_GET_SLOT _IOR('f', 2, unsigned long)

struct demo_ctx {
	char name[32];
	unsigned long *history;
	size_t count;
};

static unsigned long slots[DEMO_SLOTS];
static char last_msg[64];

static ssize_t demo_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	char kbuf[64];

	if (count > sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	memcpy(last_msg, kbuf, sizeof(last_msg));
	return count;
}

static ssize_t demo_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	if (copy_to_user(buf, last_msg, count))
		return -EFAULT;
	return count;
}

static long demo_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case DEMO_SET_SLOT:
		slots[arg] = jiffies;
		return 0;
	case DEMO_GET_SLOT:
		/* Safe: the index is checked against the table size. */
		if (arg >= DEMO_SLOTS)
			return -EINVAL;
		return slots[arg];
	}
	return -ENOTTY;
}

static int demo_open(struct inode *inode, struct file *file)
{
	struct demo_ctx *ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);

	ctx->count = 0;
	ctx->history = kcalloc(DEMO_SLOTS, sizeof(*ctx->history), GFP_KERNEL);
	if (!ctx->history)
		return -ENOMEM;
	file->private_data = ctx;
	return 0;
}

static int demo_release(struct inode *inode, struct file *file)
{
	struct demo_ctx *ctx = file->private_data;

	kfree(ctx->history);
	kfree(ctx);
	return 0;
}

static const struct file_operations demo_fops = {
	.owner = THIS_MODULE,
	.open = demo_open,
	.release = demo_release,
	.read = demo_read,
	.write = demo_write,
	.unlocked_ioctl = demo_ioctl,
};

static struct miscdevice demo_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "fixpoint_demo",
	.fops = &demo_fops,
};

module_misc_device(demo_dev);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Fixpoint demo device with planted bugs (do not load)");
