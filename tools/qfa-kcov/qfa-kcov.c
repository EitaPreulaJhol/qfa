// qfa-kcov: run a command with KCOV enabled and print the kernel code it
// reached. Built static into qfa-server's image and pushed into Linux guests
// by the cov_run tool.
//
//   qfa-kcov [-n words] -- cmd args...
//
// The child enables KCOV for itself (trace-pc mode) and execs the command;
// coverage is per task and stays enabled across exec, so everything the
// command's main thread runs in the kernel (syscalls, faults, module init
// for insmod) is recorded in the buffer, which the parent shares through
// the same file descriptor and reads once the child exits. Output: the
// command's exit status, then one unique PC per line (hex).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define KCOV_INIT_TRACE _IOR('c', 1, unsigned long)
#define KCOV_ENABLE _IO('c', 100)
#define KCOV_DISABLE _IO('c', 101)
#define KCOV_TRACE_PC 0

static int cmp(const void *a, const void *b) {
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
	unsigned long words = 1 << 22; // 32 MiB of PCs
	int i = 1;
	if (i + 1 < argc && strcmp(argv[i], "-n") == 0) {
		words = strtoul(argv[i + 1], NULL, 0);
		i += 2;
	}
	if (i < argc && strcmp(argv[i], "--") == 0)
		i++;
	if (i >= argc) {
		fprintf(stderr, "usage: qfa-kcov [-n words] -- cmd args...\n");
		return 2;
	}
	int fd = open("/sys/kernel/debug/kcov", O_RDWR);
	if (fd < 0) {
		if (errno == ENOENT)
			system("mount -t debugfs none /sys/kernel/debug 2>/dev/null");
		fd = open("/sys/kernel/debug/kcov", O_RDWR);
	}
	if (fd < 0) {
		perror("qfa-kcov: open /sys/kernel/debug/kcov (kernel built with CONFIG_KCOV?)");
		return 3;
	}
	if (ioctl(fd, KCOV_INIT_TRACE, words)) {
		perror("qfa-kcov: KCOV_INIT_TRACE");
		return 3;
	}
	uint64_t *cover = mmap(NULL, words * 8, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (cover == MAP_FAILED) {
		perror("qfa-kcov: mmap");
		return 3;
	}
	__atomic_store_n(&cover[0], 0, __ATOMIC_RELAXED);
	pid_t pid = fork();
	if (pid < 0) {
		perror("qfa-kcov: fork");
		return 3;
	}
	if (pid == 0) {
		if (ioctl(fd, KCOV_ENABLE, KCOV_TRACE_PC)) {
			perror("qfa-kcov: KCOV_ENABLE");
			_exit(3);
		}
		execvp(argv[i], argv + i);
		perror("qfa-kcov: exec");
		_exit(127);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	uint64_t n = __atomic_load_n(&cover[0], __ATOMIC_RELAXED);
	int overflow = 0;
	if (n > words - 1) {
		n = words - 1;
		overflow = 1;
	}
	uint64_t *pcs = cover + 1;
	qsort(pcs, n, 8, cmp);
	printf("status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
	printf("records %llu%s\n", (unsigned long long)n, overflow ? " (buffer full)" : "");
	for (uint64_t k = 0; k < n; k++)
		if (k == 0 || pcs[k] != pcs[k - 1])
			printf("%llx\n", (unsigned long long)pcs[k]);
	return 0;
}
