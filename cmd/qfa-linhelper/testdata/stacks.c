/* Threads whose stacks TestStacks knows: a deadlock, a signal handler, a
 * callback out of libc, and a pipe nobody writes to. */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static pthread_mutex_t a = PTHREAD_MUTEX_INITIALIZER, b = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t both;
static int fds[2];

#define DEEP __attribute__((noinline, noclone))

DEEP int lock_second(pthread_mutex_t *m)
{
	volatile char room[300];
	room[0] = 1;
	pthread_mutex_lock(m);
	return room[0];
}

DEEP void *left(void *x)
{
	pthread_mutex_lock(&a);
	pthread_barrier_wait(&both);
	return (void *)(long)(lock_second(&b) + 1);
}

DEEP void *right(void *x)
{
	pthread_mutex_lock(&b);
	pthread_barrier_wait(&both);
	return (void *)(long)(lock_second(&a) + 1);
}

DEEP void handler(int sig)
{
	char c;
	if (read(fds[0], &c, 1) < 0)
		abort();
}

DEEP void *signalled(void *x)
{
	raise(SIGUSR1);
	return x;
}

DEEP int compare(const void *x, const void *y)
{
	for (;;)
		pause();
}

DEEP void *sorting(void *x)
{
	int v[] = {3, 1, 2};
	qsort(v, 3, sizeof(v[0]), compare);
	return (void *)(long)v[0];
}

int main(void)
{
	pthread_t t[4];
	if (pipe(fds))
		return 1;
	pthread_barrier_init(&both, NULL, 2);
	signal(SIGUSR1, handler);
	pthread_create(&t[0], NULL, left, NULL);
	pthread_create(&t[1], NULL, right, NULL);
	pthread_create(&t[2], NULL, signalled, NULL);
	pthread_create(&t[3], NULL, sorting, NULL);
	puts("ready");
	fflush(stdout);
	return pthread_join(t[0], NULL);
}
