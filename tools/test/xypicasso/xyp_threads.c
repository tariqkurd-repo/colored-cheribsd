/*
 * Xypicasso: concurrent malloc/realloc/free from several threads.  With
 * colouring, a revocation sweep started by one thread must not revoke the
 * pointer another thread is passing to free().  Usage: xyp_threads [nthreads
 * [realloc]]
 */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int iters = 20000, dorealloc = 1;
static void *w(void *a) {
	char *v[64] = {0};
	unsigned seed = (unsigned)(long)a;
	for (int i = 0; i < iters; i++) {
		int k = rand_r(&seed) % 64;
		free(v[k]);
		v[k] = malloc(1 + rand_r(&seed) % 512);
		memset(v[k], i, 1);
		if (dorealloc && i % 7 == 0) v[k] = realloc(v[k], 1 + rand_r(&seed) % 2048);
	}
	for (int k = 0; k < 64; k++) free(v[k]);
	return a;
}
int main(int argc, char **argv) {
	int nt = argc > 1 ? atoi(argv[1]) : 8;
	if (argc > 2) dorealloc = atoi(argv[2]);
	pthread_t t[64];
	if (nt == 0) { w((void *)1); printf("nothread OK\n"); return 0; }
	for (long i = 0; i < nt; i++) pthread_create(&t[i], NULL, w, (void *)(i + 1));
	for (int i = 0; i < nt; i++) pthread_join(t[i], NULL);
	printf("threads OK\n");
	return 0;
}
