/*
 * Xypicasso libc malloc colouring test.
 *
 *   xyp_malloc        long-lived allocation survives a full wrap-around of
 *                     the colours (2^22 malloc/free pairs), realloc moves
 *                     and recolours, and a stale pointer faults
 *   xyp_malloc uaf    use after free: expect SIGSEGV
 *   xyp_malloc df     double free: expect abort
 */
#include <sys/types.h>
#include <cheri/cheric.h>
#include <machine/xypicasso.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Call the allocator through volatile pointers so that the compiler
 * cannot elide malloc/free pairs or the double free.
 */
static void *(*volatile xmalloc)(size_t) = malloc;
static void *(*volatile xrealloc)(void *, size_t) = realloc;
static void (*volatile xfree)(void *) = free;
#define	malloc(n)	xmalloc(n)
#define	realloc(p, n)	xrealloc(p, n)
#define	free(p)		xfree(p)

static sigjmp_buf env;
static volatile int got_sig;

static void
handler(int sig)
{
	got_sig = sig;
	siglongjmp(env, 1);
}

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS: " __VA_ARGS__); \
	else { printf("FAIL: " __VA_ARGS__); fails++; } printf("\n"); } while (0)

int
main(int argc, char **argv)
{
	char *keep, *p, *q;
	volatile char *stale;
	unsigned long i, n;

	if (argc > 1 && strcmp(argv[1], "uaf") == 0) {
		p = malloc(32);
		strcpy(p, "hello");
		free(p);
		printf("stale read: %c\n", ((volatile char *)p)[0]);
		return (0);
	}
	if (argc > 1 && strcmp(argv[1], "df") == 0) {
		p = malloc(32);
		free(p);
		free(p);
		return (0);
	}

	keep = malloc(64);
	if (xyp_ycolr(keep) == 0) {
		printf("xyp_malloc: malloc does not colour (Xypicasso off?)\n");
		return (2);
	}
	strcpy(keep, "long-lived");

	/* realloc always moves a coloured block and gives it a new colour. */
	p = malloc(16);
	strcpy(p, "realloc");
	q = realloc(p, 4096);
	CHECK(q != p && xyp_ycolr(q) != 0 && xyp_ycolr(q) != xyp_ycolr(p) &&
	    strcmp(q, "realloc") == 0, "realloc moves and recolours");
	signal(SIGSEGV, handler);
	stale = p;
	got_sig = 0;
	if (sigsetjmp(env, 1) == 0)
		(void)stale[0];
	CHECK(got_sig == SIGSEGV, "old realloc pointer faults");
	free(q);

	/* Wrap the colours around; keep's colour must not be handed out. */
	n = XYPICASSO_NCOLOURS + 1000;
	for (i = 0; i < n; i++) {
		p = malloc(16);
		if (xyp_ycolr(p) == xyp_ycolr(keep)) {
			printf("FAIL: colour %lu reused while live (i=%lu)\n",
			    xyp_ycolr(p), i);
			fails++;
			break;
		}
		free(p);
	}
	got_sig = 0;
	if (sigsetjmp(env, 1) == 0)
		CHECK(strcmp(keep, "long-lived") == 0,
		    "long-lived block usable after %lu malloc/free", i);
	else
		CHECK(0, "long-lived block faulted after %lu malloc/free", i);
	free(keep);

	printf("xyp_malloc: %s (%d failures)\n", fails ? "FAILED" : "ALL PASSED",
	    fails);
	return (fails != 0);
}
