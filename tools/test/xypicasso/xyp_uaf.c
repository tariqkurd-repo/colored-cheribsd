/*
 * Minimal Xypicasso userland test: colour a buffer pointer, enable the
 * colour, access (OK), disable it, then expect SIGSEGV with trap number 26
 * (load) / 27 (store), and EFAULT from write()/read() through the stale pointer.
 */
#include <sys/types.h>
#include <cheri/revoke.h>
#include <cheri/cheric.h>
#include <machine/xypicasso.h>
#ifndef CHERI_REVOKE_SHADOW_COLOUR_TABLE
#define CHERI_REVOKE_SHADOW_COLOUR_TABLE 0x04
#endif
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>

static sigjmp_buf env;
static volatile int got_sig, got_code, got_trapno;

static void
handler(int sig, siginfo_t *si, void *uc)
{
	got_sig = sig; got_code = si->si_code; got_trapno = si->si_trapno;
	siglongjmp(env, 1);
}

static int fails;
#define CHECK(c, ...) do { if (c) printf("PASS: " __VA_ARGS__); \
	else { printf("FAIL: " __VA_ARGS__); fails++; } printf("\n"); } while (0)

int
main(int argc, char **argv)
{
	const char *dir = argc > 1 ? argv[1] : "/tmp";
	char path[256];
	static char big[16384] __attribute__((aligned(4096)));
	void *bigp;
	void *table;
	static char buf[64];
	volatile char *p;
	unsigned long col = 12345;
	struct sigaction sa;
	int fd;
	ssize_t r;

	if (cheri_revoke_get_shadow(CHERI_REVOKE_SHADOW_COLOUR_TABLE, NULL,
	    &table) != 0) {
		perror("cheri_revoke_get_shadow(COLOUR_TABLE)");
		return (2);
	}
	printf("colour table %#p\n", table);
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = handler; sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);

	p = xyp_ycolw(buf, col);
	CHECK(cheri_tag_get((void *)p) && xyp_ycolr((void *)p) == col,
	    "ycolw/ycolr col=%lu %#p", col, (void *)p);
	xyp_colour_enable(table, col);
	p[0] = 'a'; p[1] = p[0];
	CHECK(p[1] == 'a', "access with colour enabled");

	snprintf(path, sizeof(path), "%s/xyp_uaf.out", dir);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	r = write(fd, (const void *)p, 16);
	CHECK(r == 16, "write() from enabled buffer r=%zd", r);

	CHECK(xyp_colour_disable(table, col), "disable returns was-enabled");
	CHECK(!xyp_colour_disable(table, col), "second disable reports double free");

	got_sig = 0;
	if (sigsetjmp(env, 1) == 0) { char c = p[0]; (void)c; }
	CHECK(got_sig == SIGSEGV && got_code == SEGV_ACCERR && got_trapno == 26,
	    "stale load: sig=%d code=%d trapno=%d", got_sig, got_code, got_trapno);
	got_sig = 0;
	if (sigsetjmp(env, 1) == 0) p[0] = 'b';
	CHECK(got_sig == SIGSEGV && got_code == SEGV_ACCERR && got_trapno == 27,
	    "stale store: sig=%d code=%d trapno=%d", got_sig, got_code, got_trapno);

	/* Pipe write: the kernel copyin()s through the stale capability. */
	{
		int pfd[2];

		pipe(pfd);
		errno = 0;
		r = write(pfd[1], (const void *)p, 16);
		CHECK(r == -1 && errno == EFAULT,
		    "write() to pipe from stale buffer r=%zd errno=%d", r, errno);
		close(pfd[0]); close(pfd[1]);
	}
	/*
	 * Large pipe write: >= PIPE_MINDIRECT with a reader makes pipe_write
	 * hold the writer's pages (direct write) instead of copyin().
	 */
	bigp = xyp_ycolw(big, col + 1);
	xyp_colour_enable(table, col + 1);
	xyp_colour_disable(table, col + 1);
	{
		int pfd[2];
		pid_t pid;

		pipe(pfd);
		pid = fork();
		if (pid == 0) {
			char rb[4096];

			close(pfd[1]);
			while (read(pfd[0], rb, sizeof(rb)) > 0)
				;
			_exit(0);
		}
		close(pfd[0]);
		errno = 0;
		r = write(pfd[1], bigp, sizeof(big));
		CHECK(r == -1 && errno == EFAULT,
		    "16K pipe write() from stale buffer r=%zd errno=%d", r, errno);
		close(pfd[1]);
		waitpid(pid, NULL, 0);
	}
	/* Large regular-file write from the stale buffer. */
	errno = 0;
	r = write(fd, bigp, sizeof(big));
	CHECK(r == -1 && errno == EFAULT,
	    "16K write() to file from stale buffer r=%zd errno=%d", r, errno);
	/*
	 * Regular-file write: vn_io_fault retries a faulting copyin by holding
	 * the user pages and copying through the direct map; the kernel must
	 * check the colour before holding them.
	 */
	errno = 0;
	r = write(fd, (const void *)p, 16);
	CHECK(r == -1 && errno == EFAULT,
	    "write() to file from stale buffer r=%zd errno=%d", r, errno);
	/* Same for a read() from a regular file into the stale buffer. */
	{
		int rfd = open(path, O_RDONLY);

		errno = 0;
		r = read(rfd, (void *)p, 16);
		CHECK(r == -1 && errno == EFAULT,
		    "read() from file into stale buffer r=%zd errno=%d", r, errno);
		close(rfd);
	}
	close(fd);
	fd = open("/dev/zero", O_RDONLY);
	errno = 0;
	r = read(fd, (void *)p, 16);
	CHECK(r == -1 && errno == EFAULT, "read() into stale buffer r=%zd errno=%d", r, errno);
	close(fd);
	CHECK(buf[0] == 'a', "underlying memory untouched via uncoloured cap");

	printf("xyp_uaf: %s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
	return (fails != 0);
}
