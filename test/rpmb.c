// SPDX-License-Identifier: GPL-2.0-only
/* The RPMB part of the supplicant with a simulated device: which frames reach it? */
#define _GNU_SOURCE
#include <sys/ioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/bsg.h>
static int calls, written, types[8];
static int fake(int fd, unsigned long rq, void *arg)
{
	struct sg_io_v4 *io = arg; const uint8_t *cdb = (void *)(uintptr_t)io->request;
	(void)fd; (void)rq; calls++; io->info = 0;
	if (cdb[0] == 0xb5) { const uint8_t *f = (void *)(uintptr_t)io->dout_xferp; types[f[511] & 7]++; written += io->dout_xfer_len / 512; }
	else if (cdb[0] == 0xa2) memset((void *)(uintptr_t)io->din_xferp, 0xab, io->din_xfer_len);
	return 0;
}
#define ioctl(fd, rq, arg) fake(fd, rq, arg)
#define main supplicant_main
#include "../src/qseecom-supplicant.c"
#undef main
static int bad;
static int run(const char *txt, uint32_t cmd, uint32_t n, uint32_t off, uint32_t per, int type, int want_ok, int want_calls)
{
	static uint8_t b[RPMB_SIZE + 64]; struct rpmb_rw_req rq = { cmd, n, n * 512, off, 2, per }; struct rpmb_rw_res rs;
	memset(b, 0, sizeof(b)); memset(b + RPMB_SIZE, 0x77, 64); memcpy(b, &rq, sizeof(rq)); calls = 0;
	if (off < RPMB_SIZE - 512) for (uint32_t i = 0; i < n && off + (i + 1) * 512 <= RPMB_SIZE; i++) b[off + i * 512 + 511] = type;
	int r = rpmb_serve(b); memcpy(&rs, b, sizeof(rs)); int ok = !r && !rs.status, rand = b[RPMB_SIZE] == 0x77;
	int good = ok == want_ok && calls == want_calls && rand; bad += !good;
	printf("%s %-46s status %d, %d SCSI commands\n", good ? "ok  " : "BAD ", txt, rs.status, calls); return ok;
}
int main(void)
{
	run("off: read", 0x102, 1, 24, 1, 4, 0, 0); run("off: write", 0x103, 1, 24, 1, 3, 0, 0);
	rpmb_fd = 99;
	run("ro: read", 0x102, 24, 24, 1, 4, 1, 2); run("ro: read the counter", 0x102, 1, 24, 1, 2, 1, 2); run("ro: write", 0x103, 1, 24, 1, 3, 0, 0);
	rpmb_writable = true;
	run("rw: write 2 blocks", 0x103, 2, 24, 1, 3, 1, 6);
	run("rw: program the key (write command)", 0x103, 1, 24, 1, 1, 0, 0); run("rw: program the key (read command)", 0x102, 1, 24, 1, 1, 0, 0);
	run("rw: write frame in a read command", 0x102, 1, 24, 1, 3, 0, 0);
	run("rw: 0 blocks", 0x103, 0, 24, 1, 3, 0, 0); run("rw: 33 blocks", 0x103, 33, 24, 1, 3, 0, 0); run("rw: number that overflows", 0x103, 0x800000, 24, 1, 3, 0, 0);
	run("rw: offset past the buffer", 0x103, 1, RPMB_SIZE - 511, 1, 3, 0, 0); run("rw: huge offset", 0x102, 1, 0xffffff00, 1, 4, 0, 0); run("rw: odd grouping", 0x103, 3, 24, 2, 3, 0, 0);
	/* on request: only while a client is connected */
	rpmb_writable = false;
	char dir[] = "/tmp/rpmb-test-XXXXXX", path[64], ok[2]; if (!mkdtemp(dir)) return 1;
	snprintf(path, sizeof(path), "%s/socket", dir);
	struct sockaddr_un addr = { .sun_family = AF_UNIX }; strcpy(addr.sun_path, path);
	int lfd = rpmb_listen(path), c = socket(AF_UNIX, SOCK_SEQPACKET, 0); pthread_t t;
	pthread_create(&t, NULL, rpmb_grant, &lfd);
	run("on request: write without a client", 0x103, 1, 24, 1, 3, 0, 0);
	if (connect(c, (void *)&addr, sizeof(addr)) || recv(c, ok, 2, 0) != 2) { printf("BAD  no access\n"); bad++; }
	run("on request: write with a client", 0x103, 1, 24, 1, 3, 1, 3);
	run("on request: program the key", 0x103, 1, 24, 1, 1, 0, 0);
	close(c); for (int i = 0; i < 200 && rpmb_writable; i++) usleep(5000);
	run("on request: write after the client", 0x103, 1, 24, 1, 3, 0, 0);
	unlink(path); rmdir(dir);
	printf("frames sent to the device by type: 1=%d 2=%d 3=%d 4=%d 5=%d\nbad=%d\n", types[1], types[2], types[3], types[4], types[5], bad);
	return bad;
}
