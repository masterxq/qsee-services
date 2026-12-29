// SPDX-License-Identifier: GPL-2.0-only
/*
 * qseecom-supplicant: serves the callbacks of trusted applications of the
 * Qualcomm secure world, for the kernel driver "qseecom"
 * (Documentation/tee/qseecom.rst), and keeps applications loaded.
 *
 *   qseecom-supplicant [--rpmb=ro|--rpmb=rw|--rpmb=SOCKET] ROOT [APPLICATION...]
 *
 * The listeners are files (10), GP file system (28672), RPMB (8192) and time
 * (11). The paths of the applications are served from below ROOT.
 *
 * RPMB is replay protected memory in the UFS storage. It is shared with the
 * other operating systems of the device and its changes are permanent, so the
 * device is only opened if that is asked for. "ro" refuses writes. With the
 * path of a SOCKET writes are refused too, except while a client is connected
 * there: it gets "OK" as soon as they are possible, and closes the connection
 * when it is done.
 *
 * Applications are requested from the kernel as firmware: NAME.mdt, NAME.bNN.
 *
 * Derived from supplicant/qseecom-supplicant.c in
 * https://github.com/magdesign/GF5288, by Henry Hiles, which has the listeners
 * from gfharness in https://github.com/wrobelda/goodix-fp-spi-linux
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <linux/bsg.h>
#include <linux/tee.h>
#include <scsi/sg.h>

#ifndef TEE_IMPL_ID_QSEECOM
#define TEE_IMPL_ID_QSEECOM	5
#endif

#define MAX_FILES	64

#define LOG(...) fprintf(stderr, __VA_ARGS__)

struct shm {
	int id;
	uint8_t *va;
};

static uint32_t get32(const uint8_t *b, size_t off)
{
	uint32_t v;

	memcpy(&v, b + off, sizeof(v));
	return v;
}

static void put32(uint8_t *b, size_t off, uint32_t v)
{
	memcpy(b + off, &v, sizeof(v));
}

/* ---- TEE ---- */

static int shm_alloc(int fd, size_t size, struct shm *s)
{
	struct tee_ioctl_shm_alloc_data d = { .size = size };
	int sfd = ioctl(fd, TEE_IOC_SHM_ALLOC, &d);

	if (sfd < 0)
		return -1;
	s->va = mmap(NULL, d.size, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
	close(sfd);
	if (s->va == MAP_FAILED)
		return -1;
	s->id = d.id;
	return 0;
}

/* The privileged QSEECOM device. Other TEE drivers can have devices as well. */
static int tee_open(void)
{
	struct tee_ioctl_version_data v;
	char path[32];

	for (int i = 0; i < 16; i++) {
		int fd;

		snprintf(path, sizeof(path), "/dev/teepriv%d", i);
		fd = open(path, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			continue;
		if (!ioctl(fd, TEE_IOC_VERSION, &v) &&
		    v.impl_id == TEE_IMPL_ID_QSEECOM)
			return fd;
		close(fd);
	}
	LOG("no QSEECOM TEE device\n");
	return -1;
}

/* ---- Files ---- */

/* Files opened by listener 10. It must not reach other files of the process. */
static bool file_open[MAX_FILES];
static int file_errno;

static int file_add(int fd)
{
	if (fd >= MAX_FILES) {
		close(fd);
		errno = EMFILE;
		return -1;
	}
	if (fd >= 0)
		file_open[fd] = true;
	return fd;
}

static int file_get(uint32_t fd)
{
	if (fd < MAX_FILES && file_open[fd])
		return fd;
	errno = EBADF;
	return -1;
}

/* Take a path of up to 255 bytes. The process is confined to ROOT by chroot(). */
static void get_path(char path[256], const uint8_t *b)
{
	memcpy(path, b, 255);
	path[255] = '\0';
}

static void make_parents(const char *path)
{
	char tmp[256];

	strcpy(tmp, path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		mkdir(tmp, 0700);
		*p = '/';
	}
}

/*
 * Listener 10. Request: operation at 0, then either a path at 4 with flags or
 * mode at 260, or a file at 4 with a count or offset at 8, whence at 12, and
 * the count of a write at 20008. Reply: operation, result. A read has its data
 * at 4 and the count at 20004. The error is asked for by an own operation.
 */
#define FS_SIZE		0x5000
#define FS_DATA		20000

static int fs_serve(uint8_t *b)
{
	uint32_t op = get32(b, 0), n;
	char path[256], path2[256];
	uint32_t flags;
	ssize_t r;
	int fd;

	errno = 0;
	switch (op) {
	case 0x202:	/* open */
		get_path(path, b + 4);
		flags = get32(b, 260) & (O_ACCMODE | O_CREAT | O_EXCL |
					 O_TRUNC | O_APPEND | O_SYNC);
		if (flags & O_CREAT)
			make_parents(path);
		r = file_add(open(path, flags | O_CLOEXEC | O_NONBLOCK, 0600));
		break;
	case 0x206:	/* creat */
		get_path(path, b + 4);
		make_parents(path);
		r = file_add(open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC,
				  0600));
		break;
	case 0x207:	/* read */
		n = get32(b, 8);
		fd = file_get(get32(b, 4));
		r = fd < 0 ? -1 : read(fd, b + 4, n > FS_DATA ? FS_DATA : n);
		if (r < 0)
			file_errno = errno;
		put32(b, 20004, r);
		return 0;
	case 0x208:	/* write */
		n = get32(b, 20008);
		fd = file_get(get32(b, 4));
		/* the count follows the data, which begins later than for reads */
		r = fd < 0 ? -1 : write(fd, b + 8, n > FS_DATA ? FS_DATA : n);
		break;
	case 0x209:	/* close */
		fd = file_get(get32(b, 4));
		if (fd >= 0)
			file_open[fd] = false;
		r = fd < 0 ? -1 : close(fd);
		break;
	case 0x20a:	/* lseek */
		fd = file_get(get32(b, 4));
		r = fd < 0 ? -1 : lseek(fd, (int32_t)get32(b, 8), get32(b, 12));
		break;
	case 0x216:	/* fsync */
		fd = file_get(get32(b, 4));
		r = fd < 0 ? -1 : fsync(fd);
		break;
	case 0x20c:	/* unlink */
		get_path(path, b + 4);
		r = unlink(path);
		break;
	case 0x210:	/* mkdir */
		get_path(path, b + 4);
		make_parents(path);
		r = mkdir(path, 0700);
		if (r && errno == EEXIST)
			r = 0;
		break;
	case 0x217:	/* rename */
		get_path(path, b + 4);
		get_path(path2, b + 260);
		r = rename(path, path2);
		break;
	case 0x21c:	/* error of the last failure */
		r = file_errno;
		break;
	case 0x21d:	/* shutdown */
		r = 0;
		break;
	default:
		LOG("files: unknown operation 0x%x\n", op);
		errno = ENOSYS;
		r = -1;
	}

	if (r < 0)
		file_errno = errno;
	put32(b, 4, r);
	return 0;
}

/*
 * Listener 28672, the GP file system with the sealed objects. The operation
 * modulo 4 is read, write, delete or rename, 12 asks for the version. Request:
 * operation at 0, name at 4, offset or new name at 0x104, length at 0x108, keep
 * a backup at 0x10c, data at 0x110. Reply: operation, error, count, data.
 */
#define GPFS_SIZE	0x7e000
#define GPFS_DATA	512000

static int copy_file(const char *from, const char *to)
{
	int in = open(from, O_RDONLY | O_CLOEXEC), out;
	char buf[8192];
	ssize_t n;

	if (in < 0)
		return errno == ENOENT ? 0 : -1;
	out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		if (write(out, buf, n) != n) {
			n = -1;
			break;
		}
	}
	close(in);
	if (close(out))
		n = -1;
	return n ? -1 : 0;
}

static ssize_t gpfs_write(const char *path, const uint8_t *data, uint32_t len,
			  uint32_t off, bool backup)
{
	char bak[256 + sizeof(".bak")];
	ssize_t n;
	int fd;

	make_parents(path);
	if (backup) {
		snprintf(bak, sizeof(bak), "%s.bak", path);
		if (copy_file(path, bak))
			return -1;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	n = pwrite(fd, data, len, off);
	if (n >= 0 && ((!off && ftruncate(fd, n)) || fsync(fd)))
		n = -1;
	close(fd);
	return n;
}

static int gpfs_serve(uint8_t *b)
{
	uint32_t op = get32(b, 0), off = get32(b, 0x104), len = get32(b, 0x108);
	char path[256], path2[256];
	ssize_t n = 0;
	int fd;

	if (op == 12) {
		put32(b, 4, 2);
		put32(b, 8, 0);
		return 0;
	}
	if (op > 12) {
		LOG("GP files: unknown operation %u\n", op);
		return -1;
	}

	get_path(path, b + 4);
	if (len > GPFS_DATA)
		len = GPFS_DATA;

	switch (op % 4) {
	case 0:
		fd = open(path, O_RDONLY | O_CLOEXEC);
		n = fd < 0 ? -1 : pread(fd, b + 12, len, off);
		if (fd >= 0)
			close(fd);
		break;
	case 1:
		n = gpfs_write(path, b + 0x110, len, off, get32(b, 0x10c));
		break;
	case 2:
		n = remove(path);
		break;
	case 3:
		get_path(path2, b + 0x104);
		make_parents(path2);
		n = rename(path, path2);
		break;
	}

	put32(b, 4, n < 0 ? errno : 0);
	put32(b, 8, n < 0 ? 0 : n);
	return 0;
}

/* ---- RPMB ---- */

/*
 * Listener 8192. The secure world authenticates the frames, this only moves
 * them between it and the well-known logical unit of the UFS device, with the
 * SCSI commands SECURITY PROTOCOL IN and OUT.
 */
#define RPMB_SIZE	0x6000
#define RPMB_FRAME	512
#define RPMB_MAX_FRAMES	32

/* The type of a request is at the end of the frame, big endian. */
#define RPMB_PROGRAM_KEY	1	/* once in the life of the device */
#define RPMB_READ_COUNTER	2
#define RPMB_WRITE		3
#define RPMB_READ		4
#define RPMB_READ_RESULT	5

struct rpmb_init_res {
	uint32_t cmd_id, version;
	int32_t status;
	uint32_t num_sectors, rel_wr_count, dev_type, reserved[4];
};

struct rpmb_rw_req {
	uint32_t cmd_id, num_sectors, req_buff_len, req_buff_offset, version,
		 rel_wr_count;
};

struct rpmb_rw_res {
	uint32_t cmd_id;
	int32_t status;
	uint32_t res_buff_len, res_buff_offset, version;
};

static int rpmb_fd = -1;
static atomic_bool rpmb_writable;

static int rpmb_open(void)
{
	struct dirent *e;
	DIR *d = opendir("/dev/bsg");

	while (d && rpmb_fd < 0 && (e = readdir(d))) {
		size_t l = strlen(e->d_name);

		/* W-LUN 0xc144 */
		if (l > 6 && !strcmp(e->d_name + l - 6, ":49476"))
			rpmb_fd = openat(dirfd(d), e->d_name, O_RDWR | O_CLOEXEC);
	}
	if (d)
		closedir(d);
	if (rpmb_fd < 0)
		LOG("RPMB: no device\n");
	return rpmb_fd < 0 ? -1 : 0;
}

/* Repeated once on a unit attention. */
static int rpmb_scsi(uint8_t *cdb, int cdb_len, void *buf, uint32_t len, bool out)
{
	uint8_t sense[96];
	struct sg_io_v4 io = {
		.guard = 'Q',
		.protocol = BSG_PROTOCOL_SCSI,
		.subprotocol = BSG_SUB_PROTOCOL_SCSI_CMD,
		.request_len = cdb_len,
		.request = (uintptr_t)cdb,
		.response = (uintptr_t)sense,
		.max_response_len = sizeof(sense),
	};

	if (out) {
		io.dout_xfer_len = len;
		io.dout_xferp = (uintptr_t)buf;
	} else {
		io.din_xfer_len = len;
		io.din_xferp = (uintptr_t)buf;
	}
	for (int i = 0; i < 2; i++) {
		memset(sense, 0, sizeof(sense));
		if (ioctl(rpmb_fd, SG_IO, &io))
			break;
		if (!io.info)
			return 0;
		if ((sense[2] & 0xf) != 6)
			break;
	}
	LOG("RPMB: SCSI command 0x%02x failed, info 0x%x, sense key %u\n",
	    cdb[0], io.info, sense[2] & 0xf);
	return -1;
}

static int rpmb_transfer(bool out, void *buf, uint32_t len)
{
	uint8_t cdb[12] = {
		out ? 0xb5 : 0xa2, 0xec, 0x00, 0x01, 0, 0,
		len >> 24, len >> 16, len >> 8, len, 0, 0,
	};

	return rpmb_scsi(cdb, sizeof(cdb), buf, len, out);
}

/* The socket is made before chroot(). Only root gets to it. */
static int rpmb_listen(const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd;

	if (strlen(path) >= sizeof(addr.sun_path)) {
		LOG("%s: path too long\n", path);
		return -1;
	}
	strcpy(addr.sun_path, path);
	unlink(path);
	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(fd, 4)) {
		LOG("%s: %s\n", path, strerror(errno));
		return -1;
	}
	return fd;
}

/* One client after the other */
static void *rpmb_grant(void *arg)
{
	int listen_fd = *(int *)arg;

	for (;;) {
		int fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
		char buf[16];

		if (fd < 0) {
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			LOG("RPMB: %s\n", strerror(errno));
			exit(1);
		}
		rpmb_writable = true;
		if (send(fd, "OK", 2, MSG_NOSIGNAL) == 2)
			while (recv(fd, buf, sizeof(buf), 0) > 0)
				;
		rpmb_writable = false;
		close(fd);
	}
	return NULL;
}

static bool rpmb_frame_is(const uint8_t *frame, unsigned int type)
{
	return frame[RPMB_FRAME - 2] == 0 && frame[RPMB_FRAME - 1] == type;
}

static int rpmb_read(const struct rpmb_rw_req *rq, uint8_t *frame, uint8_t *resp)
{
	if (!rpmb_frame_is(frame, RPMB_READ) &&
	    !rpmb_frame_is(frame, RPMB_READ_COUNTER)) {
		LOG("RPMB: request refused\n");
		return -1;
	}

	if (rpmb_transfer(true, frame, RPMB_FRAME))
		return -1;
	return rpmb_transfer(false, resp, rq->num_sectors * RPMB_FRAME);
}

static int rpmb_write(const struct rpmb_rw_req *rq, uint8_t *frames, uint8_t *resp)
{
	uint8_t result[RPMB_FRAME] = { [RPMB_FRAME - 1] = RPMB_READ_RESULT };
	uint32_t per = rq->rel_wr_count ? rq->rel_wr_count : 1;

	if (rq->num_sectors % per)
		return -1;

	for (uint32_t i = 0; i < rq->num_sectors; i++) {
		if (!rpmb_frame_is(frames + i * RPMB_FRAME, RPMB_WRITE)) {
			LOG("RPMB: request refused\n");
			return -1;
		}
	}
	if (!rpmb_writable) {
		LOG("RPMB: write refused\n");
		return -1;
	}

	for (uint32_t i = 0; i < rq->num_sectors; i += per) {
		if (rpmb_transfer(true, frames + i * RPMB_FRAME, per * RPMB_FRAME) ||
		    rpmb_transfer(true, result, RPMB_FRAME) ||
		    rpmb_transfer(false, resp, RPMB_FRAME))
			return -1;
	}
	return 0;
}

static int rpmb_serve(uint8_t *b)
{
	/* The reply overwrites the request. */
	static uint8_t frames[RPMB_MAX_FRAMES * RPMB_FRAME];
	uint8_t *resp = b + sizeof(struct rpmb_rw_res);
	struct rpmb_init_res init = {
		.cmd_id = get32(b, 0),
		.version = get32(b, 4) >= 2 ? 2 : 1,
		.num_sectors = 8192,
		.rel_wr_count = 1,
		.dev_type = 9,		/* UFS */
	};
	struct rpmb_rw_req rq;
	struct rpmb_rw_res res = { .res_buff_offset = sizeof(res), .status = -1 };
	uint32_t cmd = get32(b, 0), len;

	switch (cmd) {
	case 0x101:	/* init */
		init.status = rpmb_fd < 0 ? -1 : 0;
		if (!init.status) {
			/* REQUEST SENSE, takes a pending unit attention */
			uint8_t cdb[6] = { 0x03, 0, 0, 0, 18, 0 }, sense[18];

			rpmb_scsi(cdb, sizeof(cdb), sense, sizeof(sense), false);
		}
		memcpy(b, &init, init.version == 2 ? sizeof(init) :
		       offsetof(struct rpmb_init_res, dev_type));
		return 0;
	case 0x102:	/* read, one frame with the request */
	case 0x103:	/* write */
		memcpy(&rq, b, sizeof(rq));
		res.cmd_id = cmd;
		res.version = rq.version;
		len = cmd == 0x102 ? RPMB_FRAME : rq.num_sectors * RPMB_FRAME;
		if (rpmb_fd >= 0 && rq.num_sectors &&
		    rq.num_sectors <= RPMB_MAX_FRAMES &&
		    rq.req_buff_offset <= RPMB_SIZE - len) {
			memcpy(frames, b + rq.req_buff_offset, len);
			res.status = cmd == 0x102 ? rpmb_read(&rq, frames, resp) :
						    rpmb_write(&rq, frames, resp);
		}
		if (!res.status)
			res.res_buff_len = cmd == 0x102 ?
				rq.num_sectors * RPMB_FRAME : RPMB_FRAME;
		memcpy(b, &res, sizeof(res));
		return 0;
	case 0x104:	/* partitions, there are none */
		put32(b, 4, -1);
		put32(b, 8, 0);
		put32(b, 12, 16);
		return 0;
	default:
		LOG("RPMB: unknown command 0x%x\n", cmd);
		return -1;
	}
}

/* ---- Time ---- */

/*
 * Listener 11. The commands 0x302 and 0x305 ask for seconds, 0x304 for
 * milliseconds. Reply: 0, then the time in 32 or 64 bits.
 */
#define TIME_SIZE	0x5000

static int time_serve(uint8_t *b)
{
	uint32_t cmd = get32(b, 0);
	struct timespec ts;
	uint64_t ms;

	clock_gettime(CLOCK_REALTIME, &ts);
	switch (cmd) {
	case 0x302:
	case 0x305:
		put32(b, 0, 0);
		put32(b, 4, ts.tv_sec);
		return 0;
	case 0x304:
		ms = (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
		put32(b, 0, 0);
		memcpy(b + 4, &ms, sizeof(ms));
		return 0;
	default:
		LOG("time: unknown command 0x%x\n", cmd);
		return -1;
	}
}

/* ---- Main ---- */

static struct listener {
	uint32_t id, size;
	int (*serve)(uint8_t *buf);
	struct shm buf;
} listeners[] = {
	{ .id = 10, .size = FS_SIZE, .serve = fs_serve },
	{ .id = 28672, .size = GPFS_SIZE, .serve = gpfs_serve },
	{ .id = 8192, .size = RPMB_SIZE, .serve = rpmb_serve },
	{ .id = 11, .size = TIME_SIZE, .serve = time_serve },
};

#define NUM_LISTENERS (sizeof(listeners) / sizeof(*listeners))

static int register_listeners(int fd)
{
	for (size_t i = 0; i < NUM_LISTENERS; i++) {
		struct listener *l = &listeners[i];
		struct {
			struct tee_ioctl_open_session_arg arg;
			struct tee_ioctl_param params[2];
		} s = { .arg.num_params = 2 };
		struct tee_ioctl_buf_data bd = { (uintptr_t)&s, sizeof(s) };

		if (shm_alloc(fd, l->size, &l->buf)) {
			LOG("listener %u: %s\n", l->id, strerror(errno));
			return -1;
		}
		s.params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_INPUT;
		s.params[0].a = l->id;
		s.params[1].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INOUT;
		s.params[1].b = l->size;
		s.params[1].c = l->buf.id;
		if (ioctl(fd, TEE_IOC_OPEN_SESSION, &bd)) {
			LOG("listener %u: %s\n", l->id, strerror(errno));
			return -1;
		}
	}
	return 0;
}

static void *serve_listeners(void *arg)
{
	int fd = *(int *)arg;

	for (;;) {
		struct {
			struct tee_iocl_supp_recv_arg arg;
			struct tee_ioctl_param params[2];
		} recv = { .arg.num_params = 2 };
		struct {
			struct tee_iocl_supp_send_arg arg;
			struct tee_ioctl_param params[1];
		} send = { .arg.num_params = 1 };
		struct tee_ioctl_buf_data bd = { (uintptr_t)&recv, sizeof(recv) };

		if (ioctl(fd, TEE_IOC_SUPPL_RECV, &bd)) {
			if (errno == EINTR)
				continue;
			LOG("receive: %s\n", strerror(errno));
			exit(1);
		}

		send.arg.ret = 1;
		for (size_t i = 0; i < NUM_LISTENERS; i++)
			if (listeners[i].id == recv.arg.func)
				send.arg.ret = !!listeners[i].serve(listeners[i].buf.va);

		send.params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_VALUE_OUTPUT;
		send.params[0].a = recv.params[0].a;
		bd = (struct tee_ioctl_buf_data){ (uintptr_t)&send, sizeof(send) };
		if (ioctl(fd, TEE_IOC_SUPPL_SEND, &bd)) {
			LOG("send: %s\n", strerror(errno));
			/* The request timed out, the next one can work again. */
			if (errno != ESTALE)
				exit(1);
		}
	}
	return NULL;
}

/* The application stays loaded while the session is open. */
static int load(int fd, const char *app)
{
	struct {
		struct tee_ioctl_open_session_arg arg;
		struct tee_ioctl_param params[1];
	} s = { .arg.num_params = 1 };
	struct tee_ioctl_buf_data bd = { (uintptr_t)&s, sizeof(s) };
	struct shm name;

	if (strlen(app) >= 64 || shm_alloc(fd, 64, &name)) {
		LOG("%s: invalid name or no memory\n", app);
		return -1;
	}
	strcpy((char *)name.va, app);
	s.params[0].attr = TEE_IOCTL_PARAM_ATTR_TYPE_MEMREF_INPUT;
	s.params[0].b = strlen(app) + 1;
	s.params[0].c = name.id;
	if (ioctl(fd, TEE_IOC_OPEN_SESSION, &bd)) {
		LOG("%s: %s\n", app, strerror(errno));
		return -1;
	}
	return 0;
}

/* The socket has to be connected before chroot(). */
static int notify_open(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	const char *path = getenv("NOTIFY_SOCKET");
	int fd;

	if (!path || strlen(path) >= sizeof(addr.sun_path))
		return -1;
	strcpy(addr.sun_path, path);
	if (*path == '@')
		addr.sun_path[0] = '\0';
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0 && connect(fd, (struct sockaddr *)&addr,
			       offsetof(struct sockaddr_un, sun_path) + strlen(path))) {
		close(fd);
		fd = -1;
	}
	return fd;
}

int main(int argc, char **argv)
{
	int supp_fd, load_fd, notify_fd, grant_fd = -1, arg = 1;
	pthread_t thread, grant_thread;

	setvbuf(stderr, NULL, _IOLBF, 0);
	umask(077);

	if (arg < argc && !strncmp(argv[arg], "--rpmb=", 7)) {
		const char *mode = argv[arg++] + 7;

		rpmb_writable = !strcmp(mode, "rw");
		if (*mode == '/') {
			grant_fd = rpmb_listen(mode);
			if (grant_fd < 0)
				return 1;
		} else if (!rpmb_writable && strcmp(mode, "ro")) {
			argc = 0;
		}
		if (argc && rpmb_open())
			return 1;
	}
	if (arg >= argc || argv[arg][0] == '-') {
		LOG("usage: qseecom-supplicant [--rpmb=ro|--rpmb=rw|--rpmb=SOCKET] ROOT [APPLICATION...]\n");
		return 2;
	}

	supp_fd = tee_open();
	load_fd = tee_open();
	if (supp_fd < 0 || load_fd < 0)
		return 1;
	notify_fd = notify_open();

	/* From here on applications only reach files below ROOT. */
	if (chroot(argv[arg]) || chdir("/")) {
		LOG("%s: %s\n", argv[arg], strerror(errno));
		return 1;
	}
	arg++;

	/* Loading an application can already call the listeners. */
	if (register_listeners(supp_fd))
		return 1;
	errno = pthread_create(&thread, NULL, serve_listeners, &supp_fd);
	if (errno) {
		LOG("thread: %s\n", strerror(errno));
		return 1;
	}
	if (grant_fd >= 0) {
		errno = pthread_create(&grant_thread, NULL, rpmb_grant, &grant_fd);
		if (errno) {
			LOG("thread: %s\n", strerror(errno));
			return 1;
		}
	}
	for (; arg < argc; arg++)
		if (load(load_fd, argv[arg]))
			return 1;

	LOG("ready, RPMB %s\n", rpmb_fd < 0 ? "off" : grant_fd >= 0 ? "on request" :
	    rpmb_writable ? "on" : "read only");
	if (notify_fd >= 0) {
		if (write(notify_fd, "READY=1", 7) != 7)
			LOG("notification: %s\n", strerror(errno));
		close(notify_fd);
	}
	pthread_join(thread, NULL);
	return 1;
}
