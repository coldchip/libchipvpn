#include "ipc.h"
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include "log.h"
#include "util.h"
#include "base64.h"

static bool chipvpn_ipc_io_failed(ssize_t n) {
	return n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
}

/* drop the first n bytes of a buffer */
static void chipvpn_ipc_consume(chipvpn_ipc_buf_t *b, size_t n) {
	b->len -= n;
	memmove(b->data, b->data + n, b->len);
}

static void chipvpn_ipc_disconnect(chipvpn_ipc_t *ipc) {
	if(ipc->state == CHIPVPN_IPC_CONNECTED) {
		LOG_WARN("ipc disconnected\n");
	}

	if(ipc->fd >= 0) {
		close(ipc->fd);
	}

	ipc->fd     = -1;
	ipc->state  = CHIPVPN_IPC_DISCONNECTED;
	ipc->tx.len = 0;
	ipc->rx.len = 0;
}

static void chipvpn_ipc_connect(chipvpn_ipc_t *ipc) {
	/* deadline for this attempt, and the earliest start of the next one */
	ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RETRY_MS;

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if(fd < 0) {
		return;
	}

	/* select() cannot watch fds >= FD_SETSIZE */
	if(fd >= FD_SETSIZE) {
		close(fd);
		return;
	}

	/* drop a dead controller after ~25 s: keepalive when idle, user timeout with data in flight */
	int on = 1, idle = 10, interval = 5, count = 3, timeout = (idle + interval * count) * 1000;
	setsockopt(fd, SOL_SOCKET,  SO_KEEPALIVE,     &on,       sizeof(on));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,     &idle,     sizeof(idle));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL,    &interval, sizeof(interval));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,      &count,    sizeof(count));
	setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout,  sizeof(timeout));

	if(connect(fd, (struct sockaddr *)&ipc->addr, sizeof(ipc->addr)) != 0 && errno != EINPROGRESS) {
		close(fd);
		return;
	}

	/* an immediate success is also confirmed in postselect, so there is one code path */
	ipc->fd    = fd;
	ipc->state = CHIPVPN_IPC_CONNECTING;
}

bool chipvpn_ipc_init(chipvpn_ipc_t *ipc, const char *addr) {
	memset(ipc, 0, sizeof(*ipc));
	ipc->fd = -1;

	/* no controller, ipc stays idle */
	if(!addr) {
		return true;
	}

	/* tcp://a.b.c.d:port with nothing after the port */
	char ip[INET_ADDRSTRLEN];
	int  port, end = 0;
	if(
		sscanf(addr, "tcp://%15[^:]:%5d%n", ip, &port, &end) != 2 || addr[end] != '\0' ||
		port <= 0 || port > 65535 ||
		inet_pton(AF_INET, ip, &ipc->addr.sin_addr) != 1
	) {
		LOG_ERR("ipc: invalid address %s\n", addr);
		return false;
	}

	ipc->addr.sin_family = AF_INET;
	ipc->addr.sin_port   = htons((uint16_t)port);
	return true;
}

bool chipvpn_ipc_printf(chipvpn_ipc_t *ipc, const char *format, ...) {
	if(ipc->state != CHIPVPN_IPC_CONNECTED) {
		return false;
	}

	char  *end   = ipc->tx.data + ipc->tx.len;
	size_t space = sizeof(ipc->tx.data) - ipc->tx.len;

	va_list args;
	va_start(args, format);
	int n = vsnprintf(end, space, format, args);
	va_end(args);

	/* the whole line plus '\n' must fit, the '\n' replaces vsnprintf's '\0' */
	if(n < 0 || (size_t)n >= space) {
		return false;
	}

	end[n] = '\n';
	ipc->tx.len += (size_t)n + 1;
	return true;
}

bool chipvpn_ipc_readline(chipvpn_ipc_t *ipc, char *line, size_t size) {
	char *eol = memchr(ipc->rx.data, '\n', ipc->rx.len);
	if(!eol) {
		/* a full buffer without '\n' can never become a line */
		if(ipc->rx.len == sizeof(ipc->rx.data)) {
			chipvpn_ipc_disconnect(ipc);
		}
		return false;
	}

	/* never hand out a truncated line */
	size_t len = (size_t)(eol - ipc->rx.data);
	if(len >= size) {
		chipvpn_ipc_disconnect(ipc);
		return false;
	}

	memcpy(line, ipc->rx.data, len);
	line[len] = '\0';

	chipvpn_ipc_consume(&ipc->rx, len + 1);
	return true;
}

bool chipvpn_ipc_send_auth(chipvpn_ipc_t *ipc, const uint8_t *static_public, chipvpn_address_t *address, chipvpn_packet_auth_t *packet) {
	chipvpn_auth_replay_t replay = { .address = *address, .packet = *packet };

	char static_public_b64[64];
	char replay_b64[512];

	b64_encode(static_public, CURVE25519_KEY_SIZE, (uint8_t *)static_public_b64);
	b64_encode((const uint8_t *)&replay, sizeof(replay), (uint8_t *)replay_b64);

	return chipvpn_ipc_printf(ipc, "AUTH %s %s", static_public_b64, replay_b64);
}

void chipvpn_ipc_preselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset, int *max) {
	if(ipc->addr.sin_family != AF_INET) {
		return;
	}

	bool expired = GTEQ(chipvpn_get_tick(), ipc->timer);

	if(ipc->state == CHIPVPN_IPC_CONNECTING && expired) {
		chipvpn_ipc_disconnect(ipc);
	}

	if(ipc->state == CHIPVPN_IPC_DISCONNECTED && expired) {
		chipvpn_ipc_connect(ipc);
	}

	if(ipc->fd < 0) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		/* writable once connect() completes or fails */
		FD_SET(ipc->fd, wdset);
	} else {
		if(ipc->rx.len < sizeof(ipc->rx.data)) FD_SET(ipc->fd, rdset); else FD_CLR(ipc->fd, rdset);
		if(ipc->tx.len > 0)                    FD_SET(ipc->fd, wdset); else FD_CLR(ipc->fd, wdset);
	}

	*max = MAX(*max, ipc->fd);
}

void chipvpn_ipc_postselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset) {
	if(ipc->fd < 0) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		if(FD_ISSET(ipc->fd, wdset)) {
			int       err = 0;
			socklen_t len = sizeof(err);
			if(getsockopt(ipc->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
				chipvpn_ipc_disconnect(ipc);
				return;
			}

			ipc->state = CHIPVPN_IPC_CONNECTED;
			LOG_INFO("ipc connected\n");
		}
		return;
	}

	/* skip a full buffer, a 0-byte recv() would look like EOF */
	if(FD_ISSET(ipc->fd, rdset) && ipc->rx.len < sizeof(ipc->rx.data)) {
		ssize_t r = recv(ipc->fd, ipc->rx.data + ipc->rx.len, sizeof(ipc->rx.data) - ipc->rx.len, 0);
		if(r == 0 || chipvpn_ipc_io_failed(r)) {
			chipvpn_ipc_disconnect(ipc);
			return;
		}

		if(r > 0) {
			ipc->rx.len += (size_t)r;
		}
	}

	if(FD_ISSET(ipc->fd, wdset)) {
		ssize_t w = send(ipc->fd, ipc->tx.data, ipc->tx.len, MSG_NOSIGNAL);
		if(chipvpn_ipc_io_failed(w)) {
			chipvpn_ipc_disconnect(ipc);
		} else if(w > 0) {
			chipvpn_ipc_consume(&ipc->tx, (size_t)w);
		}
	}
}

void chipvpn_ipc_cleanup(chipvpn_ipc_t *ipc) {
	chipvpn_ipc_disconnect(ipc);
}
