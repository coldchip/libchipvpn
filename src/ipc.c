#include "ipc.h"
#include <stdint.h>
#include <unistd.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include "chipvpn.h"
#include "log.h"
#include "util.h"
#include "base64.h"

static bool chipvpn_ipc_io_failed(ssize_t n) {
	return n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
}

static size_t chipvpn_ipc_buf_used(const chipvpn_ipc_buf_t *b) {
	return b->w - b->r;
}

static size_t chipvpn_ipc_buf_free(const chipvpn_ipc_buf_t *b) {
	return sizeof(b->data) - (b->w - b->r);
}

static char *chipvpn_ipc_buf_read_ptr(chipvpn_ipc_buf_t *b) {
	return b->data + (b->r & CHIPVPN_IPC_BUFFER_MASK);
}

static size_t chipvpn_ipc_buf_read_len(const chipvpn_ipc_buf_t *b) {
	size_t used   = chipvpn_ipc_buf_used(b);
	size_t to_end = sizeof(b->data) - (b->r & CHIPVPN_IPC_BUFFER_MASK);
	return used < to_end ? used : to_end;
}

static char *chipvpn_ipc_buf_write_ptr(chipvpn_ipc_buf_t *b) {
	return b->data + (b->w & CHIPVPN_IPC_BUFFER_MASK);
}

static size_t chipvpn_ipc_buf_write_len(const chipvpn_ipc_buf_t *b) {
	size_t space  = chipvpn_ipc_buf_free(b);
	size_t to_end = sizeof(b->data) - (b->w & CHIPVPN_IPC_BUFFER_MASK);
	return space < to_end ? space : to_end;
}

static bool chipvpn_ipc_buf_push(chipvpn_ipc_buf_t *b, const void *src, size_t len) {
	if(len > chipvpn_ipc_buf_free(b)) {
		return false;
	}

	size_t pos   = b->w & CHIPVPN_IPC_BUFFER_MASK;
	size_t first = sizeof(b->data) - pos;
	if(len < first) {
		first = len;
	}

	memcpy(b->data + pos, src, first);
	if(len > first) {
		memcpy(b->data, (const char *)src + first, len - first);
	}

	b->w += len;
	return true;
}

static bool chipvpn_ipc_parse_addr(const char *addr, struct sockaddr_in *out) {
	if(strncmp(addr, "tcp://", 6) == 0) {
		addr += 6;
	}

	const char *colon = strchr(addr, ':');
	if(!colon) {
		return false;
	}

	size_t ip_len = (size_t)(colon - addr);
	char   ip[INET_ADDRSTRLEN];
	if(ip_len == 0 || ip_len >= sizeof(ip)) {
		return false;
	}

	memcpy(ip, addr, ip_len);
	ip[ip_len] = '\0';

	const char *port_str = colon + 1;
	if(*port_str < '0' || *port_str > '9') {
		return false;
	}

	char         *tail = NULL;
	unsigned long port = strtoul(port_str, &tail, 10);
	if(*tail != '\0' || port == 0 || port > 65535) {
		return false;
	}

	struct in_addr in;
	if(inet_pton(AF_INET, ip, &in) != 1) {
		return false;
	}

	memset(out, 0, sizeof(*out));
	out->sin_family = AF_INET;
	out->sin_port   = htons((uint16_t)port);
	out->sin_addr   = in;
	return true;
}

static void chipvpn_ipc_disconnect(chipvpn_ipc_t *ipc) {
	if(ipc->state == CHIPVPN_IPC_CONNECTED) {
		LOG_WARN("ipc disconnected\n");
	}

	if(ipc->fd >= 0) {
		close(ipc->fd);
		ipc->fd = -1;
	}

	ipc->tx.r  = 0;
	ipc->tx.w  = 0;
	ipc->rx.r  = 0;
	ipc->rx.w  = 0;
	ipc->state = CHIPVPN_IPC_DISCONNECTED;
	ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RECONNECT_MS;
}

static void chipvpn_ipc_try_connect(chipvpn_ipc_t *ipc) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if(fd < 0) {
		ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RECONNECT_MS;
		return;
	}

	int flags = fcntl(fd, F_GETFL, 0);
	if(fd >= FD_SETSIZE || flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
		close(fd);
		ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RECONNECT_MS;
		return;
	}

	int opt = 1;
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt));

	int idle = 10, interval = 5, maxpkt = 3;
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE,  &idle,     sizeof(idle));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT,   &maxpkt,   sizeof(maxpkt));

	int rc = connect(fd, (const struct sockaddr *)&ipc->addr, sizeof(ipc->addr));
	if(rc == 0) {
		ipc->fd    = fd;
		ipc->state = CHIPVPN_IPC_CONNECTED;
		LOG_INFO("ipc connected\n");
		return;
	}

	if(errno == EINPROGRESS || errno == EINTR) {
		ipc->fd    = fd;
		ipc->state = CHIPVPN_IPC_CONNECTING;
		ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_TIMEOUT_MS;
		return;
	}

	close(fd);
	ipc->timer = chipvpn_get_tick() + CHIPVPN_IPC_RECONNECT_MS;
}

bool chipvpn_ipc_init(chipvpn_ipc_t *ipc, const char *addr) {
	memset(ipc, 0, sizeof(*ipc));
	ipc->fd    = -1;
	ipc->state = CHIPVPN_IPC_DISCONNECTED;

	if(!addr || !*addr) {
		return true;
	}

	if(!chipvpn_ipc_parse_addr(addr, &ipc->addr)) {
		LOG_ERR("ipc: invalid address %s\n", addr);
		return false;
	}

	chipvpn_ipc_try_connect(ipc);
	return true;
}

bool chipvpn_ipc_printf(chipvpn_ipc_t *ipc, const char *format, ...) {
	if(ipc->state != CHIPVPN_IPC_CONNECTED) {
		return false;
	}

	char line[1024];

	va_list args;
	va_start(args, format);
	int n = vsnprintf(line, sizeof(line) - 1, format, args);
	va_end(args);

	if(n < 0 || (size_t)n >= sizeof(line) - 1 || memchr(line, '\0', (size_t)n)) {
		return false;
	}

	line[n] = '\n';
	return chipvpn_ipc_buf_push(&ipc->tx, line, (size_t)n + 1);
}

bool chipvpn_ipc_readline(chipvpn_ipc_t *ipc, char *buffer, size_t size) {
	if(size == 0) {
		return false;
	}

	while(chipvpn_ipc_buf_used(&ipc->rx) > 0) {
		size_t used = chipvpn_ipc_buf_used(&ipc->rx);
		size_t i    = 0;
		size_t len  = 0;

		for(; i < used; i++) {
			char c = ipc->rx.data[(ipc->rx.r + i) & CHIPVPN_IPC_BUFFER_MASK];
			if(c == '\n') {
				break;
			}

			if(c != '\t' && (c < 0x20 || c > 0x7E)) {
				continue;
			}

			if(len < size - 1) {
				buffer[len] = c;
			}

			len++;
		}

		if(i == used) {
			if(used == sizeof(ipc->rx.data)) {
				chipvpn_ipc_disconnect(ipc);
			}

			return false;
		}

		ipc->rx.r += i + 1;

		if(len > 0 && len < size) {
			buffer[len] = '\0';
			return true;
		}
	}

	return false;
}

bool chipvpn_ipc_send_auth(chipvpn_ipc_t *ipc, const uint8_t *static_public, chipvpn_address_t *address, chipvpn_packet_auth_t *packet) {
	if(ipc->state != CHIPVPN_IPC_CONNECTED) {
		return false;
	}

	chipvpn_auth_replay_t replay = {0};
	replay.address = *address;
	replay.packet  = *packet;

	char static_public_b64[64] = {0};
	char replay_b64[512]       = {0};

	b64_encode(static_public, CURVE25519_KEY_SIZE, (uint8_t *)static_public_b64);
	b64_encode((const uint8_t *)&replay, sizeof(replay), (uint8_t *)replay_b64);

	return chipvpn_ipc_printf(ipc, "AUTH %s %s", static_public_b64, replay_b64);
}

void chipvpn_ipc_preselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset, int *max) {
	if(ipc->addr.sin_family != AF_INET) {
		return;
	}

	uint64_t now = chipvpn_get_tick();

	if(ipc->state == CHIPVPN_IPC_CONNECTING && GTEQ(now, ipc->timer)) {
		chipvpn_ipc_disconnect(ipc);
	}

	if(ipc->state == CHIPVPN_IPC_DISCONNECTED && GTEQ(now, ipc->timer)) {
		chipvpn_ipc_try_connect(ipc);
	}

	if(ipc->fd < 0) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		FD_SET(ipc->fd, wdset);
		*max = MAX(*max, ipc->fd);
		return;
	}

	if(chipvpn_ipc_buf_free(&ipc->rx) > 0) FD_SET(ipc->fd, rdset); else FD_CLR(ipc->fd, rdset);
	if(chipvpn_ipc_buf_used(&ipc->tx) > 0) FD_SET(ipc->fd, wdset); else FD_CLR(ipc->fd, wdset);

	*max = MAX(*max, ipc->fd);
}

void chipvpn_ipc_postselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset) {
	if(ipc->fd < 0 || ipc->state == CHIPVPN_IPC_DISCONNECTED) {
		return;
	}

	if(ipc->state == CHIPVPN_IPC_CONNECTING) {
		if(FD_ISSET(ipc->fd, wdset)) {
			int       err    = 0;
			socklen_t errlen = sizeof(err);
			if(getsockopt(ipc->fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err == 0) {
				ipc->state = CHIPVPN_IPC_CONNECTED;
				LOG_INFO("ipc connected\n");
			} else {
				chipvpn_ipc_disconnect(ipc);
			}
		}
		return;
	}

	if(FD_ISSET(ipc->fd, rdset)) {
		size_t len = chipvpn_ipc_buf_write_len(&ipc->rx);
		if(len > 0) {
			ssize_t r = recv(ipc->fd, chipvpn_ipc_buf_write_ptr(&ipc->rx), len, 0);
			if(r > 0) {
				ipc->rx.w += (size_t)r;
			} else if(r == 0 || chipvpn_ipc_io_failed(r)) {
				chipvpn_ipc_disconnect(ipc);
				return;
			}
		}
	}

	if(FD_ISSET(ipc->fd, wdset)) {
		size_t len = chipvpn_ipc_buf_read_len(&ipc->tx);
		if(len > 0) {
			ssize_t w = send(ipc->fd, chipvpn_ipc_buf_read_ptr(&ipc->tx), len, MSG_NOSIGNAL);
			if(w > 0) {
				ipc->tx.r += (size_t)w;
			} else if(chipvpn_ipc_io_failed(w)) {
				chipvpn_ipc_disconnect(ipc);
				return;
			}
		}
	}
}

void chipvpn_ipc_cleanup(chipvpn_ipc_t *ipc) {
	chipvpn_ipc_disconnect(ipc);
	ipc->addr.sin_family = 0;
}