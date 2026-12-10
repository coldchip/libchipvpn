#ifndef IPC_H
#define IPC_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/select.h>
#include <netinet/in.h>
#include "packet.h"

#define CHIPVPN_IPC_BUFFER_SIZE 4096    /* must be a power of 2, also the longest line including '\n' */
#define CHIPVPN_IPC_BUFFER_MASK (CHIPVPN_IPC_BUFFER_SIZE - 1)
#define CHIPVPN_IPC_RETRY_MS    3000ULL /* connect timeout and minimum gap between attempts */

typedef enum {
	CHIPVPN_IPC_DISCONNECTED = 0,
	CHIPVPN_IPC_CONNECTING,
	CHIPVPN_IPC_CONNECTED
} chipvpn_ipc_state_t;

/* ring buffer: r and w only grow, w - r bytes are queued, (r & MASK) and (w & MASK) index data */
typedef struct {
	char   data[CHIPVPN_IPC_BUFFER_SIZE];
	size_t r;
	size_t w;
} chipvpn_ipc_buf_t;

typedef struct {
	int                 fd;
	chipvpn_ipc_state_t state;
	struct sockaddr_in  addr;  /* sin_family == 0: no endpoint configured */
	uint64_t            timer; /* connect deadline, also the earliest next attempt */
	chipvpn_ipc_buf_t   tx;
	chipvpn_ipc_buf_t   rx;
} chipvpn_ipc_t;

typedef struct __attribute__((__packed__)) {
	chipvpn_address_t     address;
	chipvpn_packet_auth_t packet;
	uint8_t               mac[16];
} chipvpn_auth_replay_t;

bool chipvpn_ipc_init(chipvpn_ipc_t *ipc, const chipvpn_address_t *addr);
__attribute__((format(printf, 2, 3)))
bool chipvpn_ipc_printf(chipvpn_ipc_t *ipc, const char *format, ...);
bool chipvpn_ipc_readline(chipvpn_ipc_t *ipc, char *line, size_t size);

bool chipvpn_ipc_send_auth(chipvpn_ipc_t *ipc, const uint8_t *static_public, chipvpn_address_t *address, chipvpn_packet_auth_t *packet);
void chipvpn_ipc_preselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset, int *max);
void chipvpn_ipc_postselect(chipvpn_ipc_t *ipc, fd_set *rdset, fd_set *wdset);

void chipvpn_ipc_cleanup(chipvpn_ipc_t *ipc);

#ifdef __cplusplus
}
#endif

#endif
