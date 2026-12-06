#ifndef SEND_H
#define SEND_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "address.h"
#include "device.h"
#include "peer.h"
#include "udp.h"

bool                    chipvpn_send_auth(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool                    chipvpn_send_auth_reply(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, chipvpn_address_t *address);
bool                    chipvpn_send_cookie(chipvpn_device_t *device, chipvpn_udp_t *udp, uint32_t receiver_index, const uint8_t *mac1, chipvpn_address_t *address);
bool                    chipvpn_send_keepalive(chipvpn_peer_t *peer, chipvpn_udp_t *udp);

/* buffer is padded in place, so it needs room for up to 15 bytes after size */
bool                    chipvpn_send_data(chipvpn_peer_t *peer, chipvpn_device_t *device, chipvpn_udp_t *udp, uint8_t *buffer, size_t size);

#ifdef __cplusplus
}
#endif

#endif
