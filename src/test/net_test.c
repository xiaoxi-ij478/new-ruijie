#include "common.h"

struct PacketSpec {
    unsigned len;
    const unsigned char *byte;
};

const struct PacketSpec send_bytes[3];
const struct PacketSpec recv_bytes[3];

// test data has private info, put it in a separate file
#include "test_data.c"

static unsigned current_send = 0, current_recv = 0;

int get_interface_addr(const char *name, struct IPInfo *ret)
{
    memset(&ret->addr.sin_addr, 0, 4);
    memset(&ret->netmask.sin_addr, 0, 4);
    memset(&ret->gateway.sin_addr, 0, 4);
    memset(&ret->global_v6addr.sin6_addr, 0, 16);
    memset(&ret->local_v6addr.sin6_addr, 0, 16);
    return 0;
}

int send_ether_packet(
    int fd,
    struct sockaddr_ll * addr,
    const void *buf,
    unsigned buflen
)
{
    if (memcmp(buf, send_bytes[current_send].byte, buflen)) {
        printf("send packet %u unmatched;\n", current_send);

        if (buflen != send_bytes[current_send].len)
            printf("length unmatched;expected %u,got %u", buflen,
                   send_bytes[current_send].len);

        for (unsigned i = 0; i < buflen; i++) {
            if (send_bytes[current_send].byte[i] != ((const unsigned char *)buf)[i])
                printf("offset %#x unmatched; expected %02hhX, got %02hhX\n", i,
                       send_bytes[current_send].byte[i], ((const unsigned char *)buf)[i]);
        }

        putchar('\n');
    }

    current_send++;
    return 0;
}

int recv_ether_packet_with_timeout(
    int fd,
    struct sockaddr_ll *srcaddr,
    void *retbuf,
    unsigned retbuflen,
    unsigned timeout_s
)
{
    memcpy(retbuf, recv_bytes[current_recv].byte, recv_bytes[current_recv].len);
    return recv_bytes[current_recv++].len;
}

int recv_ether_packet(
    int fd,
    struct sockaddr_ll * srcaddr,
    void *retbuf,
    unsigned retbuflen
)
{
    return recv_ether_packet_with_timeout(fd, srcaddr, retbuf, retbuflen, 0);
}
