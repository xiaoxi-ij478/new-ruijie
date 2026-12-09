#include "common.h"

int get_interface_hwaddr(const char *name, struct sockaddr *ret)
{
    if (!name || !ret) {
        fputs("name or ret ptr null\n", stderr);
        return -1;
    }

    int s = socket(AF_PACKET, SOCK_RAW, 0);

    if (s == -1) {
        perror("could not create socket");
        return -1;
    }

    struct ifreq ifr;

    strncpy(ifr.ifr_name, name, IFNAMSIZ);

    if (ioctl(s, SIOCGIFHWADDR, &ifr) < 0) {
        perror("could not get interface hardware address");
        close(s);
        return -1;
    }

    *ret = ifr.ifr_hwaddr;
    return 0;
}
