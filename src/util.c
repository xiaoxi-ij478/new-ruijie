#include "common.h"

int check_eap_status_type(
    struct SendRecvBuffer *srbuf,
    struct AppInfo *app_info,
    unsigned expect_status,
    unsigned expect_type
)
{
    if (srbuf->recvbuf_eap->header.status_code != expect_status)
        switch (srbuf->recvbuf_eap->header.status_code) {
            case EAP_CODE_FAILURE:
                if (ntohl(*(uint32_t *)srbuf->recvbuf_eap->without_type.extra) != 0x1311)
                    abort();

                fputs("error from remote: ", stderr);
                // TODO convert to utf8
                fwrite(
                    &srbuf->recvbuf_eap->without_type.extra[6],
                    1,
                    ntohs(*(uint16_t *)&srbuf->recvbuf_eap->without_type.extra[4]),
                    stderr
                );
                fputc('\n', stderr);
                return -1;

            default:
                fputs("remote returned unknown status code\n", stderr);
                return -1;
        }

    if (expect_status != EAP_CODE_REQUEST && expect_status != EAP_CODE_RESPONSE)
        return 0;

    if (srbuf->recvbuf_eap->with_type.type != expect_type)
        switch (srbuf->recvbuf_eap->with_type.type) {
            case EAP_NOTIFICATION:
                fputs("error from remote: ", stderr);
                fwrite(
                    srbuf->recvbuf_eap->with_type.extra,
                    1,
                    ntohs(srbuf->recvbuf_eap->header.length) - 5,
                    stderr
                );
                fputc('\n', stderr);
                return -1;

            default:
                srbuf->sendbuflen = (
                                        sizeof(struct IEEE8021XPacketHeader) +
                                        sizeof(struct EAPPacketHeader) +
                                        1
                                    );
                srbuf->sendbuf_ieee8021x->header.version = 1;
                srbuf->sendbuf_ieee8021x->header.type = IEEE8021X_EAP_PACKET;
                srbuf->sendbuf_ieee8021x->header.length = htons(5);
                srbuf->sendbuf_eap->header.status_code = EAP_CODE_RESPONSE;
                srbuf->sendbuf_eap->header.id = srbuf->recvbuf_eap->header.id;
                srbuf->sendbuf_eap->header.length = htons(5);
                srbuf->sendbuf_eap->with_type.type = EAP_NAK;

                if (
                    append_private_properties(
                        srbuf->sendbuf,
                        srbuf->sendbufsiz,
                        &srbuf->sendbuflen,
                        app_info
                    ) == -1
                )
                    return -1;

                send_ether_packet(
                    app_info->ether_socket,
                    &app_info->send_addr,
                    srbuf->sendbuf,
                    srbuf->sendbuflen
                );
                return -1;
        }

    return 0;
}

// bufpos will be updated
int append_private_properties(
    void *buf,
    unsigned bufsiz,
    unsigned *bufpos,
    struct AppInfo *app_info
)
{
    unsigned char *local_buf = (unsigned char *)buf;
    struct IPInfo ipinfo;
    struct sockaddr hwaddr;

    if (get_interface_addr(app_info->net_interface_name, &ipinfo) == -1)
        return -1;

    if (get_interface_hwaddr(app_info->net_interface_name, &hwaddr) == -1)
        return -1;

#define CHECK_BUFSIZ(size) do { if (*bufpos + (size) >= bufsiz) { fputs("buffer will overflow\n", stderr); abort(); } } while (0)
#define PUT_U32(val) do { CHECK_BUFSIZ(4); *(uint32_t *)(&local_buf[*bufpos]) = htonl(val); *bufpos += 4; } while (0)
#define PUT_U16(val) do { CHECK_BUFSIZ(2); *(uint16_t *)(&local_buf[*bufpos]) = htons(val); *bufpos += 2; } while (0)
#define PUT_U8(val) do { CHECK_BUFSIZ(1); local_buf[(*bufpos)++] = (val); } while (0)
#define PUT_U32_RAW(val) do { CHECK_BUFSIZ(4); *(uint32_t *)(&local_buf[*bufpos]) = (val); *bufpos += 4; } while (0)
#define PUT_U16_RAW(val) do { CHECK_BUFSIZ(2); *(uint16_t *)(&local_buf[*bufpos]) = (val); *bufpos += 2; } while (0)
#define PUT_U8_RAW(val) do { CHECK_BUFSIZ(4); *(uint32_t *)(&local_buf[*bufpos]) = (val); *bufpos += 4; } while (0)
#define PUT_STRING(str) do { CHECK_BUFSIZ(strlen(str)); memcpy(&local_buf[*bufpos], (str), strlen(str)); *bufpos += strlen(str); } while (0)
#define PUT_STRING_WITH_PADDING(str, len) do { CHECK_BUFSIZ(len); strncpy((char *)&local_buf[*bufpos], (str), (len)); *bufpos += (len); } while (0)
#define PUT_STRING_WITH_NULL(str) do { CHECK_BUFSIZ(strlen(str) + 1); strcpy((char *)&local_buf[*bufpos], (str)); *bufpos += strlen(str) + 1; } while (0)
    {

        PUT_U32(0x1311);
        PUT_U8(1); // dhcp enabled
        // seems they all can be zero
        PUT_U32_RAW(0x00000000); // ip addr
        PUT_U32_RAW(0x00000000); // netmask
        PUT_U32_RAW(0x00000000); // gateway
        PUT_U32(0x00000000); // dns
        uint16_t c16 = crc16(&local_buf[*bufpos - 21], 21);
        PUT_U16(c16);

        for (int i = 22; i >= 0; i--)
            local_buf[*bufpos - i] = scramble(local_buf[*bufpos - i]);
    } {
        PUT_U32(0x1311);
         // app name
        PUT_STRING_WITH_PADDING("8021x.exe", 32);
    } {
        PUT_U8(0x01);
        PUT_U8(0x1F);
        PUT_U8(0x01);
        PUT_U8(0x02);
    } {
        PUT_U8(app_info->logout_reason);
        PUT_U32(0x1311);
        PUT_U8(0x01);
        PUT_U8(0xB4);
    }
#define MAKE_PRIVATE_PROPERTY(length, type) \
    { \
        PUT_U8(0x1A); \
        PUT_U8((length) + 8); \
        PUT_U32(0x1311); \
        PUT_U8(type); \
        PUT_U8((length) + 2); \
    }
    MAKE_PRIVATE_PROPERTY(4, 0x18) {
         // dhcp enabled
        PUT_U32(0x01);
    }

    MAKE_PRIVATE_PROPERTY(6, 0x2D) {
        for (unsigned i = 0; i < 6; i++)
            PUT_U8(hwaddr.sa_data[i]);
    }

    if (app_info->should_encrypt_password_in_md5_response) {
        md5_ctx ctx;
        unsigned orig_password_len = strlen(app_info->password);
        unsigned aligned_password_len = (orig_password_len + 15) & ~15;
        unsigned char tmpbuf[16];
        memcpy(tmpbuf, app_info->md5_challenge, 16);
        MAKE_PRIVATE_PROPERTY(aligned_password_len, 0x2F) {
            for (unsigned i = 0; i < aligned_password_len; i += 16) {
                rhash_md5_init(&ctx);
                rhash_md5_update(&ctx, app_info->username, strlen(app_info->username));
                rhash_md5_update(&ctx, tmpbuf, 16);
                rhash_md5_final(&ctx, tmpbuf);

                for (unsigned j = 0; j < 16; j++) {
                    tmpbuf[j] ^= (i + j < orig_password_len) ? app_info->password[i + j] : 0;
                    PUT_U8(tmpbuf[j]);
                }
            }
        }

    } else {
        MAKE_PRIVATE_PROPERTY(0, 0x2F) {
        }
    }

    MAKE_PRIVATE_PROPERTY(0, 0x76) {
        // alternative dnses, just assume to be none
    }

    MAKE_PRIVATE_PROPERTY(1, 0x35) {
        // ipv6 addr count
        PUT_U8(0);
    }

    MAKE_PRIVATE_PROPERTY(16, 0x36) {
        // no idea what's this
        for (unsigned i = 0; i < 16; i++)
            PUT_U8(0);
    }

    MAKE_PRIVATE_PROPERTY(16, 0x38) {
        // ipv6 link-local addr
        for (unsigned i = 0; i < 16; i++)
            PUT_U8(0);
    }

    MAKE_PRIVATE_PROPERTY(16, 0x4E) {
        // ipv6 global addr
        for (unsigned i = 0; i < 16; i++)
            PUT_U8(0);
    }

    MAKE_PRIVATE_PROPERTY(128, 0x4D) {
        char whbuf[1000] = { 0 };
        unsigned whbuf_length = 0;
        unsigned char whash[64];
        char whash_ascii[129] = { 0 };
#define PUT_WHBUF(byte) \
    do { \
        if (whbuf_length >= sizeof(whbuf)) \
            abort(); \
        whbuf[whbuf_length++] = byte; \
    } while (0)

        if (app_info->responsing_md5_challenge) {
            switch ((app_info->md5_challenge[0] + app_info->md5_challenge[3]) % 5) {
                case 0: {
                        unsigned char mhash1[16], mhash2[16];
                        md5_ctx mctx1, mctx2;
                        rhash_md5_init_Vz(&mctx1);
                        rhash_md5_init_Vz(&mctx2);
                        rhash_md5_update_Vz(&mctx1, appdata, sizeof(appdata));
                        rhash_md5_update_Vz(&mctx2, dlldata, sizeof(dlldata));
                        rhash_md5_final_Vz(&mctx1, mhash1);
                        rhash_md5_final_Vz(&mctx2, mhash2);

                        for (unsigned i = 0; i < sizeof(mhash1); i++)
                            PUT_WHBUF(mhash1[i]);

                        for (unsigned i = 0; i < sizeof(app_info->md5_challenge); i += 2)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        for (unsigned i = 0; i < sizeof(mhash2); i++)
                            PUT_WHBUF(mhash2[i]);

                        for (unsigned i = 1; i < sizeof(app_info->md5_challenge); i += 2)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        break;
                    }

                case 1: {
                        unsigned char shash1[20], shash2[20];
                        sha1_ctx sctx1, sctx2;
                        rhash_sha1_init_Vz(&sctx1);
                        rhash_sha1_init_Vz(&sctx2);
                        rhash_sha1_update_Vz(&sctx1, dlldata, sizeof(dlldata));
                        rhash_sha1_update_Vz(&sctx2, appdata, sizeof(appdata));
                        rhash_sha1_final_Vz(&sctx1, shash1);
                        rhash_sha1_final_Vz(&sctx2, shash2);

                        for (unsigned i = 0; i < sizeof(shash1); i++)
                            PUT_WHBUF(shash1[i]);

                        for (unsigned i = 0; i < 6; i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        for (unsigned i = 0; i < sizeof(shash2); i++)
                            PUT_WHBUF(shash2[i]);

                        for (unsigned i = 6; i < sizeof(app_info->md5_challenge); i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        break;
                    }

                case 2: {
                        unsigned char shash[20], rihash[16];
                        sha1_ctx sctx;
                        struct ampheck_ripemd128 rctx;
                        rhash_sha1_init_Vz(&sctx);
                        ampheck_ripemd128_init_Vz(&rctx);
                        rhash_sha1_update_Vz(&sctx, dlldata, sizeof(dlldata));
                        ampheck_ripemd128_update_Vz(&rctx, appdata, sizeof(appdata));
                        rhash_sha1_final_Vz(&sctx, shash);
                        ampheck_ripemd128_finish_Vz(&rctx, rihash);

                        for (unsigned i = 0; i < sizeof(shash); i++)
                            PUT_WHBUF(shash[i]);

                        for (unsigned i = 0; i < 6; i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        for (unsigned i = 0; i < sizeof(rihash); i++)
                            PUT_WHBUF(rihash[i]);

                        for (unsigned i = 6; i < sizeof(app_info->md5_challenge); i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        break;
                    }

                case 3: {
                        unsigned char thash[24], rihash[16];
                        tiger_ctx tctx;
                        struct ampheck_ripemd128 rctx;
                        rhash_tiger_init_Vz(&tctx);
                        ampheck_ripemd128_init_Vz(&rctx);
                        rhash_tiger_update_Vz(&tctx, appdata, sizeof(appdata));
                        ampheck_ripemd128_update_Vz(&rctx, dlldata, sizeof(dlldata));
                        rhash_tiger_final_Vz(&tctx, thash);
                        ampheck_ripemd128_finish_Vz(&rctx, rihash);

                        for (unsigned i = 0; i < sizeof(thash); i++)
                            PUT_WHBUF(thash[i]);

                        for (unsigned i = 0; i < 10; i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        for (unsigned i = 0; i < sizeof(rihash); i++)
                            PUT_WHBUF(rihash[i]);

                        for (unsigned i = 10; i < sizeof(app_info->md5_challenge); i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        break;
                    }

                case 4: {
                        unsigned char thash[24], shash[20];
                        tiger_ctx tctx;
                        sha1_ctx sctx;
                        rhash_tiger_init_Vz(&tctx);
                        rhash_sha1_init_Vz(&sctx);
                        rhash_tiger_update_Vz(&tctx, appdata, sizeof(appdata));
                        rhash_sha1_update_Vz(&sctx, dlldata, sizeof(dlldata));
                        rhash_tiger_final_Vz(&tctx, thash);
                        rhash_sha1_final_Vz(&sctx, shash);

                        for (unsigned i = 0; i < sizeof(thash); i++)
                            PUT_WHBUF(thash[i]);

                        for (unsigned i = 0; i < 8; i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        for (unsigned i = 0; i < sizeof(shash); i++)
                            PUT_WHBUF(shash[i]);

                        for (unsigned i = 8; i < sizeof(app_info->md5_challenge); i++)
                            PUT_WHBUF(app_info->md5_challenge[i]);

                        break;
                    }
            }

            whirlpool_ctx wctx;
            rhash_whirlpool_init_Vz(&wctx);
            rhash_whirlpool_update_Vz(&wctx, whbuf, whbuf_length);
            rhash_whirlpool_final_Vz(&wctx, whash);

            for (unsigned i = 0, whash_length = 0; i < sizeof(whash); i++) {
                unsigned char upper = whash[i] >> 4, lower = whash[i] & 0xF;
                whash_ascii[whash_length++] = upper >= 10 ? upper - 10 + 'a' : upper + '0';
                whash_ascii[whash_length++] = lower >= 10 ? lower - 10 + 'a' : lower + '0';
            }

            PUT_STRING(whash_ascii);

        } else {
            unsigned char mhash1[16], mhash2[16];
            md5_ctx mctx1, mctx2;
            rhash_md5_init_Vz(&mctx1);
            rhash_md5_init_Vz(&mctx2);
            rhash_md5_update_Vz(&mctx1, appdata, sizeof(appdata));
            rhash_md5_update_Vz(&mctx2, dlldata, sizeof(dlldata));
            rhash_md5_final_Vz(&mctx1, mhash1);
            rhash_md5_final_Vz(&mctx2, mhash2);

            for (unsigned i = 0; i < sizeof(mhash1); i++)
                PUT_WHBUF(mhash1[i]);

            for (unsigned i = 0; i < sizeof(app_info->md5_challenge); i += 2)
                PUT_WHBUF(0);

            for (unsigned i = 0; i < sizeof(mhash2); i++)
                PUT_WHBUF(mhash2[i]);

            for (unsigned i = 1; i < sizeof(app_info->md5_challenge); i += 2)
                PUT_WHBUF(0);

            whirlpool_ctx wctx;
            rhash_whirlpool_init_Vz(&wctx);
            rhash_whirlpool_update_Vz(&wctx, whbuf, whbuf_length);
            rhash_whirlpool_final_Vz(&wctx, whash);

            for (unsigned i = 0, whash_length = 0; i < sizeof(whash); i++) {
                unsigned char upper = whash[i] >> 4, lower = whash[i] & 0xF;
                whash_ascii[whash_length++] = upper >= 10 ? upper - 10 + 'a' : upper + '0';
                whash_ascii[whash_length++] = lower >= 10 ? lower - 10 + 'a' : lower + '0';
            }

            PUT_STRING(whash_ascii);
        }

#undef PUT_WHBUF
    }

    // TODO this need to be converted to GBK before sending
    MAKE_PRIVATE_PROPERTY(32, 0x39) {
        // service name
        PUT_STRING_WITH_PADDING(app_info->service_name, 32);
    }

    MAKE_PRIVATE_PROPERTY(64, 0x54) {
        // disk id (nothing for privacy)
        PUT_STRING_WITH_PADDING("", 64);
    }

    MAKE_PRIVATE_PROPERTY(0, 0x55) {
    }

    MAKE_PRIVATE_PROPERTY(1, 0x62) {
        PUT_U8(0x00);
    }

    MAKE_PRIVATE_PROPERTY(1, 0x70) {
        // os bits, we choose to always be 64bit
        PUT_U8(64);
    }

    MAKE_PRIVATE_PROPERTY(strlen("RG-SU For Linux V1.30") + 1, 0x6F) {
        PUT_STRING_WITH_NULL("RG-SU For Linux V1.30");
    }

    MAKE_PRIVATE_PROPERTY(1, 0x79) {
        PUT_U8(0x02);
    }

#undef MAKE_PRIVATE_PROPERTY
#undef CHECK_BUFSIZ
#undef PUT_STRING_WITH_NULL
#undef PUT_STRING_WITH_PADDING
#undef PUT_STRING
#undef PUT_U8_RAW
#undef PUT_U16_RAW
#undef PUT_U32_RAW
#undef PUT_U8
#undef PUT_U16
#undef PUT_U32
    return 0;
}
