#include "sockets.h"

ssize_t writes(SSL *ssl, void *pbuf, size_t bufferSize) {
    ssize_t bytesToWrite, result;
    bytesToWrite = (ssize_t) bufferSize;

    while (bytesToWrite > 0) {
        result = SSL_write(ssl, pbuf, (int)bytesToWrite);

        if (result < 0) {
            return result;
        }

        bytesToWrite -= result;
        pbuf += result;
    }

    return ((ssize_t) bufferSize - bytesToWrite);
}

ssize_t reads(SSL *ssl, void *pbuf, size_t noc) {
    ssize_t bytesToRead, result;

    bytesToRead = (ssize_t) noc;
    while (bytesToRead > 0) {
        result = SSL_read(ssl, pbuf, (int)bytesToRead);

        if (result < 0) {
            return (result);
        } else if (result == 0) {
            break;
        }

        bytesToRead -= result;
        pbuf += result;
    }

    return ((ssize_t) noc - bytesToRead);
}                                                          
