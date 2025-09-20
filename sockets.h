#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>

#define PORT 6259 /* Номер порта  */

ssize_t writes(SSL *ssl, void *pbuf, size_t bufferSize);

ssize_t reads(SSL *ssl, void *pbuf, size_t noc);