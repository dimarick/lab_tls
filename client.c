#include <stdbool.h>
#include <stddef.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "sockets.h"

bool request(SSL *ssl, char *string);
int socketConnect(void);

void showHelp(char *cmd);

void handleFatalOpenSSLError(const char *appError);

char *format(char * buffer, size_t bufferSize, const char *format, ...);

int main(int argc, char *argv[]) {
    if (argc != 2) {
        showHelp(argv[0]);
        exit(1);
    }

    char *ca = argv[1];

    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    SSL_library_init();
    SSL_load_error_strings();   // Load error strings to get human readable results in case of error
    ERR_load_crypto_strings();
    ERR_clear_error();          // Clear the error queue before start

    SSL_CTX *sslCtx = SSL_CTX_new(TLS_client_method());

    if (sslCtx == NULL) {
        handleFatalOpenSSLError("SSL_CTX_new failed");
    }

    SSL_CTX_set_verify(sslCtx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(sslCtx, 4);

    int status = SSL_CTX_load_verify_locations(sslCtx, ca, NULL);
    if (status != 1) {
        char buffer[256];
        handleFatalOpenSSLError(format(buffer, sizeof buffer, "SSL_CTX_load_verify_locations(%s) failed", ca));
    }

    int sock = socketConnect();

    if (sock < 0) {
        perror("Cannot connect");
        exit(1);
    }

    SSL *ssl = SSL_new(sslCtx);

    if (ssl == NULL) {
        handleFatalOpenSSLError("SSL_new failed");
    }

    status = SSL_set_tlsext_host_name(ssl, "example.com");
    if (status != 1) {
        handleFatalOpenSSLError("SSL_set_tlsext_host_name(\"example.com\") failed");
    }

    status = SSL_set1_host(ssl, "example.com");
    if (status != 1) {
        handleFatalOpenSSLError("SSL_set1_host(\"example.com\") failed");
    }

    status = SSL_set_fd(ssl, sock);
    if (status != 1) {
        handleFatalOpenSSLError("SSL_set_fd failed");
    }

    status = SSL_connect(ssl);
    if (status == 0) {
        handleFatalOpenSSLError("SSL_connect failed");
    }

    if (status < 0) {
        handleFatalOpenSSLError("SSL_connect unrecoverable fatal error");
    }

    status = SSL_do_handshake(ssl);
    if (status != 1) {
        handleFatalOpenSSLError("SSL_do_handshake failed");
    }

    X509 *cert = SSL_get_peer_certificate(ssl);

    if (cert == NULL) {
        handleFatalOpenSSLError("SSL_get_certificate failed");
    }

    long version = X509_get_version(cert);
    ASN1_INTEGER *serialNumber = X509_get_serialNumber(cert);
    const ASN1_INTEGER *_0serialNumber = X509_get0_serialNumber(cert);
    X509_NAME *issuerName = X509_get_issuer_name(cert);
    X509_NAME *subjectName = X509_get_subject_name(cert);
    const ASN1_TIME *notBefore = X509_get0_notBefore(cert);
    const ASN1_TIME *notAfter = X509_get0_notAfter(cert);
    int signatureType = X509_get_signature_type(cert);

    char issuerNameBuffer[256];
    char subjectNameBuffer[256];
    char *issuerNameStr = X509_NAME_oneline(issuerName, issuerNameBuffer, sizeof issuerNameBuffer);
    char *subjectNameStr = X509_NAME_oneline(subjectName, subjectNameBuffer, sizeof subjectNameBuffer);

    struct tm notBeforeTm;
    struct tm notAfterTm;
    ASN1_TIME_to_tm(notBefore, &notBeforeTm);
    ASN1_TIME_to_tm(notAfter, &notAfterTm);

    printf("Cert info\n"
           "version: %ld\n"
           "serialNumber: %ld\n"
           "_0serialNumber: %ld\n"
           "issuerName: %s\n"
           "subjectName: %s\n"
           "notBefore: %04d-%02d-%02d %02d:%02d:%02d\n"
           "notAfter: %04d-%02d-%02d %02d:%02d:%02d\n"
           "signatureType: %d\n",
           version,
           ASN1_INTEGER_get(serialNumber),
           ASN1_INTEGER_get(_0serialNumber),
           issuerNameStr,
           subjectNameStr,
           notBeforeTm.tm_year + 1900,
           notBeforeTm.tm_mon + 1,
           notBeforeTm.tm_mday,
           notBeforeTm.tm_hour,
           notBeforeTm.tm_min,
           notBeforeTm.tm_sec,
           notAfterTm.tm_year + 1900,
           notAfterTm.tm_mon + 1,
           notAfterTm.tm_mday,
           notAfterTm.tm_hour,
           notAfterTm.tm_min,
           notAfterTm.tm_sec,
           signatureType);

    /* вызов службы  */
    if (request(ssl, "Hello")) {
        printf("Сообщение 1 передано\n");
    } else {
        perror("Ошибка передачи сообщения 1");
        exit(1);
    }
    /* вызов службы  */
    if (request(ssl, "")) {
        printf("Сообщение 2 передано\n");
    } else {
        perror("Ошибка передачи сообщения 2");
        exit(1);
    }

    sleep(1);

    SSL_free(ssl);
    SSL_CTX_free(sslCtx);
    close(sock);
    exit(0);
}

char *format(char *buffer, size_t bufferSize, const char *format, ...) {
    va_list arglist;
    va_start(arglist, format);
    vsnprintf(buffer, bufferSize, format, arglist);
    va_end(arglist);

    return buffer;
}

void handleFatalOpenSSLError(const char * appError) {
    char buffer[256];
    perror(format(buffer, sizeof buffer, "OpenSSL error: %s", appError));
    ERR_print_errors_fp(stderr);

    exit(EXIT_FAILURE);
}

void showHelp(char *cmd) {
    printf("Usage %s <path/to/ca.crt>\n", cmd);
}

/*функция, pеализующая специальную обpаботку IPC   */
int socketConnect(void) {
    int sock;
    struct sockaddr_in server;
    unsigned long addr_s;
/* создание сокета  */
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Create socket failed");

        return sock;
    }

    printf("Создан сокет, sock=%d\n", sock);
/* подсоединение к серверу */
    bzero(&server, sizeof(server));
    server.sin_family = AF_INET;
    addr_s = inet_addr("127.0.0.1");
    server.sin_addr.s_addr = addr_s;
    server.sin_port = htons(PORT);

    if (connect(sock, (struct sockaddr *) &(server), sizeof(server)) < 0) {
        perror("Connect failed");

        return -1;
    }

    printf("connected to server %s:%d\n", "127.0.0.1", PORT);

    return sock;
}

/* функция приема-передачи  */
bool request(SSL *ssl, char *msg)
{
    size_t bufferSize;
    unsigned int netSize;          /* целое число в формате сети  */
    /* начнем с пересылки размера буфера; обратите внимание на
      то, что число надо передать в сетевом формате  */
    bufferSize = strlen(msg); // +1 можно не делать, 0-байт не передавать, если мы и так передали длину строки.
    netSize = htons(bufferSize);
    if (writes(ssl, &netSize, sizeof netSize) < 0) {
        return false;
    }

    if (writes(ssl, msg, bufferSize) < 0) {
        return false;
    }

    return true;
}                                                             
