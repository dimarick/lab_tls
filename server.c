#include <stdbool.h>
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "sockets.h"

static const int BUFFER_SIZE = 1024;

int serverBind(void);

bool serve(SSL *ssl);

void showHelp(const char *cmd);

void handleFatalOpenSSLError(const char *appError);
void handleOpenSSLError(const char * appError);

char *format(char * buffer, size_t bufferSize, const char *format, ...);

int passwordCallback(char *buf, int size, int rwflag, void *userdata);

int main(int argc, char *argv[]) {
    if (argc != 3) {
        showHelp(argv[0]);
        exit(1);
    }

    const char *cert = argv[1];
    const char *key = argv[2];
    const char *pass = getenv("PRIVATE_KEY_PASSWORD");

    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    SSL_library_init();
    SSL_load_error_strings();   // Load error strings to get human readable results in case of error
    ERR_load_crypto_strings();
    ERR_clear_error();          // Clear the error queue before start

    SSL_CTX *sslCtx = SSL_CTX_new(TLS_server_method());

    if (sslCtx == NULL) {
        handleFatalOpenSSLError("SSL_CTX_new failed");
    }

    if (pass != NULL) {
        SSL_CTX_set_default_passwd_cb(sslCtx, passwordCallback);
        SSL_CTX_set_default_passwd_cb_userdata(sslCtx, (void *)pass);
    }

    int status = SSL_CTX_use_PrivateKey_file(sslCtx, key, X509_FILETYPE_PEM);

    if (status != 1) {
        char buffer[512];
        handleFatalOpenSSLError(format(buffer, sizeof buffer, "SSL_CTX_use_PrivateKey_file(%s) failed", key));
    }

    status = SSL_CTX_use_certificate_file(sslCtx, cert, X509_FILETYPE_PEM);

    if (status != 1) {
        char buffer[512];
        handleFatalOpenSSLError(format(buffer, sizeof buffer, "SSL_CTX_use_certificate_file(%s) failed", cert));
    }

    status = SSL_CTX_check_private_key(sslCtx);

    if (status != 1) {
        handleFatalOpenSSLError("SSL_CTX_check_private_key() failed");
    }

    int sock = serverBind();

    if (sock < 0) {
        perror("Cannot bind");
        exit(1);
    }

    printf("Server is ready for connections\n");

    struct sockaddr_in client;
    socklen_t sizeOfClient = sizeof client;
    char ip[50];

    for (;;) {
        int nsock = accept(sock, (struct sockaddr *)&client, &sizeOfClient);
        if (nsock < 0) {
            perror("Failed to accept");
            break;
        }

        if (inet_ntop(client.sin_family, &client.sin_addr, ip, sizeof ip) == 0) {
            perror("Failed to parse client address");
            continue;
        }

        int port = ntohs(client.sin_port);
        printf("Accepted client %s:%d\n", ip, port);

        SSL *ssl = SSL_new(sslCtx);
        if (ssl == NULL) {
            handleOpenSSLError("SSL_new() failed");
            continue;
        }
        status = SSL_set_fd(ssl, nsock);
        if (status != 1) {
            handleOpenSSLError("SSL_set_fd() failed");
            continue;
        }

        status = SSL_accept(ssl);
        if (status != 1) {
            handleOpenSSLError("SSL_set_fd() failed");
            continue;
        }

/* обращение к циклу чтение-запись */
        if (!serve(ssl)) {
            perror("Failed to serve");
        }
/* закрытие текущей связи */
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(nsock);
    }

    SSL_CTX_free(sslCtx);
}

char *format(char *buffer, size_t bufferSize, const char *format, ...) {
    va_list arglist;
    va_start(arglist, format);
    vsnprintf(buffer, bufferSize, format, arglist);
    va_end(arglist);

    return buffer;
}

void handleFatalOpenSSLError(const char * appError) {
    handleOpenSSLError(appError);

    exit(EXIT_FAILURE);
}

void handleOpenSSLError(const char * appError) {
    fprintf(stderr, "OpenSSL error: %s\n", appError);
    ERR_print_errors_fp(stderr);
}

void showHelp(const char *cmd) {
    printf("Usage %s <path/to/cert.crt> <path/to/key.key>\n", cmd);
}

/* функция, реализующая специальную обработку IPC */
int serverBind(void) {
    int sock;                    /* дескриптор сокета */
    struct sockaddr_in server;   /* адрес сервера */
/* создание сокета  */
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Create socket failed");

        return sock;
    }
/* назначение адреса сокету  */
    bzero(&server, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_addr.s_addr = INADDR_ANY;
    server.sin_port = htons(PORT);
    if (bind(sock, (struct sockaddr *) &server, sizeof(server)) < 0) {
        perror("Cannot bind to port");

        return -1;
    }
/* переход к прослушиванию приходящих связей  */
    if (listen(sock, 5) < 0) {
        perror("Cannot listen socket");

        return -1;
    }

    return sock;
}

int passwordCallback(char *buf, int size, int rwflag, void *userdata) {
    strncpy(buf, (char *)userdata, size);
    buf[size - 1] = '\0';

    return (int)strlen(buf);
}

/*функция пpиема-пеpедачи           */
/* Выводит все строки, переданные клиентом */
bool serve(SSL *ssl)     /* дескриптор сокета  */
{
    unsigned int lbufres;          /* целое число в формате сети  */
    int lbuf;
    char buf[BUFFER_SIZE + 1];
    ssize_t ret;
    for (;;) {
        if ((ret = reads(ssl, &lbufres, sizeof lbufres)) < 0) {
            perror("Failed to read");
            return false;
        }

        // сокет закрыт удаленной стороной
        if (ret == 0) {
            break;
        }

        lbuf = ntohs(lbufres);
        if (lbuf > BUFFER_SIZE) {
            // Нельзя ронять сервер длинной строкой, завершим обработку только текущего запроса
            errno = EOVERFLOW;
            printf("Server: request too large: %d, but limit is %d\n", lbuf, BUFFER_SIZE);
            return false;
        }

        // пустая строка ничем не хуже любой другой
        if (lbuf == 0) {
            printf("Server: message=''\n");
            break;
        }

        // если строка не пустая, то читаем ее
        if ((ret = reads(ssl, &buf, lbuf)) < 0) {
            perror("Failed to read");
            return false;
        }

        // Дописывание null-байта теперь тут. Используем ret, а не lbuf,
        // пользователь мог отослать меньше данных, чем заявил
        buf[ret] = '\0';

        printf("Server: message='%s'\n", buf);
    }

    return true;
}
