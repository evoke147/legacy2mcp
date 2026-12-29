#include <stdlib.h>
#include <string.h>
#include <libpq-fe.h>

int main(void)
{
    const char *method = getenv("REQUEST_METHOD");
    if (strcmp(method, "GET") == 0) {
        PQexec(conn, "SELECT id, total FROM orders ORDER BY id");
    }
    return 0;
}
