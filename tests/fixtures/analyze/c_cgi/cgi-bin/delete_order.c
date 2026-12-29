#include <stdlib.h>
#include <string.h>
#include <libpq-fe.h>

/* Legacy order admin: no authentication check anywhere in this program. */
int main(void)
{
    const char *method = getenv("REQUEST_METHOD");
    const char *query = getenv("QUERY_STRING");
    if (strcmp(method, "DELETE") == 0 && strstr(query, "id=")) {
        PQexec(conn, "DELETE FROM orders WHERE id = 7");
    }
    return 0;
}
