#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <mysql.h>

static void notify_billing(void)
{
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/charge");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
    curl_easy_perform(curl);
}

int main(void)
{
    const char *method = getenv("REQUEST_METHOD");
    const char *length = getenv("CONTENT_LENGTH");
    if (strcmp(method, "POST") == 0 && length) {
        mysql_query(db, "UPDATE accounts SET balance = balance - 10 WHERE id = 7");
        notify_billing();
    }
    return 0;
}
