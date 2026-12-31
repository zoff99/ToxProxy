/*
 * A fake libcurl for the unit tests.
 *
 * The unit tests must not send real push notifications over the network. So
 * this header is found instead of the real <curl/curl.h>, and no request ever
 * leaves the computer. A test decides how the fake "push server" answers:
 *
 *   fake_curl_http_code       the HTTP status code of the answer (200, 429, ...)
 *   fake_curl_perform_result  CURLE_OK, or an error like CURLE_COULDNT_CONNECT
 *   fake_curl_fail_init       1 -> curl_easy_init() returns NULL
 *   fake_curl_answer          the text that the "server" sends back
 *   fake_curl_answer_repeat   how often that text is sent (to make long answers)
 *
 * and it can look at what ToxProxy did:
 *
 *   fake_curl_get_request_count()   number of requests so far
 *   fake_curl_last_url              the URL of the last request
 *   fake_curl_open_handles          handles and header lists that were not freed
 *
 * Only what ToxProxy.c uses from libcurl is here.
 */
#ifndef FAKE_CURL_H
#define FAKE_CURL_H

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int CURLcode;
#define CURLE_OK 0
#define CURLE_COULDNT_CONNECT 7

typedef enum
{
    CURLOPT_POSTFIELDS,
    CURLOPT_URL,
    CURLOPT_USERAGENT,
    CURLOPT_HTTPHEADER,
    CURLOPT_WRITEFUNCTION,
    CURLOPT_WRITEDATA,
    CURLOPT_SSL_OPTIONS,
    CURLOPT_SSL_VERIFYPEER,
} CURLoption;

typedef enum
{
    CURLINFO_RESPONSE_CODE,
} CURLINFO;

#define CURL_GLOBAL_ALL 0
#define CURLSSLOPT_NATIVE_CA 0

typedef size_t fake_curl_write_func(void *ptr, size_t size, size_t nmemb, void *userdata);

typedef struct CURL
{
    char url[1000];
    fake_curl_write_func *write_func;
    void *write_data;
} CURL;

struct curl_slist
{
    struct curl_slist *next;
};

// ---- set by the tests ----
static long fake_curl_http_code = 200;
static CURLcode fake_curl_perform_result = CURLE_OK;
static int fake_curl_fail_init = 0;
static const char *fake_curl_answer = "ok";
static int fake_curl_answer_repeat = 1;

// ---- read by the tests ----
static char fake_curl_last_url[1000];
static int fake_curl_open_handles = 0;

// HINT: the notification thread makes the requests, while the test thread reads the counter
static pthread_mutex_t fake_curl_mutex = PTHREAD_MUTEX_INITIALIZER;
static int fake_curl_request_count = 0;

static int fake_curl_get_request_count(void)
{
    pthread_mutex_lock(&fake_curl_mutex);
    const int count = fake_curl_request_count;
    pthread_mutex_unlock(&fake_curl_mutex);
    return count;
}

static void fake_curl_reset(void)
{
    pthread_mutex_lock(&fake_curl_mutex);
    fake_curl_request_count = 0;
    fake_curl_open_handles = 0;
    fake_curl_last_url[0] = '\0';
    pthread_mutex_unlock(&fake_curl_mutex);
    fake_curl_http_code = 200;
    fake_curl_perform_result = CURLE_OK;
    fake_curl_fail_init = 0;
    fake_curl_answer = "ok";
    fake_curl_answer_repeat = 1;
}

static CURLcode curl_global_init(long flags)
{
    (void)flags;
    return CURLE_OK;
}

static void curl_global_cleanup(void)
{
}

static char *curl_version(void)
{
    return "fake libcurl for unit tests";
}

static const char *curl_easy_strerror(CURLcode code)
{
    if (code == CURLE_OK)
    {
        return "no error";
    }

    return "fake error";
}

static CURL *curl_easy_init(void)
{
    if (fake_curl_fail_init)
    {
        return NULL;
    }

    CURL *curl = calloc(1, sizeof(CURL));
    if (curl != NULL)
    {
        pthread_mutex_lock(&fake_curl_mutex);
        fake_curl_open_handles++;
        pthread_mutex_unlock(&fake_curl_mutex);
    }
    return curl;
}

static void curl_easy_cleanup(CURL *curl)
{
    if (curl != NULL)
    {
        pthread_mutex_lock(&fake_curl_mutex);
        fake_curl_open_handles--;
        pthread_mutex_unlock(&fake_curl_mutex);
        free(curl);
    }
}

static CURLcode curl_easy_setopt(CURL *curl, CURLoption option, ...)
{
    va_list ap;
    va_start(ap, option);

    if (option == CURLOPT_URL)
    {
        snprintf(curl->url, sizeof(curl->url), "%s", va_arg(ap, const char *));
    }
    else if (option == CURLOPT_WRITEFUNCTION)
    {
        curl->write_func = va_arg(ap, fake_curl_write_func *);
    }
    else if (option == CURLOPT_WRITEDATA)
    {
        curl->write_data = va_arg(ap, void *);
    }

    va_end(ap);
    return CURLE_OK;
}

static CURLcode curl_easy_perform(CURL *curl)
{
    pthread_mutex_lock(&fake_curl_mutex);
    fake_curl_request_count++;
    snprintf(fake_curl_last_url, sizeof(fake_curl_last_url), "%s", curl->url);
    pthread_mutex_unlock(&fake_curl_mutex);

    if (fake_curl_perform_result != CURLE_OK)
    {
        return fake_curl_perform_result;
    }

    if (curl->write_func != NULL)
    {
        for (int i = 0; i < fake_curl_answer_repeat; i++)
        {
            char part[200];
            snprintf(part, sizeof(part), "%s", fake_curl_answer);
            curl->write_func(part, 1, strlen(part), curl->write_data);
        }
    }

    return CURLE_OK;
}

static CURLcode curl_easy_getinfo(CURL *curl, CURLINFO info, ...)
{
    (void)curl;
    va_list ap;
    va_start(ap, info);

    if (info == CURLINFO_RESPONSE_CODE)
    {
        long *http_code = va_arg(ap, long *);
        *http_code = fake_curl_http_code;
    }

    va_end(ap);
    return CURLE_OK;
}

static struct curl_slist *curl_slist_append(struct curl_slist *list, const char *text)
{
    (void)text;
    struct curl_slist *item = calloc(1, sizeof(struct curl_slist));
    if (item == NULL)
    {
        return list;
    }

    pthread_mutex_lock(&fake_curl_mutex);
    fake_curl_open_handles++;
    pthread_mutex_unlock(&fake_curl_mutex);
    item->next = list;
    return item;
}

static void curl_slist_free_all(struct curl_slist *list)
{
    while (list != NULL)
    {
        struct curl_slist *next = list->next;
        free(list);
        pthread_mutex_lock(&fake_curl_mutex);
        fake_curl_open_handles--;
        pthread_mutex_unlock(&fake_curl_mutex);
        list = next;
    }
}

#endif /* FAKE_CURL_H */
