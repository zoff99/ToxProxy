/*
 * test_push.c
 *
 * Tests for the push notifications, that wake up the app of the master.
 * A notification thread sends them with libcurl. Here libcurl is replaced by
 * a fake (see fake_curl/curl/curl.h), so no request leaves the computer and
 * the test decides what the "push server" answers.
 */
#include "toxproxy_test.h"

#define TOKEN "https://push.example/abc"

static int get_need_send_notification(void)
{
    pthread_mutex_lock(&notification_mutex);
    const int value = need_send_notification;
    pthread_mutex_unlock(&notification_mutex);
    return value;
}

/*
 * Wait until the fake push server got at least "count" requests, but not longer than "max_ms".
 *
 * return: true if the requests came in time
 */
static bool wait_for_requests(int count, int max_ms)
{
    for (int waited = 0; waited < max_ms; waited += 50)
    {
        if (fake_curl_get_request_count() >= count)
        {
            return true;
        }

        usleep_usec(50 * 1000);
    }

    return (fake_curl_get_request_count() >= count);
}

static bool start_with_token(const char *token)
{
    if (!t_env_start())
    {
        return false;
    }

    add_token(token);
    read_token_from_db();
    return (NOTIFICATION__device_token != NULL);
}

static bool test_answer_buffer_is_limited(void)
{
    struct push_answer answer;
    CLEAR(answer);
    char part[600];
    memset(part, 'p', sizeof(part));

    // HINT: the function always tells libcurl that it took everything, but keeps only PUSH_ANSWER_MAX_LEN bytes
    T_ASSERT_INT_EQ(curl_writefunc(part, 1, sizeof(part), &answer), 600, "first part");
    T_ASSERT_INT_EQ(answer.len, 600, "600 bytes kept");
    T_ASSERT_INT_EQ(curl_writefunc(part, 1, sizeof(part), &answer), 600, "second part");
    T_ASSERT_INT_EQ(answer.len, PUSH_ANSWER_MAX_LEN, "buffer is full");
    T_ASSERT_INT_EQ(curl_writefunc(part, 1, sizeof(part), &answer), 600, "third part");
    T_ASSERT_INT_EQ(answer.len, PUSH_ANSWER_MAX_LEN, "buffer stays full");
    T_ASSERT_INT_EQ(strlen(answer.text), PUSH_ANSWER_MAX_LEN, "text ends with a NULL terminator");
    T_ASSERT_INT_EQ(curl_writefunc(part, 1, 0, &answer), 0, "empty part");
    return true;
}

static bool test_request_results(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    fake_curl_http_code = 200;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "HTTP 200");
    T_ASSERT_STR_EQ(fake_curl_last_url, TOKEN, "the request goes to the token URL");
    fake_curl_http_code = 201;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "HTTP 201");
    fake_curl_http_code = 429;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_BACK_OFF, "HTTP 429 Too Many Requests");
    // HINT: other errors are not tried again, or the push server may be spammed
    fake_curl_http_code = 500;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "HTTP 500");
    fake_curl_http_code = 404;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "HTTP 404");
    fake_curl_http_code = 199;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "HTTP 199");

    fake_curl_perform_result = CURLE_COULDNT_CONNECT;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_RETRY, "server can not be reached");
    fake_curl_perform_result = CURLE_OK;

    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 7, "7 requests were made");
    fake_curl_fail_init = 1;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_RETRY, "libcurl can not start");
    fake_curl_fail_init = 0;
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 7, "no request without libcurl");

    T_ASSERT_INT_EQ(fake_curl_open_handles, 0, "everything from libcurl was freed, also after errors");

    t_env_stop();
    return true;
}

static bool test_long_answer_of_server(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: 100 parts of 150 bytes is much more than the answer buffer holds
    fake_curl_answer = "012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789"
                       "012345678901234567890123456789012345678901234567890123456789";
    fake_curl_answer_repeat = 100;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "long answer");
    fake_curl_http_code = 500;
    T_ASSERT_INT_EQ(send_push_request(TOKEN), PUSH_RESULT_DONE, "long error answer");
    T_ASSERT_INT_EQ(fake_curl_open_handles, 0, "everything from libcurl was freed");

    t_env_stop();
    return true;
}

static bool test_ping_needs_a_token(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    T_ASSERT_PTR_NULL(copy_device_token(), "no token yet");
    ping_push_service();
    T_ASSERT_INT_EQ(get_need_send_notification(), 0, "without a token no push is wanted");

    add_token(TOKEN);
    read_token_from_db();
    char *copy = copy_device_token();
    T_ASSERT_PTR_NOT_NULL(copy, "copy of the token");
    T_ASSERT_STR_EQ(copy, TOKEN, "copy has the same text");
    T_ASSERT_TRUE(copy != NOTIFICATION__device_token, "it is a copy, not the same buffer");
    free(copy);

    ping_push_service();
    T_ASSERT_INT_EQ(get_need_send_notification(), 1, "with a token a push is wanted");

    t_env_stop();
    return true;
}

static bool test_ping_only_if_master_offline(void)
{
    T_ASSERT_TRUE(start_with_token(TOKEN), "test environment");

    masterIsOnline = true;
    ping_push_service_if_master_offline("test");
    T_ASSERT_INT_EQ(get_need_send_notification(), 0, "master is online: no push");

    masterIsOnline = false;
    ping_push_service_if_master_offline("test");
    T_ASSERT_INT_EQ(get_need_send_notification(), 1, "master is offline: push");

    t_env_stop();
    return true;
}

static bool test_thread_sends_one_push(void)
{
    T_ASSERT_TRUE(start_with_token(TOKEN), "test environment");
    start_notification_thread();
    T_ASSERT_TRUE(notification_thread_is_running, "thread is running");

    // HINT: nothing is sent before somebody asks for a push
    usleep_usec(700 * 1000);
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 0, "no request yet");

    ping_push_service();
    T_ASSERT_TRUE(wait_for_requests(1, 5000), "the thread sends the push");

    // HINT: after the answer of the server, the push is done and not sent again
    usleep_usec(1300 * 1000);
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 1, "exactly 1 request");
    T_ASSERT_INT_EQ(get_need_send_notification(), 0, "push is done");

    // HINT: the next ping sends the next push
    ping_push_service();
    T_ASSERT_TRUE(wait_for_requests(2, 5000), "second push");

    stop_notification_thread();
    T_ASSERT_FALSE(notification_thread_is_running, "thread has stopped");
    T_ASSERT_INT_EQ(fake_curl_open_handles, 0, "everything from libcurl was freed");
    T_ASSERT_TRUE(t_log_contains("Notification:Clean thread exit!"), "thread has ended cleanly");

    t_env_stop();
    return true;
}

static bool test_thread_ignores_token_without_https(void)
{
    // HINT: only "https://" URLs are used, so that a token can never point to a local file or another protocol
    T_ASSERT_TRUE(start_with_token("http://push.example/abc"), "test environment");
    start_notification_thread();
    ping_push_service();
    usleep_usec(1300 * 1000);
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 0, "no request for a http:// token");
    stop_notification_thread();
    t_env_stop();

    T_ASSERT_TRUE(start_with_token("file:///etc/passwd"), "test environment");
    start_notification_thread();
    ping_push_service();
    usleep_usec(1300 * 1000);
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 0, "no request for a file:// token");
    stop_notification_thread();
    t_env_stop();
    return true;
}

static bool test_thread_backs_off_after_429(void)
{
    T_ASSERT_TRUE(start_with_token(TOKEN), "test environment");
    fake_curl_http_code = 429;
    start_notification_thread();
    ping_push_service();
    T_ASSERT_TRUE(wait_for_requests(1, 5000), "first request");

    // HINT: the server said "too many requests". the next try is 2 hours later, not 500 ms later
    usleep_usec(1800 * 1000);
    T_ASSERT_INT_EQ(fake_curl_get_request_count(), 1, "no more requests while backing off");
    T_ASSERT_INT_EQ(get_need_send_notification(), 1, "the push is still wanted");

    // HINT: stopping must not wait for the 2 hours
    const uint64_t before = current_time_monotonic_app();
    stop_notification_thread();
    T_ASSERT_TRUE((current_time_monotonic_app() - before) < 3000, "the thread stops quickly while backing off");

    t_env_stop();
    return true;
}

static bool test_thread_retries_when_server_is_down(void)
{
    T_ASSERT_TRUE(start_with_token(TOKEN), "test environment");
    fake_curl_perform_result = CURLE_COULDNT_CONNECT;
    start_notification_thread();
    ping_push_service();
    T_ASSERT_TRUE(wait_for_requests(3, 6000), "the request is tried again and again");
    T_ASSERT_INT_EQ(get_need_send_notification(), 1, "the push is still wanted");
    stop_notification_thread();
    T_ASSERT_INT_EQ(fake_curl_open_handles, 0, "everything from libcurl was freed after the errors");
    t_env_stop();
    return true;
}

static bool test_token_is_replaced_while_thread_runs(void)
{
    T_ASSERT_TRUE(start_with_token(TOKEN), "test environment");
    fake_curl_perform_result = CURLE_COULDNT_CONNECT;
    start_notification_thread();
    ping_push_service();

    // HINT: the master sends a new token while the thread uses the old one. the old one must not be freed too early
    for (int i = 0; i < 300; i++)
    {
        char token[100];
        snprintf(token, sizeof(token), "https://push.example/token_number_%d", i);
        add_token(token);
        read_token_from_db();
        ping_push_service();
    }

    T_ASSERT_TRUE(wait_for_requests(1, 5000), "requests were made");
    stop_notification_thread();
    T_ASSERT_STR_EQ(NOTIFICATION__device_token, "https://push.example/token_number_299", "the last token is used");

    t_env_stop();
    return true;
}

static bool test_stop_without_start(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    // HINT: when the thread could not be started, stopping must not wait for it
    stop_notification_thread();
    stop_notification_thread();
    T_ASSERT_FALSE(notification_thread_is_running, "no thread");
    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("push notifications");
    RUN_TEST(test_answer_buffer_is_limited);
    RUN_TEST(test_request_results);
    RUN_TEST(test_long_answer_of_server);
    RUN_TEST(test_ping_needs_a_token);
    RUN_TEST(test_ping_only_if_master_offline);
    RUN_TEST(test_thread_sends_one_push);
    RUN_TEST(test_thread_ignores_token_without_https);
    RUN_TEST(test_thread_backs_off_after_429);
    RUN_TEST(test_thread_retries_when_server_is_down);
    RUN_TEST(test_token_is_replaced_while_thread_runs);
    RUN_TEST(test_stop_without_start);
    SUITE_END();
    return test_summary("push notifications");
}
