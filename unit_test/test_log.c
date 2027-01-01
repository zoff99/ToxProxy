/*
 * test_log.c
 *
 * Tests for the log file: what is written, and that strange input does not
 * crash the log function.
 */
#include "toxproxy_test.h"

static bool test_log_levels(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    dbg(LOGLEVEL_ERROR, "an error %d", 1);
    dbg(LOGLEVEL_WARN, "a warning %s", "two");
    dbg(LOGLEVEL_INFO, "an info %d %d", 3, 4);
    dbg(LOGLEVEL_DEBUG, "a debug message");
    dbg(5, "another debug message");
    dbg(-1, "unknown level");

    T_ASSERT_TRUE(t_log_contains("[E] an error 1"), "error line");
    T_ASSERT_TRUE(t_log_contains("[W] a warning two"), "warning line");
    T_ASSERT_TRUE(t_log_contains("[I] an info 3 4"), "info line");
    T_ASSERT_TRUE(t_log_contains("[?] unknown level"), "unknown level line");
    // HINT: CURRENT_LOG_LEVEL is LOGLEVEL_INFO, so debug messages are not written
    T_ASSERT_FALSE(t_log_contains("a debug message"), "no debug line");
    T_ASSERT_FALSE(t_log_contains("another debug message"), "no debug line for level 5");

    t_env_stop();
    return true;
}

static bool test_log_empty_message(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    const char *no_message = NULL;
    const char *empty_message = "";

    dbg(LOGLEVEL_INFO, no_message);
    T_ASSERT_TRUE(t_log_contains(empty_log_message), "NULL message is replaced");
    dbg(LOGLEVEL_ERROR, empty_message);
    T_ASSERT_TRUE(t_log_contains("[E] empty log message received!"), "empty message is replaced");

    t_env_stop();
    return true;
}

static bool test_log_long_message(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    char long_text[5000];
    memset(long_text, 'y', sizeof(long_text) - 1);
    long_text[sizeof(long_text) - 1] = '\0';
    dbg(LOGLEVEL_INFO, "long:%s:end", long_text);
    T_ASSERT_TRUE(t_log_contains("yyyy:end"), "the whole long line is written");

    t_env_stop();
    return true;
}

static bool test_log_without_logfile(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    close_logfile();
    // HINT: these must not crash
    dbg(LOGLEVEL_ERROR, "nobody reads this");
    close_logfile();
    openLogFile();
    dbg(LOGLEVEL_INFO, "logfile is open again");
    T_ASSERT_TRUE(t_log_contains("logfile is open again"), "logfile works again");
    t_env_stop();
    return true;
}

static bool test_toxcore_log_callback(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    tox_log_cb__custom(NULL, TOX_LOG_LEVEL_TRACE, "file.c", 1, "func", "trace text", NULL);
    tox_log_cb__custom(NULL, TOX_LOG_LEVEL_DEBUG, "file.c", 2, "func", "debug text", NULL);
    tox_log_cb__custom(NULL, TOX_LOG_LEVEL_INFO, "file.c", 3, "func", "info text", NULL);
    tox_log_cb__custom(NULL, TOX_LOG_LEVEL_WARNING, "file.c", 4, "func", "warning text", NULL);
    tox_log_cb__custom(NULL, TOX_LOG_LEVEL_ERROR, "file.c", 5, "func", "error text", NULL);

    T_ASSERT_FALSE(t_log_contains("trace text"), "trace is a debug message, not written");
    T_ASSERT_FALSE(t_log_contains("debug text"), "debug is not written");
    T_ASSERT_TRUE(t_log_contains("[I] ToxCore LogMsg: [2] file.c:3 - func:info text"), "info");
    T_ASSERT_TRUE(t_log_contains("[W] ToxCore LogMsg: [3] file.c:4 - func:warning text"), "warning");
    T_ASSERT_TRUE(t_log_contains("[E] ToxCore LogMsg: [4] file.c:5 - func:error text"), "error");

    t_env_stop();
    return true;
}

static bool test_log_capabilities(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    log_capabilities();

    char expected[200];
    const unsigned long long capabilities = (unsigned long long)tox_self_get_capabilities();
    snprintf(expected, sizeof(expected), "toxcore capabilities: %llu (0x%llx)", capabilities, capabilities);
    T_ASSERT_TRUE(t_log_contains(expected), "the number of the capabilities");

    // HINT: every toxcore has at least this capability
    T_ASSERT_TRUE(t_log_contains("toxcore capability: bit 0 CAPABILITIES"), "name of bit 0");

    // HINT: the names in the log must fit to the bits that toxcore reports
    T_ASSERT_INT_EQ(t_log_contains("bit 1 MSGV2"), ((capabilities >> 1) & 1) == 1, "MSGV2");
    T_ASSERT_INT_EQ(t_log_contains("bit 7 MSGV2_CORRECT"), ((capabilities >> 7) & 1) == 1, "MSGV2_CORRECT");
    T_ASSERT_INT_EQ(t_log_contains("bit 8 MSGV2_REACTION"), ((capabilities >> 8) & 1) == 1, "MSGV2_REACTION");
    T_ASSERT_FALSE(t_log_contains("unknown"), "every capability of this toxcore has a name");

    t_env_stop();
    return true;
}

static bool test_log_from_two_threads(void);

static void *log_many_lines(void *arg)
{
    const char *name = (const char *)arg;

    for (int i = 0; i < 200; i++)
    {
        dbg(LOGLEVEL_INFO, "thread %s line %d", name, i);
    }

    return NULL;
}

/*
 * The main thread and the notification thread both write log lines.
 */
static bool test_log_from_two_threads(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    pthread_t thread;
    T_ASSERT_INT_EQ(pthread_create(&thread, NULL, log_many_lines, "B"), 0, "thread started");
    log_many_lines("A");
    pthread_join(thread, NULL);

    T_ASSERT_TRUE(t_log_contains("thread A line 199"), "last line of thread A");
    T_ASSERT_TRUE(t_log_contains("thread B line 199"), "last line of thread B");

    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("log");
    RUN_TEST(test_log_levels);
    RUN_TEST(test_log_empty_message);
    RUN_TEST(test_log_long_message);
    RUN_TEST(test_log_without_logfile);
    RUN_TEST(test_toxcore_log_callback);
    RUN_TEST(test_log_capabilities);
    RUN_TEST(test_log_from_two_threads);
    SUITE_END();
    return test_summary("log");
}
