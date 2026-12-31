/*
 * test_files.c
 *
 * Tests for reading and writing files: the Tox savedata (the identity of the
 * proxy), the legacy master file and the small helper functions.
 * A file that can not be read or written must never crash the proxy.
 */
#include "toxproxy_test.h"

static void write_test_file(const char *path, const char *content, size_t size)
{
    FILE *f = fopen(path, "wb");

    if (f != NULL)
    {
        fwrite(content, size, 1, f);
        fclose(f);
    }
}

static bool test_file_exists(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    T_ASSERT_FALSE(file_exists("no_such_file.txt"), "missing file");
    write_test_file("a.txt", "x", 1);
    T_ASSERT_TRUE(file_exists("a.txt"), "existing file");
    T_ASSERT_TRUE(file_exists(save_dir), "a directory exists too");
    t_env_stop();
    return true;
}

static bool test_read_whole_file(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    size_t size = 777;

    T_ASSERT_PTR_NULL(read_whole_file("no_such_file.txt", &size), "missing file");
    T_ASSERT_INT_EQ(size, 777, "size untouched on error");

    write_test_file("empty.txt", "", 0);
    T_ASSERT_PTR_NULL(read_whole_file("empty.txt", &size), "an empty file has no content");

    T_ASSERT_PTR_NULL(read_whole_file(save_dir, &size), "a directory is no file");

    // HINT: a NULL byte in the middle is kept, and 1 more NULL byte is added at the end
    write_test_file("data.bin", "ab\0cd", 5);
    uint8_t *data = read_whole_file("data.bin", &size);
    T_ASSERT_PTR_NOT_NULL(data, "file was read");
    T_ASSERT_INT_EQ(size, 5, "size of the file");
    T_ASSERT_MEM_EQ(data, "ab\0cd", 5, "content of the file");
    T_ASSERT_INT_EQ(data[5], 0, "NULL terminator after the content");
    free(data);

    t_env_stop();
    return true;
}

static bool test_write_whole_file(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    const uint8_t content[4] = {1, 2, 3, 4};

    T_ASSERT_TRUE(write_whole_file("out.bin", content, sizeof(content)), "write a file");
    size_t size = 0;
    uint8_t *data = read_whole_file("out.bin", &size);
    T_ASSERT_PTR_NOT_NULL(data, "read it back");
    T_ASSERT_INT_EQ(size, 4, "size");
    T_ASSERT_MEM_EQ(data, content, 4, "content");
    free(data);

    T_ASSERT_FALSE(write_whole_file("no_such_dir/out.bin", content, sizeof(content)), "directory is missing");
    T_ASSERT_FALSE(write_whole_file(save_dir, content, sizeof(content)), "path is a directory");

    write_text_file("text.txt", "hello");
    char *text = (char *)read_whole_file("text.txt", &size);
    T_ASSERT_PTR_NOT_NULL(text, "text file was written");
    T_ASSERT_STR_EQ(text, "hello", "text content");
    free(text);
    // HINT: this must not crash
    write_text_file("no_such_dir/text.txt", "hello");

    t_env_stop();
    return true;
}

static bool test_savedata_is_written(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    T_ASSERT_FALSE(file_exists(savedata_filename), "no savedata yet");

    updateToxSavedata(t_tox);
    T_ASSERT_TRUE(file_exists(savedata_filename), "savedata written");
    T_ASSERT_FALSE(file_exists(savedata_tmp_filename), "temporary file is gone");

    size_t size = 0;
    uint8_t *data = read_whole_file(savedata_filename, &size);
    T_ASSERT_PTR_NOT_NULL(data, "savedata can be read");
    T_ASSERT_INT_EQ(size, tox_get_savedata_size(t_tox), "size is the size that tox reports");
    free(data);

    t_env_stop();
    return true;
}

static bool test_savedata_write_error_keeps_old_file(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    updateToxSavedata(t_tox);
    size_t size_before = 0;
    uint8_t *before = read_whole_file(savedata_filename, &size_before);
    T_ASSERT_PTR_NOT_NULL(before, "savedata written");

    // HINT: a directory with the name of the temporary file makes the writing fail
    mkdir(savedata_tmp_filename, S_IRWXU);
    updateToxSavedata(t_tox);
    T_ASSERT_TRUE(t_log_contains("could not write savedata file"), "error is in the log");

    size_t size_after = 0;
    uint8_t *after = read_whole_file(savedata_filename, &size_after);
    T_ASSERT_PTR_NOT_NULL(after, "old savedata is still there");
    T_ASSERT_INT_EQ(size_after, size_before, "old savedata has the same size");
    T_ASSERT_MEM_EQ(after, before, size_before, "old savedata is unchanged");
    free(before);
    free(after);

    t_env_stop();
    return true;
}

static bool test_open_tox_unreadable_savedata(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: the savedata "file" exists, but it can not be read. openTox() must not
    //       go on with a new ToxID then, because that would overwrite the file later
    mkdir(savedata_filename, S_IRWXU);
    T_ASSERT_PTR_NULL(openTox(), "no Tox without the savedata");
    T_ASSERT_TRUE(t_log_contains("could not read savedata file"), "error is in the log");

    t_env_stop();
    return true;
}

static bool test_open_tox_broken_savedata(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    write_test_file(savedata_filename, "this is not a tox savedata file", 31);
    T_ASSERT_PTR_NULL(openTox(), "no Tox with broken savedata");
    t_env_stop();
    return true;
}

/*
 * return: true if this computer can create IPv6 sockets. openTox() needs that.
 */
static bool have_ipv6(void)
{
    const int fd = socket(AF_INET6, SOCK_DGRAM, 0);

    if (fd < 0)
    {
        return false;
    }

    close(fd);
    return true;
}

static bool test_open_tox_keeps_identity(void)
{
    if (!have_ipv6())
    {
        printf("         (skipped: no IPv6 on this computer)\n");
        return true;
    }

    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: first start: no savedata, a new ToxID is made
    Tox *tox1 = openTox();
    T_ASSERT_PTR_NOT_NULL(tox1, "first start");
    uint8_t address1[TOX_ADDRESS_SIZE];
    tox_self_get_address(tox1, address1);
    updateToxSavedata(tox1);
    tox_utils_kill(tox1);

    // HINT: second start: the savedata is loaded, so the ToxID is the same
    Tox *tox2 = openTox();
    T_ASSERT_PTR_NOT_NULL(tox2, "second start");
    uint8_t address2[TOX_ADDRESS_SIZE];
    tox_self_get_address(tox2, address2);
    tox_utils_kill(tox2);
    T_ASSERT_MEM_EQ(address2, address1, TOX_ADDRESS_SIZE, "same ToxID after a restart");

    // HINT: Tor mode also works with the same savedata
    use_tor = 1;
    Tox *tox3 = openTox();
    use_tor = 0;
    T_ASSERT_PTR_NOT_NULL(tox3, "start in Tor mode");
    tox_utils_kill(tox3);

    t_env_stop();
    return true;
}

static bool test_migrate_legacy_masterfile(void)
{
    const char *key = "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD";
    T_ASSERT_TRUE(t_env_start(), "test environment");

    // HINT: no legacy file: nothing happens
    migrate_legacy_masterfile();
    T_ASSERT_FALSE(is_master(key), "no master yet");

    // HINT: an empty legacy file is not used and not deleted
    write_test_file(legacy_masterpubkey_filename, "", 0);
    migrate_legacy_masterfile();
    T_ASSERT_TRUE(file_exists(legacy_masterpubkey_filename), "empty file stays");
    T_ASSERT_FALSE(is_master(key), "still no master");

    // HINT: the old file had a newline after the key
    char content[200];
    snprintf(content, sizeof(content), "%s\n", key);
    write_test_file(legacy_masterpubkey_filename, content, strlen(content));
    migrate_legacy_masterfile();
    T_ASSERT_FALSE(file_exists(legacy_masterpubkey_filename), "legacy file is deleted");
    T_ASSERT_TRUE(is_master(key), "key from the file is the master now");

    t_env_stop();
    return true;
}

static bool test_check_current_directory(void)
{
    T_ASSERT_TRUE(t_env_start(), "test environment");
    // HINT: the test directory is readable and writable, so this comes back
    T_ASSERT_INT_EQ(t_exit_code_of(check_current_directory_writeable), 99, "directory is ok");
    t_env_stop();
    return true;
}

int main(void)
{
    TEST_SUITE("files");
    RUN_TEST(test_file_exists);
    RUN_TEST(test_read_whole_file);
    RUN_TEST(test_write_whole_file);
    RUN_TEST(test_savedata_is_written);
    RUN_TEST(test_savedata_write_error_keeps_old_file);
    RUN_TEST(test_open_tox_unreadable_savedata);
    RUN_TEST(test_open_tox_broken_savedata);
    RUN_TEST(test_open_tox_keeps_identity);
    RUN_TEST(test_migrate_legacy_masterfile);
    RUN_TEST(test_check_current_directory);
    SUITE_END();
    return test_summary("files");
}
