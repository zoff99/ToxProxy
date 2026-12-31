/*
 * test_hex.c
 *
 * Tests for the small helper functions that convert between bytes and hex
 * text. Public keys, group ids and whole messages go through these functions,
 * so they must never write outside of their buffers.
 */
#include "toxproxy_test.h"

static bool test_hex_digit_value(void)
{
    T_ASSERT_INT_EQ(hex_digit_value('0'), 0, "0");
    T_ASSERT_INT_EQ(hex_digit_value('9'), 9, "9");
    T_ASSERT_INT_EQ(hex_digit_value('a'), 10, "a");
    T_ASSERT_INT_EQ(hex_digit_value('f'), 15, "f");
    T_ASSERT_INT_EQ(hex_digit_value('A'), 10, "A");
    T_ASSERT_INT_EQ(hex_digit_value('F'), 15, "F");
    T_ASSERT_INT_EQ(hex_digit_value('g'), -1, "g is no hex digit");
    T_ASSERT_INT_EQ(hex_digit_value('G'), -1, "G is no hex digit");
    T_ASSERT_INT_EQ(hex_digit_value(' '), -1, "space is no hex digit");
    T_ASSERT_INT_EQ(hex_digit_value('\0'), -1, "NULL byte is no hex digit");
    T_ASSERT_INT_EQ(hex_digit_value((char)0xff), -1, "byte 255 is no hex digit");
    return true;
}

static bool test_hex_to_bin_ok(void)
{
    uint8_t bin[4];
    const uint8_t expected[4] = {0x00, 0x1f, 0xa0, 0xff};

    CLEAR(bin);
    T_ASSERT_TRUE(hex_to_bin("001fa0ff", 8, bin, sizeof(bin)), "lowercase hex");
    T_ASSERT_MEM_EQ(bin, expected, 4, "lowercase bytes");

    CLEAR(bin);
    T_ASSERT_TRUE(hex_to_bin("001FA0FF", 8, bin, sizeof(bin)), "uppercase hex");
    T_ASSERT_MEM_EQ(bin, expected, 4, "uppercase bytes");

    CLEAR(bin);
    T_ASSERT_TRUE(hex_to_bin("001fA0Ff", 8, bin, sizeof(bin)), "mixed case hex");
    T_ASSERT_MEM_EQ(bin, expected, 4, "mixed case bytes");
    return true;
}

static bool test_hex_to_bin_wrong_length(void)
{
    // HINT: the buffer has guard bytes behind the 4 bytes that may be written
    uint8_t bin[8];
    memset(bin, 0x55, sizeof(bin));

    T_ASSERT_FALSE(hex_to_bin("001fa0", 6, bin, 4), "hex too short");
    T_ASSERT_FALSE(hex_to_bin("001fa0ff00", 10, bin, 4), "hex too long");
    T_ASSERT_FALSE(hex_to_bin("001fa0f", 7, bin, 4), "odd number of digits");
    T_ASSERT_FALSE(hex_to_bin("", 0, bin, 4), "empty hex");
    T_ASSERT_FALSE(hex_to_bin("", 0, bin, 0), "nothing to convert");

    for (size_t i = 0; i < sizeof(bin); i++)
    {
        T_ASSERT_INT_EQ(bin[i], 0x55, "nothing may be written when the length is wrong");
    }

    return true;
}

static bool test_hex_to_bin_bad_digits(void)
{
    uint8_t bin[4];
    T_ASSERT_FALSE(hex_to_bin("001fa0fg", 8, bin, sizeof(bin)), "g at the end");
    T_ASSERT_FALSE(hex_to_bin("x01fa0ff", 8, bin, sizeof(bin)), "x at the start");
    T_ASSERT_FALSE(hex_to_bin("00 1a0ff", 8, bin, sizeof(bin)), "space inside");
    T_ASSERT_FALSE(hex_to_bin("0x1fa0ff", 8, bin, sizeof(bin)), "0x prefix");
    T_ASSERT_FALSE(hex_to_bin("-01fa0ff", 8, bin, sizeof(bin)), "minus sign");
    return true;
}

static bool test_hex_to_bin_null(void)
{
    uint8_t bin[4];
    T_ASSERT_FALSE(hex_to_bin(NULL, 8, bin, sizeof(bin)), "NULL hex");
    T_ASSERT_FALSE(hex_to_bin("001fa0ff", 8, NULL, 4), "NULL bin");
    return true;
}

static bool test_bin2uphex_ok(void)
{
    const uint8_t bin[4] = {0x00, 0x1f, 0xa0, 0xff};
    char hex[9];
    memset(hex, 'x', sizeof(hex));
    bin2upHex(bin, 4, hex, sizeof(hex));
    T_ASSERT_STR_EQ(hex, "001FA0FF", "uppercase hex with NULL terminator");

    // HINT: a bigger buffer is fine
    char big[20];
    memset(big, 'x', sizeof(big));
    bin2upHex(bin, 4, big, sizeof(big));
    T_ASSERT_STR_EQ(big, "001FA0FF", "bigger buffer");

    // HINT: zero bytes give an empty string
    char one[1];
    one[0] = 'x';
    bin2upHex(bin, 0, one, sizeof(one));
    T_ASSERT_STR_EQ(one, "", "no bytes");
    return true;
}

static bool test_bin2uphex_buffer_too_small(void)
{
    const uint8_t bin[4] = {0x00, 0x1f, 0xa0, 0xff};

    // HINT: 8 hex digits need 9 bytes. with 8 bytes nothing may be written, except an empty string
    char hex[10];
    memset(hex, 'x', sizeof(hex));
    bin2upHex(bin, 4, hex, 8);
    T_ASSERT_INT_EQ(hex[0], '\0', "empty string when the buffer is too small");
    T_ASSERT_INT_EQ(hex[1], 'x', "byte 1 untouched");
    T_ASSERT_INT_EQ(hex[8], 'x', "byte 8 untouched");

    // HINT: these must not crash
    memset(hex, 'x', sizeof(hex));
    bin2upHex(bin, 4, hex, 0);
    T_ASSERT_INT_EQ(hex[0], 'x', "size 0: nothing written");
    bin2upHex(bin, 4, NULL, 9);
    bin2upHex(NULL, 4, hex, sizeof(hex));
    T_ASSERT_INT_EQ(hex[0], '\0', "NULL bin: empty string");
    return true;
}

static bool test_hex_round_trip(void)
{
    uint8_t bin[TOX_PUBLIC_KEY_SIZE];
    uint8_t bin2[TOX_PUBLIC_KEY_SIZE];
    char hex[T_PK_HEX_LEN + 1];

    for (size_t i = 0; i < sizeof(bin); i++)
    {
        bin[i] = (uint8_t)(i * 9);
    }

    bin2upHex(bin, sizeof(bin), hex, sizeof(hex));
    T_ASSERT_INT_EQ(strlen(hex), T_PK_HEX_LEN, "hex length of a public key");
    T_ASSERT_TRUE(hex_to_bin(hex, strlen(hex), bin2, sizeof(bin2)), "convert back");
    T_ASSERT_MEM_EQ(bin2, bin, sizeof(bin), "same bytes after converting back");
    return true;
}

static bool test_bin_to_hex_csb(void)
{
    const uint8_t bin[3] = {0xde, 0xad, 0x01};
    csorma_s *text = bin_to_hex_csb(bin, sizeof(bin));
    T_ASSERT_PTR_NOT_NULL(text, "string created");
    T_ASSERT_STR_EQ(text->s, "DEAD01", "hex text");
    T_ASSERT_INT_EQ(text->l, 6, "length");
    csorma_str_free(text);

    csorma_s *empty = bin_to_hex_csb(bin, 0);
    T_ASSERT_PTR_NOT_NULL(empty, "empty string created");
    T_ASSERT_INT_EQ(empty->l, 0, "empty length");
    csorma_str_free(empty);

    // HINT: a big message does not use the stack
    const size_t big_size = 200000;
    uint8_t *big = calloc(1, big_size);
    T_ASSERT_PTR_NOT_NULL(big, "memory for the big message");
    csorma_s *big_text = bin_to_hex_csb(big, big_size);
    T_ASSERT_PTR_NOT_NULL(big_text, "big string created");
    T_ASSERT_INT_EQ(big_text->l, big_size * 2, "big length");
    csorma_str_free(big_text);
    free(big);
    return true;
}

static bool test_xnet_pack(void)
{
    uint8_t bytes[4];
    CLEAR(bytes);
    T_ASSERT_INT_EQ(xnet_pack_u16(bytes, 0x1234), 2, "2 bytes written");
    T_ASSERT_INT_EQ(bytes[0], 0x12, "high byte first");
    T_ASSERT_INT_EQ(bytes[1], 0x34, "low byte second");

    T_ASSERT_INT_EQ(xnet_pack_u32(bytes, 0xa1b2c3d4), 4, "4 bytes written");
    const uint8_t expected[4] = {0xa1, 0xb2, 0xc3, 0xd4};
    T_ASSERT_MEM_EQ(bytes, expected, 4, "big endian");
    return true;
}

int main(void)
{
    TEST_SUITE("hex conversion");
    RUN_TEST(test_hex_digit_value);
    RUN_TEST(test_hex_to_bin_ok);
    RUN_TEST(test_hex_to_bin_wrong_length);
    RUN_TEST(test_hex_to_bin_bad_digits);
    RUN_TEST(test_hex_to_bin_null);
    RUN_TEST(test_bin2uphex_ok);
    RUN_TEST(test_bin2uphex_buffer_too_small);
    RUN_TEST(test_hex_round_trip);
    RUN_TEST(test_bin_to_hex_csb);
    RUN_TEST(test_xnet_pack);
    SUITE_END();
    return test_summary("hex conversion");
}
