
#ifdef ENCRYPT_CSORMA
# include "sqlcipher/sqlite3.h"
#else
# include "sqlite/sqlite3.h"
#endif
#include "csorma.h"
#include "logger.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef UNUSED
#elif defined(__GNUC__)
# define UNUSED(x) UNUSED_ ## x __attribute__((unused))
#elif defined(__LCLINT__)
# define UNUSED(x) /*@unused@*/ x
#else
# define UNUSED(x) x
#endif

// HINT: shared by all open databases, so it is initialized only once here
pthread_mutex_t __sorma_global_last_inserted_rowid___mutex = PTHREAD_MUTEX_INITIALIZER;
const char* BINDVAR_TYPE_NAME[] = { "Int", "Long", "String", "Boolean" };
static OrmaDatabase_schema_upgrade_callback *OrmaDatabase_self_schema_upgrade_callback = NULL;
// HINT: lock this to read or write OrmaDatabase_self_schema_upgrade_callback
static pthread_mutex_t schema_upgrade_callback_mutex = PTHREAD_MUTEX_INITIALIZER;

csorma_s *csorma_str2_build(const char *b1)
{
    if (b1 == NULL)
    {
        return NULL;
    }
    const size_t full_len = strlen(b1);
    // HINT: the length is stored in 32 bits, and we need 1 more byte for the NULL terminator
    if (full_len >= UINT32_MAX)
    {
        CSORMA_LOGGER_ERROR("string is too long");
        return NULL;
    }
    const uint32_t b1_len = (uint32_t)full_len;
    csorma_s *out = calloc(1, sizeof(csorma_s));
    if (out == NULL)
    {
        return NULL;
    }
    out->s = calloc(1, b1_len + 1);
    if (out->s == NULL)
    {
        free(out);
        return NULL;
    }

    CSORMA_LOGGER_DEBUG("001:%d %p", b1_len, b1);
    memcpy(out->s, b1, b1_len);
    out->l = b1_len;
    out->cur = out->s + b1_len;
    out->n = 1;
    return out;
}

csorma_s *csorma_str_build(const char *b1, const uint32_t b1_len)
{
    // FIX: guard against NULL b1.
    // memcpy(out->s, NULL, n) with n > 0 is undefined behavior and
    // causes a segfault. Return NULL to indicate failure, matching
    // the behavior of csorma_str2_build(NULL).
    if (b1 == NULL)
    {
        return NULL;
    }

    // HINT: b1_len + 1 would wrap around to 0
    if (b1_len == UINT32_MAX)
    {
        CSORMA_LOGGER_ERROR("string is too long");
        return NULL;
    }

    csorma_s *out = calloc(1, sizeof(csorma_s));
    if (out == NULL)
    {
        return NULL;
    }
    out->s = calloc(1, b1_len + 1);
    if (out->s == NULL)
    {
        free(out);
        return NULL;
    }
    CSORMA_LOGGER_DEBUG("002:%d %p", b1_len, b1);
    memcpy(out->s, b1, b1_len);
    // HINT: set the length (this is without NULL terminator)
    out->l = b1_len;
    // HINT: set the new "current" end position
    out->cur = out->s + b1_len;
    // HINT: we have a NULL terminator at the end of the new string
    out->n = 1;
    return out;
}

csorma_s *csorma_str_con2(csorma_s *out, csorma_s *append)
{
    if (append == NULL)
    {
        return out;
    }

    if (out == NULL)
    {
        out = calloc(1, sizeof(csorma_s));
        if (out == NULL)
        {
            return NULL;
        }
    }

    // HINT: when a part is incomplete, then the whole string is incomplete
    if (append->failed != 0)
    {
        out->failed = 1;
    }

    return csorma_str_con(out, (const char *)append->s, append->l);
}

csorma_s *csorma_str_con_space(csorma_s *out)
{
    return csorma_str_con(out, (const char *)" ", 1);
}

csorma_s *csorma_str_int32t(csorma_s *out, const int32_t append_i)
{
    // HINT: INT32_MAX = 2147483647
    //       INT32_MIN = (-2147483647 - 1)
    //       so we need at least 11 chars for text representation
    //       we use 15 just in case
    const int max_int32_char_len = 15;
    char s[max_int32_char_len + 1];
    // clear 's' with NULL bytes
    memset(s, 0, (max_int32_char_len + 1));
    snprintf(s, max_int32_char_len, "%d", append_i);
    csorma_s *result = csorma_str_con(out, (const char *)s, strlen(s));
    return result;
}

csorma_s *csorma_str_con(csorma_s *out, const char *b1, const uint32_t b1_len)
{
    if (out == NULL)
    {
        out = calloc(1, sizeof(csorma_s));
        if (out == NULL)
        {
            return NULL;
        }
    }

    // FIX: guard against NULL b1.
    // memcpy(dst, NULL, n) with n > 0 is undefined behavior and
    // causes a segfault. If b1 is NULL there is nothing to append,
    // so return the string unchanged.
    if (b1 == NULL)
    {
        return out;
    }

    // HINT: out->l + b1_len + 1 must fit into 32 bits, or it would wrap around
    if (b1_len >= (UINT32_MAX - out->l))
    {
        CSORMA_LOGGER_ERROR("string would get too long");
        out->failed = 1;
        return out;
    }

    // HINT: use a new buffer and free the old one last, because `b1` can point into the old one
    uint8_t *new_s = calloc(1, (size_t)out->l + b1_len + 1);
    if (new_s == NULL)
    {
        CSORMA_LOGGER_ERROR("out of memory, returning original data");
        out->failed = 1;
        return out;  /* original data preserved */
    }
    if (out->s != NULL)
    {
        memcpy(new_s, out->s, out->l);
    }
    CSORMA_LOGGER_DEBUG("%d %p", b1_len, b1);
    // HINT: add the new string `b1` at the end
    memcpy(new_s + out->l, b1, b1_len);
    free(out->s);
    out->s = new_s;
    // HINT: set the "current" end position
    out->cur = out->s + out->l;
    // HINT: set the new length (this is without NULL terminator)
    out->l = out->l + b1_len;
    // HINT: set the new "current" end position
    out->cur = out->cur + b1_len;
    // HINT: we have a NULL terminator at the end of the new string
    out->n = 1;
    return out;
}

void csorma_str_free(csorma_s *s)
{
    if (s == NULL)
    {
        return;
    }
    free(s->s);
    free(s);
}

/*
 * returns true  when the string exists and is complete
 *         false when it is NULL, or when some text could not be added to it
 */
bool csorma_str_is_ok(const csorma_s *s)
{
    if (s == NULL)
    {
        return false;
    }
    if (s->s == NULL)
    {
        return false;
    }
    if (s->failed != 0)
    {
        return false;
    }
    return true;
}

void bindvar_dump(OrmaBindvars *b, int32_t offset)
{
    if (b == NULL)
    {
        CSORMA_LOGGER_ERROR("bindvar: empty");
        return;
    }

    if (b->items == 0)
    {
        CSORMA_LOGGER_ERROR("bindvar: has zero items");
        return;
    }

    CSORMA_LOGGER_ALWAYS("bindvar: count=%d", b->items);
    /*
    unsigned char *x = (unsigned char *)b->b;
    int size = (sizeof(OrmaBindvar) * b->items);
    printf("bytes=%d\n", size);
    for (int i = 0; i < size; i++)
    {
        printf("%02X ", *x);
        x = x + 1;
    }
    printf("\n");
    */

    OrmaBindvar *b_cur = b->b;
    for (int i=0;i<b->items;i++)
    {
        if (b_cur->s == NULL)
        {
            CSORMA_LOGGER_ALWAYS("bindvar: ?%d(number)=%ld", i+offset, b_cur->n);
        }
        else
        {
            CSORMA_LOGGER_ALWAYS("bindvar: ?%d(string)=%s", i+offset, b_cur->s->s);
        }
        b_cur++;
    }
}

OrmaBindvars *bindvar_init(OrmaBindvars *b)
{
    if (b == NULL)
    {
        // HINT: calloc sets items to 0 and b to NULL. returns NULL when out of memory (but still make it explicit below. for clarity)
        b = calloc(1, sizeof(OrmaBindvars));
        if (b == NULL)
        {
            return NULL;
        }
        b->items = 0;
        b->b = NULL;
    }
    return b;
}

void bindvar_free(OrmaBindvars *b)
{
    if (b == NULL)
    {
        return;
    }

    if (b->items == 0)
    {
        free(b);
        return;
    }

    OrmaBindvar *b_cur = b->b;
    for (int i=0;i<b->items;i++)
    {
        if (b_cur->t == BINDVAR_TYPE_String)
        {
            csorma_str_free(b_cur->s);
        }
        b_cur++;
    }
    free(b->b);
    free(b);
}

/*
 * make room for one more item at the end.
 * returns the new (zeroed) item, or NULL when out of memory. then `b` is unchanged.
 * the caller must increase b->items.
 */
static OrmaBindvar *bindvar_grow(OrmaBindvars *b)
{
    size_t new_size = sizeof(OrmaBindvar) * ((size_t)b->items + 1);
    OrmaBindvar *new_b = realloc(b->b, new_size);
    if (new_b == NULL)
    {
        CSORMA_LOGGER_ERROR("bindvar: out of memory");
        return NULL;
    }
    b->b = new_b;

    OrmaBindvar *new_item = new_b + b->items;
    memset(new_item, 0, sizeof(OrmaBindvar));
    return new_item;
}

// HINT: takes ownership of `s`. if it can not be added, then `s` is freed here
OrmaBindvars *bindvar_add_s(OrmaBindvars *b, csorma_s *s)
{
    b = bindvar_init(b);
    if (b == NULL)
    {
        csorma_str_free(s);
        return NULL;
    }

    OrmaBindvar *tmp = bindvar_grow(b);
    if (tmp == NULL)
    {
        csorma_str_free(s);
        return b;
    }

    // HINT: add the csorma string here
    tmp->s = s;
    tmp->t = BINDVAR_TYPE_String;

    b->items++;

    return b;
}

OrmaBindvars *bindvar_add_n(OrmaBindvars *b, int64_t n, const BINDVAR_TYPE t)
{
    b = bindvar_init(b);
    if (b == NULL)
    {
        return NULL;
    }

    OrmaBindvar *tmp = bindvar_grow(b);
    if (tmp == NULL)
    {
        return b;
    }

    // HINT: add the number here
    tmp->n = n;
    tmp->t = t;

    b->items++;

    return b;
}

void bindvar_to_stmt(sqlite3_stmt *stmt, int32_t bindvar_idx, const BINDVAR_TYPE bt,
        const int32_t int_value, const int64_t int64_value, const csorma_s *str_value)
{
    if (bt == BINDVAR_TYPE_Long)
    {
        sqlite3_bind_int64(stmt, bindvar_idx, int64_value);
        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%ld", BINDVAR_TYPE_NAME[bt], bindvar_idx, int64_value); }
    }
    else if (bt == BINDVAR_TYPE_Int)
    {
        sqlite3_bind_int(stmt, bindvar_idx, int_value);
        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], bindvar_idx, int_value); }
    }
    else if (bt == BINDVAR_TYPE_Boolean)
    {
        sqlite3_bind_int(stmt, bindvar_idx, (bool)int_value);
        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], bindvar_idx, (bool)int_value); }
    }
    else if (bt == BINDVAR_TYPE_String)
    {
        if (str_value == NULL) {
            sqlite3_bind_text(stmt, bindvar_idx, NULL, 0, SQLITE_STATIC);
            if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d is NULL", BINDVAR_TYPE_NAME[bt], bindvar_idx); }
        } else {
            sqlite3_bind_text(stmt, bindvar_idx, (const char *)str_value->s,
                str_value->l, SQLITE_STATIC);
            if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%s", BINDVAR_TYPE_NAME[bt], bindvar_idx, (const char *)str_value->s); }
        }
    }
}

void bind_all_set_bindvars(sqlite3_stmt *stmt, const OrmaBindvars *bind_set_vars)
{
    // HINT: bind all "SET" bindvars
    if (bind_set_vars != NULL)
    {
        if ((bind_set_vars->b != NULL) && (bind_set_vars->items > 0))
        {
            OrmaBindvar *b_cur = bind_set_vars->b;
            for(int i=0;i<bind_set_vars->items;i++)
            {
                BINDVAR_TYPE bt = b_cur->t;
                CSORMA_LOGGER_DEBUG("binding(type:%d) %d", bt, i + __BINDVAR_OFFSET_SET);
                if (bt == BINDVAR_TYPE_Int)
                {
                    sqlite3_bind_int(stmt, i + __BINDVAR_OFFSET_SET, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_SET, (int32_t)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_Long)
                {
                    sqlite3_bind_int64(stmt, i + __BINDVAR_OFFSET_SET, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_SET, (int64_t)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_Boolean)
                {
                    sqlite3_bind_int(stmt, i + __BINDVAR_OFFSET_SET, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_SET, (bool)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_String)
                {
                    if (b_cur->s == NULL) {
                        sqlite3_bind_text(stmt, i + __BINDVAR_OFFSET_SET, NULL, 0, SQLITE_STATIC);
                        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d is NULL", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_SET); }
                    } else {
                        sqlite3_bind_text(stmt, i + __BINDVAR_OFFSET_SET, (const char *)b_cur->s->s,
                                b_cur->s->l, SQLITE_STATIC);
                        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%s", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_SET, (const char *)b_cur->s->s); }
                    }
                }
                b_cur++;
            }
        }
    }
}

void bind_all_where_bindvars(sqlite3_stmt *stmt, const OrmaBindvars *bind_where_vars)
{
    // HINT: bind all "WHERE" bindvars
    if (bind_where_vars != NULL)
    {
        if ((bind_where_vars->b != NULL) && (bind_where_vars->items > 0))
        {
            OrmaBindvar *b_cur = bind_where_vars->b;
            for(int i=0;i<bind_where_vars->items;i++)
            {
                BINDVAR_TYPE bt = b_cur->t;
                CSORMA_LOGGER_DEBUG("binding(type:%d) %d", bt, i + __BINDVAR_OFFSET_WHERE);
                if (bt == BINDVAR_TYPE_Int)
                {
                    sqlite3_bind_int(stmt, i + __BINDVAR_OFFSET_WHERE, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_WHERE, (int32_t)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_Long)
                {
                    sqlite3_bind_int64(stmt, i + __BINDVAR_OFFSET_WHERE, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_WHERE, (int64_t)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_Boolean)
                {
                    sqlite3_bind_int(stmt, i + __BINDVAR_OFFSET_WHERE, b_cur->n);
                    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%d", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_WHERE, (bool)b_cur->n); }
                }
                else if (bt == BINDVAR_TYPE_String)
                {
                    if (b_cur->s == NULL) {
                        sqlite3_bind_text(stmt, i + __BINDVAR_OFFSET_WHERE, NULL, 0, SQLITE_STATIC);
                        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d is NULL", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_WHERE); }
                    } else {
                        sqlite3_bind_text(stmt, i + __BINDVAR_OFFSET_WHERE, (const char *)b_cur->s->s,
                                b_cur->s->l, SQLITE_STATIC);
                        if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("binding(type:%s) %d=%s", BINDVAR_TYPE_NAME[bt], i + __BINDVAR_OFFSET_WHERE, (const char *)b_cur->s->s); }
                    }
                }
                b_cur++;
            }
        }
    }
}

// HINT: when a bindvar could not be added, then the SQL text must not be used
static void mark_sql_if_bindvar_missing(csorma_s *sql, const OrmaBindvars *bind_vars, const int64_t items_before)
{
    if (bind_vars->items == items_before)
    {
        sql->failed = 1;
    }
}

void bind_to_set_sql_int(csorma_s *sql_set, OrmaBindvars *bind_set_vars, const char *static_text,
                        int64_t value_int_any, const BINDVAR_TYPE bt)
{
    if ((sql_set == NULL) || (bind_set_vars == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        return;
    }

    const int64_t items_before = bind_set_vars->items;
    sql_set = csorma_str_con(sql_set, static_text, strlen(static_text));
    sql_set = csorma_str_int32t(sql_set, __BINDVAR_OFFSET_SET + bind_set_vars->items);
    sql_set = csorma_str_con_space(sql_set);
    if (bt == BINDVAR_TYPE_Long)
    {
        bind_set_vars = bindvar_add_n(bind_set_vars, value_int_any, BINDVAR_TYPE_Long);
    }
    else if (bt == BINDVAR_TYPE_Int)
    {
        bind_set_vars = bindvar_add_n(bind_set_vars, (int32_t)value_int_any, BINDVAR_TYPE_Int);
    }
    else if (bt == BINDVAR_TYPE_Boolean)
    {
        bind_set_vars = bindvar_add_n(bind_set_vars, (bool)value_int_any, BINDVAR_TYPE_Boolean);
    }
    mark_sql_if_bindvar_missing(sql_set, bind_set_vars, items_before);
}

void bind_to_set_sql_string(csorma_s *sql_set, OrmaBindvars *bind_set_vars, const char *static_text,
                        csorma_s *value_str, const BINDVAR_TYPE UNUSED(bt))
{
    if ((sql_set == NULL) || (bind_set_vars == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        // HINT: this function owns `value_str`, so do not leak it
        csorma_str_free(value_str);
        return;
    }

    const int64_t items_before = bind_set_vars->items;
    sql_set = csorma_str_con(sql_set, static_text, strlen(static_text));
    sql_set = csorma_str_int32t(sql_set, __BINDVAR_OFFSET_SET + bind_set_vars->items);
    sql_set = csorma_str_con_space(sql_set);
    bind_set_vars = bindvar_add_s(bind_set_vars, value_str);
    mark_sql_if_bindvar_missing(sql_set, bind_set_vars, items_before);
}

void add_to_orderby_asc_sql(csorma_s *sql_orderby, const char *column_name, const bool asc)
{
    if ((sql_orderby == NULL) || (column_name == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        return;
    }

    if (sql_orderby->l == 0)
    {
        const char* st1 = " order by ";
        sql_orderby = csorma_str_con(sql_orderby, st1, strlen(st1));
    }
    else
    {
        const char* st2 = " , ";
        sql_orderby = csorma_str_con(sql_orderby, st2, strlen(st2));
    }
    sql_orderby = csorma_str_con(sql_orderby, column_name, strlen(column_name));
    sql_orderby = csorma_str_con_space(sql_orderby);
    if (asc)
    {
        const char* st3 = " ASC ";
        sql_orderby = csorma_str_con(sql_orderby, st3, strlen(st3));
    }
    else
    {
        const char* st4 = " DESC ";
        sql_orderby = csorma_str_con(sql_orderby, st4, strlen(st4));
    }
}

void bind_to_where_sql_int(csorma_s *sql_where, OrmaBindvars *bind_where_vars, const char *static_text,
                        int64_t value_int_any, const BINDVAR_TYPE bt, const char* static_post_text)
{
    if ((sql_where == NULL) || (bind_where_vars == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        return;
    }

    const int64_t items_before = bind_where_vars->items;
    sql_where = csorma_str_con(sql_where, static_text, strlen(static_text));
    sql_where = csorma_str_int32t(sql_where, __BINDVAR_OFFSET_WHERE + bind_where_vars->items);
    sql_where = csorma_str_con_space(sql_where);
    sql_where = csorma_str_con(sql_where, static_post_text, strlen(static_post_text));
    if (bt == BINDVAR_TYPE_Long)
    {
        bind_where_vars = bindvar_add_n(bind_where_vars, value_int_any, BINDVAR_TYPE_Long);
    }
    else if (bt == BINDVAR_TYPE_Int)
    {
        bind_where_vars = bindvar_add_n(bind_where_vars, (int32_t)value_int_any, BINDVAR_TYPE_Int);
    }
    else if (bt == BINDVAR_TYPE_Boolean)
    {
        bind_where_vars = bindvar_add_n(bind_where_vars, (bool)value_int_any, BINDVAR_TYPE_Boolean);
    }
    mark_sql_if_bindvar_missing(sql_where, bind_where_vars, items_before);
}

void bind_to_where_sql_string(csorma_s *sql_where, OrmaBindvars *bind_where_vars, const char *static_text,
                        csorma_s *value_str, const BINDVAR_TYPE UNUSED(bt), const char* static_post_text)
{
    if ((sql_where == NULL) || (bind_where_vars == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        // HINT: this function owns `value_str`, so do not leak it
        csorma_str_free(value_str);
        return;
    }

    const int64_t items_before = bind_where_vars->items;
    sql_where = csorma_str_con(sql_where, static_text, strlen(static_text));
    sql_where = csorma_str_int32t(sql_where, __BINDVAR_OFFSET_WHERE + bind_where_vars->items);
    sql_where = csorma_str_con_space(sql_where);
    sql_where = csorma_str_con(sql_where, static_post_text, strlen(static_post_text));
    bind_where_vars = bindvar_add_s(bind_where_vars, value_str);
    mark_sql_if_bindvar_missing(sql_where, bind_where_vars, items_before);
}

void add_to_where_sql_string(csorma_s *sql_where, const char *static_text)
{
    if ((sql_where == NULL) || (static_text == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        return;
    }

    sql_where = csorma_str_con(sql_where, static_text, strlen(static_text));
}

static uint8_t* str_buf_concat(const uint8_t *b1, const uint32_t b1_len, const uint8_t *b2, const uint32_t b2_len)
{
    if (((b1 == NULL) && (b1_len > 0)) || ((b2 == NULL) && (b2_len > 0)))
    {
        return NULL;
    }
    // HINT: b1_len + b2_len + 1 must fit into 32 bits, or it would wrap around
    if (b2_len >= (UINT32_MAX - b1_len))
    {
        return NULL;
    }
    uint8_t *out = calloc(1, (size_t)b1_len + b2_len + 1);
    if (out == NULL)
    {
        return NULL;
    }
    if (b1_len > 0)
    {
        memcpy(out, b1, b1_len);
    }
    if (b2_len > 0)
    {
        memcpy(out + b1_len, b2, b2_len);
    }
    return out;
}

void OrmaDatabase_lock_lastrowid_mutex(void)
{
    CSORMA_LOGGER_DEBUG("trying to lock lastrowid mutex");
    pthread_mutex_lock(&__sorma_global_last_inserted_rowid___mutex);
    CSORMA_LOGGER_DEBUG("mutex lastrowid locked");
}

void OrmaDatabase_unlock_lastrowid_mutex(void)
{
    CSORMA_LOGGER_DEBUG("trying to UN-lock lastrowid mutex");
    pthread_mutex_unlock(&__sorma_global_last_inserted_rowid___mutex);
    CSORMA_LOGGER_DEBUG("mutex lastrowid UN-locked");
}

OrmaDatabase* OrmaDatabase_init(const uint8_t *directory_name, const uint32_t directory_name_len, 
                                const uint8_t *file_name, const uint32_t file_name_len)
{
    const uint8_t *db_file_with_path = str_buf_concat(directory_name, directory_name_len, file_name, file_name_len);
    if (db_file_with_path == NULL)
    {
        CSORMA_LOGGER_ERROR("error building path buffer");
        return NULL;
    }
    sqlite3 *db = NULL;
    int rc = sqlite3_open((const char*)db_file_with_path, &db);
    free((void *)db_file_with_path);
    if (rc != SQLITE_OK) {
        CSORMA_LOGGER_ERROR("cannot open database: %s", sqlite3_errmsg(db));
        sqlite3_close(db);
        return NULL;
    }
    CSORMA_LOGGER_DEBUG("creating database");
    OrmaDatabase *o = (OrmaDatabase*)calloc(1, sizeof(OrmaDatabase));
    if (o == NULL)
    {
        CSORMA_LOGGER_ERROR("out of memory");
        sqlite3_close(db);
        return NULL;
    }

    // FIX: set a busy timeout so concurrent access retries instead of
    // failing immediately with SQLITE_BUSY. Without this, any concurrent
    // read/write on the same database file fails instantly.
    sqlite3_busy_timeout(db, 3000); /* wait up to 3 seconds on lock */

    CSORMA_LOGGER_DEBUG("database created");
    o->db = db;
    CSORMA_LOGGER_DEBUG("o->db: %p db: %p", o->db, db);
    o->user_data = NULL;

    return o;
}

/*
 * returns SQLITE_OK when setting the "key" was ok (this does NOT mean that the "key" was correct, just that the setting of it was OK)
 *         CSORMA_GENERIC_RESULT_ERROR when csorma was not compiled with encryption
 *         any other value when setting the "key" did NOT work
 *
 *         If you specify an incorrect key, you will not get an error message right away.
 *         But the first time you try to access the database you will get an SQLITE_NOTADB error with a message
 *         of "file is encrypted or is not a database".
 *
 */
int OrmaDatabase_key(OrmaDatabase *o, const uint8_t *key, const uint32_t key_len)
{
#ifdef ENCRYPT_CSORMA
    if ((o == NULL) || (o->db == NULL) || (key == NULL))
    {
        CSORMA_LOGGER_ERROR("NULL pointer given");
        return CSORMA_GENERIC_RESULT_ERROR;
    }
    int result = sqlite3_key(o->db, key, key_len);
    return result;
#else
    // HINT: to get rid of unused var warning
    (void)o;
    (void)key;
    (void)key_len;
    return CSORMA_GENERIC_RESULT_ERROR;
#endif
}

CSORMA_GENERIC_RESULT OrmaDatabase_set_wal_mode(OrmaDatabase *o, const bool use_wal)
{
    if (use_wal) {
        // HINT: turn on WAL mode. this will persist also when you close and reopen the DB
        return OrmaDatabase_run_multi_sql(o, (const uint8_t *)"PRAGMA journal_mode = WAL;");
    } else {
        // HINT: turn off WAL mode. this will persist also when you close and reopen the DB
        return OrmaDatabase_run_multi_sql(o, (const uint8_t *)"PRAGMA journal_mode = DELETE;");
    }
}

void OrmaDatabase_shutdown(OrmaDatabase *o)
{
    if (o == NULL)
    {
        CSORMA_LOGGER_INFO("database already shutdown");
        return;
    }
    CSORMA_LOGGER_DEBUG("closing database");
    // HINT: with open statements sqlite3_close() fails and leaks. sqlite3_close_v2() waits for them.
    sqlite3_close_v2(o->db);
    CSORMA_LOGGER_DEBUG("database closed");
    o->db = NULL;
    o->user_data = NULL;
    CSORMA_LOGGER_DEBUG("freeing buffer");
    free(o);
    CSORMA_LOGGER_DEBUG("buffer freed");
    o = NULL;
}

CSORMA_GENERIC_RESULT OrmaDatabase_run_multi_sql(const OrmaDatabase *o, const uint8_t *sqltxt)
{
    if (o == NULL)
    {
        CSORMA_LOGGER_ERROR("database struct is NULL");
        return CSORMA_GENERIC_RESULT_ERROR;
    }
    if (o->db == NULL)
    {
        CSORMA_LOGGER_DEBUG("database handle is NULL");
        return CSORMA_GENERIC_RESULT_ERROR;
    }

    char *err_msg = NULL;
    int rc = sqlite3_exec(o->db, (const char*)sqltxt, 0, 0, &err_msg);

    if (rc != SQLITE_OK ) {
        CSORMA_LOGGER_DEBUG("SQL error: %s", err_msg);
        sqlite3_free(err_msg);        
    } else {
        CSORMA_LOGGER_DEBUG("SQL executed successfully");
        return CSORMA_GENERIC_RESULT_OK;
    }

    return CSORMA_GENERIC_RESULT_ERROR;
}


int64_t OrmaDatabase_run_sql_int64(const OrmaDatabase *o, const uint8_t *sqltxt)
{
    if ((o == NULL) || (o->db == NULL))
    {
        CSORMA_LOGGER_ERROR("database is NULL");
        return 0;
    }

    int64_t result = 0;
    sqlite3_stmt *res = NULL;
    csorma_s *sql_txt = csorma_str2_build((const char *)sqltxt);
    if (sql_txt == NULL)
    {
        CSORMA_LOGGER_ERROR("SQL text is NULL or out of memory");
        return 0;
    }
    if (CSORMA_TRACE) { CSORMA_LOGGER_ALWAYS("%s", sql_txt->s); }

    int rc = sqlite3_prepare_v2(o->db, (const char *)sql_txt->s, -1, &res, 0);
    CSORMA_LOGGER_DEBUG("rc=%d", rc);
    CSORMA_LOGGER_DEBUG("err=%s", sqlite3_errmsg(o->db));

    if (rc != SQLITE_OK)
    {
        CSORMA_LOGGER_ERROR("execute err=%s", sqlite3_errmsg(o->db));
    }

    int step;
    uint64_t row_count = 0;
    while (1 == 1)
    {
        step = sqlite3_step(res);
        CSORMA_LOGGER_DEBUG("step=%d", step);
        if (step == SQLITE_ROW)
        {
            row_count++;
            CSORMA_LOGGER_DEBUG("row found #%lu", row_count);
            int result_colum_count = sqlite3_column_count(res);
            CSORMA_LOGGER_DEBUG("result_colum_count=%d", result_colum_count);
            result = sqlite3_column_int64(res, 0); // HINT: we get the first column, whatever the name
        }
        else if (step == SQLITE_BUSY)
        {
            continue;
        }
        else if (step == SQLITE_DONE)
        {
            CSORMA_LOGGER_DEBUG("select finished");
            break;
        }
        else
        {
            CSORMA_LOGGER_ERROR("some error occured");
            break;
        }
    }
    CSORMA_LOGGER_DEBUG("sqlite3_finalize");
    sqlite3_finalize(res);
    csorma_str_free(sql_txt);
    return result;
}


void OrmaDatabase_set_schema_upgrade_callback(OrmaDatabase_schema_upgrade_callback *schema_upgrade_callback)
{
    pthread_mutex_lock(&schema_upgrade_callback_mutex);
    OrmaDatabase_self_schema_upgrade_callback = schema_upgrade_callback;
    pthread_mutex_unlock(&schema_upgrade_callback_mutex);
}

static OrmaDatabase_schema_upgrade_callback *get_schema_upgrade_callback(void)
{
    pthread_mutex_lock(&schema_upgrade_callback_mutex);
    OrmaDatabase_schema_upgrade_callback *callback = OrmaDatabase_self_schema_upgrade_callback;
    pthread_mutex_unlock(&schema_upgrade_callback_mutex);
    return callback;
}

static uint32_t get_current_db_version(const OrmaDatabase *o)
{
    if (o == NULL)
    {
        CSORMA_LOGGER_ERROR("database struct is NULL");
        return 0;
    }
    if (o->db == NULL)
    {
        CSORMA_LOGGER_DEBUG("database handle is NULL");
        return 0;
    }

    uint32_t ret = 0;
    int64_t cur_schema_version = OrmaDatabase_run_sql_int64(o, (const uint8_t *)"select db_version from orma_schema order by db_version desc limit 1;");
    ret = (uint32_t)cur_schema_version; // we shrink it down here. TODO: look for a better solution in the future?
    CSORMA_LOGGER_INFO("current db schema version is: %d", ret);
    return ret;
}

static void create_orma_version_schema_table(const OrmaDatabase *o)
{
    // HINT: we are trying to be clever here to save us a check
    OrmaDatabase_run_multi_sql(o, (const uint8_t *)"CREATE TABLE IF NOT EXISTS orma_schema (db_version INTEGER NOT NULL);");
    OrmaDatabase_run_multi_sql(o, (const uint8_t *)"INSERT INTO orma_schema(db_version) SELECT 0 WHERE NOT EXISTS(SELECT 1 FROM orma_schema WHERE db_version > -1);");
}

static void set_new_db_version(const OrmaDatabase *o, int new_version)
{
    csorma_s *out = csorma_str2_build("update orma_schema set db_version='");
    out = csorma_str_int32t(out, new_version);
    const char *end_part = "';";
    out = csorma_str_con(out, end_part, strlen(end_part));
    if (csorma_str_is_ok(out))
    {
        OrmaDatabase_run_multi_sql(o, out->s);
    }
    else
    {
        CSORMA_LOGGER_ERROR("out of memory, DB version not updated");
    }
    csorma_str_free(out);
}

void OrmaDatabase_do_schema_upgrade(const OrmaDatabase *o, uint32_t target_schema_version)
{
    // HINT: we only create it, if its not already existing
    create_orma_version_schema_table(o);
    uint32_t THIS_DB_SCHEMA_VERSION = target_schema_version;
    uint32_t current_db_schema_version = get_current_db_version(o);
    if ((current_db_schema_version == 0) && (THIS_DB_SCHEMA_VERSION == 0))
    {
        CSORMA_LOGGER_WARNING("current_db_schema_version and THIS_DB_SCHEMA_VERSION are both 0, this is not allowed!");
    }
    if (current_db_schema_version < THIS_DB_SCHEMA_VERSION)
    {
        for (uint32_t cur=current_db_schema_version;cur<THIS_DB_SCHEMA_VERSION;cur++)
        {
            CSORMA_LOGGER_INFO("calling schema upgrade callback function for %d -> %d", (int)cur, (int)(cur + 1));
            // HINT: use a local copy, another thread could change the global one at any time
            OrmaDatabase_schema_upgrade_callback *callback = get_schema_upgrade_callback();
            if (callback != NULL)
            {
                callback(cur, (cur + 1));
            }
        }
    }
    set_new_db_version(o, THIS_DB_SCHEMA_VERSION);
}

const char *csorma_get_sqlite_version(void)
{
    return sqlite3_libversion();
}

const char *csorma_get_version(void)
{
#if defined(__SANITIZE_ADDRESS__)
    return csorma_global_version_asan_string;
#else
    return csorma_global_version_string;
#endif
}

const char *csorma_get_sqlcipher_version(void)
{
#ifdef ENCRYPT_CSORMA
    // TODO: have not found a way to get the version per function call. without crash or using `free` somewhere.
    //       so this is now updated by hand.

    // !! the hex code in the next line is used by the 'download_sqlcipher_amalgamation.sh' to find this line and update the version string !!
    return "4.22.0 community"; // DO NOT REMOVE THIS: 0x0ffca123459837347ca6c5a8
#else
    return "0.0.0";
#endif
}

static int rs_find_column_idx(sqlite3_stmt *res, const char *column_name)
{
    // FIX: guard against NULL column_name.
    // strlen(NULL) is undefined behavior and would crash.
    if (column_name == NULL)
    {
        CSORMA_LOGGER_DEBUG("column_name is NULL");
        return -1;
    }

    int result_colum_count = sqlite3_column_count(res);
    CSORMA_LOGGER_DEBUG("result_colum_count=%d", result_colum_count);
    for (int i=0;i<result_colum_count;i++)
    {
        const char *col_name;
        col_name = sqlite3_column_name(res, i);
        if (col_name != NULL)
        {
            // FIX: use strcmp for EXACT match instead of strncmp with
            // strlen(column_name). The original code:
            //   strncmp(col_name, column_name, strlen(column_name)) == 0
            // was a PREFIX match, meaning searching for "id" would
            // incorrectly match a column named "id_extra" because
            // "id" is a prefix of "id_extra".
            // strcmp compares the full length of both strings, so
            // "id" will only match "id", not "id_extra".
            if (strcmp(col_name, column_name) == 0)
            {
                CSORMA_LOGGER_DEBUG("column found #%d %s", i, col_name);
                return i;
            }
        }
    }
    // HINT: return -1 on error
    return -1;
}

int64_t __rs_getLong(sqlite3_stmt *res, const char *column_name)
{
    return sqlite3_column_int64(res, rs_find_column_idx(res, column_name));
}

csorma_s* __rs_getString(sqlite3_stmt *res, const char *column_name)
{
    csorma_s *out = NULL;
    const unsigned char* result = sqlite3_column_text(res, rs_find_column_idx(res, column_name));
    if (result == NULL)
    {
        CSORMA_LOGGER_DEBUG("null string found");
        out = csorma_str2_build("");
    }
    else
    {
        CSORMA_LOGGER_DEBUG("string len=%d", strlen((const char *)result));
        out = csorma_str2_build((const char *)result);
    }
    return out;
}

int32_t __rs_getInt(sqlite3_stmt *res, const char *column_name)
{
    return sqlite3_column_int(res, rs_find_column_idx(res, column_name));
}

bool __rs_getBoolean(sqlite3_stmt *res, const char *column_name)
{
    bool ret = false;
    int tmp = sqlite3_column_int(res, rs_find_column_idx(res, column_name));
    /*
     * we use the (hopefully std C) definition of bool:
     *                     0 -> false
     * any other "int" value -> true
     */
    if (tmp != 0)
    {
        ret = true;
    }
    return ret;
}

#ifdef __cplusplus
}  // extern "C"
#endif
