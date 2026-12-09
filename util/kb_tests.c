/* SPDX-FileCopyrightText: 2019-2025 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "kb.c"

#include <cgreen/assertions.h>
#include <cgreen/cgreen.h>
#include <cgreen/constraint_syntax_helpers.h>
#include <cgreen/internal/c_assertions.h>
#include <cgreen/mocks.h>

#define TCP "tcp://"

typedef __typeof__ (redisCommand (NULL, "")) reply_t;

static int fake_redis_connection;
static unsigned int hexists_seen;

static redisReply *
make_reply (int type)
{
  redisReply *rep;

  rep = calloc (1, sizeof (*rep));
  rep->type = type;

  return rep;
}

reply_t
redisCommand (redisContext *ctx, const char *format, ...)
{
  redisReply *rep;

  (void) ctx;

  rep = calloc (1, sizeof (*rep));

  if (format[0] == 'C')
    {
      rep->type = REDIS_REPLY_ARRAY;
      rep->elements = 2;
      rep->element = calloc (2, sizeof (*rep->element));
      rep->element[0] = make_reply (REDIS_REPLY_STRING);
      rep->element[0]->str = strdup ("databases");
      rep->element[1] = make_reply (REDIS_REPLY_STRING);
      rep->element[1]->str = strdup ("3");
    }
  else if (format[0] == 'H')
    {
      rep->type = REDIS_REPLY_INTEGER;
      hexists_seen++;
      rep->integer = hexists_seen == 1 ? 1 : 0;
    }
  else
    rep->type = REDIS_REPLY_INTEGER;

  return (reply_t) rep;
}

void
freeReplyObject (void *reply)
{
  redisReply *rep = reply;
  size_t i;

  if (rep == NULL)
    return;

  if (rep->type == REDIS_REPLY_ARRAY)
    {
      for (i = 0; i < rep->elements; i++)
        freeReplyObject (rep->element[i]);
      free (rep->element);
    }
  else
    free (rep->str);

  free (rep);
}

redisContext *
redisConnect (const char *ip, int port)
{
  char *host;

  (void) port;
  host = strdup (ip);
  free (host);

  if (fake_redis_connection)
    return calloc (1, sizeof (redisContext));

  return NULL;
}

void
redisFree (redisContext *ctx)
{
  free (ctx);
}

Describe (kb);
BeforeEach (kb)
{
}

AfterEach (kb)
{
}

/* parse_port_of_addr */

Ensure (kb, parse_port_of_addr)
{
  const char *addr, *port;

  addr = TCP "xxx:5";
  port = parse_port_of_addr (addr, strlen (TCP));
  assert_that (port, is_equal_to_string ("5"));
}

Ensure (kb, parse_port_of_addr_missing)
{
  const char *addr, *port;

  addr = TCP "xxx";
  port = parse_port_of_addr (addr, strlen (TCP));
  assert_that (port, is_null);
}

Ensure (kb, parse_port_of_addr_v6)
{
  const char *addr, *port;

  addr = TCP "[2001:db8::1]:8080";
  port = parse_port_of_addr (addr, strlen (TCP));
  assert_that (port, is_equal_to_string ("8080"));
}

Ensure (kb, connect_redis_tcp_host_terminator)
{
  const char *addr = TCP "127.0.0.1:6379";
  redisContext *result;

  result = connect_redis (addr, strlen (addr));
  assert_that (result, is_null);
}

Ensure (kb, redis_find_select_reply_wrong_type)
{
  const char *addr = TCP "127.0.0.1:6379";
  kb_t kb;

  hexists_seen = 0;
  fake_redis_connection = 1;
  kb = redis_find (addr, NULL);
  fake_redis_connection = 0;

  assert_that (kb, is_null);
}

/* Test suite. */
int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, kb, parse_port_of_addr);
  add_test_with_context (suite, kb, parse_port_of_addr_missing);
  add_test_with_context (suite, kb, parse_port_of_addr_v6);
  add_test_with_context (suite, kb, connect_redis_tcp_host_terminator);
  add_test_with_context (suite, kb, redis_find_select_reply_wrong_type);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
