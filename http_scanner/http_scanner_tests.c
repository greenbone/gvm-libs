/* SPDX-FileCopyrightText: 2025 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "http_scanner.c"

#include <cgreen/assertions.h>
#include <cgreen/cgreen.h>
#include <cgreen/constraint_syntax_helpers.h>
#include <cgreen/internal/c_assertions.h>
#include <cgreen/mocks.h>
#include <stdarg.h>

#undef curl_easy_setopt

static gchar *last_sent_url = NULL;
static gchar *last_sent_socket_path = NULL;
static long last_connect_timeout_ms;
static long last_request_timeout_ms;
static guint connect_timeout_calls;
static guint request_timeout_calls;
static int mock_multi_perform_calls = 0;
static int mock_multi_perform_running_handles = 0;
static int mock_multi_poll_calls = 0;
static gvm_http_multi_result_t mock_multi_perform_return_value = GVM_HTTP_OK;
static gvm_http_multi_result_t mock_multi_poll_return_value = GVM_HTTP_OK;
static gboolean mock_multi_new_fails = FALSE;
static gboolean mock_multi_new_with_headers = TRUE;
static gvm_http_t mock_http = {0};

Describe (http_scanner);
BeforeEach (http_scanner)
{
  g_clear_pointer (&last_sent_url, g_free);
  g_clear_pointer (&last_sent_socket_path, g_free);

  last_connect_timeout_ms = 0;
  last_request_timeout_ms = 0;
  connect_timeout_calls = 0;
  request_timeout_calls = 0;
  mock_multi_perform_calls = 0;
  mock_multi_poll_calls = 0;
  mock_multi_perform_running_handles = 0;
  mock_multi_perform_return_value = GVM_HTTP_OK;
  mock_multi_poll_return_value = GVM_HTTP_OK;
  mock_multi_new_fails = FALSE;
  mock_multi_new_with_headers = TRUE;
}

AfterEach (http_scanner)
{
  g_clear_pointer (&last_sent_url, g_free);
  g_clear_pointer (&last_sent_socket_path, g_free);
}

/* Mocks */
gvm_http_response_t *
gvm_http_request_unix_with_timeouts (
  const gchar *url, gvm_http_method_t method, const gchar *payload,
  gvm_http_headers_t *headers, const gchar *ca_cert, const gchar *cert,
  const gchar *key, const gchar *sock_path, gvm_http_response_stream_t stream,
  long connect_timeout_ms, long request_timeout_ms)
{
  last_connect_timeout_ms = connect_timeout_ms;
  last_request_timeout_ms = request_timeout_ms;
  (void) method;
  (void) payload;
  (void) headers;
  (void) ca_cert;
  (void) cert;
  (void) key;
  (void) stream;

  g_free (last_sent_url);
  last_sent_url = g_strdup (url);
  g_free (last_sent_socket_path);
  last_sent_socket_path = g_strdup (sock_path);

  gvm_http_response_t *response = g_malloc0 (sizeof (gvm_http_response_t));
  response->http_status = 200;
  response->data = g_strdup ("{}");
  response->size = strlen (response->data);

  return response;
}

/* Capture timeout options without passing the mock handle to libcurl. */
CURLcode
curl_easy_setopt (CURL *handle, CURLoption option, ...)
{
  assert_that (handle == mock_http.handler);
  va_list args;
  va_start (args, option);
  switch (option)
    {
    case CURLOPT_CONNECTTIMEOUT_MS:
      last_connect_timeout_ms = va_arg (args, long);
      connect_timeout_calls++;
      break;
    case CURLOPT_TIMEOUT_MS:
      last_request_timeout_ms = va_arg (args, long);
      request_timeout_calls++;
      break;
    default:
      fail_test ("Unexpected curl option");
    }
  va_end (args);
  return CURLE_OK;
}

gvm_http_multi_result_t
gvm_http_multi_perform (gvm_http_multi_t *multi, int *running_handles)
{
  (void) multi;
  mock_multi_perform_calls++;

  if (running_handles)
    *running_handles = mock_multi_perform_running_handles;

  return mock_multi_perform_return_value;
}

gvm_http_multi_result_t
gvm_http_multi_poll (gvm_http_multi_t *multi, int timeout)
{
  (void) multi;
  (void) timeout;
  mock_multi_poll_calls++;

  return mock_multi_poll_return_value;
}

gvm_http_multi_t *
gvm_http_multi_new (void)
{
  if (mock_multi_new_fails)
    return NULL;

  gvm_http_multi_t *multi = g_malloc0 (sizeof (gvm_http_multi_t));
  multi->handler = curl_multi_init ();
  if (mock_multi_new_with_headers)
    multi->headers = gvm_http_headers_new ();

  return multi;
}

gvm_http_multi_result_t
gvm_http_multi_add_handler (gvm_http_multi_t *multi, gvm_http_t *http)
{
  (void) multi;
  (void) http;

  return GVM_HTTP_OK;
}

gvm_http_t *
gvm_http_new (const gchar *url, gvm_http_method_t method, const gchar *payload,
              gvm_http_headers_t *headers, const gchar *ca_cert,
              const gchar *client_cert, const gchar *client_key,
              gvm_http_response_stream_t res)
{
  g_free (last_sent_url);
  last_sent_url = g_strdup (url);
  (void) method;
  (void) payload;
  (void) headers;
  (void) ca_cert;
  (void) client_cert;
  (void) client_key;
  (void) res;

  mock_http.handler = (CURL *) &mock_http;

  return &mock_http;
}

Ensure (http_scanner, connector_timeout_options)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  const long values[] = {1234, G_MAXLONG, 0, -1, G_MINLONG};
  assert_that (conn->connect_timeout_ms, is_equal_to (0));
  assert_that (conn->request_timeout_ms, is_equal_to (0));
  for (gsize i = 0; i < G_N_ELEMENTS (values); i++)
    {
      assert_that (http_scanner_connector_builder (
                     conn, HTTP_SCANNER_CONNECT_TIMEOUT_MS, &values[i]),
                   is_equal_to (HTTP_SCANNER_OK));
      assert_that (http_scanner_connector_builder (
                     conn, HTTP_SCANNER_REQUEST_TIMEOUT_MS, &values[i]),
                   is_equal_to (HTTP_SCANNER_OK));
      assert_that (conn->connect_timeout_ms, is_equal_to (values[i]));
      assert_that (conn->request_timeout_ms, is_equal_to (values[i]));
      assert_that (http_scanner_connector_builder (
                     conn, HTTP_SCANNER_CONNECT_TIMEOUT_MS, NULL),
                   is_equal_to (HTTP_SCANNER_INVALID_VALUE));
      assert_that (http_scanner_connector_builder (
                     conn, HTTP_SCANNER_REQUEST_TIMEOUT_MS, NULL),
                   is_equal_to (HTTP_SCANNER_INVALID_VALUE));
      assert_that (conn->connect_timeout_ms, is_equal_to (values[i]));
      assert_that (conn->request_timeout_ms, is_equal_to (values[i]));
    }
  assert_that (http_scanner_connector_builder (
                 NULL, HTTP_SCANNER_CONNECT_TIMEOUT_MS, &values[0]),
               is_equal_to (HTTP_SCANNER_NOT_INITIALIZED));
  http_scanner_connector_free (conn);
}

/* Includes independent limits, a total budget shorter than connection setup,
 * and resetting previously configured limits to their defaults. */
static const long timeout_cases[][2] = {
  {0, 0},   {1234, 5678}, {G_MAXLONG, 1},   {100, 0},
  {0, 200}, {-1, 200},    {100, G_MINLONG}, {0, 0},
};

Ensure (http_scanner, send_request_applies_timeouts)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  const gchar *socket_paths[] = {NULL, "", "/tmp/scanner.sock"};
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                  "https://scanner");
  for (gsize path = 0; path < G_N_ELEMENTS (socket_paths); path++)
    {
      if (socket_paths[path])
        http_scanner_connector_builder (conn, HTTP_SCANNER_UNIX_SOCKET_PATH,
                                        socket_paths[path]);
      for (gsize i = 0; i < G_N_ELEMENTS (timeout_cases); i++)
        {
          http_scanner_connector_builder (conn, HTTP_SCANNER_CONNECT_TIMEOUT_MS,
                                          &timeout_cases[i][0]);
          http_scanner_connector_builder (conn, HTTP_SCANNER_REQUEST_TIMEOUT_MS,
                                          &timeout_cases[i][1]);
          http_scanner_resp_t response = http_scanner_send_request (
            conn, HTTP_SCANNER_GET, "/scans", NULL, NULL);
          assert_that (response->code, is_equal_to (200));
          assert_that (last_connect_timeout_ms,
                       is_equal_to (timeout_cases[i][0]));
          assert_that (last_request_timeout_ms,
                       is_equal_to (timeout_cases[i][1]));
          assert_that (g_strcmp0 (last_sent_socket_path, socket_paths[path]),
                       is_equal_to (0));
          http_scanner_response_cleanup (response);
        }
    }
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, multi_request_applies_timeouts)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                  "https://scanner");
  for (gsize i = 0; i < G_N_ELEMENTS (timeout_cases); i++)
    {
      connect_timeout_calls = request_timeout_calls = 0;
      http_scanner_connector_builder (conn, HTTP_SCANNER_CONNECT_TIMEOUT_MS,
                                      &timeout_cases[i][0]);
      http_scanner_connector_builder (conn, HTTP_SCANNER_REQUEST_TIMEOUT_MS,
                                      &timeout_cases[i][1]);
      http_scanner_resp_t response =
        http_scanner_init_request_multi (conn, "/scans");
      assert_that (response->code, is_equal_to (RESP_CODE_OK));
      assert_that (connect_timeout_calls,
                   is_equal_to (timeout_cases[i][0] > 0 ? 1 : 0));
      assert_that (request_timeout_calls,
                   is_equal_to (timeout_cases[i][1] > 0 ? 1 : 0));
      if (timeout_cases[i][0] > 0)
        assert_that (last_connect_timeout_ms,
                     is_equal_to (timeout_cases[i][0]));
      if (timeout_cases[i][1] > 0)
        assert_that (last_request_timeout_ms,
                     is_equal_to (timeout_cases[i][1]));
      http_scanner_response_cleanup (response);
    }
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, base_url_stored_and_normalized)
{
  const struct
  {
    const char *input, *normalized;
  } cases[] = {
    {" \thttps://scanner:8443/gateway///\r\n", "https://scanner:8443/gateway"},
    {"http://scanner", "http://scanner"},
    {"HTTPS://scanner/", "HTTPS://scanner"},
    {"http://127.0.0.1:1/nested/path", "http://127.0.0.1:1/nested/path"},
    {"https://[2001:db8::1]:65535", "https://[2001:db8::1]:65535"},
    {"http://[::1]/", "http://[::1]"},
    {"https://[fe80::1%25eth0]/a%2Fb/%20",
     "https://[fe80::1%25eth0]/a%2Fb/%20"},
  };
  http_scanner_connector_t conn = http_scanner_connector_new ();
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gchar *input = g_strdup (cases[i].input);
      assert_that (
        http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL, input),
        is_equal_to (HTTP_SCANNER_OK));
      memset (input, 'x', strlen (input));
      g_free (input);
      assert_that (conn->base_url, is_equal_to_string (cases[i].normalized));
      assert_that (conn->protocol, is_null);
      assert_that (conn->host, is_null);
      assert_that (conn->port, is_equal_to (0));
      assert_that (conn->path_prefix, is_null);
      http_scanner_resp_t response = http_scanner_get_health_alive (conn);
      gchar *expected =
        g_strconcat (cases[i].normalized, "/health/alive", NULL);
      assert_that (response->code, is_equal_to (200));
      assert_that (last_sent_url, is_equal_to_string (expected));
      g_free (expected);
      http_scanner_response_cleanup (response);
    }
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, base_url_rejection_preserves_endpoint)
{
  const char *invalid[] = {
    NULL,
    "",
    "  ",
    "scanner",
    "/gateway",
    "ftp://scanner",
    "https://",
    "http:///",
    "https://user@scanner",
    "https://user:pass@scanner",
    "https://scanner?",
    "https://scanner?q=1",
    "https://scanner#fragment",
    "http://scan ner",
    "http://scanner/a b",
    "http://scanner/a\tb",
    "http://scanner/a\nb",
    "http://scanner/a\001b",
    "http://scanner:0",
    "http://scanner:65536",
    "http://scanner:-1",
    "http://scanner:abc",
    "http://scanner:",
    "http://[invalid]",
  };
  http_scanner_connector_t conn = http_scanner_connector_new ();
  int port = 8443;
  http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "https");
  http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "original");
  http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port);
  http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX, "/gateway");
  for (int mode = 0; mode < 2; mode++)
    {
      if (mode)
        http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                        "https://original:8443/gateway");
      for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
        {
          gchar *base_url = conn->base_url;
          gchar *protocol = conn->protocol, *host = conn->host,
                *prefix = conn->path_prefix;
          assert_that (http_scanner_connector_builder (
                         conn, HTTP_SCANNER_BASE_URL, invalid[i]),
                       is_equal_to (HTTP_SCANNER_INVALID_VALUE));
          assert_that (conn->base_url == base_url);
          assert_that (conn->protocol == protocol);
          assert_that (conn->host == host);
          assert_that (conn->path_prefix == prefix);
          assert_that (conn->port, is_equal_to (mode ? 0 : port));
        }
      http_scanner_resp_t response = http_scanner_get_health_alive (conn);
      assert_that (response->code, is_equal_to (200));
      assert_that (
        last_sent_url,
        is_equal_to_string ("https://original:8443/gateway/health/alive"));
      http_scanner_response_cleanup (response);
    }
  assert_that (
    http_scanner_connector_builder (NULL, HTTP_SCANNER_BASE_URL, NULL),
    is_equal_to (HTTP_SCANNER_NOT_INITIALIZED));
  assert_that (http_scanner_connector_builder (
                 conn, HTTP_SCANNER_REQUEST_TIMEOUT_MS + 1, "url"),
               is_equal_to (HTTP_SCANNER_INVALID_OPT));
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, base_url_setter_order_preserves_other_options)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  int port = 8080;
  http_scanner_connector_builder (conn, HTTP_SCANNER_CA_CERT, "ca");
  http_scanner_connector_builder (conn, HTTP_SCANNER_CERT, "cert");
  http_scanner_connector_builder (conn, HTTP_SCANNER_KEY, "key");
  http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, "api-key");
  http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "scan-id");
  http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX, "engine");
  http_scanner_connector_builder (conn, HTTP_SCANNER_UNIX_SOCKET_PATH,
                                  "/scanner.sock");
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                  "https://scanner:8443/old");
  http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "http");
  http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "replacement");
  http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port);
  http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX, "override");
  assert_that (conn->base_url, is_null);
  assert_that (conn->protocol, is_equal_to_string ("http"));
  assert_that (conn->host, is_equal_to_string ("replacement"));
  assert_that (conn->port, is_equal_to (8080));
  assert_that (conn->path_prefix, is_equal_to_string ("override"));
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL, "https://final");
  assert_that (conn->base_url, is_equal_to_string ("https://final"));
  assert_that (conn->protocol, is_null);
  assert_that (conn->host, is_null);
  assert_that (conn->port, is_equal_to (0));
  assert_that (conn->path_prefix, is_null);
  assert_that (conn->ca_cert, is_equal_to_string ("ca"));
  assert_that (conn->cert, is_equal_to_string ("cert"));
  assert_that (conn->key, is_equal_to_string ("key"));
  assert_that (conn->apikey, is_equal_to_string ("api-key"));
  assert_that (conn->scan_id, is_equal_to_string ("scan-id"));
  assert_that (conn->scan_prefix, is_equal_to_string ("engine"));
  assert_that (conn->unix_socket_path, is_equal_to_string ("/scanner.sock"));
  GString *path = build_scan_id_endpoint_path (conn, "status");
  assert_that (path->str, is_equal_to_string ("/engine/scans/scan-id/status"));
  g_string_free (path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, endpoint_components_clear_base_url)
{
  const http_scanner_conn_opt_t opts[] = {
    HTTP_SCANNER_PROTOCOL,
    HTTP_SCANNER_HOST,
    HTTP_SCANNER_PORT,
    HTTP_SCANNER_PATH_PREFIX,
  };
  http_scanner_connector_t conn = http_scanner_connector_new ();
  int port = 8080;
  for (gsize i = 0; i < G_N_ELEMENTS (opts); i++)
    {
      http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                      "https://scanner/gateway");
      gchar *base_url = conn->base_url;
      assert_that (http_scanner_connector_builder (conn, opts[i], NULL),
                   is_equal_to (HTTP_SCANNER_INVALID_VALUE));
      assert_that (conn->base_url == base_url);
      assert_that (
        http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "ftp"),
        is_equal_to (HTTP_SCANNER_INVALID_VALUE));
      assert_that (conn->base_url == base_url);
      const void *value = opts[i] == HTTP_SCANNER_PORT ? (const void *) &port
                          : opts[i] == HTTP_SCANNER_PROTOCOL ? "http"
                                                             : "override";
      assert_that (http_scanner_connector_builder (conn, opts[i], value),
                   is_equal_to (HTTP_SCANNER_OK));
      assert_that (conn->base_url, is_null);
    }
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, base_url_used_for_all_request_paths)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                  "https://[fe80::1%25eth0]:8443/gate%2Fway/");
  // Setting non-endpoint options must retain base URL mode.
  http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, "api-key");
  http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX, "gate%2Fway");
  http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "id");
  http_scanner_resp_t response = http_scanner_get_scan_status (conn);
  assert_that (
    last_sent_url,
    is_equal_to_string (
      "https://[fe80::1%25eth0]:8443/gate%2Fway/gate%2Fway/scans/id/status"));
  http_scanner_response_cleanup (response);
  response = http_scanner_get_version (conn);
  assert_that (last_sent_url, is_equal_to_string (
                                "https://[fe80::1%25eth0]:8443/gate%2Fway/"));
  http_scanner_response_cleanup (response);
  response = http_scanner_send_request (conn, HTTP_SCANNER_POST, "/auth/login/",
                                        "{}", NULL);
  assert_that (last_sent_url,
               is_equal_to_string (
                 "https://[fe80::1%25eth0]:8443/gate%2Fway/auth/login/"));
  http_scanner_response_cleanup (response);
  response = http_scanner_send_request (
    conn, HTTP_SCANNER_GET, "health/performance?titles=a%2Fb", NULL, NULL);
  assert_that (last_sent_url,
               is_equal_to_string ("https://[fe80::1%25eth0]:8443/gate%2Fway/"
                                   "health/performance?titles=a%2Fb"));
  http_scanner_response_cleanup (response);
  response = http_scanner_init_request_multi (conn, "/vts?filter=a%2Fb/");
  assert_that (response->code, is_equal_to (RESP_CODE_OK));
  assert_that (last_sent_url,
               is_equal_to_string (
                 "https://[fe80::1%25eth0]:8443/gate%2Fway/vts?filter=a%2Fb/"));
  http_scanner_response_cleanup (response);

  http_scanner_connector_builder (conn, HTTP_SCANNER_UNIX_SOCKET_PATH,
                                  "/scanner.sock");
  response = http_scanner_get_scan_status (conn);
  assert_that (last_sent_url,
               is_equal_to_string (
                 "http://127.0.0.1/gate%2Fway/gate%2Fway/scans/id/status"));
  assert_that (last_sent_socket_path, is_equal_to_string ("/scanner.sock"));
  http_scanner_response_cleanup (response);
  http_scanner_connector_builder (conn, HTTP_SCANNER_BASE_URL,
                                  "https://scanner/");
  response = http_scanner_get_health_alive (conn);
  assert_that (last_sent_url,
               is_equal_to_string ("http://127.0.0.1/health/alive"));
  http_scanner_response_cleanup (response);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, component_request_behavior_unchanged)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  int port = 9390;
  http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "https");
  http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "scanner");
  http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port);
  http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX, "/gateway");
  http_scanner_resp_t response =
    http_scanner_send_request (conn, HTTP_SCANNER_GET, "/auth/", NULL, NULL);
  assert_that (last_sent_url,
               is_equal_to_string ("https://scanner:9390/auth/"));
  http_scanner_response_cleanup (response);
  response = http_scanner_init_request_multi (conn, "/vts?filter=path/");
  assert_that (last_sent_url,
               is_equal_to_string ("https://scanner:9390/vts?filter=path/"));
  http_scanner_response_cleanup (response);
  http_scanner_connector_free (conn);
}

static http_scanner_connector_t
mock_connector_with_multi_new (void)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  assert_that (conn != NULL);
  assert_that (conn->stream_resp != NULL);
  gvm_http_multi_free (conn->stream_resp->multi_handler);
  conn->stream_resp->multi_handler = gvm_http_multi_new ();
  return conn;
}

Ensure (http_scanner, http_scanner_init_request_multi_multi_new_failure)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_resp_t resp;
  int port = 9390;

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, "api-key"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "https"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "localhost"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port),
               is_equal_to (HTTP_SCANNER_OK));

  mock_multi_new_fails = TRUE;

  resp = http_scanner_init_request_multi (conn, "/scans");

  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_ERR));

  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_init_request_multi_replaces_multi_handler)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_resp_t resp;
  int port = 9390;

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, "api-key"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "https"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "localhost"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port),
               is_equal_to (HTTP_SCANNER_OK));

  mock_multi_new_with_headers = FALSE;

  resp = http_scanner_init_request_multi (conn, "/scans");

  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_OK));

  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_init_request_multi_replaces_multi_headers)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_resp_t resp;
  int port = 9390;

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, "api-key"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "https"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, "localhost"),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port),
               is_equal_to (HTTP_SCANNER_OK));

  mock_multi_new_with_headers = TRUE;

  resp = http_scanner_init_request_multi (conn, "/scans");

  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_OK));

  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

/* http_scanner_delete_scan */

Ensure (http_scanner, http_scanner_delete_scan_handles_missing_id)
{
  http_scanner_resp_t resp;
  http_scanner_connector_t conn;

  conn = http_scanner_connector_new ();
  resp = http_scanner_delete_scan (conn);
  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_ERR));
  assert_that (resp->body,
               is_equal_to_string ("{\"error\": \"Missing scan ID\"}"));
  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

/* http_scanner_start_scan */

Ensure (http_scanner, http_scanner_start_scan_handles_missing_id)
{
  http_scanner_resp_t resp;
  http_scanner_connector_t conn;

  conn = http_scanner_connector_new ();
  resp = http_scanner_start_scan (conn);
  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_ERR));
  assert_that (resp->body,
               is_equal_to_string ("{\"error\": \"Missing scan ID\"}"));
  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

/* http_scanner_stop_scan */

Ensure (http_scanner, http_scanner_stop_scan_handles_missing_id)
{
  http_scanner_resp_t resp;
  http_scanner_connector_t conn;

  conn = http_scanner_connector_new ();
  resp = http_scanner_stop_scan (conn);
  assert_that (resp, is_not_null);
  assert_that (resp->code, is_equal_to (RESP_CODE_ERR));
  assert_that (resp->body,
               is_equal_to_string ("{\"error\": \"Missing scan ID\"}"));
  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

/* parse_results */

Ensure (http_scanner, parse_results_handles_details)
{
  const gchar *str;
  GSList *results;
  http_scanner_result_t result;

  results = NULL;

  str =
    "[ {"
    "  \"id\": 16,"
    "  \"type\": \"host_detail\","
    "  \"ip_address\": \"192.168.0.101\","
    "  \"hostname\": \"g\","
    "  \"oid\": \"1.3.6.1.4.1.25623.1.0.103997\","
    "  \"message\": "
    "\"<host><detail><name>MAC</name><value>94:E6:F7:67:4B:C0</"
    "value><source><type>nvt</type><name>1.3.6.1.4.1.25623.1.0.103585</"
    "name><description>Nmap MAC Scan</description></source></detail></host>\","
    "  \"detail\": {"
    "    \"name\": \"MAC\","
    "    \"value\": \"00:1A:2B:3C:4D:5E\","
    "    \"source\": {"
    "      \"type\": \"nvt\","
    "      \"name\": \"1.3.6.1.4.1.25623.1.0.103585\","
    "      \"description\": \"Nmap MAC Scan\""
    "    }"
    "  }"
    "} ]";

  parse_results (str, &results);

  assert_that (g_slist_length (results), is_equal_to (1));

  result = results->data;
  assert_that (result->detail_name, is_equal_to_string ("MAC"));
  assert_that (result->detail_value, is_equal_to_string ("00:1A:2B:3C:4D:5E"));
  assert_that (result->detail_source_type, is_equal_to_string ("nvt"));
  assert_that (result->detail_source_name,
               is_equal_to_string ("1.3.6.1.4.1.25623.1.0.103585"));
  assert_that (result->detail_source_description,
               is_equal_to_string ("Nmap MAC Scan"));

  if (g_slist_length (results))
    g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

/* parse_status */

Ensure (http_scanner, parse_status_start_end_time)
{
  const gchar *str;
  http_scanner_scan_status_t http_scanner_scan_status = NULL;

  http_scanner_scan_status =
    g_malloc0 (sizeof (struct http_scanner_scan_status));
  str = "{"
        "  \"start_time\":1737642308,"
        "  \"end_time\":1737642389,"
        "  \"status\":\"succeeded\","
        "  \"host_info\":{"
        "    \"all\":1,"
        "    \"excluded\":0,"
        "    \"dead\":0,"
        "    \"alive\":1,"
        "    \"queued\":0,"
        "    \"finished\":1,"
        "    \"scanning\":{},"
        "    \"remaining_vts_per_host\":{}"
        "  }"
        "}";

  parse_status (str, http_scanner_scan_status);

  assert_that (http_scanner_scan_status->status, is_equal_to (4));
  assert_that_double (http_scanner_scan_status->start_time,
                      is_equal_to_double (1737642308));
  assert_that_double (http_scanner_scan_status->end_time,
                      is_equal_to_double (1737642389));

  g_free (http_scanner_scan_status);
}

Ensure (http_scanner, http_scanner_connector_builder_all_valid_fields)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  const char *ca_cert = "/path/to/ca.pem";
  const char *cert = "/path/to/cert.pem";
  const char *key = "/path/to/key.pem";
  const char *apikey = "apikey-value";
  const char *protocol = "https";
  const char *host = "localhost";
  const char *scan_id = "scan-uuid-123";
  const char *scan_prefix = "scan-prefix";
  const char *path_prefix = "path-prefix";
  const char *unix_socket_path = "/temp/test.sock";
  int port = 9390;

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_CA_CERT, ca_cert),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->ca_cert, is_equal_to_string (ca_cert));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_CERT, cert),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->cert, is_equal_to_string (cert));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_KEY, key),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->key, is_equal_to_string (key));

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_API_KEY, apikey),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->apikey, is_equal_to_string (apikey));

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, protocol),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->protocol, is_equal_to_string (protocol));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, host),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->host, is_equal_to_string (host));

  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, scan_id),
    is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->scan_id, is_equal_to_string (scan_id));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PORT, &port),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->port, is_equal_to (port));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               path_prefix),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->path_prefix, is_equal_to_string (path_prefix));

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               scan_prefix),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->scan_prefix, is_equal_to_string (scan_prefix));

  assert_that (http_scanner_connector_builder (
                 conn, HTTP_SCANNER_UNIX_SOCKET_PATH, unix_socket_path),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->unix_socket_path, is_equal_to_string (unix_socket_path));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, builder_set_twice_no_leak)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_error_t rc;
  const char *host = "host-1";

  rc = http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, host);
  assert_that (rc, is_equal_to (HTTP_SCANNER_OK));
  rc = http_scanner_connector_builder (conn, HTTP_SCANNER_HOST, host);
  assert_that (rc, is_equal_to (HTTP_SCANNER_OK));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_connector_builder_valid_protocol_http)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_error_t result =
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "http");

  assert_that (result, is_equal_to (HTTP_SCANNER_OK));
  assert_that (conn->protocol, is_equal_to_string ("http"));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_connector_builder_invalid_protocol)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();
  http_scanner_error_t result =
    http_scanner_connector_builder (conn, HTTP_SCANNER_PROTOCOL, "ftp");

  assert_that (result, is_equal_to (HTTP_SCANNER_INVALID_VALUE));
  assert_that (conn->protocol, is_null);

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_connector_builder_null_conn)
{
  http_scanner_error_t result =
    http_scanner_connector_builder (NULL, HTTP_SCANNER_PROTOCOL, "https");

  assert_that (result, is_equal_to (HTTP_SCANNER_NOT_INITIALIZED));
}

Ensure (http_scanner, http_scanner_connector_free)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  conn->ca_cert = g_strdup ("ca.pem");
  conn->cert = g_strdup ("cert.pem");
  conn->key = g_strdup ("key.pem");
  conn->apikey = g_strdup ("api-key");
  conn->protocol = g_strdup ("https");
  conn->host = g_strdup ("localhost");
  conn->scan_id = g_strdup ("scan-uuid");
  conn->scan_prefix = g_strdup ("scan-prefix");
  conn->unix_socket_path = g_strdup ("/temp/test.sock");

  http_scanner_error_t result = http_scanner_connector_free (conn);

  assert_that (result, is_equal_to (HTTP_SCANNER_OK));
}

Ensure (http_scanner, http_scanner_connector_free_null_connector)
{
  http_scanner_connector_t null_conn = NULL;
  http_scanner_error_t result = http_scanner_connector_free (null_conn);

  assert_that (result, is_equal_to (HTTP_SCANNER_OK));
}

Ensure (http_scanner, parse_results_invalid_json_returns_minus1)
{
  const gchar *str = "{ this is not json ";
  GSList *results = NULL;

  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (-1));
  assert_that (results, is_null);
}

Ensure (http_scanner, parse_results_non_array_json_returns_minus1)
{
  const gchar *str = "{ \"id\": 1 }";
  GSList *results = NULL;

  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (-1));
  assert_that (results, is_null);
}

Ensure (http_scanner, parse_results_empty_array_returns_200_and_no_results)
{
  const gchar *str = "[]";
  GSList *results = NULL;

  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (results, is_null);
}

Ensure (http_scanner, parse_results_array_with_non_object_item_returns_minus1)
{
  const gchar *str = "[ 1 ]";
  GSList *results = NULL;

  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (-1));
  assert_that (results, is_null);
}

Ensure (http_scanner,
        parse_results_missing_detail_appends_result_and_detail_null)
{
  const gchar *str = "[ {"
                     "  \"id\": 1,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"10.0.0.1\","
                     "  \"hostname\": \"h1\","
                     "  \"oid\": \"1.3.6.1.4.1.25623.1.0.1\","
                     "  \"port\": 80,"
                     "  \"message\": \"m\""
                     "} ]";

  GSList *results = NULL;

  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (g_slist_length (results), is_equal_to (1));

  http_scanner_result_t r = results->data;

  assert_that (r->ip_address, is_equal_to_string ("10.0.0.1"));
  assert_that (r->hostname, is_equal_to_string ("h1"));
  assert_that (r->oid, is_equal_to_string ("1.3.6.1.4.1.25623.1.0.1"));
  assert_that (r->message, is_equal_to_string ("m"));

  assert_that (r->detail_name, is_null);
  assert_that (r->detail_value, is_null);
  assert_that (r->detail_source_type, is_null);
  assert_that (r->detail_source_name, is_null);
  assert_that (r->detail_source_description, is_null);

  g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

Ensure (http_scanner, parse_results_detail_not_object_is_ignored)
{
  const gchar *str = "[ {"
                     "  \"id\": 2,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"10.0.0.1\","
                     "  \"hostname\": \"h2\","
                     "  \"oid\": \"oid-2\","
                     "  \"port\": 443,"
                     "  \"protocol\": \"tcp\","
                     "  \"message\": \"m2\","
                     "  \"detail\": \"not-an-object\""
                     "} ]";

  GSList *results = NULL;
  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (g_slist_length (results), is_equal_to (1));

  http_scanner_result_t r = results->data;
  assert_that (r->detail_name, is_null);
  assert_that (r->detail_value, is_null);
  assert_that (r->detail_source_type, is_null);
  assert_that (r->detail_source_name, is_null);
  assert_that (r->detail_source_description, is_null);

  g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

Ensure (http_scanner, parse_results_detail_source_not_object_is_ignored)
{
  const gchar *str = "[ {"
                     "  \"id\": 3,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"10.0.0.2\","
                     "  \"hostname\": \"h3\","
                     "  \"oid\": \"oid-3\","
                     "  \"port\": 22,"
                     "  \"protocol\": \"tcp\","
                     "  \"message\": \"m3\","
                     "  \"detail\": {"
                     "    \"name\": \"MAC\","
                     "    \"value\": \"AA:BB:CC:DD:EE:FF\","
                     "    \"source\": 123"
                     "  }"
                     "} ]";

  GSList *results = NULL;
  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (g_slist_length (results), is_equal_to (1));

  http_scanner_result_t r = results->data;

  assert_that (r->detail_name, is_equal_to_string ("MAC"));
  assert_that (r->detail_value, is_equal_to_string ("AA:BB:CC:DD:EE:FF"));

  assert_that (r->detail_source_type, is_null);
  assert_that (r->detail_source_name, is_null);
  assert_that (r->detail_source_description, is_null);

  g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

Ensure (http_scanner, parse_results_multiple_items_appended)
{
  const gchar *str = "["
                     " {"
                     "  \"id\": 10,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"10.0.0.2\","
                     "  \"hostname\": \"a\","
                     "  \"oid\": \"oid-a\","
                     "  \"port\": 80,"
                     "  \"protocol\": \"tcp\","
                     "  \"message\": \"ma\""
                     " },"
                     " {"
                     "  \"id\": 11,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"10.0.0.3\","
                     "  \"hostname\": \"b\","
                     "  \"oid\": \"oid-b\","
                     "  \"port\": 443,"
                     "  \"protocol\": \"tcp\","
                     "  \"message\": \"mb\","
                     "  \"detail\": {"
                     "    \"name\": \"OS\","
                     "    \"value\": \"Linux\""
                     "  }"
                     " }"
                     "]";

  GSList *results = NULL;
  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (g_slist_length (results), is_equal_to (2));

  http_scanner_result_t r1 = results->data;
  http_scanner_result_t r2 = results->next->data;

  assert_that (r1->ip_address, is_equal_to_string ("10.0.0.2"));
  assert_that (r1->hostname, is_equal_to_string ("a"));
  assert_that (r1->detail_name, is_null);

  assert_that (r2->ip_address, is_equal_to_string ("10.0.0.3"));
  assert_that (r2->hostname, is_equal_to_string ("b"));
  assert_that (r2->detail_name, is_equal_to_string ("OS"));
  assert_that (r2->detail_value, is_equal_to_string ("Linux"));

  g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

Ensure (http_scanner, parse_results_port_is_stringified)
{
  const gchar *str = "[ {"
                     "  \"id\": 20,"
                     "  \"type\": \"host_detail\","
                     "  \"ip_address\": \"127.0.0.1\","
                     "  \"hostname\": \"local\","
                     "  \"oid\": \"oid-port\","
                     "  \"port\": 8080,"
                     "  \"message\": \"m\""
                     "} ]";

  GSList *results = NULL;
  int ret = parse_results (str, &results);

  assert_that (ret, is_equal_to (200));
  assert_that (g_slist_length (results), is_equal_to (1));

  http_scanner_result_t r = results->data;

  assert_that (r->port, is_equal_to_string ("general/Host_Details"));

  g_slist_free_full (results, (GDestroyNotify) http_scanner_result_free);
}

Ensure (http_scanner, send_request_builds_url_with_socket_path)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  conn->ca_cert = g_strdup ("ca.pem");
  conn->cert = g_strdup ("cert.pem");
  conn->key = g_strdup ("key.pem");
  conn->apikey = g_strdup ("api-key");
  conn->protocol = g_strdup ("https");
  conn->host = g_strdup ("localhost");
  conn->scan_id = g_strdup ("scan-uuid");
  conn->scan_prefix = g_strdup ("scan-prefix");

  http_scanner_connector_builder (conn, HTTP_SCANNER_UNIX_SOCKET_PATH,
                                  "/temp/test.sock");

  http_scanner_resp_t resp =
    http_scanner_send_request (conn, HTTP_SCANNER_GET, "/test/url", NULL, NULL);

  assert_that (last_sent_socket_path, is_equal_to_string ("/temp/test.sock"));
  assert_that (last_sent_url, is_equal_to_string ("http://127.0.0.1/test/url"));

  http_scanner_response_cleanup (resp);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_endpoint_path_with_no_endpoint)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_endpoint_path (conn, NULL);

  assert_that (endpoint_path->str, is_equal_to_string ("/custom-prefix"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scans_endpoint_path_with_no_endpoint)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scans_endpoint_path (conn, NULL);

  assert_that (endpoint_path->str, is_equal_to_string ("/scan-prefix/scans"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scan_id_endpoint_path_with_no_endpoint)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "scan-id"),
    is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scan_id_endpoint_path (conn, NULL);

  assert_that (endpoint_path->str,
               is_equal_to_string ("/scan-prefix/scans/scan-id"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_endpoint_path_with_path_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_endpoint_path (conn, "/health/alive");

  assert_that (endpoint_path->str,
               is_equal_to_string ("/custom-prefix/health/alive"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_endpoint_path_without_path_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_endpoint_path (conn, "/health/alive");

  assert_that (endpoint_path->str, is_equal_to_string ("/health/alive"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scans_endpoint_path_with_path_and_scan_prefixes)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scans_endpoint_path (conn, "preferences");

  assert_that (
    endpoint_path->str,
    is_equal_to_string ("/custom-prefix/scan-prefix/scans/preferences"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scans_endpoint_path_with_path_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scans_endpoint_path (conn, "preferences");

  assert_that (endpoint_path->str,
               is_equal_to_string ("/custom-prefix/scans/preferences"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scans_endpoint_path_with_scan_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scans_endpoint_path (conn, "preferences");

  assert_that (endpoint_path->str,
               is_equal_to_string ("/scan-prefix/scans/preferences"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scan_id_endpoint_path_with_path_and_scan_prefixes)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "scan-id"),
    is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scan_id_endpoint_path (conn, "status");

  assert_that (
    endpoint_path->str,
    is_equal_to_string ("/custom-prefix/scan-prefix/scans/scan-id/status"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scan_id_endpoint_path_with_path_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_PATH_PREFIX,
                                               "custom-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "scan-id"),
    is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scan_id_endpoint_path (conn, "status");

  assert_that (endpoint_path->str,
               is_equal_to_string ("/custom-prefix/scans/scan-id/status"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, build_scan_id_endpoint_path_with_scan_prefix)
{
  http_scanner_connector_t conn = http_scanner_connector_new ();

  assert_that (http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_PREFIX,
                                               "scan-prefix"),
               is_equal_to (HTTP_SCANNER_OK));
  assert_that (
    http_scanner_connector_builder (conn, HTTP_SCANNER_SCAN_ID, "scan-id"),
    is_equal_to (HTTP_SCANNER_OK));

  GString *endpoint_path = build_scan_id_endpoint_path (conn, "status");

  assert_that (endpoint_path->str,
               is_equal_to_string ("/scan-prefix/scans/scan-id/status"));

  g_string_free (endpoint_path, TRUE);
  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_process_request_multi_negative_timeout)
{
  http_scanner_connector_t conn = mock_connector_with_multi_new ();

  int ret = http_scanner_process_request_multi (conn, -1);

  assert_that (mock_multi_perform_calls, is_equal_to (0));
  assert_that (mock_multi_poll_calls, is_equal_to (0));
  assert_that (ret, is_equal_to (-1));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_process_request_multi_perform_failure)
{
  http_scanner_connector_t conn = mock_connector_with_multi_new ();

  mock_multi_perform_return_value = GVM_HTTP_MULTI_FAILED;

  int ret = http_scanner_process_request_multi (conn, 10);

  assert_that (mock_multi_perform_calls, is_equal_to (1));
  assert_that (mock_multi_poll_calls, is_equal_to (0));
  assert_that (ret, is_equal_to (-1));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_process_request_poll_failure)
{
  http_scanner_connector_t conn = mock_connector_with_multi_new ();

  mock_multi_poll_return_value = GVM_HTTP_MULTI_UNKNOWN_ERROR;
  mock_multi_perform_running_handles = 1;

  int ret = http_scanner_process_request_multi (conn, 10);

  assert_that (mock_multi_perform_calls, is_equal_to (1));
  assert_that (mock_multi_poll_calls, is_equal_to (1));
  assert_that (ret, is_equal_to (-1));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_process_request_multi_success)
{
  http_scanner_connector_t conn = mock_connector_with_multi_new ();

  mock_multi_perform_running_handles = 5;

  int ret = http_scanner_process_request_multi (conn, 10);

  assert_that (mock_multi_perform_calls, is_equal_to (1));
  assert_that (mock_multi_poll_calls, is_equal_to (1));
  assert_that (ret, is_equal_to (5));

  http_scanner_connector_free (conn);
}

Ensure (http_scanner, http_scanner_process_request_multi_finished_transmission)
{
  http_scanner_connector_t conn = mock_connector_with_multi_new ();

  mock_multi_perform_running_handles = 0;

  int ret = http_scanner_process_request_multi (conn, 10);

  assert_that (mock_multi_perform_calls, is_equal_to (1));
  assert_that (mock_multi_poll_calls, is_equal_to (0));
  assert_that (ret, is_equal_to (0));

  http_scanner_connector_free (conn);
}

/* Test suite. */
int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;

  suite = create_test_suite ();

  add_test_with_context (suite, http_scanner, connector_timeout_options);
  add_test_with_context (suite, http_scanner, send_request_applies_timeouts);
  add_test_with_context (suite, http_scanner, multi_request_applies_timeouts);

  add_test_with_context (suite, http_scanner, parse_results_handles_details);
  add_test_with_context (suite, http_scanner, parse_status_start_end_time);

  add_test_with_context (suite, http_scanner,
                         http_scanner_connector_builder_all_valid_fields);
  add_test_with_context (suite, http_scanner, builder_set_twice_no_leak);
  add_test_with_context (suite, http_scanner,
                         http_scanner_connector_builder_valid_protocol_http);
  add_test_with_context (suite, http_scanner,
                         http_scanner_connector_builder_invalid_protocol);
  add_test_with_context (suite, http_scanner,
                         http_scanner_connector_builder_null_conn);
  add_test_with_context (suite, http_scanner, http_scanner_connector_free);
  add_test_with_context (suite, http_scanner,
                         http_scanner_connector_free_null_connector);

  add_test_with_context (suite, http_scanner,
                         http_scanner_start_scan_handles_missing_id);
  add_test_with_context (suite, http_scanner,
                         http_scanner_stop_scan_handles_missing_id);
  add_test_with_context (suite, http_scanner,
                         http_scanner_delete_scan_handles_missing_id);

  add_test_with_context (suite, http_scanner,
                         parse_results_invalid_json_returns_minus1);
  add_test_with_context (suite, http_scanner,
                         parse_results_non_array_json_returns_minus1);
  add_test_with_context (suite, http_scanner,
                         parse_results_empty_array_returns_200_and_no_results);
  add_test_with_context (
    suite, http_scanner,
    parse_results_array_with_non_object_item_returns_minus1);
  add_test_with_context (
    suite, http_scanner,
    parse_results_missing_detail_appends_result_and_detail_null);
  add_test_with_context (suite, http_scanner,
                         parse_results_detail_not_object_is_ignored);
  add_test_with_context (suite, http_scanner,
                         parse_results_detail_source_not_object_is_ignored);
  add_test_with_context (suite, http_scanner,
                         parse_results_multiple_items_appended);
  add_test_with_context (suite, http_scanner,
                         parse_results_port_is_stringified);

  add_test_with_context (suite, http_scanner,
                         send_request_builds_url_with_socket_path);
  add_test_with_context (suite, http_scanner,
                         build_endpoint_path_with_path_prefix);
  add_test_with_context (suite, http_scanner,
                         build_endpoint_path_without_path_prefix);
  add_test_with_context (suite, http_scanner,
                         build_scans_endpoint_path_with_path_and_scan_prefixes);
  add_test_with_context (suite, http_scanner,
                         build_scans_endpoint_path_with_path_prefix);
  add_test_with_context (suite, http_scanner,
                         build_scans_endpoint_path_with_scan_prefix);
  add_test_with_context (
    suite, http_scanner,
    build_scan_id_endpoint_path_with_path_and_scan_prefixes);
  add_test_with_context (suite, http_scanner,
                         build_scan_id_endpoint_path_with_path_prefix);
  add_test_with_context (suite, http_scanner,
                         build_scan_id_endpoint_path_with_scan_prefix);
  add_test_with_context (suite, http_scanner,
                         build_endpoint_path_with_no_endpoint);
  add_test_with_context (suite, http_scanner,
                         build_scans_endpoint_path_with_no_endpoint);
  add_test_with_context (suite, http_scanner,
                         build_scan_id_endpoint_path_with_no_endpoint);

  add_test_with_context (suite, http_scanner,
                         http_scanner_init_request_multi_multi_new_failure);
  add_test_with_context (
    suite, http_scanner,
    http_scanner_init_request_multi_replaces_multi_handler);
  add_test_with_context (
    suite, http_scanner,
    http_scanner_init_request_multi_replaces_multi_headers);

  add_test_with_context (suite, http_scanner,
                         http_scanner_process_request_multi_negative_timeout);
  add_test_with_context (suite, http_scanner,
                         http_scanner_process_request_multi_perform_failure);
  add_test_with_context (suite, http_scanner,
                         http_scanner_process_request_poll_failure);
  add_test_with_context (suite, http_scanner,
                         http_scanner_process_request_multi_success);
  add_test_with_context (
    suite, http_scanner,
    http_scanner_process_request_multi_finished_transmission);

  add_test_with_context (suite, http_scanner, base_url_stored_and_normalized);
  add_test_with_context (suite, http_scanner,
                         base_url_rejection_preserves_endpoint);
  add_test_with_context (suite, http_scanner,
                         base_url_setter_order_preserves_other_options);

  add_test_with_context (suite, http_scanner,
                         endpoint_components_clear_base_url);
  add_test_with_context (suite, http_scanner,
                         base_url_used_for_all_request_paths);
  add_test_with_context (suite, http_scanner,
                         component_request_behavior_unchanged);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
