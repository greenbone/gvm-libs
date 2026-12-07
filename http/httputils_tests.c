/* SPDX-FileCopyrightText: 2019-2025 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "httputils.c"

#include <cgreen/cgreen.h>
#include <curl/curl.h>
#include <stdarg.h>

static gboolean post_request_called = FALSE;
static gboolean get_request_called = FALSE;
static gboolean put_request_called = FALSE;
static gboolean patch_request_called = FALSE;
static gboolean delete_request_called = FALSE;
static gboolean head_request_called = FALSE;
static const char *last_postfields = NULL;
static long last_postfieldsize = -1;

static CURLcode mock_perform_result;
static long mock_http_status;
static curl_off_t mock_retry_after;
static CURLcode mock_retry_after_result;
static guint mock_retry_after_calls;
static guint mock_perform_calls;
static long last_connect_timeout_ms;
static long last_request_timeout_ms;
static guint connect_timeout_calls;
static guint request_timeout_calls;
static curl_write_callback mock_write_callback;
static void *mock_write_data;
static curl_write_callback mock_header_callback;
static void *mock_header_data;
static const gchar *mock_body;
static size_t mock_body_length;
static const gchar *mock_header;

/* Mocks */

CURLcode
__wrap_curl_easy_setopt (CURL *handle, CURLoption option, ...);

CURLcode
__wrap_curl_easy_setopt (CURL *handle, CURLoption option, ...)
{
  (void) handle;
  va_list args;
  va_start (args, option);
  switch (option)
    {
    case CURLOPT_WRITEFUNCTION:
      mock_write_callback = va_arg (args, curl_write_callback);
      break;
    case CURLOPT_WRITEDATA:
      mock_write_data = va_arg (args, void *);
      break;
    case CURLOPT_HEADERFUNCTION:
      mock_header_callback = va_arg (args, curl_write_callback);
      break;
    case CURLOPT_HEADERDATA:
      mock_header_data = va_arg (args, void *);
      break;
    case CURLOPT_CONNECTTIMEOUT_MS:
      last_connect_timeout_ms = va_arg (args, long);
      connect_timeout_calls++;
      break;
    case CURLOPT_TIMEOUT_MS:
      last_request_timeout_ms = va_arg (args, long);
      request_timeout_calls++;
      break;
    case CURLOPT_HTTPGET:
      if (va_arg (args, long) == 1L)
        get_request_called = TRUE;
      break;
    case CURLOPT_POST:
      if (va_arg (args, long) == 1L)
        post_request_called = TRUE;
      break;
    case CURLOPT_CUSTOMREQUEST:
      {
        const char *method = va_arg (args, const char *);
        if (g_strcmp0 (method, "PUT") == 0)
          put_request_called = TRUE;
        else if (g_strcmp0 (method, "PATCH") == 0)
          patch_request_called = TRUE;
        else if (g_strcmp0 (method, "DELETE") == 0)
          delete_request_called = TRUE;
      }
      break;
    case CURLOPT_NOBODY:
      if (va_arg (args, long) == 1L)
        head_request_called = TRUE;
      break;
    case CURLOPT_POSTFIELDS:
      last_postfields = va_arg (args, const char *);
      break;
    case CURLOPT_POSTFIELDSIZE:
      last_postfieldsize = va_arg (args, long);
      break;
    default:
      (void) option;
      break;
    }
  va_end (args);
  return CURLE_OK;
}

CURLcode
__wrap_curl_easy_perform (CURL *handle);

CURLcode
__wrap_curl_easy_perform (CURL *handle)
{
  assert_that (handle, is_not_null);
  mock_perform_calls++;
  if (mock_header)
    {
      assert_that (mock_header_callback, is_not_null);
      assert_that (mock_header_callback ((char *) mock_header, 1,
                                         strlen (mock_header),
                                         mock_header_data),
                   is_equal_to (strlen (mock_header)));
    }
  if (mock_body)
    {
      assert_that (mock_write_callback, is_not_null);
      assert_that (mock_write_callback ((char *) mock_body, 1, mock_body_length,
                                        mock_write_data),
                   is_equal_to (mock_body_length));
    }
  return mock_perform_result;
}

CURLcode
__wrap_curl_easy_getinfo (CURL *handle, CURLINFO info, ...);

CURLcode
__wrap_curl_easy_getinfo (CURL *handle, CURLINFO info, ...)
{
  assert_that (handle, is_not_null);
  CURLcode result = CURLE_OK;
  va_list args;
  va_start (args, info);
  switch (info)
    {
    case CURLINFO_RESPONSE_CODE:
      *va_arg (args, long *) = mock_http_status;
      break;
    case CURLINFO_RETRY_AFTER:
      mock_retry_after_calls++;
      *va_arg (args, curl_off_t *) = mock_retry_after;
      result = mock_retry_after_result;
      break;
    case CURLINFO_EFFECTIVE_URL:
    case CURLINFO_PRIMARY_IP:
      *va_arg (args, char **) = NULL;
      break;
    case CURLINFO_SSL_VERIFYRESULT:
      *va_arg (args, long *) = 0;
      break;
    default:
      fail_test ("Unexpected curl info query");
      result = CURLE_UNKNOWN_OPTION;
      break;
    }
  va_end (args);
  return result;
}

static gboolean multi_init_use_real = TRUE;

__attribute__ ((weak)) CURLM *
__real_curl_multi_init (void);

CURLM *
__wrap_curl_multi_init (void);

CURLM *
__wrap_curl_multi_init (void)
{
  if (multi_init_use_real)
    return __real_curl_multi_init ();

  return NULL;
}

/* Helper functions */

static void
assert_method_and_payload (gvm_http_method_t method, const gchar *payload,
                           gvm_http_method_t expected_method)
{
  gvm_http_response_stream_t s = gvm_http_response_stream_new ();
  gvm_http_t *http = gvm_http_new ("http://example.com", method, payload, NULL,
                                   NULL, NULL, NULL, s);

  assert_that (http, is_not_null);
  assert_that (post_request_called, is_equal_to (expected_method == POST));
  assert_that (get_request_called, is_equal_to (expected_method == GET));
  assert_that (put_request_called, is_equal_to (expected_method == PUT));
  assert_that (patch_request_called, is_equal_to (expected_method == PATCH));
  assert_that (delete_request_called, is_equal_to (expected_method == DELETE));
  assert_that (head_request_called, is_equal_to (expected_method == HEAD));

  if (payload == NULL)
    {
      assert_that (last_postfields, is_null);
      assert_that (last_postfieldsize, is_equal_to (-1));
    }
  else
    {
      assert_that (last_postfields, is_equal_to_string (payload));
      assert_that (last_postfieldsize, is_equal_to ((long) strlen (payload)));
    }

  gvm_http_free (http);
  gvm_http_response_stream_free (s);
}

Describe (gvm_http);

BeforeEach (gvm_http)
{
  post_request_called = FALSE;
  get_request_called = FALSE;
  put_request_called = FALSE;
  patch_request_called = FALSE;
  delete_request_called = FALSE;
  head_request_called = FALSE;
  last_postfields = NULL;
  last_postfieldsize = -1;
  multi_init_use_real = TRUE;
  mock_perform_result = CURLE_OK;
  mock_http_status = 200;
  mock_retry_after = 0;
  mock_retry_after_result = CURLE_OK;
  mock_retry_after_calls = 0;
  mock_perform_calls = 0;
  last_connect_timeout_ms = 0;
  last_request_timeout_ms = 0;
  connect_timeout_calls = 0;
  request_timeout_calls = 0;
  mock_write_callback = NULL;
  mock_write_data = NULL;
  mock_header_callback = NULL;
  mock_header_data = NULL;
  mock_body = NULL;
  mock_body_length = 0;
  mock_header = NULL;
}

AfterEach (gvm_http)
{
}

static void
assert_base_url_rejected (const gchar *input)
{
  gchar *value = g_strdup (input);
  assert_that (gvm_http_normalize_base_url (value, GVM_HTTP_SCHEME_HTTP_HTTPS),
               is_false);
  /* Rejection must preserve the entire input, including surrounding space. */
  if (input)
    assert_that (value, is_equal_to_string (input));
  g_free (value);
}

Ensure (gvm_http, normalize_base_url_trims_whitespace_and_trailing_slashes)
{
  const struct
  {
    const gchar *input;
    const gchar *expected;
  } cases[] = {
    {"https://example.com", "https://example.com"},
    {"https://example.com/", "https://example.com"},
    {"https://example.com///", "https://example.com"},
    {" \t\r\nhttps://example.com/api/// \t\r\n", "https://example.com/api"},
    {" https://example.com/api ", "https://example.com/api"},
    {"\fhttps://example.com/\f", "https://example.com"},
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gchar *value = g_strdup (cases[i].input);
      assert_that (
        gvm_http_normalize_base_url (value, GVM_HTTP_SCHEME_HTTP_HTTPS),
        is_true);
      assert_that (value, is_equal_to_string (cases[i].expected));
      /* Normalizing an already normalized URL must leave it unchanged. */
      assert_that (
        gvm_http_normalize_base_url (value, GVM_HTTP_SCHEME_HTTP_HTTPS),
        is_true);
      assert_that (value, is_equal_to_string (cases[i].expected));
      g_free (value);
    }
}

Ensure (gvm_http, normalize_base_url_preserves_original_path_spelling)
{
  const gchar *paths[] = {
    "",
    "/api",
    "/v1..2",
    "/...",
    "/file..txt",
    "/a%2Eb",
    "/a%2fb",
    "/a%20b",
    "/a%3Fb%23c",
    "/a/./b",
    "/api/../admin",
    "/..",
    "/api/%2e%2E/admin",
    "/api/.%2e/admin",
    "/api/%2E./admin",
    "/api%2f..%2Fadmin",
    "/api%5c..%5Cadmin",
    "/api/%00",
    "/api/%2",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (paths); i++)
    {
      gchar *expected = g_strconcat ("https://example.com", paths[i], NULL);
      gchar *value = g_strconcat (" \t", expected, "///\r\n", NULL);
      assert_that (
        gvm_http_normalize_base_url (value, GVM_HTTP_SCHEME_HTTP_HTTPS),
        is_true);
      assert_that (value, is_equal_to_string (expected));
      g_free (value);
      g_free (expected);
    }
}

Ensure (gvm_http, normalize_base_url_enforces_allowed_schemes)
{
  const gchar *urls[] = {"http://example.com", "https://example.com",
                         "HtTp://example.com", "HtTpS://example.com",
                         "ftp://example.com",  "file:///tmp/example"};
  const gvm_http_scheme_t schemes[] = {
    0, GVM_HTTP_SCHEME_HTTP, GVM_HTTP_SCHEME_HTTPS, GVM_HTTP_SCHEME_HTTP_HTTPS};
  const gboolean expected[][4] = {
    {FALSE, TRUE, FALSE, TRUE},   {FALSE, FALSE, TRUE, TRUE},
    {FALSE, TRUE, FALSE, TRUE},   {FALSE, FALSE, TRUE, TRUE},
    {FALSE, FALSE, FALSE, FALSE}, {FALSE, FALSE, FALSE, FALSE},
  };

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    for (gsize j = 0; j < G_N_ELEMENTS (schemes); j++)
      {
        gchar *value = g_strdup (urls[i]);
        assert_that (gvm_http_normalize_base_url (value, schemes[j]),
                     is_equal_to (expected[i][j]));
        assert_that (value, is_equal_to_string (urls[i]));
        g_free (value);
      }
}

Ensure (gvm_http, normalize_base_url_accepts_valid_hosts_and_ports)
{
  const gchar *urls[] = {
    "http://localhost",        "https://127.0.0.1",
    "https://[::1]",           "https://example.com:1",
    "https://example.com:443", "https://example.com:65535",
    "https://[::1]:8080/api",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    {
      gchar *value = g_strdup (urls[i]);
      assert_that (
        gvm_http_normalize_base_url (value, GVM_HTTP_SCHEME_HTTP_HTTPS),
        is_true);
      assert_that (value, is_equal_to_string (urls[i]));
      g_free (value);
    }
}

Ensure (gvm_http, normalize_base_url_rejects_empty_input)
{
  const gchar *urls[] = {NULL, "", " \t\r\n"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_requires_absolute_url)
{
  const gchar *urls[] = {"/api",
                         "//example.com/api",
                         "example.com/api",
                         "https:example.com/api",
                         "https:/example.com/api",
                         "/api/https://example.com"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_requires_valid_nonempty_host)
{
  const gchar *urls[] = {"https://", "https:///", "https://:443/api",
                         "https://[::1", "https://[invalid]/api"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_rejects_credentials)
{
  const gchar *urls[] = {"https://user@example.com",
                         "https://user:pass@example.com/api",
                         "https://@example.com", "https://:pass@example.com",
                         "https://user:@example.com"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_rejects_queries)
{
  const gchar *urls[] = {"https://example.com?", "https://example.com/api?",
                         "https://example.com/api?key=value"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_rejects_fragments)
{
  const gchar *urls[] = {"https://example.com#", "https://example.com/api#",
                         "https://example.com/api#section"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_rejects_internal_whitespace_and_controls)
{
  const gchar *urls[] = {
    " https://exam ple.com/api ", " https://example.com/a b ",
    "https://example.com/a\tb",   "https://example.com/a\rb",
    "https://example.com/a\nb",   "https://example.com/a\001b",
    "https://example.com/a\177b", "\vhttps://example.com/\v"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, normalize_base_url_rejects_invalid_ports)
{
  const gchar *urls[] = {
    "https://example.com:",         " https://example.com:/api ",
    "https://[::1]:/api",           "https://example.com:0",
    "https://example.com:000/api",  "https://example.com:65536",
    "https://example.com:-1",       "https://example.com:abc",
    "https://example.com:12abc/api"};

  for (gsize i = 0; i < G_N_ELEMENTS (urls); i++)
    assert_base_url_rejected (urls[i]);
}

Ensure (gvm_http, add_header_returns_true_and_contains_header)
{
  const gchar *test_header = "Content-Type: application/json";
  gvm_http_headers_t *headers = gvm_http_headers_new ();

  gboolean added = gvm_http_add_header (headers, test_header);

  assert_that (added, is_true);
  assert_that (headers->custom_headers, is_not_null);
  assert_that (headers->custom_headers->data, is_equal_to_string (test_header));

  gvm_http_headers_free (headers);
}

Ensure (gvm_http, cleanup_headers_handles_null_safely)
{
  gvm_http_headers_free (NULL);
  assert_that (true, is_true);
}

Ensure (gvm_http, headers_new_initializes_empty_list)
{
  gvm_http_headers_t *headers = gvm_http_headers_new ();
  assert_that (headers, is_not_null);
  assert_that (headers->custom_headers, is_null);
  gvm_http_headers_free (headers);
}

Ensure (gvm_http, multi_init_returns_valid_object)
{
  gvm_http_multi_t *multi = gvm_http_multi_new ();

  assert_that (multi, is_not_null);
  assert_that (multi->handler, is_not_null);
  assert_that (multi->headers, is_not_null);

  gvm_http_multi_free (multi);
}

Ensure (gvm_http, multi_new_returns_null_when_multi_init_fails)
{
  multi_init_use_real = FALSE;
  gvm_http_multi_t *multi = gvm_http_multi_new ();
  multi_init_use_real = TRUE;
  mock_http_status = 200;
  mock_retry_after = 0;
  mock_retry_after_result = CURLE_OK;
  mock_retry_after_calls = 0;
  mock_perform_calls = 0;

  assert_that (multi, is_null);

  gvm_http_multi_free (multi);
}

Ensure (gvm_http, multi_add_handler_with_null_returns_bad_handle)
{
  gvm_http_multi_result_t result = gvm_http_multi_add_handler (NULL, NULL);
  assert_that (result, is_equal_to (GVM_HTTP_MULTI_BAD_HANDLE));
}

Ensure (gvm_http, multi_perform_with_null_returns_bad_handle)
{
  int running = 0;
  gvm_http_multi_result_t result = gvm_http_multi_perform (NULL, &running);
  assert_that (result, is_equal_to (GVM_HTTP_MULTI_BAD_HANDLE));
}

Ensure (gvm_http, multi_handler_free_does_not_crash_on_null)
{
  gvm_http_multi_handler_free (NULL, NULL);
  assert_that (true, is_true);
}

Ensure (gvm_http, response_free_does_not_crash)
{
  gvm_http_response_t *res = g_malloc0 (sizeof (gvm_http_response_t));
  res->data = g_strdup ("mock");
  res->size = 100;
  res->http_status = 200;

  gvm_http_response_free (res);

  assert_that (true, is_true);
}

Ensure (gvm_http, response_stream_free_handles_null)
{
  gvm_http_response_stream_free (NULL);
  assert_that (true, is_true);
}

Ensure (gvm_http, response_stream_free_handles_valid_stream)
{
  gvm_http_response_stream_t stream = gvm_http_response_stream_new ();
  assert_that (stream, is_not_null);
  gvm_http_response_stream_free (stream);
}

Ensure (gvm_http, response_stream_new_initializes_fields)
{
  gvm_http_response_stream_t stream = gvm_http_response_stream_new ();
  assert_that (stream, is_not_null);
  assert_that (stream->data, is_not_null);
  assert_that (stream->length, is_equal_to (0));
  assert_that (stream->multi_handler, is_not_null);
  gvm_http_response_stream_free (stream);
}

Ensure (gvm_http, http_new_returns_struct_with_valid_handler)
{
  CURL *curl = curl_easy_init ();
  assert_that (curl, is_not_null);

  gvm_http_t *http = gvm_http_t_new (curl);
  assert_that (http, is_not_null);
  assert_that (http->handler, is_equal_to (curl));

  gvm_http_free (http);
}

Ensure (gvm_http, http_new_returns_null_when_passed_null)
{
  gvm_http_t *http = gvm_http_t_new (NULL);
  assert_that (http, is_null);
}

Ensure (gvm_http, http_free_handles_null_safely)
{
  gvm_http_free (NULL);
  assert_that (true, is_true);
}

Ensure (gvm_http, http_free_frees_allocated_struct)
{
  CURL *curl = curl_easy_init ();
  assert_that (curl, is_not_null);

  gvm_http_t *http = gvm_http_t_new (curl);
  assert_that (http, is_not_null);
  assert_that (http->handler, is_equal_to (curl));

  gvm_http_free (http);
  // Cannot assert post-free directly, but reaching here means no crash
  assert_that (true, is_true);
}

Ensure (gvm_http, response_stream_reset_frees_and_resets_data)
{
  gvm_http_response_stream_t stream = gvm_http_response_stream_new ();
  assert_that (stream, is_not_null);

  g_free (stream->data);
  stream->data = g_strdup ("mock response");
  stream->length = strlen (stream->data);

  gvm_http_response_stream_reset (stream);

  assert_that (stream->length, is_equal_to (0));
  assert_that (stream->data, is_not_null);
  assert_that (strlen (stream->data), is_equal_to (0));
  assert_that (stream->data[0], is_equal_to ('\0'));

  gvm_http_response_stream_free (stream);
}

Ensure (gvm_http, store_response_header_captures_content_disposition)
{
  gvm_http_response_t response = {0};

  gchar header[] = "Content-Disposition: attachment; "
                   "filename=\"support-bundle-agent-123.tar.gz.enc\"\r\n";

  size_t processed =
    store_response_header (header, 1, strlen (header), &response);

  assert_that (processed, is_equal_to (strlen (header)));
  assert_that (response.content_disposition, is_not_null);
  assert_that (
    response.content_disposition,
    is_equal_to_string (
      "attachment; filename=\"support-bundle-agent-123.tar.gz.enc\""));

  g_free (response.content_disposition);
}

Ensure (gvm_http, store_response_header_matches_case_insensitively)
{
  gvm_http_response_t response = {0};

  gchar header[] =
    "content-disposition: attachment; filename=\"bundle.enc\"\r\n";

  store_response_header (header, 1, strlen (header), &response);

  assert_that (response.content_disposition, is_not_null);
  assert_that (response.content_disposition,
               is_equal_to_string ("attachment; filename=\"bundle.enc\""));

  g_free (response.content_disposition);
}

Ensure (gvm_http, store_response_header_trims_value)
{
  gvm_http_response_t response = {0};

  gchar header[] =
    "Content-Disposition:   attachment; filename=\"bundle.enc\"   \r\n";

  store_response_header (header, 1, strlen (header), &response);

  assert_that (response.content_disposition,
               is_equal_to_string ("attachment; filename=\"bundle.enc\""));

  g_free (response.content_disposition);
}

Ensure (gvm_http, post_request_empty_payload_sets_post_method)
{
  assert_method_and_payload (POST, "", POST);
}

Ensure (gvm_http, post_request_null_payload_sets_post_method)
{
  assert_method_and_payload (POST, NULL, POST);
}

Ensure (gvm_http, post_request_nonempty_payload_sets_post_method)
{
  const gchar *payload = "{\"key\": \"value\"}";
  assert_method_and_payload (POST, payload, POST);
}

Ensure (gvm_http, put_request_empty_payload_sets_put_method)
{
  assert_method_and_payload (PUT, "", PUT);
}

Ensure (gvm_http, put_request_null_payload_sets_put_method)
{
  assert_method_and_payload (PUT, NULL, PUT);
}

Ensure (gvm_http, put_request_nonempty_payload_sets_put_method)
{
  const gchar *payload = "{\"key\": \"value\"}";
  assert_method_and_payload (PUT, payload, PUT);
}

Ensure (gvm_http, patch_request_empty_payload_sets_patch_method)
{
  assert_method_and_payload (PATCH, "", PATCH);
}

Ensure (gvm_http, patch_request_null_payload_sets_patch_method)
{
  assert_method_and_payload (PATCH, NULL, PATCH);
}

Ensure (gvm_http, patch_request_nonempty_payload_sets_patch_method)
{
  const gchar *payload = "{\"key\": \"value\"}";
  assert_method_and_payload (PATCH, payload, PATCH);
}

Ensure (gvm_http, get_request_sets_get_method)
{
  assert_method_and_payload (GET, NULL, GET);
}

Ensure (gvm_http, head_request_sets_head_method)
{
  assert_method_and_payload (HEAD, NULL, HEAD);
}

Ensure (gvm_http, delete_request_sets_delete_method)
{
  assert_method_and_payload (DELETE, NULL, DELETE);
}

Ensure (gvm_http, request_captures_retry_after_delay)
{
  const struct
  {
    long status;
    curl_off_t delay;
    CURLcode result;
    int expected;
  } cases[] = {
    {200, 30, CURLE_OK, 30},
    {429, 120, CURLE_OK, 120},
    {503, 60, CURLE_OK, 60},
    /* Missing or unparseable headers return zero from libcurl. */
    {503, 0, CURLE_OK, 0},
    /* Older libcurl versions return negative delays for elapsed dates. */
    {503, -10, CURLE_OK, 0},
    {503, G_MAXINT, CURLE_OK, G_MAXINT},
    {503, (curl_off_t) G_MAXINT + 1, CURLE_OK, G_MAXINT},
    {503, 120, CURLE_UNKNOWN_OPTION, 0}};

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    for (int unix_request = 0; unix_request <= 1; unix_request++)
      {
        mock_http_status = cases[i].status;
        mock_retry_after = cases[i].delay;
        mock_retry_after_result = cases[i].result;
        guint previous_calls = mock_retry_after_calls;
        gvm_http_response_t *response;
        if (unix_request)
          response =
            gvm_http_request_unix ("http://example.test", GET, NULL, NULL, NULL,
                                   NULL, NULL, "/test/mock.sock", NULL);
        else
          response = gvm_http_request ("http://example.test", GET, NULL, NULL,
                                       NULL, NULL, NULL, NULL);
        assert_that (response, is_not_null);
        assert_that (response->http_status, is_equal_to (cases[i].status));
        assert_that (response->retry_after, is_equal_to (cases[i].expected));
        assert_that (mock_retry_after_calls, is_equal_to (previous_calls + 1));
        gvm_http_response_free (response);
      }
  assert_that (mock_perform_calls, is_equal_to (2 * G_N_ELEMENTS (cases)));
}

Ensure (gvm_http, failed_request_has_no_retry_delay)
{
  mock_retry_after = 120;
  mock_perform_result = CURLE_COULDNT_CONNECT;
  gvm_http_response_t *response = gvm_http_request (
    "http://example.test", GET, NULL, NULL, NULL, NULL, NULL, NULL);
  assert_that (response, is_not_null);
  assert_that (response->http_status, is_equal_to (-1));
  assert_that (response->retry_after, is_equal_to (0));
  assert_that (mock_retry_after_calls, is_equal_to (0));
  assert_that (mock_perform_calls, is_equal_to (1));
  gvm_http_response_free (response);
}

Ensure (gvm_http, request_applies_positive_timeouts)
{
  const gchar *socket_paths[] = {"/test/mock.sock", NULL, ""};
  const struct
  {
    long connect_ms;
    long request_ms;
  } cases[] = {{1234, 5678}, {5678, 1234}, {1, G_MAXLONG}, {G_MAXLONG, 1},
               {1000, 0},    {0, 2000},    {0, 0},         {-1, 2000},
               {1000, -1},   {-1, -1},     {G_MINLONG, 0}, {0, G_MINLONG}};

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    for (guint socket = 0; socket < G_N_ELEMENTS (socket_paths); socket++)
      {
        last_connect_timeout_ms = 0;
        last_request_timeout_ms = 0;
        connect_timeout_calls = 0;
        request_timeout_calls = 0;
        guint previous_calls = mock_perform_calls;
        gvm_http_response_t *response = gvm_http_request_unix_with_timeouts (
          "http://example.test", GET, NULL, NULL, NULL, NULL, NULL,
          socket_paths[socket], NULL, cases[i].connect_ms, cases[i].request_ms);

        assert_that (response, is_not_null);
        assert_that (response->http_status, is_equal_to (200));
        assert_that (mock_perform_calls, is_equal_to (previous_calls + 1));
        assert_that (connect_timeout_calls,
                     is_equal_to (cases[i].connect_ms > 0 ? 1 : 0));
        assert_that (request_timeout_calls,
                     is_equal_to (cases[i].request_ms > 0 ? 1 : 0));
        assert_that (last_connect_timeout_ms,
                     is_equal_to (MAX (cases[i].connect_ms, 0)));
        assert_that (last_request_timeout_ms,
                     is_equal_to (MAX (cases[i].request_ms, 0)));
        gvm_http_response_free (response);
      }
}

Ensure (gvm_http, timed_out_requests_preserve_response_contract)
{
  const gchar *socket_paths[] = {"/test/mock.sock", NULL, ""};
  const gchar partial_body[] = {'p', 'a', 'r', 't', '\0', 'x'};
  mock_perform_result = CURLE_OPERATION_TIMEDOUT;
  mock_retry_after = 120;
  mock_header = "Content-Disposition: attachment; filename=\"partial.bin\"\r\n";

  for (guint socket = 0; socket < G_N_ELEMENTS (socket_paths); socket++)
    for (int supplied_stream = 0; supplied_stream <= 1; supplied_stream++)
      for (int partial = 0; partial <= 1; partial++)
        {
          mock_body = partial ? partial_body : NULL;
          mock_body_length = partial ? sizeof (partial_body) : 0;
          gvm_http_response_stream_t stream = NULL;
          gvm_http_multi_t *original_multi = NULL;
          if (supplied_stream)
            {
              stream = gvm_http_response_stream_new ();
              g_clear_pointer (&stream->data, g_free);
              original_multi = stream->multi_handler;
            }

          guint previous_calls = mock_perform_calls;
          gvm_http_response_t *response = gvm_http_request_unix_with_timeouts (
            "http://example.test", GET, NULL, NULL, NULL, NULL, NULL,
            socket_paths[socket], stream, 1000, 2000);

          assert_that (response, is_not_null);
          assert_that (response->http_status, is_equal_to (-1));
          assert_that (response->retry_after, is_equal_to (0));
          assert_that (mock_retry_after_calls, is_equal_to (0));
          assert_that (mock_perform_calls, is_equal_to (previous_calls + 1));
          assert_that (response->http, is_not_null);
          assert_that (
            response->content_disposition,
            is_equal_to_string ("attachment; filename=\"partial.bin\""));
          assert_that (response->data, is_not_null);
          if (partial)
            {
              assert_that (response->size, is_equal_to (sizeof (partial_body)));
              assert_that (
                memcmp (response->data, partial_body, sizeof (partial_body)),
                is_equal_to (0));
              assert_that (response->data[response->size], is_equal_to ('\0'));
              if (stream)
                assert_that (response->data != stream->data, is_true);
            }
          else
            {
              gchar *code =
                g_strdup_printf ("\"curl_code\":%d", CURLE_OPERATION_TIMEDOUT);
              assert_that (strstr (response->data, code), is_not_null);
              assert_that (strstr (response->data, "CURL request failed"),
                           is_not_null);
              assert_that (response->size,
                           is_equal_to (strlen (response->data)));
              g_free (code);
            }
          gvm_http_response_free (response);

          if (stream)
            {
              assert_that (stream->multi_handler, is_equal_to (original_multi));
              assert_that (stream->length, is_equal_to (mock_body_length));
              if (partial)
                assert_that (
                  memcmp (stream->data, partial_body, sizeof (partial_body)),
                  is_equal_to (0));
              else
                assert_that (stream->data, is_null);
              gvm_http_response_stream_free (stream);
            }
        }
}

Ensure (gvm_http, original_requests_leave_timeout_options_unset)
{
  gvm_http_response_t *response = gvm_http_request (
    "http://example.test", GET, NULL, NULL, NULL, NULL, NULL, NULL);
  assert_that (response->http_status, is_equal_to (200));
  gvm_http_response_free (response);

  response = gvm_http_request_unix ("http://example.test", GET, NULL, NULL,
                                    NULL, NULL, NULL, "/test/mock.sock", NULL);
  assert_that (response->http_status, is_equal_to (200));
  gvm_http_response_free (response);

  assert_that (mock_perform_calls, is_equal_to (2));
  assert_that (connect_timeout_calls, is_equal_to (0));
  assert_that (request_timeout_calls, is_equal_to (0));
}

Ensure (gvm_http, initialization_failure_has_no_retry_delay)
{
  gvm_http_response_t *response =
    gvm_http_request (NULL, GET, NULL, NULL, NULL, NULL, NULL, NULL);
  assert_that (response, is_not_null);
  assert_that (response->http_status, is_equal_to (-1));
  assert_that (response->retry_after, is_equal_to (0));
  assert_that (mock_retry_after_calls, is_equal_to (0));
  assert_that (mock_perform_calls, is_equal_to (0));
  gvm_http_response_free (response);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite = create_test_suite ();

  add_test_with_context (
    suite, gvm_http, normalize_base_url_trims_whitespace_and_trailing_slashes);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_preserves_original_path_spelling);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_enforces_allowed_schemes);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_accepts_valid_hosts_and_ports);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_rejects_empty_input);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_requires_absolute_url);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_requires_valid_nonempty_host);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_rejects_credentials);
  add_test_with_context (suite, gvm_http, normalize_base_url_rejects_queries);
  add_test_with_context (suite, gvm_http, normalize_base_url_rejects_fragments);
  add_test_with_context (
    suite, gvm_http,
    normalize_base_url_rejects_internal_whitespace_and_controls);
  add_test_with_context (suite, gvm_http,
                         normalize_base_url_rejects_invalid_ports);
  add_test_with_context (suite, gvm_http,
                         add_header_returns_true_and_contains_header);
  add_test_with_context (suite, gvm_http, cleanup_headers_handles_null_safely);
  add_test_with_context (suite, gvm_http, headers_new_initializes_empty_list);
  add_test_with_context (suite, gvm_http, multi_init_returns_valid_object);
  add_test_with_context (suite, gvm_http,
                         multi_new_returns_null_when_multi_init_fails);
  add_test_with_context (suite, gvm_http,
                         multi_add_handler_with_null_returns_bad_handle);
  add_test_with_context (suite, gvm_http,
                         multi_perform_with_null_returns_bad_handle);
  add_test_with_context (suite, gvm_http,
                         multi_handler_free_does_not_crash_on_null);
  add_test_with_context (suite, gvm_http, response_free_does_not_crash);
  add_test_with_context (suite, gvm_http, response_stream_free_handles_null);
  add_test_with_context (suite, gvm_http,
                         response_stream_free_handles_valid_stream);
  add_test_with_context (suite, gvm_http,
                         response_stream_new_initializes_fields);
  add_test_with_context (suite, gvm_http,
                         http_new_returns_struct_with_valid_handler);
  add_test_with_context (suite, gvm_http,
                         http_new_returns_null_when_passed_null);
  add_test_with_context (suite, gvm_http, http_free_handles_null_safely);
  add_test_with_context (suite, gvm_http, http_free_frees_allocated_struct);
  add_test_with_context (suite, gvm_http,
                         response_stream_reset_frees_and_resets_data);
  add_test_with_context (suite, gvm_http,
                         store_response_header_captures_content_disposition);
  add_test_with_context (suite, gvm_http,
                         store_response_header_matches_case_insensitively);
  add_test_with_context (suite, gvm_http, store_response_header_trims_value);

  add_test_with_context (suite, gvm_http,
                         post_request_empty_payload_sets_post_method);
  add_test_with_context (suite, gvm_http,
                         post_request_null_payload_sets_post_method);
  add_test_with_context (suite, gvm_http,
                         post_request_nonempty_payload_sets_post_method);

  add_test_with_context (suite, gvm_http,
                         put_request_empty_payload_sets_put_method);
  add_test_with_context (suite, gvm_http,
                         put_request_null_payload_sets_put_method);
  add_test_with_context (suite, gvm_http,
                         put_request_nonempty_payload_sets_put_method);

  add_test_with_context (suite, gvm_http,
                         patch_request_empty_payload_sets_patch_method);
  add_test_with_context (suite, gvm_http,
                         patch_request_null_payload_sets_patch_method);
  add_test_with_context (suite, gvm_http,
                         patch_request_nonempty_payload_sets_patch_method);

  add_test_with_context (suite, gvm_http, get_request_sets_get_method);
  add_test_with_context (suite, gvm_http, head_request_sets_head_method);
  add_test_with_context (suite, gvm_http, delete_request_sets_delete_method);

  add_test_with_context (suite, gvm_http, request_captures_retry_after_delay);
  add_test_with_context (suite, gvm_http, failed_request_has_no_retry_delay);
  add_test_with_context (suite, gvm_http, request_applies_positive_timeouts);
  add_test_with_context (suite, gvm_http,
                         timed_out_requests_preserve_response_contract);
  add_test_with_context (suite, gvm_http,
                         original_requests_leave_timeout_options_unset);
  add_test_with_context (suite, gvm_http,
                         initialization_failure_has_no_retry_delay);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], create_text_reporter ());
  else
    ret = run_test_suite (suite, create_text_reporter ());

  destroy_test_suite (suite);

  return ret;
}
