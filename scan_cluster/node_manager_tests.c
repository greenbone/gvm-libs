/* SPDX-FileCopyrightText: 2025 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "node_manager.c"

#include <cgreen/assertions.h>
#include <cgreen/cgreen.h>
#include <cgreen/constraint_syntax_helpers.h>
#include <cgreen/internal/c_assertions.h>
#include <cgreen/mocks.h>
#include <limits.h>

static const gchar instance_json[] =
  "{\"instanceId\":\"12345678-9abc-4def-8123-456789abcdef\","
  "\"baseUrl\":\"https://scanner.example.test\","
  "\"scannerServerCertificate\":\"-----BEGIN CERTIFICATE-----\\n"
  "server-leaf\\n-----END CERTIFICATE-----\\n\","
  "\"instanceType\":\"INFRASTRUCTURE\",\"state\":\"available\","
  "\"createdAt\":\"2026-11-27T10:00:00Z\","
  "\"updatedAt\":\"2026-11-27T10:01:00Z\","
  "\"ttlTotalSeconds\":3600,\"ttlIdleSeconds\":300}";

static struct
{
  guint calls;
  gchar *url;
  gvm_http_method_t method;
  gchar *payload;
  GSList *headers;
  gchar *ca_cert;
  gchar *cert;
  gchar *key;
  gchar *socket_path;
  gboolean has_stream;
  gboolean stream_is_empty;
  long connect_timeout_ms;
  long request_timeout_ms;
} last_request;

static glong mock_status;
static int mock_retry_after;
/* Borrowed fixture data; each returned response owns a separate copy. */
static const gchar *mock_body;
static gsize mock_body_size;
/* -1 uses the allocation length; otherwise report the configured prefix. */
static gssize mock_reported_size;
static gboolean mock_returns_null;

static void
clear_last_request (void)
{
  g_free (last_request.url);
  g_free (last_request.payload);
  g_slist_free_full (last_request.headers, g_free);
  g_free (last_request.ca_cert);
  g_free (last_request.cert);
  g_free (last_request.key);
  g_free (last_request.socket_path);
  memset (&last_request, 0, sizeof (last_request));
}

Describe (node_manager);
BeforeEach (node_manager)
{
  clear_last_request ();
  mock_status = 200;
  mock_retry_after = 0;
  mock_body = instance_json;
  mock_body_size = sizeof (instance_json) - 1;
  mock_returns_null = FALSE;
  mock_reported_size = -1;
}

AfterEach (node_manager)
{
  clear_last_request ();
  mock_body = NULL;
  mock_body_size = 0;
  mock_status = 0;
  mock_retry_after = 0;
  mock_returns_null = FALSE;
  mock_reported_size = -1;
}

/* Replace the transport while retaining real parsing and response cleanup. */
gvm_http_response_t *
gvm_http_request_unix_with_timeouts (const gchar *url,
                                     gvm_http_method_t method,
                                     const gchar *payload,
                                     gvm_http_headers_t *headers,
                                     const gchar *ca_cert, const gchar *cert,
                                     const gchar *key, const gchar *socket_path,
                                     gvm_http_response_stream_t stream,
                                     long connect_timeout_ms,
                                     long request_timeout_ms)
{
  guint calls = last_request.calls;
  clear_last_request ();
  last_request.calls = calls + 1;
  last_request.url = g_strdup (url);
  last_request.method = method;
  last_request.payload = g_strdup (payload);
  if (headers)
    for (struct curl_slist *header = headers->custom_headers; header;
         header = header->next)
      last_request.headers =
        g_slist_append (last_request.headers, g_strdup (header->data));
  last_request.ca_cert = g_strdup (ca_cert);
  last_request.cert = g_strdup (cert);
  last_request.key = g_strdup (key);
  last_request.socket_path = g_strdup (socket_path);
  last_request.has_stream = stream != NULL;
  last_request.stream_is_empty =
    stream && stream->length == 0 && stream->data && stream->data[0] == '\0';
  last_request.connect_timeout_ms = connect_timeout_ms;
  last_request.request_timeout_ms = request_timeout_ms;

  if (mock_returns_null)
    return NULL;

  gvm_http_response_t *response = g_malloc0 (sizeof (*response));
  response->http_status = mock_status;
  response->retry_after = mock_retry_after;
  if (mock_body)
    {
      response->data = g_malloc0 (mock_body_size + 1);
      memcpy (response->data, mock_body, mock_body_size);
    }
  response->size =
    mock_reported_size < 0 ? mock_body_size : (gsize) mock_reported_size;
  return response;
}

static gvm_scan_node_manager_connector_t
connector_with_base_url (void)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  assert_that (conn, is_not_null);
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_BASE_URL,
                 "https://node-manager.example.test"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  return conn;
}

static void
assert_success_response (gvm_scan_node_manager_response_t *response, int status,
                         gvm_scan_node_manager_data_type_t data_type)
{
  assert_that (response, is_not_null);
  assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  assert_that (response->http_status, is_equal_to (status));
  assert_that (response->data_type, is_equal_to (data_type));
  assert_that (response->error_message, is_null);
}

static void
assert_instance_response (gvm_scan_node_manager_response_t *response,
                          int status)
{
  assert_success_response (response, status,
                           GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE);
  gvm_scan_cluster_instance_t *instance = response->data.instance;
  assert_that (instance, is_not_null);
  assert_that (instance->instance_id,
               is_equal_to_string ("12345678-9abc-4def-8123-456789abcdef"));
  assert_that (instance->base_url,
               is_equal_to_string ("https://scanner.example.test"));
  assert_that (instance->scanner_server_certificate,
               is_equal_to_string ("-----BEGIN CERTIFICATE-----\n"
                                   "server-leaf\n-----END CERTIFICATE-----\n"));
  assert_that (instance->instance_type,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE));
  assert_that (instance->state,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE));
  assert_that (instance->created_at,
               is_equal_to_string ("2026-11-27T10:00:00Z"));
  assert_that (instance->updated_at,
               is_equal_to_string ("2026-11-27T10:01:00Z"));
  assert_that (instance->ttl_total_seconds, is_equal_to (3600));
  assert_that (instance->ttl_idle_seconds, is_equal_to (300));
}

Ensure (node_manager, get_instance_success)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CA_CERT,
                                           "test-ca");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CERT,
                                           "test-client-cert");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_KEY,
                                           "test-client-key");

  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_get_instance (conn,
      "12345678-9abc-4def-8123-456789abcdef");

  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.method, is_equal_to (GET));
  assert_that (last_request.url,
               is_equal_to_string ("https://node-manager.example.test/v1/"
                                   "instances/"
                                   "12345678-9abc-4def-8123-456789abcdef"));
  assert_that (last_request.payload, is_null);
  assert_that (last_request.headers, is_null);
  assert_that (last_request.ca_cert, is_equal_to_string ("test-ca"));
  assert_that (last_request.cert, is_equal_to_string ("test-client-cert"));
  assert_that (last_request.key, is_equal_to_string ("test-client-key"));
  assert_that (last_request.connect_timeout_ms, is_equal_to (0));
  assert_that (last_request.request_timeout_ms, is_equal_to (0));
  assert_that (last_request.socket_path, is_null);
  assert_that (last_request.has_stream, is_equal_to (TRUE));
  assert_instance_response (response, 200);

  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, create_instance_success)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  const gchar *certificate = "test certificate\nwith \"quotes\" and \\slashes";
  mock_status = 201;

  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_create_instance (
      conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, certificate,
      "request-123");

  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.method, is_equal_to (POST));
  assert_that (
    last_request.url,
    is_equal_to_string ("https://node-manager.example.test/v1/instances"));
  assert_that (g_slist_length (last_request.headers), is_equal_to (2));
  assert_that (g_slist_find_custom (last_request.headers,
                                    "Content-Type: application/json",
                                    (GCompareFunc) g_strcmp0),
               is_not_null);
  assert_that (g_slist_find_custom (last_request.headers,
                                    "Idempotency-Key: \"request-123\"",
                                    (GCompareFunc) g_strcmp0),
               is_not_null);
  assert_that (last_request.payload, is_not_null);
  cJSON *payload = cJSON_Parse (last_request.payload);
  assert_that (payload, is_not_null);
  assert_that (cJSON_IsObject (payload), is_equal_to (TRUE));
  assert_that (gvm_json_obj_str (payload, "instanceType"),
               is_equal_to_string ("INFRASTRUCTURE"));
  assert_that (gvm_json_obj_str (payload, "scannerClientCertificate"),
               is_equal_to_string (certificate));
  cJSON_Delete (payload);
  assert_instance_response (response, 201);

  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_instance_success)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_status = 202;
  mock_retry_after = 30;

  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_cancel_instance (conn,
      "12345678-9abc-4def-8123-456789abcdef");

  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.method, is_equal_to (DELETE));
  assert_that (last_request.url,
               is_equal_to_string ("https://node-manager.example.test/v1/"
                                   "instances/"
                                   "12345678-9abc-4def-8123-456789abcdef"));
  assert_that (last_request.payload, is_null);
  assert_that (last_request.headers, is_null);
  assert_instance_response (response, 202);
  assert_that (response->retry_after, is_equal_to (30));

  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

/* Shared API driver keeps the error matrix identical for all operations. */
static gvm_scan_node_manager_response_t *
request_for_method (gvm_scan_node_manager_connector_t conn,
                    gvm_http_method_t method)
{
  switch (method)
    {
    case GET:
      return gvm_scan_node_manager_get_instance (conn,
        "12345678-9abc-4def-8123-456789abcdef");
    case POST:
      return gvm_scan_node_manager_create_instance (
        conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, "certificate",
        "request-123");
    case DELETE:
      return gvm_scan_node_manager_cancel_instance (conn,
        "12345678-9abc-4def-8123-456789abcdef");
    default:
      fail_test ("Unsupported test method");
      return NULL;
    }
}

static const gvm_http_method_t request_methods[] = {GET, POST, DELETE};

static void
set_mock_body (const gchar *body)
{
  mock_body = body;
  mock_body_size = body ? strlen (body) : 0;
}

static void
assert_error_response (gvm_scan_node_manager_response_t *response,
                       gvm_scan_node_manager_error_t error, int status)
{
  assert_that (response, is_not_null);
  assert_that (response->error, is_equal_to (error));
  assert_that (response->http_status, is_equal_to (status));
  assert_that (response->data_type,
               is_equal_to (GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE));
  assert_that (response->data.instance, is_null);
  assert_that (response->retry_after, is_equal_to (0));
}

Ensure (node_manager, allocation_defaults_and_null_cleanup)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  assert_that (conn, is_not_null);
  assert_that (conn->base_url, is_null);
  assert_that (conn->ca_cert, is_null);
  assert_that (conn->cert, is_null);
  assert_that (conn->key, is_null);
  assert_that (conn->connect_timeout_ms, is_equal_to (0));
  assert_that (conn->request_timeout_ms, is_equal_to (0));
  assert_that (conn->stream_resp, is_not_null);
  gvm_scan_node_manager_connector_free (conn);
  gvm_scan_node_manager_connector_free (NULL);

  gvm_scan_cluster_instance_t *instance = gvm_scan_cluster_instance_new ();
  assert_that (instance, is_not_null);
  assert_that (instance->instance_id, is_null);
  assert_that (instance->base_url, is_null);
  assert_that (instance->scanner_server_certificate, is_null);
  assert_that (instance->created_at, is_null);
  assert_that (instance->updated_at, is_null);
  assert_that (instance->instance_type,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED));
  assert_that (instance->state,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED));
  assert_that (instance->ttl_total_seconds, is_equal_to (0));
  assert_that (instance->ttl_idle_seconds, is_equal_to (0));
  gvm_scan_cluster_instance_free (instance);

  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_response_new ();
  assert_error_response (response, GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR, -1);
  assert_that (response->error_message, is_null);
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_response_free (NULL);
  gvm_scan_cluster_instance_list_free (NULL);
}

Ensure (node_manager, builder_copies_and_replaces_string_options)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  gchar **fields[] = {&conn->ca_cert, &conn->cert, &conn->key, &conn->base_url};
  const gvm_scan_node_manager_conn_opt_t options[] = {
    GVM_SCAN_NODE_MANAGER_CA_CERT, GVM_SCAN_NODE_MANAGER_CERT,
    GVM_SCAN_NODE_MANAGER_KEY, GVM_SCAN_NODE_MANAGER_BASE_URL};
  for (guint i = 0; i < G_N_ELEMENTS (options); i++)
    {
      const gchar *original = options[i] == GVM_SCAN_NODE_MANAGER_BASE_URL
                                ? "https://original.example.test" : "original";
      const gchar *replacement = options[i] == GVM_SCAN_NODE_MANAGER_BASE_URL
                                   ? "https://replacement.example.test"
                                   : "replacement";
      gchar *value = g_strdup (original);
      assert_that (
        gvm_scan_node_manager_connector_builder (conn, options[i], value),
        is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      value[0] = 'X';
      assert_that (*fields[i], is_equal_to_string (original));
      g_free (value);
      assert_that (gvm_scan_node_manager_connector_builder (conn, options[i],
                                                            replacement),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      assert_that (*fields[i], is_equal_to_string (replacement));
      assert_that (
        gvm_scan_node_manager_connector_builder (conn, options[i], NULL),
        is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
      assert_that (*fields[i], is_equal_to_string (replacement));
    }
  assert_that (gvm_scan_node_manager_connector_builder (
                 NULL, GVM_SCAN_NODE_MANAGER_BASE_URL, "url"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, (gvm_scan_node_manager_conn_opt_t) -1, "value"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_OPT));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS + 1, "value"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_OPT));
  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, builder_copies_and_replaces_timeout_options)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  long *fields[] = {&conn->connect_timeout_ms, &conn->request_timeout_ms};
  const gvm_scan_node_manager_conn_opt_t options[] = {
    GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS,
    GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS};
  const long values[] = {1234, 5678, 0, -1, LONG_MIN, LONG_MAX};

  for (guint i = 0; i < G_N_ELEMENTS (options); i++)
    {
      long other_timeout = *fields[1 - i];
      for (guint j = 0; j < G_N_ELEMENTS (values); j++)
        {
          long value = values[j];
          assert_that (gvm_scan_node_manager_connector_builder (
                         conn, options[i], &value),
                       is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
          value = 42;
          assert_that (*fields[i], is_equal_to (values[j]));
          assert_that (*fields[1 - i], is_equal_to (other_timeout));

          assert_that (gvm_scan_node_manager_connector_builder (
                         conn, options[i], NULL),
                       is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
          assert_that (*fields[i], is_equal_to (values[j]));
          assert_that (*fields[1 - i], is_equal_to (other_timeout));
        }

      long value = 1000;
      assert_that (gvm_scan_node_manager_connector_builder (
                     NULL, options[i], &value),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED));
    }

  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, builder_validates_and_normalizes_base_url)
{
  const struct
  {
    const gchar *value;
    const gchar *expected;
  } valid[] = {
    {"http://node-manager.example.test", "http://node-manager.example.test"},
    {" https://node-manager.example.test/// \t\r\n",
     "https://node-manager.example.test"},
    {"https://node-manager.example.test:8443/prefix///",
     "https://node-manager.example.test:8443/prefix"}};
  const gchar *invalid[] = {
    NULL, "", " \t\r\n", "/prefix", "node-manager.example.test",
    "https://", "ftp://node-manager.example.test",
    "https://user:pass@node-manager.example.test",
    "https://node-manager.example.test?", "https://node-manager.example.test#",
    "https://node-manager.example.test/path with spaces",
    "https://node-manager.example.test:0",
    "https://node-manager.example.test:65536"};
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();

  /* Rejected values must leave both new and configured connectors intact. */
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      assert_that (gvm_scan_node_manager_connector_builder (
                     conn, GVM_SCAN_NODE_MANAGER_BASE_URL, invalid[i]),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
      assert_that (conn->base_url, is_null);
    }
  for (guint i = 0; i < G_N_ELEMENTS (valid); i++)
    {
      assert_that (gvm_scan_node_manager_connector_builder (
                     conn, GVM_SCAN_NODE_MANAGER_BASE_URL, valid[i].value),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      assert_that (conn->base_url, is_equal_to_string (valid[i].expected));
      for (guint j = 0; j < G_N_ELEMENTS (invalid); j++)
        {
          assert_that (gvm_scan_node_manager_connector_builder (
                         conn, GVM_SCAN_NODE_MANAGER_BASE_URL, invalid[j]),
                       is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
          assert_that (conn->base_url, is_equal_to_string (valid[i].expected));
        }
    }
  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, instance_type_conversions)
{
  const gchar *valid[] = {"infrastructure", "INFRASTRUCTURE", "Infrastructure"};
  for (guint i = 0; i < G_N_ELEMENTS (valid); i++)
    assert_that (gvm_scan_cluster_instance_type_from_str (valid[i]),
                 is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE));
  const gchar *invalid[] = {NULL, "", "unknown", " infrastructure"};
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    assert_that (gvm_scan_cluster_instance_type_from_str (invalid[i]),
                 is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED));
  assert_that (gvm_scan_cluster_instance_type_to_str (
                 GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE),
               is_equal_to_string ("INFRASTRUCTURE"));
  const int unknown[] = {GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED, -1, 999};
  for (guint i = 0; i < G_N_ELEMENTS (unknown); i++)
    assert_that (gvm_scan_cluster_instance_type_to_str (unknown[i]),
                 is_equal_to_string ("undefined"));
}

Ensure (node_manager, instance_state_conversions)
{
  const struct
  {
    const gchar *name;
    gvm_scan_cluster_instance_state_t state;
  } states[] = {{"queued", GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED},
                {"starting", GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING},
                {"available", GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE},
                {"idling", GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING},
                {"stopping", GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING},
                {"stopped", GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED},
                {"canceled", GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED},
                {"error", GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR},
                {"completed", GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED}};
  for (guint i = 0; i < G_N_ELEMENTS (states); i++)
    {
      gchar *upper = g_ascii_strup (states[i].name, -1);
      assert_that (gvm_scan_cluster_instance_state_from_str (states[i].name),
                   is_equal_to (states[i].state));
      assert_that (gvm_scan_cluster_instance_state_from_str (upper),
                   is_equal_to (states[i].state));
      assert_that (gvm_scan_cluster_instance_state_to_str (states[i].state),
                   is_equal_to_string (states[i].name));
      g_free (upper);
    }
  const gchar *invalid[] = {NULL, "", "unknown"};
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++)
    assert_that (gvm_scan_cluster_instance_state_from_str (invalid[i]),
                 is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED));
  const int unknown[] = {GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED, -1, 999};
  for (guint i = 0; i < G_N_ELEMENTS (unknown); i++)
    assert_that (gvm_scan_cluster_instance_state_to_str (unknown[i]),
                 is_equal_to_string ("undefined"));
}

Ensure (node_manager, response_owns_instance_lists_and_error_message)
{
  /* Actual releases are checked by running this test under leak detection. */
  for (int count = 0; count <= 2; count++)
    {
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_response_new ();
      response->error_message = g_strdup ("owned error");
      response->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST;
      gvm_scan_cluster_instance_list_t *list = g_malloc0 (sizeof (*list));
      response->data.instance_list = list;
      list->count = count;
      list->next_url = g_strdup ("/v1/instances?cursor=next-page");
      list->instances = g_new0 (gvm_scan_cluster_instance_t *, count);
      for (int i = 0; i < count; i++)
        {
          cJSON *json = cJSON_Parse (instance_json);
          list->instances[i] = gvm_scan_cluster_instance_from_cjson (json);
          cJSON_Delete (json);
          assert_that (list->instances[i]->instance_id,
                       is_equal_to_string ("12345678-9abc-4def-8123-456789abcdef"));
        }
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_cluster_instance_list_free (
    g_malloc0 (sizeof (gvm_scan_cluster_instance_list_t)));
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_response_new ();
  response->error_message = g_strdup ("no data error");
  gvm_scan_node_manager_response_free (response);
}

Ensure (node_manager, invalid_arguments_do_not_send_requests)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gvm_scan_node_manager_response_t *responses[] = {
    gvm_scan_node_manager_get_instance (NULL,
      "12345678-9abc-4def-8123-456789abcdef"),
    gvm_scan_node_manager_get_instance (conn, NULL),
    gvm_scan_node_manager_cancel_instance (NULL,
      "12345678-9abc-4def-8123-456789abcdef"),
    gvm_scan_node_manager_cancel_instance (conn, NULL),
    gvm_scan_node_manager_create_instance (
      NULL, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, "cert", "key"),
    gvm_scan_node_manager_create_instance (
      conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED, "cert", "key"),
    gvm_scan_node_manager_create_instance (
      conn, (gvm_scan_cluster_instance_type_t) -1, "cert", "key"),
    gvm_scan_node_manager_create_instance (conn, 999, "cert", "key"),
    gvm_scan_node_manager_create_instance (
      conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, NULL, "key"),
    gvm_scan_node_manager_create_instance (
      conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, "cert", NULL)};
  for (guint i = 0; i < G_N_ELEMENTS (responses); i++)
    {
      assert_error_response (responses[i], GVM_SCAN_NODE_MANAGER_INVALID_VALUE,
                             -1);
      assert_that (responses[i]->error_message, is_null);
      gvm_scan_node_manager_response_free (responses[i]);
    }
  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, http_status_matrix)
{
  const struct
  {
    int status;
    gvm_scan_node_manager_error_t error;
  } cases[] = {{200, GVM_SCAN_NODE_MANAGER_OK},
               {201, GVM_SCAN_NODE_MANAGER_OK},
               {202, GVM_SCAN_NODE_MANAGER_OK},
               {400, GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST},
               {404, GVM_SCAN_NODE_MANAGER_NOT_FOUND},
               {409, GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS},
               {415, GVM_SCAN_NODE_MANAGER_INVALID_REQUEST},
               {422, GVM_SCAN_NODE_MANAGER_INVALID_REQUEST},
               {429, GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS},
               {500, GVM_SCAN_NODE_MANAGER_SERVER_ERROR},
               {503, GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE},
               {204, GVM_SCAN_NODE_MANAGER_OK},
               {401, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {403, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {302, GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR},
               {418, GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR}};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      assert_that (
        gvm_scan_node_manager_error_from_http_status (cases[i].status),
        is_equal_to (cases[i].error));
      for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
        {
          if (cases[i].error == GVM_SCAN_NODE_MANAGER_OK
              && ((request_methods[m] == GET && cases[i].status != 200)
                  || (request_methods[m] == POST && cases[i].status != 200
                      && cases[i].status != 201)
                  || (request_methods[m] == DELETE && cases[i].status == 201)))
            continue;
          mock_status = cases[i].status;
          if (cases[i].error != GVM_SCAN_NODE_MANAGER_OK)
            set_mock_body ("{\"title\":\"request failed\"}");
          else
            set_mock_body (cases[i].status == 204 ? NULL : instance_json);
          guint previous_calls = last_request.calls;
          gvm_scan_node_manager_response_t *response =
            request_for_method (conn, request_methods[m]);
          assert_that (last_request.calls, is_equal_to (previous_calls + 1));
          if (cases[i].error == GVM_SCAN_NODE_MANAGER_OK)
            {
              if (cases[i].status == 204)
                assert_success_response (response, cases[i].status,
                                         GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE);
              else
                assert_instance_response (response, cases[i].status);
            }
          else
            {
              assert_error_response (response, cases[i].error, cases[i].status);
              assert_that (response->error_message,
                           is_equal_to_string ("request failed"));
            }
          gvm_scan_node_manager_response_free (response);
        }
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, connection_failures)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    for (int null_response = 0; null_response <= 1; null_response++)
      {
        mock_returns_null = null_response;
        mock_status = -1;
        guint previous_calls = last_request.calls;
        gvm_scan_node_manager_response_t *response =
          request_for_method (conn, request_methods[m]);
        assert_error_response (response,
                               GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED, -1);
        assert_that (response->error_message, is_null);
        assert_that (last_request.calls, is_equal_to (previous_calls + 1));
        gvm_scan_node_manager_response_free (response);
      }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, error_body_variants_preserve_status)
{
  const gchar *bodies[] = {NULL,
                           "",
                           "{",
                           "[]",
                           "null",
                           "42",
                           "{}",
                           "{\"title\":42}",
                           "{\"title\":null}",
                           "{\"title\":\"service busy\"}",
                           "{\"title\":\"\"}"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_status = 503;
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
      {
        set_mock_body (bodies[i]);
        gvm_scan_node_manager_response_t *response =
          request_for_method (conn, request_methods[m]);
        assert_error_response (response,
                               GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE, 503);
        if (i == 9)
          assert_that (response->error_message,
                       is_equal_to_string ("service busy"));
        else if (i == 10)
          assert_that (response->error_message, is_equal_to_string (""));
        else
          assert_that (response->error_message, is_null);
        gvm_scan_node_manager_response_free (response);
      }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, invalid_instance_json_is_rejected)
{
  const gchar *bodies[] = {
    NULL,   "",   "{",    "{\"instanceId\":", "[]", "[{}]",
    "null", "42", "true", "\"text\""};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
      {
        set_mock_body (bodies[i]);
        gvm_scan_node_manager_response_t *response =
          request_for_method (conn, request_methods[m]);
        assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                               200);
        assert_that (response->error_message, is_null);
        gvm_scan_node_manager_response_free (response);
      }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, instance_parser_defaults_and_wrong_types)
{
  /* Partial objects remain supported; these tests do not impose a schema. */
  const gchar *bodies[] = {
    "{}",
    "{\"instanceId\":1,\"baseUrl\":false,\"instanceType\":[],\"state\":{},"
    "\"createdAt\":null,\"updatedAt\":[],\"ttlTotalSeconds\":\"3600\","
    "\"ttlIdleSeconds\":null,\"scannerServerCertificate\":42}",
    "{\"scannerServerCertificate\":null}",
    "{\"instanceType\":\"unknown\",\"state\":\"unknown\",\"extraField\":123}"};
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      cJSON *json = cJSON_Parse (bodies[i]);
      gvm_scan_cluster_instance_t *instance =
        gvm_scan_cluster_instance_from_cjson (json);
      cJSON_Delete (json);
      assert_that (instance->instance_id, is_null);
      assert_that (instance->base_url, is_null);
      assert_that (instance->scanner_server_certificate, is_null);
      assert_that (instance->created_at, is_null);
      assert_that (instance->updated_at, is_null);
      assert_that (instance->instance_type,
                   is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED));
      assert_that (instance->state,
                   is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED));
      assert_that (instance->ttl_total_seconds, is_equal_to (0));
      assert_that (instance->ttl_idle_seconds, is_equal_to (0));
      gvm_scan_cluster_instance_free (instance);
    }
}

Ensure (node_manager, instance_parser_integer_limits)
{
  cJSON *json = cJSON_CreateObject ();
  cJSON_AddNumberToObject (json, "ttlTotalSeconds", INT_MAX);
  cJSON_AddNumberToObject (json, "ttlIdleSeconds", INT_MIN);
  gvm_scan_cluster_instance_t *instance =
    gvm_scan_cluster_instance_from_cjson (json);
  cJSON_Delete (json);
  assert_that (instance->ttl_total_seconds, is_equal_to (INT_MAX));
  assert_that (instance->ttl_idle_seconds, is_equal_to (INT_MIN));
  gvm_scan_cluster_instance_free (instance);
}

Ensure (node_manager, json_parsing_respects_response_length)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  /* The complete allocation is valid JSON; only its reported prefix is not. */
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    {
      set_mock_body (instance_json);
      mock_reported_size = strlen (instance_json) - 1;
      gvm_scan_node_manager_response_t *response =
        request_for_method (conn, request_methods[m]);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             200);
      gvm_scan_node_manager_response_free (response);
    }
  set_mock_body ("{\"title\":\"unreported\"}");
  mock_reported_size = 1;
  mock_status = 400;
  gvm_scan_node_manager_response_t *response = request_for_method (conn, GET);
  assert_error_response (response, GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST,
                         400);
  assert_that (response->error_message, is_null);
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_and_cancel_reject_invalid_instance_ids)
{
  const gchar *ids[] = {
    NULL, "", "instance-123", "space /?#%", "Gr\303\274n",
    "12345678-9ABC-4DEF-8123-456789ABCDEF",
    "12345678-9abc-4def-8123-456789abcdeF",
    "123456789abc4def8123456789abcdef",
    "{12345678-9abc-4def-8123-456789abcdef}",
    "12345678-9abc-4def-8123-456789abcde",
    "12345678-9abc-4def-8123-456789abcdef0",
    "12345678_9abc-4def-8123-456789abcdef",
    "1234567-89abc-4def-8123-456789abcdef",
    "12345678-9abc-4def-8123-456789abcdeg",
    "12345678-9abc-4def-8123-456789abcdef\n",
    " 12345678-9abc-4def-8123-456789abcdef"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (ids); i++)
    {
      assert_that (gvm_scan_node_manager_instance_id_valid (ids[i]), is_false);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instance (conn, ids[i]);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_VALUE, -1);
      assert_that (last_request.calls, is_equal_to (0));
      gvm_scan_node_manager_response_free (response);
      response = gvm_scan_node_manager_cancel_instance (conn, ids[i]);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_VALUE, -1);
      assert_that (last_request.calls, is_equal_to (0));
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, repeated_requests_keep_responses_independent)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    {
      mock_status = 200;
      set_mock_body (instance_json);
      gvm_scan_node_manager_response_t *first =
        request_for_method (conn, request_methods[m]);
      mock_status = 429;
      set_mock_body ("{\"title\":\"try again\"}");
      gvm_scan_node_manager_response_t *error =
        request_for_method (conn, request_methods[m]);
      int last_status = request_methods[m] == DELETE ? 202 : 201;
      mock_status = last_status;
      set_mock_body (instance_json);
      gvm_scan_node_manager_response_t *last =
        request_for_method (conn, request_methods[m]);
      assert_error_response (error, GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS,
                             429);
      assert_that (error->error_message, is_equal_to_string ("try again"));
      assert_instance_response (first, 200);
      assert_instance_response (last, last_status);
      gvm_scan_node_manager_response_free (first);
      gvm_scan_node_manager_response_free (error);
      gvm_scan_node_manager_response_free (last);
    }
  assert_that (last_request.calls, is_equal_to (9));
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, transport_options_forwarded_for_all_requests)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  long connect_timeout_ms = 1234;
  long request_timeout_ms = 5678;
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS,
                 &connect_timeout_ms),
               is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS,
                 &request_timeout_ms),
               is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CA_CERT,
                                           "CA content");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CERT,
                                           "certificate content");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_KEY,
                                           "key content");
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    {
      gvm_scan_node_manager_response_t *response =
        request_for_method (conn, request_methods[m]);
      assert_that (last_request.method, is_equal_to (request_methods[m]));
      assert_that (last_request.ca_cert, is_equal_to_string ("CA content"));
      assert_that (last_request.cert,
                   is_equal_to_string ("certificate content"));
      assert_that (last_request.key, is_equal_to_string ("key content"));
      assert_that (last_request.connect_timeout_ms,
                   is_equal_to (connect_timeout_ms));
      assert_that (last_request.request_timeout_ms,
                   is_equal_to (request_timeout_ms));
      assert_that (last_request.socket_path, is_null);
      assert_that (last_request.has_stream, is_equal_to (TRUE));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, normalized_base_url_and_valid_instance_id)
{
  assert_that (gvm_scan_node_manager_instance_id_valid (
                 "12345678-9abc-4def-8123-456789abcdef"), is_true);
  const gchar *bases[] = {"https://node-manager.example.test/",
                          " https://node-manager.example.test/prefix/// "};
  const gchar *expected[] = {
    "https://node-manager.example.test/v1/instances/"
    "12345678-9abc-4def-8123-456789abcdef",
    "https://node-manager.example.test/prefix/v1/instances/"
    "12345678-9abc-4def-8123-456789abcdef"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (bases); i++)
    {
      assert_that (gvm_scan_node_manager_connector_builder (
                     conn, GVM_SCAN_NODE_MANAGER_BASE_URL, bases[i]),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instance (conn,
          "12345678-9abc-4def-8123-456789abcdef");
      assert_that (last_request.url, is_equal_to_string (expected[i]));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
      response = gvm_scan_node_manager_cancel_instance (conn,
        "12345678-9abc-4def-8123-456789abcdef");
      assert_that (last_request.url, is_equal_to_string (expected[i]));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, http_errors_copy_retry_after)
{
  const struct
  {
    int status;
    gvm_scan_node_manager_error_t error;
  } cases[] = {{400, GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST},
               {404, GVM_SCAN_NODE_MANAGER_NOT_FOUND},
               {409, GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS},
               {415, GVM_SCAN_NODE_MANAGER_INVALID_REQUEST},
               {422, GVM_SCAN_NODE_MANAGER_INVALID_REQUEST},
               {429, GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS},
               {500, GVM_SCAN_NODE_MANAGER_SERVER_ERROR},
               {503, GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE},
               {403, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED}};
  const int delays[] = {0, 120, G_MAXINT};
  const gchar *bodies[] = {NULL, "{", "{\"title\":\"try later\"}"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
      for (guint d = 0; d < G_N_ELEMENTS (delays); d++)
        for (guint b = 0; b < G_N_ELEMENTS (bodies); b++)
          {
            mock_status = cases[i].status;
            mock_retry_after = delays[d];
            set_mock_body (bodies[b]);
            gvm_scan_node_manager_response_t *response =
              request_for_method (conn, request_methods[m]);
            assert_that (response, is_not_null);
            assert_that (response->error, is_equal_to (cases[i].error));
            assert_that (response->http_status, is_equal_to (cases[i].status));
            assert_that (response->data_type,
                         is_equal_to (GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE));
            assert_that (response->data.instance, is_null);
            assert_that (response->retry_after, is_equal_to (delays[d]));
            if (b == 2)
              assert_that (response->error_message,
                           is_equal_to_string ("try later"));
            else
              assert_that (response->error_message, is_null);
            gvm_scan_node_manager_response_free (response);
          }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, retry_after_on_delete_success_and_transport_failure)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_retry_after = 120;
  for (guint m = 0; m < G_N_ELEMENTS (request_methods); m++)
    {
      /* Keep a prior error response alive to check each response owns its
       * delay. */
      mock_status = 503;
      set_mock_body ("{\"title\":\"busy\"}");
      gvm_scan_node_manager_response_t *error =
        request_for_method (conn, request_methods[m]);
      assert_that (error->retry_after, is_equal_to (120));
      for (int status = 200; status <= 202; status++)
        {
          mock_status = status;
          set_mock_body (instance_json);
          gvm_scan_node_manager_response_t *response =
            request_for_method (conn, request_methods[m]);
          assert_instance_response (response, status);
          assert_that (response->retry_after,
                       is_equal_to (request_methods[m] == DELETE ? 120 : 0));
          gvm_scan_node_manager_response_free (response);
        }
      mock_status = -1;
      gvm_scan_node_manager_response_t *response =
        request_for_method (conn, request_methods[m]);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED,
                             -1);
      gvm_scan_node_manager_response_free (response);
      mock_returns_null = TRUE;
      response = request_for_method (conn, request_methods[m]);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED,
                             -1);
      gvm_scan_node_manager_response_free (response);
      mock_returns_null = FALSE;
      assert_that (error->retry_after, is_equal_to (120));
      assert_that (error->error_message, is_equal_to_string ("busy"));
      gvm_scan_node_manager_response_free (error);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_returns_terminal_or_stopping_instance)
{
  const struct
  {
    int status;
    const gchar *state;
    gvm_scan_cluster_instance_state_t expected_state;
    int retry_after;
  } cases[] = {{200, "stopped", GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED, 0},
               {202, "stopping", GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING, 30}};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      cJSON *json = cJSON_Parse (instance_json);
      cJSON_DeleteItemFromObject (json, "state");
      cJSON_AddStringToObject (json, "state", cases[i].state);
      gchar *body = cJSON_PrintUnformatted (json);
      cJSON_Delete (json);
      mock_status = cases[i].status;
      mock_retry_after = cases[i].retry_after;
      set_mock_body (body);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_instance (conn,
          "12345678-9abc-4def-8123-456789abcdef");
      g_free (body);
      set_mock_body (NULL);
      assert_success_response (response, cases[i].status,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE);
      assert_that (response->data.instance, is_not_null);
      assert_that (response->data.instance->state,
                   is_equal_to (cases[i].expected_state));
      assert_that (response->data.instance->instance_id,
                   is_equal_to_string ("12345678-9abc-4def-8123-456789abcdef"));
      assert_that (
        response->data.instance->scanner_server_certificate,
        is_equal_to_string ("-----BEGIN CERTIFICATE-----\n"
                            "server-leaf\n-----END CERTIFICATE-----\n"));
      assert_that (response->retry_after, is_equal_to (cases[i].retry_after));
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_no_content_succeeds_without_instance)
{
  const gchar *bodies[] = {NULL, ""};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_status = 204;
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      set_mock_body (bodies[i]);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_instance (conn,
          "12345678-9abc-4def-8123-456789abcdef");
      assert_success_response (response, 204,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE);
      assert_that (response->data.instance, is_null);
      assert_that (response->retry_after, is_equal_to (0));
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_pending_rejects_invalid_body)
{
  const gchar *bodies[] = {NULL, "", "{", "[]", "null"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_status = 202;
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      set_mock_body (bodies[i]);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_instance (conn,
          "12345678-9abc-4def-8123-456789abcdef");
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             202);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

/* A spec-shaped page; the caller owns the JSON text used by the HTTP mock. */
static gchar *
instance_page_json (int count, const gchar *next)
{
  cJSON *page = cJSON_CreateObject ();
  cJSON *links = cJSON_AddObjectToObject (page, "_links");
  cJSON *self = cJSON_AddObjectToObject (links, "self");
  cJSON_AddStringToObject (self, "href", "/v1/instances?limit=2");
  if (next)
    {
      cJSON *link = cJSON_AddObjectToObject (links, "next");
      cJSON_AddStringToObject (link, "href", next);
    }
  cJSON *data = cJSON_AddArrayToObject (page, "data");
  for (int i = 0; i < count; i++)
    {
      cJSON *item = cJSON_Parse (instance_json);
      gchar *id = g_strdup_printf ("00000000-0000-4000-8000-%012d", i + 1);
      cJSON_DeleteItemFromObject (item, "instanceId");
      cJSON_AddStringToObject (item, "instanceId", id);
      gchar *href = g_strdup_printf ("/v1/instances/%s", id);
      cJSON *item_links = cJSON_AddObjectToObject (item, "_links");
      cJSON_AddStringToObject (cJSON_AddObjectToObject (item_links, "self"),
                               "href", href);
      g_free (href);
      g_free (id);
      cJSON_AddItemToArray (data, item);
    }
  gchar *body = cJSON_PrintUnformatted (page);
  cJSON_Delete (page);
  return body;
}

Ensure (node_manager, get_instances_default_empty_page)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gchar *body = instance_page_json (0, NULL);
  set_mock_body (body);
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_get_instances (
      conn, 0, GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED,
      GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED);
  g_free (body);
  set_mock_body (NULL);
  assert_success_response (response, 200,
                           GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
  assert_that (response->data.instance_list, is_not_null);
  assert_that (response->data.instance_list->count, is_equal_to (0));
  assert_that (response->data.instance_list->next_url, is_null);
  assert_that (
    last_request.url,
    is_equal_to_string ("https://node-manager.example.test/v1/instances"));
  assert_that (last_request.method, is_equal_to (GET));
  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.payload, is_null);
  assert_that (last_request.headers, is_null);
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_filters_and_follows_next)
{
  const gchar *next = "/v1/"
                      "instances?limit=2&state=available&instanceType="
                      "INFRASTRUCTURE&cursor=a%2Bb%2F%3D";
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gchar *body = instance_page_json (2, next);
  set_mock_body (body);
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_get_instances (
      conn, 2, GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE,
      GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE);
  g_free (body);
  assert_success_response (response, 200,
                           GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
  gvm_scan_cluster_instance_list_t *list = response->data.instance_list;
  assert_that (list->count, is_equal_to (2));
  assert_that (list->instances[0]->instance_id,
               is_equal_to_string ("00000000-0000-4000-8000-000000000001"));
  assert_that (list->instances[1]->instance_id,
               is_equal_to_string ("00000000-0000-4000-8000-000000000002"));
  assert_that (
    list->instances[0]->scanner_server_certificate,
    is_equal_to_string (
      "-----BEGIN CERTIFICATE-----\nserver-leaf\n-----END CERTIFICATE-----\n"));
  assert_that (list->instances[0]->state,
               is_equal_to (GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE));
  assert_that (list->instances[0]->ttl_total_seconds, is_equal_to (3600));
  assert_that (list->next_url, is_equal_to_string (next));
  assert_that (
    last_request.url,
    is_equal_to_string (
      "https://node-manager.example.test/v1/"
      "instances?limit=2&state=available&instanceType=INFRASTRUCTURE"));

  body = instance_page_json (0, NULL);
  set_mock_body (body);
  gvm_scan_node_manager_response_t *last =
    gvm_scan_node_manager_get_instances_next (conn, list->next_url);
  g_free (body);
  set_mock_body (NULL);
  assert_success_response (last, 200,
                           GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
  assert_that (
    last_request.url,
    is_equal_to_string ("https://node-manager.example.test/v1/"
                        "instances?limit=2&state=available&instanceType="
                        "INFRASTRUCTURE&cursor=a%2Bb%2F%3D"));
  assert_that (last->data.instance_list->next_url, is_null);
  assert_that (list->count, is_equal_to (2));
  gvm_scan_node_manager_response_free (last);
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_handles_optional_parameters)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gvm_scan_node_manager_connector_builder (
    conn, GVM_SCAN_NODE_MANAGER_BASE_URL, "https://node-manager.example.test/");
  gchar *body = instance_page_json (0, NULL);
  set_mock_body (body);
  const struct
  {
    int limit;
    gvm_scan_cluster_instance_state_t state;
    gvm_scan_cluster_instance_type_t type;
    const gchar *query;
  } cases[] = {
    {1, 0, 0, "?limit=1"},
    {200, 0, 0, "?limit=200"},
    {201, 0, 0, "?limit=201"},
    {1000, 0, 0, "?limit=1000"},
    {0, GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING, 0, "?state=stopping"},
    {0, 0, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE,
     "?instanceType=INFRASTRUCTURE"}};
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instances (conn, cases[i].limit,
                                             cases[i].state, cases[i].type);
      assert_success_response (response, 200,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
      gchar *expected = g_strconcat (
        "https://node-manager.example.test/v1/instances", cases[i].query, NULL);
      assert_that (last_request.url, is_equal_to_string (expected));
      g_free (expected);
      gvm_scan_node_manager_response_free (response);
    }
  g_free (body);
  set_mock_body (NULL);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_validates_arguments)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gvm_scan_node_manager_connector_t unconfigured =
    gvm_scan_node_manager_connector_new ();
  gvm_scan_node_manager_response_t *responses[] = {
    gvm_scan_node_manager_get_instances (NULL, 0, 0, 0),
    gvm_scan_node_manager_get_instances (unconfigured, 0, 0, 0),
    gvm_scan_node_manager_get_instances (conn, -1, 0, 0),
    gvm_scan_node_manager_get_instances (conn, 0, -1, 0),
    gvm_scan_node_manager_get_instances (conn, 0, 999, 0),
    gvm_scan_node_manager_get_instances (conn, 0, 0, -1),
    gvm_scan_node_manager_get_instances (conn, 0, 0, 999),
    gvm_scan_node_manager_get_instances_next (NULL, "/v1/instances"),
    gvm_scan_node_manager_get_instances_next (unconfigured, "/v1/instances"),
    gvm_scan_node_manager_get_instances_next (conn, NULL),
    gvm_scan_node_manager_get_instances_next (conn, ""),
    gvm_scan_node_manager_get_instances_next (
      conn, "https://other.example.test/v1/instances"),
    gvm_scan_node_manager_get_instances_next (
      conn, "http://node-manager.example.test/v1/instances"),
    gvm_scan_node_manager_get_instances_next (
      conn, "https://node-manager.example.test:8444/v1/instances"),
    gvm_scan_node_manager_get_instances_next (
      conn, "//other.example.test/v1/instances")};
  for (guint i = 0; i < G_N_ELEMENTS (responses); i++)
    {
      assert_error_response (responses[i], GVM_SCAN_NODE_MANAGER_INVALID_VALUE,
                             -1);
      gvm_scan_node_manager_response_free (responses[i]);
    }
  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_connector_free (unconfigured);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_rejects_malformed_pages)
{
  const gchar *bodies[] = {
    NULL,
    "",
    "{",
    "[]",
    "null",
    "{}",
    "{\"data\":{},\"_links\":{\"self\":{}}}",
    "{\"data\":[],\"_links\":{}}",
    "{\"data\":[]}",
    "{\"data\":[],\"_links\":{\"self\":null}}",
    "{\"data\":[],\"_links\":{\"self\":{\"href\":42}}}",
    "{\"data\":[],\"_links\":{\"self\":{},\"next\":null}}",
    "{\"data\":[],\"_links\":{\"self\":{},\"next\":{\"href\":42}}}",
    "{\"data\":[{},null],\"_links\":{\"self\":{}}}",
    "{\"data\":[1],\"_links\":{\"self\":{}}}"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      set_mock_body (bodies[i]);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instances (conn, 0, 0, 0);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             200);
      gvm_scan_node_manager_response_free (response);
    }
  gchar *body = instance_page_json (0, NULL);
  set_mock_body (body);
  const int statuses[] = {201, 202, 204};
  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      int status = statuses[i];
      mock_status = status;
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instances (conn, 0, 0, 0);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             status);
      gvm_scan_node_manager_response_free (response);
    }
  g_free (body);
  set_mock_body (NULL);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_http_and_transport_errors)
{
  const struct
  {
    int status;
    gvm_scan_node_manager_error_t error;
  } cases[] = {{400, GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST},
               {401, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {403, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {500, GVM_SCAN_NODE_MANAGER_SERVER_ERROR},
               {-1, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED}};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  set_mock_body ("{\"title\":\"request failed\"}");
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    for (int next_page = 0; next_page <= 1; next_page++)
      {
        mock_status = cases[i].status;
        gvm_scan_node_manager_response_t *response =
          next_page ? gvm_scan_node_manager_get_instances_next (
                        conn, "/v1/instances?cursor=expired")
                    : gvm_scan_node_manager_get_instances (conn, 0, 0, 0);
        assert_error_response (response, cases[i].error, cases[i].status);
        if (cases[i].status != -1)
          assert_that (response->error_message,
                       is_equal_to_string ("request failed"));
        gvm_scan_node_manager_response_free (response);
      }
  mock_returns_null = TRUE;
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_get_instances (conn, 0, 0, 0);
  assert_error_response (response, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED, -1);
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, get_instances_next_resolves_relative_and_absolute_links)
{
  const gchar *links[] = {
    "?cursor=a%2Bb&limit=2", "/v1/instances?cursor=a%2Bb&limit=2",
    "https://node-manager.example.test/v1/instances?cursor=a%2Bb&limit=2"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gchar *body = instance_page_json (0, NULL);
  set_mock_body (body);
  for (guint i = 0; i < G_N_ELEMENTS (links); i++)
    {
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instances_next (conn, links[i]);
      assert_success_response (response, 200,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
      assert_that (last_request.url,
                   is_equal_to_string ("https://node-manager.example.test/v1/"
                                       "instances?cursor=a%2Bb&limit=2"));
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_builder (
    conn, GVM_SCAN_NODE_MANAGER_BASE_URL,
    "https://node-manager.example.test/prefix/");
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_get_instances_next (conn, "?cursor=a%2Bb&limit=2");
  assert_success_response (response, 200,
                           GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST);
  assert_that (last_request.url,
               is_equal_to_string ("https://node-manager.example.test/prefix/"
                                   "v1/instances?cursor=a%2Bb&limit=2"));
  gvm_scan_node_manager_response_free (response);

  g_free (body);
  set_mock_body (NULL);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_all_instances_success)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  gvm_scan_node_manager_connector_builder (
    conn, GVM_SCAN_NODE_MANAGER_BASE_URL, "https://node-manager.example.test/");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CA_CERT,
                                           "test-ca");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_CERT,
                                           "test-cert");
  gvm_scan_node_manager_connector_builder (conn, GVM_SCAN_NODE_MANAGER_KEY,
                                           "test-key");
  mock_status = 202;
  const struct
  {
    const gchar *body;
    int count;
  } cases[] = {{"{\"scheduled_count\":3}", 3},
               {"{\"scheduled_count\":0}", 0},
               {"{}", 0},
               {"{\"scheduled_count\":2147483647}", G_MAXINT}};
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      set_mock_body (cases[i].body);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_all_instances (conn);
      assert_success_response (response, 202,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_INT);
      assert_that (response->data.int_value, is_equal_to (cases[i].count));
      assert_that (last_request.calls, is_equal_to (i + 1));
      assert_that (
        last_request.url,
        is_equal_to_string ("https://node-manager.example.test/v1/instances"));
      assert_that (last_request.method, is_equal_to (DELETE));
      assert_that (last_request.payload, is_null);
      assert_that (last_request.headers, is_null);
      assert_that (last_request.ca_cert, is_equal_to_string ("test-ca"));
      assert_that (last_request.cert, is_equal_to_string ("test-cert"));
      assert_that (last_request.key, is_equal_to_string ("test-key"));
      assert_that (last_request.socket_path, is_null);
      assert_that (last_request.has_stream, is_equal_to (TRUE));
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_all_instances_validates_connector)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  gvm_scan_node_manager_response_t *responses[] = {
    gvm_scan_node_manager_cancel_all_instances (NULL),
    gvm_scan_node_manager_cancel_all_instances (conn)};
  for (guint i = 0; i < G_N_ELEMENTS (responses); i++)
    {
      assert_error_response (responses[i], GVM_SCAN_NODE_MANAGER_INVALID_VALUE,
                             -1);
      gvm_scan_node_manager_response_free (responses[i]);
    }
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_BASE_URL, ""),
               is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
  assert_that (conn->base_url, is_null);
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_cancel_all_instances (conn);
  assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_VALUE, -1);
  assert_that (last_request.calls, is_equal_to (0));
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_all_instances_rejects_invalid_result)
{
  const gchar *bodies[] = {NULL,
                           "",
                           "{",
                           "[]",
                           "null",
                           "{\"scheduled_count\":null}",
                           "{\"scheduled_count\":\"3\"}",
                           "{\"scheduled_count\":true}",
                           "{\"scheduled_count\":[]}",
                           "{\"scheduled_count\":-1}",
                           "{\"scheduled_count\":1.5}",
                           "{\"scheduled_count\":2147483648}"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  mock_status = 202;
  for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      set_mock_body (bodies[i]);
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_all_instances (conn);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             202);
      gvm_scan_node_manager_response_free (response);
    }
  const int statuses[] = {200, 201, 204};
  set_mock_body ("{\"scheduled_count\":1}");
  for (guint i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      mock_status = statuses[i];
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_all_instances (conn);
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             statuses[i]);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, cancel_all_instances_http_and_transport_errors)
{
  const struct
  {
    int status;
    gvm_scan_node_manager_error_t error;
  } cases[] = {{400, GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST},
               {401, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {403, GVM_SCAN_NODE_MANAGER_ACCESS_DENIED},
               {429, GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS},
               {500, GVM_SCAN_NODE_MANAGER_SERVER_ERROR},
               {-1, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED}};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  set_mock_body ("{\"title\":\"cleanup failed\"}");
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      mock_status = cases[i].status;
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_cancel_all_instances (conn);
      assert_error_response (response, cases[i].error, cases[i].status);
      if (cases[i].status != -1)
        assert_that (response->error_message,
                     is_equal_to_string ("cleanup failed"));
      gvm_scan_node_manager_response_free (response);
    }
  mock_returns_null = TRUE;
  gvm_scan_node_manager_response_t *response =
    gvm_scan_node_manager_cancel_all_instances (conn);
  assert_error_response (response, GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED, -1);
  gvm_scan_node_manager_response_free (response);
  mock_returns_null = FALSE;
  mock_status = 429;
  mock_retry_after = 60;
  set_mock_body (NULL);
  response = gvm_scan_node_manager_cancel_all_instances (conn);
  assert_that (response->error,
               is_equal_to (GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS));
  assert_that (response->http_status, is_equal_to (429));
  assert_that (response->data_type,
               is_equal_to (GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE));
  assert_that (response->retry_after, is_equal_to (60));
  gvm_scan_node_manager_response_free (response);
  gvm_scan_node_manager_connector_free (conn);
}

/* Test suite. */
typedef enum
{
  TIMEOUT_GET,
  TIMEOUT_CREATE,
  TIMEOUT_CANCEL,
  TIMEOUT_LIST,
  TIMEOUT_NEXT_PAGE,
  TIMEOUT_CANCEL_ALL,
  TIMEOUT_OPERATION_COUNT
} timeout_test_operation_t;

static gvm_scan_node_manager_response_t *
request_for_timeout_operation (gvm_scan_node_manager_connector_t conn,
                               timeout_test_operation_t operation)
{
  switch (operation)
    {
    case TIMEOUT_GET:
      return request_for_method (conn, GET);
    case TIMEOUT_CREATE:
      return request_for_method (conn, POST);
    case TIMEOUT_CANCEL:
      return request_for_method (conn, DELETE);
    case TIMEOUT_LIST:
      return gvm_scan_node_manager_get_instances (conn, 0, 0, 0);
    case TIMEOUT_NEXT_PAGE:
      return gvm_scan_node_manager_get_instances_next (
        conn, "/v1/instances?cursor=next");
    case TIMEOUT_CANCEL_ALL:
      return gvm_scan_node_manager_cancel_all_instances (conn);
    case TIMEOUT_OPERATION_COUNT:
      break;
    }
  fail_test ("Unsupported timeout test operation");
  return NULL;
}

static void
set_timeout_success_response (timeout_test_operation_t operation)
{
  mock_status = operation == TIMEOUT_CANCEL_ALL ? 202 : 200;
  mock_retry_after = 0;
  if (operation == TIMEOUT_LIST || operation == TIMEOUT_NEXT_PAGE)
    set_mock_body ("{\"data\":[],\"_links\":{\"self\":{\"href\":\"/v1/instances\"}}}");
  else if (operation == TIMEOUT_CANCEL_ALL)
    set_mock_body ("{\"scheduled_count\":1}");
  else
    set_mock_body (instance_json);
}

Ensure (node_manager, timeout_values_forwarded_for_every_operation)
{
  const struct
  {
    long connect_ms;
    long request_ms;
  } cases[] = {{0, 0}, {1234, 5678}, {0, 2000}, {1000, 0},
               {-1, 2000}, {1000, -1}, {-1, -1},
               {LONG_MIN, LONG_MAX}, {LONG_MAX, LONG_MIN}, {5000, 1000}, {0, 0}};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      /* The first iteration exercises the unconfigured defaults. */
      if (i > 0)
        {
          long connect_ms = cases[i].connect_ms;
          long request_ms = cases[i].request_ms;
          assert_that (gvm_scan_node_manager_connector_builder (
                         conn, GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS,
                         &connect_ms),
                       is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
          assert_that (gvm_scan_node_manager_connector_builder (
                         conn, GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS,
                         &request_ms),
                       is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
        }
      for (timeout_test_operation_t op = TIMEOUT_GET;
           op < TIMEOUT_OPERATION_COUNT; op++)
        {
          set_timeout_success_response (op);
          g_free (conn->stream_resp->data);
          conn->stream_resp->data = g_strdup ("previous response");
          conn->stream_resp->length = strlen (conn->stream_resp->data);
          guint previous_calls = last_request.calls;
          gvm_scan_node_manager_response_t *response =
            request_for_timeout_operation (conn, op);

          assert_that (response, is_not_null);
          assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
          assert_that (last_request.calls, is_equal_to (previous_calls + 1));
          assert_that (last_request.connect_timeout_ms,
                       is_equal_to (cases[i].connect_ms));
          assert_that (last_request.request_timeout_ms,
                       is_equal_to (cases[i].request_ms));
          assert_that (last_request.socket_path, is_null);
          assert_that (last_request.has_stream, is_true);
          assert_that (last_request.stream_is_empty, is_true);
          gvm_scan_node_manager_response_free (response);
        }
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, transport_failures_preserve_timeouts_for_later_requests)
{
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  const long connect_ms = 1234;
  const long request_ms = 5678;
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS, &connect_ms),
               is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS, &request_ms),
               is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
  gchar *timeout_body = g_strdup_printf (
    "{\"error\":\"CURL request failed\",\"curl_code\":%d}",
    CURLE_OPERATION_TIMEDOUT);
  const gchar *bodies[] = {timeout_body, "{\"partial", NULL};

  for (timeout_test_operation_t op = TIMEOUT_GET;
       op < TIMEOUT_OPERATION_COUNT; op++)
    for (guint i = 0; i < G_N_ELEMENTS (bodies); i++)
      {
        mock_status = -1;
        mock_retry_after = 120;
        set_mock_body (bodies[i]);
        guint previous_calls = last_request.calls;
        gvm_scan_node_manager_response_t *response =
          request_for_timeout_operation (conn, op);
        assert_error_response (response,
                               GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED, -1);
        assert_that (last_request.calls, is_equal_to (previous_calls + 1));
        assert_that (last_request.connect_timeout_ms, is_equal_to (connect_ms));
        assert_that (last_request.request_timeout_ms, is_equal_to (request_ms));
        assert_that (conn->connect_timeout_ms, is_equal_to (connect_ms));
        assert_that (conn->request_timeout_ms, is_equal_to (request_ms));
        gvm_scan_node_manager_response_free (response);

        set_timeout_success_response (op);
        response = request_for_timeout_operation (conn, op);
        assert_that (response->error, is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
        assert_that (last_request.calls, is_equal_to (previous_calls + 2));
        assert_that (last_request.connect_timeout_ms, is_equal_to (connect_ms));
        assert_that (last_request.request_timeout_ms, is_equal_to (request_ms));
        gvm_scan_node_manager_response_free (response);
      }

  set_mock_body (NULL);
  g_free (timeout_body);
  gvm_scan_node_manager_connector_free (conn);
}

int
main (int argc, char **argv)
{
  int ret;
  TestSuite *suite;
  TestReporter *reporter;

  suite = create_test_suite ();
  reporter = create_text_reporter ();

  add_test_with_context (suite, node_manager, get_instance_success);
  add_test_with_context (suite, node_manager, create_instance_success);
  add_test_with_context (suite, node_manager, cancel_instance_success);

  add_test_with_context (suite, node_manager,
                         allocation_defaults_and_null_cleanup);
  add_test_with_context (suite, node_manager,
                         builder_copies_and_replaces_string_options);
  add_test_with_context (suite, node_manager,
                         builder_copies_and_replaces_timeout_options);
  add_test_with_context (suite, node_manager,
                         builder_validates_and_normalizes_base_url);
  add_test_with_context (suite, node_manager, instance_type_conversions);
  add_test_with_context (suite, node_manager, instance_state_conversions);
  add_test_with_context (suite, node_manager,
                         response_owns_instance_lists_and_error_message);
  add_test_with_context (suite, node_manager,
                         invalid_arguments_do_not_send_requests);
  add_test_with_context (suite, node_manager, http_status_matrix);
  add_test_with_context (suite, node_manager, connection_failures);
  add_test_with_context (suite, node_manager,
                         error_body_variants_preserve_status);
  add_test_with_context (suite, node_manager,
                         invalid_instance_json_is_rejected);
  add_test_with_context (suite, node_manager,
                         instance_parser_defaults_and_wrong_types);
  add_test_with_context (suite, node_manager, instance_parser_integer_limits);
  add_test_with_context (suite, node_manager,
                         json_parsing_respects_response_length);
  add_test_with_context (suite, node_manager,
                         get_and_cancel_reject_invalid_instance_ids);
  add_test_with_context (suite, node_manager,
                         repeated_requests_keep_responses_independent);

  add_test_with_context (suite, node_manager,
                         transport_options_forwarded_for_all_requests);
  add_test_with_context (suite, node_manager,
                         timeout_values_forwarded_for_every_operation);
  add_test_with_context (
    suite, node_manager, transport_failures_preserve_timeouts_for_later_requests);
  add_test_with_context (suite, node_manager,
                         normalized_base_url_and_valid_instance_id);

  add_test_with_context (suite, node_manager, http_errors_copy_retry_after);
  add_test_with_context (suite, node_manager,
                         retry_after_on_delete_success_and_transport_failure);

  add_test_with_context (suite, node_manager,
                         cancel_returns_terminal_or_stopping_instance);
  add_test_with_context (suite, node_manager,
                         cancel_no_content_succeeds_without_instance);
  add_test_with_context (suite, node_manager,
                         cancel_pending_rejects_invalid_body);

  add_test_with_context (suite, node_manager, get_instances_default_empty_page);
  add_test_with_context (suite, node_manager,
                         get_instances_filters_and_follows_next);
  add_test_with_context (suite, node_manager,
                         get_instances_handles_optional_parameters);
  add_test_with_context (suite, node_manager,
                         get_instances_validates_arguments);
  add_test_with_context (suite, node_manager,
                         get_instances_rejects_malformed_pages);
  add_test_with_context (suite, node_manager,
                         get_instances_http_and_transport_errors);

  add_test_with_context (
    suite, node_manager,
    get_instances_next_resolves_relative_and_absolute_links);

  add_test_with_context (suite, node_manager, cancel_all_instances_success);
  add_test_with_context (suite, node_manager,
                         cancel_all_instances_validates_connector);
  add_test_with_context (suite, node_manager,
                         cancel_all_instances_rejects_invalid_result);
  add_test_with_context (suite, node_manager,
                         cancel_all_instances_http_and_transport_errors);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], reporter);
  else
    ret = run_test_suite (suite, reporter);

  destroy_test_suite (suite);
  destroy_reporter (reporter);

  return ret;
}
