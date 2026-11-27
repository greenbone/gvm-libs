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
  "{\"instanceId\":\"instance-123\","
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
gvm_http_request_unix (const gchar *url, gvm_http_method_t method,
                       const gchar *payload, gvm_http_headers_t *headers,
                       const gchar *ca_cert, const gchar *cert,
                       const gchar *key, const gchar *socket_path,
                       gvm_http_response_stream_t stream)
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
  assert_that (instance->instance_id, is_equal_to_string ("instance-123"));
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
    gvm_scan_node_manager_get_instance (conn, "instance-123");

  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.method, is_equal_to (GET));
  assert_that (last_request.url,
               is_equal_to_string ("https://node-manager.example.test/v1/"
                                   "instances/instance-123"));
  assert_that (last_request.payload, is_null);
  assert_that (last_request.headers, is_null);
  assert_that (last_request.ca_cert, is_equal_to_string ("test-ca"));
  assert_that (last_request.cert, is_equal_to_string ("test-client-cert"));
  assert_that (last_request.key, is_equal_to_string ("test-client-key"));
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
    gvm_scan_node_manager_cancel_instance (conn, "instance-123");

  assert_that (last_request.calls, is_equal_to (1));
  assert_that (last_request.method, is_equal_to (DELETE));
  assert_that (last_request.url,
               is_equal_to_string ("https://node-manager.example.test/v1/"
                                   "instances/instance-123"));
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
      return gvm_scan_node_manager_get_instance (conn, "instance-123");
    case POST:
      return gvm_scan_node_manager_create_instance (
        conn, GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE, "certificate",
        "request-123");
    case DELETE:
      return gvm_scan_node_manager_cancel_instance (conn, "instance-123");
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

Ensure (node_manager, builder_copies_and_replaces_all_options)
{
  gvm_scan_node_manager_connector_t conn =
    gvm_scan_node_manager_connector_new ();
  gchar **fields[] = {&conn->ca_cert, &conn->cert, &conn->key, &conn->base_url};
  const gvm_scan_node_manager_conn_opt_t options[] = {
    GVM_SCAN_NODE_MANAGER_CA_CERT, GVM_SCAN_NODE_MANAGER_CERT,
    GVM_SCAN_NODE_MANAGER_KEY, GVM_SCAN_NODE_MANAGER_BASE_URL};
  for (guint i = 0; i < G_N_ELEMENTS (options); i++)
    {
      gchar value[] = "original";
      assert_that (
        gvm_scan_node_manager_connector_builder (conn, options[i], value),
        is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      value[0] = 'X';
      assert_that (*fields[i], is_equal_to_string ("original"));
      assert_that (gvm_scan_node_manager_connector_builder (conn, options[i],
                                                            "replacement"),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      assert_that (*fields[i], is_equal_to_string ("replacement"));
      assert_that (
        gvm_scan_node_manager_connector_builder (conn, options[i], NULL),
        is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_VALUE));
      assert_that (*fields[i], is_equal_to_string ("replacement"));
    }
  assert_that (gvm_scan_node_manager_connector_builder (
                 NULL, GVM_SCAN_NODE_MANAGER_BASE_URL, "url"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, (gvm_scan_node_manager_conn_opt_t) -1, "value"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_OPT));
  assert_that (gvm_scan_node_manager_connector_builder (
                 conn, GVM_SCAN_NODE_MANAGER_BASE_URL + 1, "value"),
               is_equal_to (GVM_SCAN_NODE_MANAGER_INVALID_OPT));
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
      list->cursor = g_strdup ("next-page");
      list->instances = g_new0 (gvm_scan_cluster_instance_t *, count);
      for (int i = 0; i < count; i++)
        {
          cJSON *json = cJSON_Parse (instance_json);
          list->instances[i] = gvm_scan_cluster_instance_from_cjson (json);
          cJSON_Delete (json);
          assert_that (list->instances[i]->instance_id,
                       is_equal_to_string ("instance-123"));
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
    gvm_scan_node_manager_get_instance (NULL, "id"),
    gvm_scan_node_manager_get_instance (conn, NULL),
    gvm_scan_node_manager_cancel_instance (NULL, "id"),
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

Ensure (node_manager, get_and_cancel_escape_path_segments)
{
  const gchar *ids[] = {"space /?#%", "Gr\303\274n"};
  const gchar *urls[] = {
    "https://node-manager.example.test/v1/instances/space%20%2F%3F%23%25",
    "https://node-manager.example.test/v1/instances/Gr%C3%BCn"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (ids); i++)
    {
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instance (conn, ids[i]);
      assert_that (last_request.url, is_equal_to_string (urls[i]));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
      response = gvm_scan_node_manager_cancel_instance (conn, ids[i]);
      assert_that (last_request.url, is_equal_to_string (urls[i]));
      assert_instance_response (response, 200);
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
      assert_that (last_request.socket_path, is_null);
      assert_that (last_request.has_stream, is_equal_to (TRUE));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

Ensure (node_manager, base_url_and_empty_id_characterization)
{
  /* Preserve current concatenation; URL normalization is a separate change.
   * The builder accepts empty strings and the APIs accept empty IDs. A missing
   * base URL is covered by connector defaults, without asserting a usable URL
   * or successful connection for an unconfigured connector. */
  const gchar *bases[] = {"", "https://node-manager.example.test/"};
  const gchar *expected[] = {
    "/v1/instances/", "https://node-manager.example.test//v1/instances/"};
  gvm_scan_node_manager_connector_t conn = connector_with_base_url ();
  for (guint i = 0; i < G_N_ELEMENTS (bases); i++)
    {
      assert_that (gvm_scan_node_manager_connector_builder (
                     conn, GVM_SCAN_NODE_MANAGER_BASE_URL, bases[i]),
                   is_equal_to (GVM_SCAN_NODE_MANAGER_OK));
      gvm_scan_node_manager_response_t *response =
        gvm_scan_node_manager_get_instance (conn, "");
      assert_that (last_request.url, is_equal_to_string (expected[i]));
      assert_instance_response (response, 200);
      gvm_scan_node_manager_response_free (response);
      response = gvm_scan_node_manager_cancel_instance (conn, "");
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
        gvm_scan_node_manager_cancel_instance (conn, "instance-123");
      g_free (body);
      set_mock_body (NULL);
      assert_success_response (response, cases[i].status,
                               GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE);
      assert_that (response->data.instance, is_not_null);
      assert_that (response->data.instance->state,
                   is_equal_to (cases[i].expected_state));
      assert_that (response->data.instance->instance_id,
                   is_equal_to_string ("instance-123"));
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
        gvm_scan_node_manager_cancel_instance (conn, "instance-123");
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
        gvm_scan_node_manager_cancel_instance (conn, "instance-123");
      assert_error_response (response, GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
                             202);
      gvm_scan_node_manager_response_free (response);
    }
  gvm_scan_node_manager_connector_free (conn);
}

/* Test suite. */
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
                         builder_copies_and_replaces_all_options);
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
                         get_and_cancel_escape_path_segments);
  add_test_with_context (suite, node_manager,
                         repeated_requests_keep_responses_independent);

  add_test_with_context (suite, node_manager,
                         transport_options_forwarded_for_all_requests);
  add_test_with_context (suite, node_manager,
                         base_url_and_empty_id_characterization);

  add_test_with_context (suite, node_manager, http_errors_copy_retry_after);
  add_test_with_context (suite, node_manager,
                         retry_after_on_delete_success_and_transport_failure);

  add_test_with_context (suite, node_manager,
                         cancel_returns_terminal_or_stopping_instance);
  add_test_with_context (suite, node_manager,
                         cancel_no_content_succeeds_without_instance);
  add_test_with_context (suite, node_manager,
                         cancel_pending_rejects_invalid_body);

  if (argc > 1)
    ret = run_single_test (suite, argv[1], reporter);
  else
    ret = run_test_suite (suite, reporter);

  destroy_test_suite (suite);
  destroy_reporter (reporter);

  return ret;
}
