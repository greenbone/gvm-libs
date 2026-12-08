/* SPDX-FileCopyrightText: 2026 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file
 * @brief API for Scan Cluster Node manager.
 */

#include "node_manager.h"

#include "../http/httputils.h"
#include "../util/json.h"
#include "time.h"

struct gvm_scan_node_manager_connector
{
  gchar *ca_cert;     /**< Path to the directory holding the CA certificate. */
  gchar *cert;        /**< Client certificate. */
  gchar *key;         /**< Client key. */

  gchar *base_url;    /**< Base server URL. */

  long connect_timeout_ms; /**< Connection timeout in milliseconds. */
  long request_timeout_ms; /**< Total request timeout in milliseconds. */

  gvm_http_response_stream_t stream_resp; /** Stream for response. */
};

struct gvm_scan_node_manager_resp {
  long code;           /**< HTTP code response. */
  gchar *body;         /**< String containing the body response. */
  GHashTable *headers; /**< HTTP response headers. */
};

/**
 * @brief Initialize a Scan Cluster Node Manager connector.
 *
 * @return A Scan Cluster Node Manager connector struct. It must be freed
 * with gvm_scan_node_manager_connector_free().
 */
gvm_scan_node_manager_connector_t
gvm_scan_node_manager_connector_new (void)
{
  gvm_scan_node_manager_connector_t connector;
  gvm_http_response_stream_t stream;

  connector = g_malloc0 (sizeof (struct gvm_scan_node_manager_connector ));
  stream = gvm_http_response_stream_new ();
  connector->stream_resp = stream;

  return connector;
}

/**
 * @brief Build an Scan Cluster Node Manager connector.
 *
 * Receive option name and value to build the node manager connector.
 *
 * See gvm_scan_node_manager_conn_opt_t for value types and validation rules.
 * Values are copied; the caller retains ownership of the supplied value.
 *
 * @param conn   the Scan Cluster Node Manager connector information.
 * @param opt    option to set.
 * @param val    value to set.
 *
 * @return GVM_SCAN_NODE_MANAGER_OK on success, otherwise error.
 */
gvm_scan_node_manager_error_t
gvm_scan_node_manager_connector_builder (gvm_scan_node_manager_connector_t conn,
                                         gvm_scan_node_manager_conn_opt_t opt,
                                         const void *val)
{
  if (conn == NULL)
    return GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED;

  if (opt < GVM_SCAN_NODE_MANAGER_CA_CERT 
      || opt > GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS )
    return GVM_SCAN_NODE_MANAGER_INVALID_OPT;

  if (val == NULL)
    return GVM_SCAN_NODE_MANAGER_INVALID_VALUE;

  switch (opt)
    {
    case GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS:
      conn->connect_timeout_ms = *(const long *) val;
      break;
    case GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS:
      conn->request_timeout_ms = *(const long *) val;
      break;
    case GVM_SCAN_NODE_MANAGER_CA_CERT:
      g_free (conn->ca_cert);
      conn->ca_cert = g_strdup ((char *) val);
      break;
    case GVM_SCAN_NODE_MANAGER_CERT:
      g_free (conn->cert);
      conn->cert = g_strdup ((char *) val);
      break;
    case GVM_SCAN_NODE_MANAGER_KEY:
      g_free (conn->key);
      conn->key = g_strdup ((char *) val);
      break;
    case GVM_SCAN_NODE_MANAGER_BASE_URL:
      {
        gchar *base_url = g_strdup ((const gchar *) val);
        if (!gvm_http_normalize_base_url (base_url,
                                          GVM_HTTP_SCHEME_HTTP_HTTPS))
          {
            g_free (base_url);
            return GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
          }
        g_free (conn->base_url);
        conn->base_url = base_url;
        break;
      }
    }
  return GVM_SCAN_NODE_MANAGER_OK;
}


/**
 * @brief Free an Scan Cluster Node Manager connector.
 *
 * Free all the memory allocated for the Scan Cluster Node Manager connector.
 *
 * @param conn struct holding the Scan Cluster Node Manager connector info.
 */
void
gvm_scan_node_manager_connector_free ( gvm_scan_node_manager_connector_t conn)
{
  if (conn == NULL)
    return;

  g_free (conn->ca_cert);
  g_free (conn->cert);
  g_free (conn->key);
  g_free (conn->base_url);
  gvm_http_response_stream_free (conn->stream_resp);
  g_free (conn);
}

/**
 * @brief Initialize a Scan Cluster Instance.
 *
 * @return A Scan Cluster Instance struct. It must be freed
 * with gvm_scan_cluster_instance_free ().
 */
gvm_scan_cluster_instance_t *
gvm_scan_cluster_instance_new (void)
{
  gvm_scan_cluster_instance_t *instance
    = g_malloc0 (sizeof (gvm_scan_cluster_instance_t));

  return instance;
}

/**
 * @brief Free an Scan Cluster instance data struct.
 *
 * Free all the memory allocated for the Scan Cluster instance.
 *
 * @param conn struct holding the Scan Cluster instance info.
 */
void
gvm_scan_cluster_instance_free (gvm_scan_cluster_instance_t *instance)
{
  if (!instance)
    return;

  g_free (instance->instance_id);
  g_free (instance->base_url);
  g_free (instance->created_at);
  g_free (instance->updated_at);
  g_free (instance->scanner_server_certificate);
  g_free (instance);
}

/**
 * Convert a Scan Cluster instance type string to an enum value.
 *
 * @param[in]  str instance type string
 *
 * @return instance type enum
 */
gvm_scan_cluster_instance_type_t
gvm_scan_cluster_instance_type_from_str (const char *str)
{
  if (str == NULL)
    return GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED;
  
  if (g_ascii_strcasecmp (str, "infrastructure") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE;

  return GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED;
}

/**
 * @brief Convert a Scan Cluster instance type enumto string.
 * 
 * @param type instance type
 *
 * @return string representation of the type
 */
const char *
gvm_scan_cluster_instance_type_to_str (gvm_scan_cluster_instance_type_t type)
{
  switch (type)
  {
    case GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE:
      return "INFRASTRUCTURE";
    default:
      return "undefined";
  }
}

/**
 * Convert a a Scan Cluster state string to an enum value.
 *
 * @param[in]  str state string
 *
 * @return state enum
 */
gvm_scan_cluster_instance_state_t
gvm_scan_cluster_instance_state_from_str (const char *str)
{
  if (str == NULL)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED;

  if (g_ascii_strcasecmp (str, "queued") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED;
  if (g_ascii_strcasecmp (str, "starting") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING;
  if (g_ascii_strcasecmp (str, "available") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE;
  if (g_ascii_strcasecmp (str, "idling") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING;
  if (g_ascii_strcasecmp (str, "stopping") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING;
  if (g_ascii_strcasecmp (str, "stopped") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED;
  if (g_ascii_strcasecmp (str, "canceled") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED;
  if (g_ascii_strcasecmp (str, "error") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR;
  if (g_ascii_strcasecmp (str, "completed") == 0)
    return GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED;

  return GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED;
}

const char *
gvm_scan_cluster_instance_state_to_str (gvm_scan_cluster_instance_state_t state)
{
  switch (state)
  {
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED:
      return "queued";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING:
      return "starting";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE:
      return "available";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING:
      return "idling";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING:
      return "stopping";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED:
      return "stopped";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED:
      return "canceled";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR:
      return "error";
    case GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED:
      return "completed";
    default:
      return "undefined";
  }
}

/**
 * @brief Create a Scan Cluster Instance's info from a cJSON object.
 *
 * @return An Scan Cluster Instance struct. It must be freed
 *         with gvm_scan_cluster_instance_free ().
 */
static gvm_scan_cluster_instance_t *
gvm_scan_cluster_instance_from_cjson (cJSON *json)
{
  const char *instance_id, *base_url, *instance_type_str, *state_str;
  const char *created_at, *updated_at;
  const char *scanner_server_certificate;
  int ttl_total_seconds, ttl_idle_seconds;
  gvm_scan_cluster_instance_type_t instance_type;
  gvm_scan_cluster_instance_state_t state;

  instance_id = gvm_json_obj_str (json, "instanceId");
  base_url = gvm_json_obj_str (json, "baseUrl");
  scanner_server_certificate = gvm_json_obj_str (json, "scannerServerCertificate");

  instance_type_str = gvm_json_obj_str (json, "instanceType");
  instance_type = gvm_scan_cluster_instance_type_from_str (instance_type_str);

  state_str = gvm_json_obj_str (json, "state");
  state = gvm_scan_cluster_instance_state_from_str (state_str);

  created_at = gvm_json_obj_str (json, "createdAt");
  updated_at = gvm_json_obj_str (json, "updatedAt");

  ttl_total_seconds = gvm_json_obj_int (json, "ttlTotalSeconds");
  ttl_idle_seconds = gvm_json_obj_int (json, "ttlIdleSeconds");

  gvm_scan_cluster_instance_t *instance = gvm_scan_cluster_instance_new ();
  instance->instance_id = instance_id ? g_strdup (instance_id) : NULL;
  instance->base_url = base_url ? g_strdup (base_url) : NULL;
  instance->scanner_server_certificate = g_strdup (scanner_server_certificate);
  instance->instance_type = instance_type;
  instance->state = state;
  instance->created_at = created_at ? g_strdup (created_at) : NULL;
  instance->updated_at = updated_at ? g_strdup (updated_at) : NULL;
  instance->ttl_total_seconds = ttl_total_seconds;
  instance->ttl_idle_seconds = ttl_idle_seconds;

  return instance;
}

/**
 * @brief Free a list of scan cluster instances.
 *
 * @param[in] list The list to free.
 */
void
gvm_scan_cluster_instance_list_free ( gvm_scan_cluster_instance_list_t *list)
{
  if (list == NULL)
    return;

  for (int i = 0; i < list->count; i++)
    gvm_scan_cluster_instance_free (list->instances[i]);
  g_free (list->instances);
  g_free (list->next_url);

  g_free (list);
}

/**
 * @brief Send an HTTP request to the node manager.
 * 
 * @param[in] conn The node manager connector.
 * @param[in] http_method The HTTP method to use.
 * @param[in] url     The request URL.
 * @param[in] payload The request payload.
 * @param[in] headers The HTTP request headers.
 *
 * @return The HTTP response.
 */
static gvm_http_response_t *
gvm_scan_node_manager_send_http_request (gvm_scan_node_manager_connector_t conn,
                                         gvm_http_method_t http_method,
                                         const char *url,
                                         const char *payload,
                                         gvm_http_headers_t *headers)
{
  gvm_http_response_t *http_response;

  if (conn->stream_resp == NULL)
    conn->stream_resp = g_malloc0 (sizeof (struct gvm_http_response_stream));
  
  gvm_http_response_stream_reset (conn->stream_resp);
  http_response = gvm_http_request_unix_with_timeouts (
    url, http_method, payload, headers, conn->ca_cert, conn->cert, conn->key,
    NULL, conn->stream_resp, conn->connect_timeout_ms, conn->request_timeout_ms);

  return http_response;
}

/**
 * @brief Map HTTP status to node manager error.
 * 
 * @param[in] http_status The HTTP status code.
 *
 * @return The mapped error.
 */
static gvm_scan_node_manager_error_t
gvm_scan_node_manager_error_from_http_status (int http_status)
{
  switch (http_status) 
  {
    case 200:
    case 201:
    case 202:
    case 204:
      return GVM_SCAN_NODE_MANAGER_OK;
    case 400:
      return GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST;
    case 401:
    case 403:
      return GVM_SCAN_NODE_MANAGER_ACCESS_DENIED;
    case 404:
      return GVM_SCAN_NODE_MANAGER_NOT_FOUND;
    case 409:
      return GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS;
    case 415:
    case 422:
      return GVM_SCAN_NODE_MANAGER_INVALID_REQUEST;
    case 429:
      return GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS;
    case 500:
      return GVM_SCAN_NODE_MANAGER_SERVER_ERROR;
    case 503:
      return GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE;
    default:
      return GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR;
  }
}

/**
 * @brief Create a new node manager response.
 *
 * @return The new response.
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_response_new (void)
{ 
  gvm_scan_node_manager_response_t *resp = g_malloc0 (sizeof (*resp));
  resp->error = GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR;
  resp->error_message = NULL;
  resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE;
  resp->data.instance = NULL;
  resp->http_status = -1;
  resp->retry_after = 0;
  return resp;
}

/**
 * @brief Free a node manager response.
 *
 * @param[in] resp The response to free.
 */
void
gvm_scan_node_manager_response_free (gvm_scan_node_manager_response_t *resp)
{
  if (!resp)
    return;

  g_free (resp->error_message);
  
  switch (resp->data_type)
  { 
    case GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE:
    case GVM_SCAN_NODE_MANAGER_DATA_TYPE_INT:
      break;
    case GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE:
      gvm_scan_cluster_instance_free (resp->data.instance);
      break;
    case GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST:
      gvm_scan_cluster_instance_list_free (resp->data.instance_list);
      break;
    default:
      g_warning ("%s: Unknown data type %d", __func__, resp->data_type);
  }

  g_free (resp);
}


/**
 * @brief Check the HTTP response for errors and extract JSON if present.
 *
 * @param[in]  caller_name The caller function name for error messages.
 * @param[in]  http_resp The HTTP response.
 * @param[out] resp The node manager response to update.
 * @param[out] json The JSON output.
 *
 * @return The error code.
 */
static gvm_scan_node_manager_error_t
gvm_scan_node_manager_check_http_response (const char *caller_name,
                                           gvm_http_response_t *http_resp,
                                           gvm_scan_node_manager_response_t *resp,
                                           cJSON **json)
{
  if (!http_resp || http_resp->http_status == -1)
    {
      g_warning ("%s: Error performing CURL request", caller_name);
      resp->error = GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED;
      return resp->error;
    }

  resp->http_status = http_resp->http_status;

  resp->error = gvm_scan_node_manager_error_from_http_status (http_resp->http_status);
  if (resp->error != GVM_SCAN_NODE_MANAGER_OK)
    {
      resp->retry_after = http_resp->retry_after;
      if (http_resp->data && *http_resp->data)
        {
          cJSON *err_json
            = cJSON_ParseWithLength (http_resp->data, http_resp->size);
          if (err_json && cJSON_IsObject (err_json))
            {
              const char *title = gvm_json_obj_str (err_json, "title");
              if (title)
                {
                  resp->error_message = g_strdup (title);
                }
            }
          cJSON_Delete (err_json);
        }
      return resp->error;
    }

  if (json)
    {
      *json = cJSON_ParseWithLength (http_resp->data, http_resp->size);
      if (*json == NULL)
        {
          g_warning ("%s: Error parsing JSON", caller_name);
          resp->error = GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE;
          return resp->error;
        }
      if (!cJSON_IsObject (*json))
        {
          cJSON_Delete (*json);
          *json = NULL;
          g_warning ("%s: JSON not an object", caller_name);
          resp->error = GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE;
          return resp->error;
        }
    }
  
  return GVM_SCAN_NODE_MANAGER_OK;
}

/**
 * @brief Parse an instance page, retaining order and pagination links.
 *
 * @param[in] json The JSON object describing the instance page.
 *
 * @return The instance list, or NULL if the page is invalid. The returned list
 *         must be freed with gvm_scan_cluster_instance_list_free().
 */
static gvm_scan_cluster_instance_list_t *
gvm_scan_cluster_instance_list_from_cjson (cJSON *json)
{
  cJSON *data = cJSON_GetObjectItemCaseSensitive (json, "data");
  cJSON *links = cJSON_GetObjectItemCaseSensitive (json, "_links");
  cJSON *self = cJSON_GetObjectItemCaseSensitive (links, "self");
  cJSON *next = cJSON_GetObjectItemCaseSensitive (links, "next");
  if (!cJSON_IsArray (data) || !cJSON_IsObject (links) || !cJSON_IsObject (self)
      || (next && !cJSON_IsObject (next)))
    return NULL;

  const gchar *self_href = gvm_json_obj_str (self, "href");
  const gchar *next_href = gvm_json_obj_str (next, "href");
  if ((cJSON_HasObjectItem (self, "href") && !self_href)
      || (cJSON_HasObjectItem (next, "href") && !next_href))
    return NULL;

  gvm_scan_cluster_instance_list_t *list = g_malloc0 (sizeof (*list));
  list->next_url = g_strdup (next_href);

  list->instances =
    g_new0 (gvm_scan_cluster_instance_t *, cJSON_GetArraySize (data));
  cJSON *item;
  cJSON_ArrayForEach (item, data)
  {
    if (!cJSON_IsObject (item))
      {
        gvm_scan_cluster_instance_list_free (list);
        return NULL;
      }
    list->instances[list->count++] =
      gvm_scan_cluster_instance_from_cjson (item);
  }
  return list;
}

/**
 * @brief Fetch and decode an instance page through the shared HTTP handling.
 *
 * @param[in] conn The node manager connector.
 * @param[in] url  The complete instance page URL to request.
 *
 * @return The node manager response containing an instance list on success,
 *         or an error. It must be freed with
 *         gvm_scan_node_manager_response_free().
 */
static gvm_scan_node_manager_response_t *
gvm_scan_node_manager_request_instance_list (
  gvm_scan_node_manager_connector_t conn, const char *url)
{
  gvm_scan_node_manager_response_t *resp =
    gvm_scan_node_manager_response_new ();
  cJSON *json = NULL;
  gvm_http_response_t *http =
    gvm_scan_node_manager_send_http_request (conn, GET, url, NULL, NULL);
  if (gvm_scan_node_manager_check_http_response (__func__, http, resp, &json)
      == GVM_SCAN_NODE_MANAGER_OK)
    {
      gvm_scan_cluster_instance_list_t *list = NULL;
      if (resp->http_status == 200)
        list = gvm_scan_cluster_instance_list_from_cjson (json);
      if (list)
        {
          resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST;
          resp->data.instance_list = list;
        }
      else
        resp->error = GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE;
    }
  cJSON_Delete (json);
  gvm_http_response_free (http);
  return resp;
}

/**
 * @brief Build the collection URL, allowing a base URL ending in a slash.
 *
 * @param[in] base_url The node manager's base URL.
 *
 * @return The collection URL. It must be freed with g_string_free().
 */
static GString *
gvm_scan_node_manager_instance_collection_url (const char *base_url)
{
  GString *url = g_string_new (base_url);
  while (url->len && url->str[url->len - 1] == '/')
    g_string_truncate (url, url->len - 1);
  g_string_append (url, "/v1/instances");
  return url;
}

/**
 * @brief Get one page of instances for the authenticated license.
 *
 * Instances retain the server's ordering. Follow the returned next_url with
 * gvm_scan_node_manager_get_instances_next() to continue the traversal.
 *
 * @param[in] conn   The node manager connector.
 * @param[in] limit  Requested page size, or 0 for the server default (50).
 *                   Maximum enforced by the server; negative values invalid.
 * @param[in] state  Instance state filter, or UNDEFINED to omit it.
 * @param[in] type   Instance type filter, or UNDEFINED to omit it.
 *
 * @return The node manager response containing INSTANCE_LIST data on success,
 *         or an error. Free the response, its instances, and pagination strings
 *         with gvm_scan_node_manager_response_free().
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instances (gvm_scan_node_manager_connector_t conn,
                                     int limit,
                                     gvm_scan_cluster_instance_state_t state,
                                     gvm_scan_cluster_instance_type_t type)
{
  if (!conn || !conn->base_url || !*conn->base_url || limit < 0
      || state < GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED
      || state > GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED
      || type < GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED
      || type > GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE)
    {
      gvm_scan_node_manager_response_t *resp =
        gvm_scan_node_manager_response_new ();
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
      return resp;
    }

  GString *url = gvm_scan_node_manager_instance_collection_url (conn->base_url);
  GPtrArray *params = g_ptr_array_new_with_free_func (g_free);
  if (limit)
    g_ptr_array_add (params, g_strdup_printf ("limit=%d", limit));
  if (state != GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED)
    g_ptr_array_add (
      params, g_strdup_printf ("state=%s",
                               gvm_scan_cluster_instance_state_to_str (state)));
  if (type != GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED)
    g_ptr_array_add (
      params, g_strdup_printf ("instanceType=%s",
                               gvm_scan_cluster_instance_type_to_str (type)));
  g_ptr_array_add (params, NULL);

  gchar *query = g_strjoinv ("&", (gchar **) params->pdata);
  if (*query)
    g_string_append_printf (url, "?%s", query);
  g_free (query);
  g_ptr_array_unref (params);

  gvm_scan_node_manager_response_t *resp =
    gvm_scan_node_manager_request_instance_list (conn, url->str);
  g_string_free (url, TRUE);
  return resp;
}

/**
 * @brief Compare the scheme, host, and effective port of two URLs.
 *
 * @param[in] base_url The parsed base URL.
 * @param[in] url      The parsed URL to compare with the base URL.
 *
 * @return TRUE if both URLs have the same origin, or FALSE if they differ or
 *         their origin components cannot be read.
 */
static gboolean
gvm_scan_node_manager_urls_same_origin (CURLU *base_url, CURLU *url)
{
  if (!base_url || !url)
    return FALSE;

  const CURLUPart parts[] = {CURLUPART_SCHEME, CURLUPART_HOST, CURLUPART_PORT};
  for (guint i = 0; i < G_N_ELEMENTS (parts); i++)
    {
      gchar *base_part = NULL, *url_part = NULL;
      gboolean equal =
        curl_url_get (base_url, parts[i], &base_part, CURLU_DEFAULT_PORT)
          == CURLUE_OK
        && curl_url_get (url, parts[i], &url_part, CURLU_DEFAULT_PORT)
             == CURLUE_OK
        && g_ascii_strcasecmp (base_part, url_part) == 0;
      curl_free (base_part);
      curl_free (url_part);
      if (!equal)
        return FALSE;
    }
  return TRUE;
}

/**
 * @brief Follow an instance page's next link, preserving its query string.
 *
 * Relative or absolute links must resolve to the configured server's origin.
 * No filters or limits are added; the link carries the continuation parameters.
 *
 * @param[in] conn The node manager connector.
 * @param[in] next The next_url from the previous response's instance list.
 *
 * @return The node manager response containing INSTANCE_LIST data on success,
 *         or an error. It must be freed with
 *         gvm_scan_node_manager_response_free().
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instances_next (
  gvm_scan_node_manager_connector_t conn, const char *next)
{
  gchar *request_url = NULL;
  CURLU *base_url = NULL;
  CURLU *parsed_next_url = curl_url ();
  gboolean valid = conn && conn->base_url && next && *next && parsed_next_url;
  if (valid)
    {
      GString *base =
        gvm_scan_node_manager_instance_collection_url (conn->base_url);
      valid = curl_url_set (parsed_next_url, CURLUPART_URL, base->str, 0) == CURLUE_OK;
      g_string_free (base, TRUE);
    }
  if (valid)
    {
      base_url = curl_url_dup (parsed_next_url);
      valid = base_url
              && curl_url_set (parsed_next_url, CURLUPART_URL, next, 0) == CURLUE_OK
              && gvm_scan_node_manager_urls_same_origin (base_url, parsed_next_url);
    }
  if (valid)
    valid = curl_url_get (parsed_next_url, CURLUPART_URL, &request_url, 0) == CURLUE_OK;

  gvm_scan_node_manager_response_t *resp;
  if (valid)
    resp = gvm_scan_node_manager_request_instance_list (conn, request_url);
  else
    {
      resp = gvm_scan_node_manager_response_new ();
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
    }
  curl_url_cleanup (base_url);
  curl_free (request_url);
  curl_url_cleanup (parsed_next_url);
  return resp;
}

/**
 * @brief Check whether an instance ID is a lowercase UUID string.
 *
 * @param[in] id The instance ID to validate. May be NULL.
 *
 * @return TRUE if id is a lowercase UUID string, FALSE otherwise.
 */
static gboolean
gvm_scan_node_manager_instance_id_valid (const char *id)
{
  return id
         && g_regex_match_simple ("\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                                  "[0-9a-f]{4}-[0-9a-f]{12}\\z",
                                  id, 0, 0);
}

/**
 * @brief Get an scan instance from the node manager given its ID.
 *
 * @param[in] conn The node manager connector.
 * @param[in] id   The lowercase UUID of the instance to get.
 *
 * @return The node manager response containing instance info on success.
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instance (gvm_scan_node_manager_connector_t conn,
                                    const char *id)
{
  gvm_http_response_t *http_response = NULL;
  gchar *path = NULL, *encoded_id = NULL;
  cJSON *json = NULL;
  gvm_scan_node_manager_error_t err;

  gvm_scan_node_manager_response_t *resp = gvm_scan_node_manager_response_new ();

  if (conn == NULL || !conn->base_url || !*conn->base_url
      || !gvm_scan_node_manager_instance_id_valid (id))
    {
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
      return resp;
    }

  encoded_id = g_uri_escape_string (id, NULL, FALSE);
  path = g_strdup_printf ("%s/v1/instances/%s", conn->base_url, encoded_id);

  http_response = gvm_scan_node_manager_send_http_request (conn, GET, path, NULL, NULL);

  g_free (path);
  g_free (encoded_id);

  err = gvm_scan_node_manager_check_http_response (__func__, http_response, resp, &json);
  if (err != GVM_SCAN_NODE_MANAGER_OK)
    {
      gvm_http_response_free (http_response);
      return resp;
    }
  
  resp->data.instance = gvm_scan_cluster_instance_from_cjson (json);
  resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
  resp->error = GVM_SCAN_NODE_MANAGER_OK;

  cJSON_Delete (json);
  gvm_http_response_free (http_response);

  return resp;
}

/** 
 * @brief Create a scan instance.
 * 
 * @param[in] conn The node manager connector.
 * @param[in] type The instance type.
 * @param[in] scanner_client_certificate The client certificate for the scanner.
 * @param[in] idempotency_key The idempotency key.
 * 
 * @return The node manager response containing the created instance info on success.
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_create_instance (gvm_scan_node_manager_connector_t conn,
                                       gvm_scan_cluster_instance_type_t type,
                                       const char *scanner_client_certificate,
                                       const char *idempotency_key)
{
  gchar *path = NULL;
  gchar *idempotency_key_header = NULL;
  gvm_http_headers_t *headers = NULL;
  cJSON *request_payload_json = NULL;
  char *request_payload = NULL;

  gvm_http_response_t *http_response = NULL;
  gvm_scan_node_manager_error_t err = GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR;
  cJSON *json = NULL;

  gvm_scan_node_manager_response_t *resp = gvm_scan_node_manager_response_new ();

  if (conn == NULL || !conn->base_url || !*conn->base_url
      || type != GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE
      || scanner_client_certificate == NULL
      || idempotency_key == NULL)
    {
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
      return resp;
    }

  path = g_strdup_printf ("%s/v1/instances", conn->base_url);
  idempotency_key_header = g_strdup_printf ("Idempotency-Key: \"%s\"", idempotency_key);
  headers = gvm_http_headers_new ();
  gvm_http_add_header (headers, idempotency_key_header);
  gvm_http_add_header (headers, "Content-Type: application/json");
  g_free (idempotency_key_header);

  request_payload_json = cJSON_CreateObject ();
  cJSON_AddStringToObject (request_payload_json, "instanceType", gvm_scan_cluster_instance_type_to_str (type));
  cJSON_AddStringToObject (request_payload_json, "scannerClientCertificate", scanner_client_certificate);
  request_payload = cJSON_PrintUnformatted (request_payload_json);
  cJSON_Delete (request_payload_json);

  http_response = gvm_scan_node_manager_send_http_request (conn, POST, path, request_payload, headers);
  g_free (path);
  g_free (request_payload);
  gvm_http_headers_free (headers);

  err = gvm_scan_node_manager_check_http_response (__func__, http_response, resp, &json);
  if (err != GVM_SCAN_NODE_MANAGER_OK)
    {
      gvm_http_response_free (http_response);
      return resp;
    }

  resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
  resp->data.instance = gvm_scan_cluster_instance_from_cjson (json);
  resp->error = GVM_SCAN_NODE_MANAGER_OK;

  cJSON_Delete (json);
  gvm_http_response_free (http_response);

  return resp;
}

/**
 * @brief Cancel a scan instance given its ID.
 *
 * @param[in] conn The node manager connector.
 * @param[in] instance_id The lowercase UUID of the instance to cancel.
 *
 * @return The node manager response, including instance data for HTTP 200/202
 *         and no instance data for HTTP 204.
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_cancel_instance (gvm_scan_node_manager_connector_t conn,
                                       const char *instance_id)
{
  cJSON *json = NULL;
  gchar *encoded_id = NULL;
  gchar *path = NULL;
  gvm_http_response_t *http_response = NULL;
  gvm_scan_node_manager_error_t err = GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR;

  gvm_scan_node_manager_response_t *resp = gvm_scan_node_manager_response_new ();

  if (!conn || !conn->base_url || !*conn->base_url
      || !gvm_scan_node_manager_instance_id_valid (instance_id))
    {
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
      return resp;
    }

  encoded_id = g_uri_escape_string (instance_id, NULL, FALSE);
  path = g_strdup_printf ("%s/v1/instances/%s", conn->base_url, encoded_id);
  http_response = gvm_scan_node_manager_send_http_request (conn, DELETE, path, NULL, NULL);
  g_free (path);
  g_free (encoded_id);

  err = gvm_scan_node_manager_check_http_response (
    __func__, http_response, resp,
    http_response && http_response->http_status == 204 ? NULL : &json);
  if (err != GVM_SCAN_NODE_MANAGER_OK)
    {
      gvm_http_response_free (http_response);
      return resp;
    }

  if (json)
    {
      resp->data.instance = gvm_scan_cluster_instance_from_cjson (json);
      resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE;
      resp->retry_after = http_response->retry_after;
      cJSON_Delete (json);
    }

  gvm_http_response_free (http_response);
  resp->error = GVM_SCAN_NODE_MANAGER_OK;
  return resp;
}

/**
 * @brief Schedule cleanup of all active instances for the authenticated
 * license.
 *
 * The number of newly scheduled cleanups is returned as int_value
 * in the response. If the count is absent, int_value is zero.
 *
 * @param[in] conn The node manager connector.
 *
 * @return The node manager response containing the count on success,
 *         or an error. It must be freed with
 *         gvm_scan_node_manager_response_free().
 */
gvm_scan_node_manager_response_t *
gvm_scan_node_manager_cancel_all_instances (
  gvm_scan_node_manager_connector_t conn)
{
  gvm_scan_node_manager_response_t *resp =
    gvm_scan_node_manager_response_new ();
  if (!conn || !conn->base_url || !*conn->base_url)
    {
      resp->error = GVM_SCAN_NODE_MANAGER_INVALID_VALUE;
      return resp;
    }

  GString *url = gvm_scan_node_manager_instance_collection_url (conn->base_url);
  gvm_http_response_t *http = gvm_scan_node_manager_send_http_request (
    conn, DELETE, url->str, NULL, NULL);
  g_string_free (url, TRUE);

  cJSON *json = NULL;
  if (gvm_scan_node_manager_check_http_response (__func__, http, resp, &json)
      == GVM_SCAN_NODE_MANAGER_OK)
    {
      cJSON *count = cJSON_GetObjectItem (json, "scheduled_count");
      if (resp->http_status != 202
          || (count
              && (!cJSON_IsNumber (count) || count->valuedouble < 0
                  || count->valuedouble > G_MAXINT
                  || count->valuedouble != count->valueint)))
        resp->error = GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE;
      else
        {
          resp->data_type = GVM_SCAN_NODE_MANAGER_DATA_TYPE_INT;
          resp->data.int_value =
            gvm_json_obj_int (json, "scheduled_count");
        }
    }
  cJSON_Delete (json);
  gvm_http_response_free (http);
  return resp;
}
