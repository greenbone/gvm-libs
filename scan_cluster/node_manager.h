/* SPDX-FileCopyrightText: 2014-2023 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file
 * @brief API for Scan Cluster Node manager.
 */

#ifndef _GVM_SCAN_CLUSTER_NODE_MANAGER_H
#define _GVM_SCAN_CLUSTER_NODE_MANAGER_H

#include <glib.h>

/**
 * @brief Scan cluster node manager errors.
 */
typedef enum
{
  GVM_SCAN_NODE_MANAGER_OK = 0,
  GVM_SCAN_NODE_MANAGER_INVALID_OPT,
  GVM_SCAN_NODE_MANAGER_NOT_INITIALIZED,
  GVM_SCAN_NODE_MANAGER_INVALID_VALUE,
  GVM_SCAN_NODE_MANAGER_INTERNAL_ERROR,
  GVM_SCAN_NODE_MANAGER_CONNECTION_FAILED,
  GVM_SCAN_NODE_MANAGER_MALFORMED_REQUEST,
  GVM_SCAN_NODE_MANAGER_ACCESS_DENIED,
  GVM_SCAN_NODE_MANAGER_NOT_FOUND,
  GVM_SCAN_NODE_MANAGER_TOO_MANY_REQUESTS,
  GVM_SCAN_NODE_MANAGER_SERVER_ERROR,
  GVM_SCAN_NODE_MANAGER_SERVICE_UNAVAILABLE,
  GVM_SCAN_NODE_MANAGER_INVALID_RESPONSE,
  GVM_SCAN_NODE_MANAGER_REQUEST_IN_PROGRESS,
  GVM_SCAN_NODE_MANAGER_INVALID_REQUEST,
} gvm_scan_node_manager_error_t;

/**
 * @brief Options for the scan cluster node manager connector builder.
 */
typedef enum {
  GVM_SCAN_NODE_MANAGER_CA_CERT,
  /**< CA certificate content, value type: const char *.
   * Must be non-NULL.
   * Copied; an empty string uses the default CA trust store. */
  GVM_SCAN_NODE_MANAGER_CERT,
  /**< Client certificate content, value type: const char *.
   * Must be non-NULL.
   * Copied; provide a matching private key for mutual TLS. */
  GVM_SCAN_NODE_MANAGER_KEY,
  /**< Client private key content, value type: const char *.
   * Must be non-NULL.
   * Copied; provide a matching client certificate for mutual TLS. */
  GVM_SCAN_NODE_MANAGER_BASE_URL,
  /**< Base server URL, value type: const char *.
   * Must be a non-NULL absolute HTTP(S) URL with a host, without credentials,
   * query, fragment, internal whitespace or control characters.
   * Explicit ports must be 1 to 65535.
   * Copied; surrounding whitespace and trailing slashes are removed. */
  GVM_SCAN_NODE_MANAGER_CONNECT_TIMEOUT_MS,
  /**< Connection timeout in milliseconds, value type: const long *.
   * Must be non-NULL; the pointed-to value is copied. Defaults to zero;
   * values <= 0 retain libcurl's default connection timeout. */
  GVM_SCAN_NODE_MANAGER_REQUEST_TIMEOUT_MS,
  /**< Total request timeout in milliseconds, value type: const long *.
   * Must be non-NULL; the pointed-to value is copied. Defaults to zero;
   * values <= 0 impose no total timeout. Includes connection setup. */
} gvm_scan_node_manager_conn_opt_t;

/**
 * @brief Options for Scan Cluster instance types.
 */
typedef enum {
  GVM_SCAN_CLUSTER_INSTANCE_TYPE_UNDEFINED = 0,
  GVM_SCAN_CLUSTER_INSTANCE_TYPE_INFRASTRUCTURE,
} gvm_scan_cluster_instance_type_t;

gvm_scan_cluster_instance_type_t
gvm_scan_cluster_instance_type_from_str (const char *);

const char *
gvm_scan_cluster_instance_type_to_str (gvm_scan_cluster_instance_type_t);

/**
 * @brief Options for Scan Cluster instance types.
 */
typedef enum {
  GVM_SCAN_CLUSTER_INSTANCE_STATE_UNDEFINED = 0,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_QUEUED,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_STARTING,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_AVAILABLE,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_IDLING,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPING,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_STOPPED,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_CANCELED,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_ERROR,
  GVM_SCAN_CLUSTER_INSTANCE_STATE_COMPLETED,
} gvm_scan_cluster_instance_state_t;

gvm_scan_cluster_instance_state_t
gvm_scan_cluster_instance_state_from_str (const char *);

const char *
gvm_scan_cluster_instance_state_to_str (gvm_scan_cluster_instance_state_t);

/**
 * @brief Data structure describing an instance from the Scan Cluster.
 */
typedef struct {
  gchar *instance_id;
  gchar *base_url;
  gvm_scan_cluster_instance_type_t instance_type;
  gvm_scan_cluster_instance_state_t state;
  gchar *created_at;
  gchar *updated_at;
  int ttl_total_seconds;
  int ttl_idle_seconds;
  gchar *scanner_server_certificate;
} gvm_scan_cluster_instance_t;

gvm_scan_cluster_instance_t *
gvm_scan_cluster_instance_new (void);

void
gvm_scan_cluster_instance_free (gvm_scan_cluster_instance_t *);

/**
 * @brief Enum of data types returned in Node Manager responses.
 */
typedef enum {
  GVM_SCAN_NODE_MANAGER_DATA_TYPE_NONE = 0,
  GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE,
  GVM_SCAN_NODE_MANAGER_DATA_TYPE_INSTANCE_LIST,
  GVM_SCAN_NODE_MANAGER_DATA_TYPE_INT,
} gvm_scan_node_manager_data_type_t;

/**
 * @brief Data structure for instance lists returned by the Node Manager
 */
typedef struct {
  int count;
  gvm_scan_cluster_instance_t **instances;
  gchar *next_url;
} gvm_scan_cluster_instance_list_t;

void
gvm_scan_cluster_instance_list_free ( gvm_scan_cluster_instance_list_t *);

/**
 * @brief Union for Node Manager data types.
 */
typedef union {
  gvm_scan_cluster_instance_t *instance;
  gvm_scan_cluster_instance_list_t *instance_list;
  int int_value;
} gvm_scan_node_manager_data_t;

/**
 * @brief Response structure for Node Manager requests.
 */
typedef struct {
  gvm_scan_node_manager_error_t error;
  gchar *error_message;
  gvm_scan_node_manager_data_type_t data_type;
  gvm_scan_node_manager_data_t data;
  int http_status;
  int retry_after;
} gvm_scan_node_manager_response_t;

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_response_new (void);

void
gvm_scan_node_manager_response_free (gvm_scan_node_manager_response_t *);

/**
 * @brief Opaque Node Manager connector type.
 */
typedef struct gvm_scan_node_manager_connector *
  gvm_scan_node_manager_connector_t;

gvm_scan_node_manager_connector_t
gvm_scan_node_manager_connector_new (void);

gvm_scan_node_manager_error_t
gvm_scan_node_manager_connector_builder (gvm_scan_node_manager_connector_t,
                                         gvm_scan_node_manager_conn_opt_t,
                                         const void *);

void
gvm_scan_node_manager_connector_free (gvm_scan_node_manager_connector_t);

gboolean
gvm_scan_node_manager_instance_id_valid (const char *);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instance (gvm_scan_node_manager_connector_t,
                                    const char *);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instances (gvm_scan_node_manager_connector_t,
                                    int limit,
                                    gvm_scan_cluster_instance_state_t state,
                                    gvm_scan_cluster_instance_type_t type);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_get_instances_next (gvm_scan_node_manager_connector_t,
                                         const char *next);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_create_instance (gvm_scan_node_manager_connector_t,
                                       gvm_scan_cluster_instance_type_t,
                                       const char *,
                                       const char *);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_cancel_instance (gvm_scan_node_manager_connector_t,
                                       const char *);

gvm_scan_node_manager_response_t *
gvm_scan_node_manager_cancel_all_instances (gvm_scan_node_manager_connector_t);

#endif /* ifndef _GVM_SCAN_CLUSTER_NODE_MANAGER_H */
