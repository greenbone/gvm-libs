/* SPDX-FileCopyrightText: 2019-2025 Greenbone AG
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/**
 * @file httputils.c
 * @brief HTTP utility functions built on libcurl.
 *
 * This module provides an abstraction layer over libcurl to simplify HTTP(S)
 * request handling. It supports:
 *
 * - Synchronous and asynchronous requests (via easy and multi handles).
 * - Custom HTTP methods, headers, and payloads.
 * - SSL/TLS configuration (CA certificates, client certs, private keys).
 * - Response buffering through a write callback.
 * - Encapsulation of libcurl handles in domain-specific types (e.g.,
 * gvm_http_t).
 */

#include "httputils.h"

#undef G_LOG_DOMAIN
/**
 * @brief GLib logging domain.
 */
#define G_LOG_DOMAIN "libgvm util"

/**
 * @brief Allocate gvm http multi handler
 *
 * @return gvm http multi handler.
 */
static gvm_http_multi_t *
gvm_http_multi_t_new (void)
{
  return (gvm_http_multi_t *) g_malloc0 (sizeof (struct gvm_http_multi));
}

/**
 * @brief Callback function to store the response.
 *
 * @param ptr Pointer to the delivered data.
 * @param size Size of each data element.
 * @param nmemb Number of data elements.
 * @param userdata Pointer to the user-defined buffer or structure
 *                 where the data will be stored.
 *
 * @return The number of bytes actually handled.
 */
static size_t
store_response_data (void *ptr, size_t size, size_t nmemb, void *userdata)
{
  gvm_http_response_stream_t stream = userdata;
  size_t new_len = stream->length + size * nmemb;
  gchar *temp_ptr = g_realloc (stream->data, new_len + 1);

  if (!temp_ptr)
    return 0;

  stream->data = temp_ptr;
  memcpy (stream->data + stream->length, ptr, size * nmemb);
  stream->data[new_len] = '\0';
  stream->length = new_len;

  return size * nmemb;
}

/**
 * @brief Allocates and initializes a gvm_http_t structure with a given CURL
 * handle.
 *
 * @param curl_handler  A valid libcurl easy handle to be wrapped. If NULL, the
 * function returns NULL.
 *
 * @return A pointer to an initialized `gvm_http_t` structure on success,
 *         or NULL if the input handle is invalid.
 */
static gvm_http_t *
gvm_http_t_new (CURL *curl_handler)
{
  if (!curl_handler)
    return NULL;

  gvm_http_t *http = g_malloc0 (sizeof (gvm_http_t));
  http->handler = curl_handler;
  return http;
}

/**
 * @brief Internal helper to initialize and configure a gvm_http_t object.
 *
 * This function contains the shared implementation for creating HTTP requests
 * over either a normal network connection or a Unix domain socket.
 *
 * If @p unix_socket_path is non-NULL and non-empty, libcurl is configured to
 * connect through the given Unix domain socket path.
 *
 * @param url               The full request URL.
 * @param method            The HTTP method to use.
 * @param payload           Optional request body for POST/PUT/PATCH.
 * @param headers           Optional custom headers.
 * @param ca_cert           Optional CA certificate for server verification.
 * @param client_cert       Optional client certificate for mutual TLS.
 * @param client_key        Optional client private key for mutual TLS.
 * @param unix_socket_path  Optional Unix domain socket path. If NULL, a normal
 *                          network connection is used.
 * @param res               Response stream used as the write target.
 *
 * @return A configured gvm_http_t object on success, or NULL on failure.
 */
static gvm_http_t *
gvm_http_new_internal (const gchar *url, gvm_http_method_t method,
                       const gchar *payload, gvm_http_headers_t *headers,
                       const gchar *ca_cert, const gchar *client_cert,
                       const gchar *client_key, const gchar *unix_socket_path,
                       gvm_http_response_stream_t res)
{
  if (!url || !res)
    {
      g_warning ("%s: Invalid url or response stream", __func__);
      return NULL;
    }

  if ((client_cert && !client_key) || (!client_cert && client_key))
    {
      g_warning ("%s: Both client certificate and private key must be provided "
                 "for mutual TLS",
                 __func__);
      return NULL;
    }

  CURL *curl = curl_easy_init ();
  CURLcode ret = CURLE_OK;

  if (!curl)
    return NULL;

  // Set URL
  curl_easy_setopt (curl, CURLOPT_URL, url);
  curl_easy_setopt (curl, CURLOPT_WRITEFUNCTION, store_response_data);
  curl_easy_setopt (curl, CURLOPT_WRITEDATA, (void *) res);

  /* Use Unix domain socket if configured */
  if (unix_socket_path && unix_socket_path[0] != '\0')
    {
      // ref: https://curl.se/libcurl/c/CURLOPT_UNIX_SOCKET_PATH.html
      if (curl_easy_setopt (curl, CURLOPT_UNIX_SOCKET_PATH, unix_socket_path)
          != CURLE_OK)
        {
          g_warning ("%s: Failed to set Unix socket path", __func__);
          curl_easy_cleanup (curl);
          return NULL;
        }
    }

  // Set HTTP headers if provided
  if (headers && headers->custom_headers)
    {
      curl_easy_setopt (curl, CURLOPT_HTTPHEADER, headers->custom_headers);
    }

  /*
   * Always verify the server certificate and hostname.
   * When a custom CA certificate is provided, use it as the trust source.
   * Otherwise, libcurl uses its default CA trust store.
   *
   * See:
   * https://curl.se/docs/sslcerts.html
   * https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYPEER.html
   * https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html
   */
  curl_easy_setopt (curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt (curl, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt (curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2);

  /* Handle SSL CA certificate. */
  if (ca_cert && ca_cert[0] != '\0')
    {
      struct curl_blob ca_blob = {(void *) ca_cert, strlen (ca_cert),
                                  CURL_BLOB_COPY};

      ret = curl_easy_setopt (curl, CURLOPT_CAINFO_BLOB, &ca_blob);
      if (ret != CURLE_OK)
        {
          g_warning ("%s: Failed to set CA certificate: %s", __func__,
                     curl_easy_strerror (ret));
          curl_easy_cleanup (curl);
          return NULL;
        }

      g_debug ("%s: Using provided CA certificate.", __func__);
    }
  else
    {
      g_debug ("%s: Using default system CA trust store.", __func__);
    }

  // Handle Client Certificate & Private Key for authentication
  if (client_cert != NULL && client_key != NULL)
    {
      struct curl_blob cert_blob = {(void *) client_cert, strlen (client_cert),
                                    CURL_BLOB_COPY};
      struct curl_blob key_blob = {(void *) client_key, strlen (client_key),
                                   CURL_BLOB_COPY};
      ret = curl_easy_setopt (curl, CURLOPT_SSLCERT_BLOB, &cert_blob);
      if (ret != CURLE_OK)
        {
          g_warning ("%s: Failed to set client certificate: %s", __func__,
                     curl_easy_strerror (ret));
          curl_easy_cleanup (curl);
          return NULL;
        }

      ret = curl_easy_setopt (curl, CURLOPT_SSLKEY_BLOB, &key_blob);

      if (ret != CURLE_OK)
        {
          g_warning ("%s: Failed to set client private key: %s", __func__,
                     curl_easy_strerror (ret));
          curl_easy_cleanup (curl);
          return NULL;
        }
    }

  // Handle HTTP Method
  switch (method)
    {
    case POST:
      curl_easy_setopt (curl, CURLOPT_POST, 1L);
      if (payload)
        {
          curl_easy_setopt (curl, CURLOPT_POSTFIELDS, payload);
          curl_easy_setopt (curl, CURLOPT_POSTFIELDSIZE,
                            (long) strlen (payload));
        }
      break;
    case PUT:
      curl_easy_setopt (curl, CURLOPT_CUSTOMREQUEST, "PUT");
      if (payload)
        {
          curl_easy_setopt (curl, CURLOPT_POSTFIELDS, payload);
          curl_easy_setopt (curl, CURLOPT_POSTFIELDSIZE,
                            (long) strlen (payload));
        }
      break;
    case PATCH:
      curl_easy_setopt (curl, CURLOPT_CUSTOMREQUEST, "PATCH");
      if (payload)
        {
          curl_easy_setopt (curl, CURLOPT_POSTFIELDS, payload);
          curl_easy_setopt (curl, CURLOPT_POSTFIELDSIZE,
                            (long) strlen (payload));
        }
      break;
    case DELETE:
      curl_easy_setopt (curl, CURLOPT_CUSTOMREQUEST, "DELETE");
      break;
    case HEAD:
      curl_easy_setopt (curl, CURLOPT_NOBODY, 1L);
      curl_easy_setopt (curl, CURLOPT_CUSTOMREQUEST, "HEAD");
      break;
    case GET:
    default:
      curl_easy_setopt (curl, CURLOPT_HTTPGET, 1L);
      break;
    }

  return gvm_http_t_new (curl);
}

/**
 * @brief Capture selected HTTP response headers.
 *
 * @param buffer Header data received from libcurl.
 * @param size Size of one data element.
 * @param nitems Number of data elements.
 * @param userdata HTTP response object to update.
 *
 * @return Number of bytes processed.
 */
static size_t
store_response_header (char *buffer, size_t size, size_t nitems, void *userdata)
{
  static const gchar header_name[] = "Content-Disposition:";
  gvm_http_response_t *response = userdata;
  size_t length = size * nitems;
  gchar *line;
  gchar *value;

  if (!response || length == 0)
    return length;

  line = g_strndup (buffer, length);

  if (g_ascii_strncasecmp (line, header_name, sizeof (header_name) - 1) == 0)
    {
      value = g_strstrip (line + sizeof (header_name) - 1);

      g_free (response->content_disposition);
      response->content_disposition = g_strdup (value);
    }

  g_free (line);

  return length;
}

/**
 * @brief Internal helper to send a synchronous HTTP request and capture
 * the response.
 *
 * If @p unix_socket_path is non-NULL and non-empty, libcurl is configured to
 * connect through the given Unix domain socket.
 *
 * @param url               The URL to send the request to.
 * @param method            HTTP method to use.
 * @param payload           Optional request payload.
 * @param headers           Optional custom headers.
 * @param ca_cert           Optional CA certificate for server verification.
 * @param client_cert       Optional client certificate for mutual TLS.
 * @param client_key        Optional client private key for mutual TLS.
 * @param unix_socket_path  Optional Unix domain socket path.
 * @param response          Optional response stream buffer; if NULL, one will
 *                          be created internally.
 * @param connect_timeout_ms Connection timeout in milliseconds.
 * @param request_timeout_ms Total request timeout in milliseconds.
 *
 * @return A newly allocated gvm_http_response_t on success or failure.
 */
static gvm_http_response_t *
gvm_http_request_internal (const gchar *url, gvm_http_method_t method,
                           const gchar *payload, gvm_http_headers_t *headers,
                           const gchar *ca_cert, const gchar *client_cert,
                           const gchar *client_key,
                           const gchar *unix_socket_path,
                           gvm_http_response_stream_t response,
                           long connect_timeout_ms, long request_timeout_ms)
{
  gvm_http_response_t *http_response = g_malloc0 (sizeof (gvm_http_response_t));
  gboolean internal_stream_allocated = FALSE;

  if (response == NULL)
    {
      response = g_malloc0 (sizeof (struct gvm_http_response_stream));
      response->data = NULL;
      response->length = 0;
      response->multi_handler = NULL;
      internal_stream_allocated = TRUE;
    }

  gvm_http_t *http =
    gvm_http_new_internal (url, method, payload, headers, ca_cert, client_cert,
                           client_key, unix_socket_path, response);
  if (!http)
    {
      http_response->http_status = -1;
      http_response->data =
        g_strdup ("{\"error\": \"Failed to initialize curl request\"}");
      http_response->size = strlen (http_response->data);

      if (internal_stream_allocated)
        {
          g_free (response->data);
          g_free (response);
        }

      return http_response;
    }

  http_response->http = http;

  if (connect_timeout_ms > 0)
    curl_easy_setopt (http->handler, CURLOPT_CONNECTTIMEOUT_MS,
                      connect_timeout_ms);
  if (request_timeout_ms > 0)
    curl_easy_setopt (http->handler, CURLOPT_TIMEOUT_MS, request_timeout_ms);

  /* Capture selected response headers. */
  curl_easy_setopt (http->handler, CURLOPT_HEADERFUNCTION,
                    store_response_header);
  curl_easy_setopt (http->handler, CURLOPT_HEADERDATA, http_response);

  CURLcode result = curl_easy_perform (http->handler);

  if (result == CURLE_OK)
    {
      curl_easy_getinfo (http->handler, CURLINFO_RESPONSE_CODE,
                         &http_response->http_status);

      /* libcurl handles both delay-seconds and HTTP-date Retry-After values.
       * Older versions can return negative delays for dates in the past. */
      curl_off_t retry_after = 0;
      if (curl_easy_getinfo (http->handler, CURLINFO_RETRY_AFTER, &retry_after)
          == CURLE_OK)
        http_response->retry_after = (int) CLAMP (retry_after, 0, G_MAXINT);
    }
  else
    {
      const gchar *error_message;
      gchar *effective_url = NULL;
      gchar *primary_ip = NULL;
      long ssl_verify_result = 0;

      error_message = curl_easy_strerror (result);

      curl_easy_getinfo (http->handler, CURLINFO_EFFECTIVE_URL, &effective_url);

      curl_easy_getinfo (http->handler, CURLINFO_PRIMARY_IP, &primary_ip);

      curl_easy_getinfo (http->handler, CURLINFO_SSL_VERIFYRESULT,
                         &ssl_verify_result);

      g_warning ("%s: CURL request failed:"
                 " code=%d,"
                 " error=%s,"
                 " url=%s,"
                 " effective_url=%s,"
                 " primary_ip=%s,"
                 " ssl_verify_result=%ld",
                 __func__, result, error_message, url ? url : "(null)",
                 effective_url ? effective_url : "(unknown)",
                 primary_ip ? primary_ip : "(unknown)", ssl_verify_result);

      http_response->http_status = -1;
      http_response->data =
        g_strdup_printf ("{\"error\":\"CURL request failed\","
                         "\"curl_code\":%d,"
                         "\"details\":\"%s\","
                         "\"ssl_verify_result\":%ld}",
                         result, error_message, ssl_verify_result);

      http_response->size = strlen (http_response->data);
    }

  if (response && response->data)
    {
      g_free (http_response->data);

      http_response->data = g_malloc (response->length + 1);
      memcpy (http_response->data, response->data, response->length);
      http_response->data[response->length] = '\0';

      http_response->size = response->length;
    }
  else if (http_response->data == NULL)
    {
      http_response->data = g_strdup ("{\"error\": \"Empty response\"}");
    }

  if (internal_stream_allocated)
    {
      g_free (response->data);
      g_free (response);
    }

  return http_response;
}

/**
 * @brief Frees a gvm_http_t object and its associated CURL handle.
 *
 * @param http Pointer to the gvm_http_t structure to free. Safe to pass NULL.
 */
void
gvm_http_free (gvm_http_t *http)
{
  if (!http)
    return;
  if (http->handler)
    curl_easy_cleanup (http->handler);
  g_free (http);
}

/**
 * @brief Initializes and configures a gvm_http_t object for an HTTP(S) request.
 *
 * This function creates and configures a gvm_http_t structure, encapsulating
 * a libcurl easy handle. It sets the target URL, HTTP method, optional headers,
 * payload, and SSL/TLS credentials (CA certificate, client certificate, and
 * private key). It also registers a write callback to store the server's
 * response into a provided response stream buffer.
 *
 * Note: The returned object must be cleaned up by the caller using
 * `gvm_http_free()` to free all associated resources. The request is not
 * executed by this function.
 *
 * @param url           The full request URL.
 * @param method        The HTTP method to use (GET, POST, etc.).
 * @param payload       Optional request body for POST or PUT.
 * @param headers       Optional custom headers (gvm_http_headers_t).
 * @param ca_cert       Optional CA certificate for server verification.
 * @param client_cert   Optional client certificate for mutual TLS.
 * @param client_key    Optional client private key for mutual TLS.
 * @param res           Response stream used as the write target during the
 * request.
 *
 * @return A configured gvm_http_t object on success, or NULL on failure.
 */
gvm_http_t *
gvm_http_new (const gchar *url, gvm_http_method_t method, const gchar *payload,
              gvm_http_headers_t *headers, const gchar *ca_cert,
              const gchar *client_cert, const gchar *client_key,
              gvm_http_response_stream_t res)
{
  return gvm_http_new_internal (url, method, payload, headers, ca_cert,
                                client_cert, client_key, NULL, res);
}

/**
 * @brief Initializes and configures a gvm_http_t object for an HTTP(S) request
 *        sent through a Unix domain socket.
 *
 * This function behaves like gvm_http_new(), but configures libcurl to connect
 * using the Unix domain socket specified by @p unix_socket_path.
 *
 * @param url               The request URL.
 * @param method            The HTTP method to use.
 * @param payload           Optional request body.
 * @param headers           Optional custom headers.
 * @param ca_cert           Optional CA certificate for server verification.
 * @param client_cert       Optional client certificate for mutual TLS.
 * @param client_key        Optional client private key for mutual TLS.
 * @param unix_socket_path  Path to the Unix domain socket to use.
 * @param res               Response stream used as the write target.
 *
 * @return A configured gvm_http_t object on success, or NULL on failure.
 */
gvm_http_t *
gvm_http_new_unix (const gchar *url, gvm_http_method_t method,
                   const gchar *payload, gvm_http_headers_t *headers,
                   const gchar *ca_cert, const gchar *client_cert,
                   const gchar *client_key, const gchar *unix_socket_path,
                   gvm_http_response_stream_t res)
{
  return gvm_http_new_internal (url, method, payload, headers, ca_cert,
                                client_cert, client_key, unix_socket_path, res);
}

/** @brief Allocate the vt stream struct to hold the response
 *  and the curlm handler
 *
 *  @return The vt stream struct. Must be free with
 * gvm_http_response_stream_free().
 */
gvm_http_response_stream_t
gvm_http_response_stream_new (void)
{
  gvm_http_response_stream_t s;
  s = g_malloc0 (sizeof (struct gvm_http_response_stream));
  s->length = 0;
  s->data = g_malloc0 (s->length + 1);
  s->multi_handler = gvm_http_multi_t_new ();
  return s;
}

/** @brief Cleanup the string struct to hold the response and the
 *  curl multiperform handler
 *
 *  @param s The string struct to be freed
 */
void
gvm_http_response_stream_free (gvm_http_response_stream_t s)
{
  if (s == NULL)
    return;

  g_free (s->data);
  if (s->multi_handler)
    gvm_http_multi_free (s->multi_handler);

  g_free (s);
}

/**
 * @brief Sends a synchronous HTTP(S) request and captures the response.
 *
 * This function performs an HTTP request using libcurl, with the specified
 * method, headers, SSL/TLS credentials, and optional payload. It encapsulates
 * the CURL easy handle and configuration into a `gvm_http_t` structure, which
 * is used to execute the request. The server response is stored in a
 * `gvm_http_response_t` structure, which includes the HTTP status code and
 * response data.
 *
 * If no response stream is provided, an internal one will be allocated and
 * automatically cleaned up. If a stream is provided, the caller is responsible
 * for its cleanup.
 *
 * @param url           The URL to send the request to.
 * @param method        HTTP method to use (e.g., GET, POST, PUT, DELETE).
 * @param payload       Optional request payload for methods like POST or PUT.
 * @param headers       Optional custom headers (`gvm_http_headers_t`).
 * @param ca_cert       Optional CA certificate for server verification.
 * @param client_cert   Optional client certificate for mutual TLS.
 * @param client_key    Optional client private key for mutual TLS.
 * @param response      Optional response stream buffer; if NULL, one will be
 * created.
 *
 * @return A pointer to a `gvm_http_response_t` containing the response data and
 * status. Must be freed with `gvm_http_response_free()`.
 */
gvm_http_response_t *
gvm_http_request (const gchar *url, gvm_http_method_t method,
                  const gchar *payload, gvm_http_headers_t *headers,
                  const gchar *ca_cert, const gchar *client_cert,
                  const gchar *client_key, gvm_http_response_stream_t response)
{
  return gvm_http_request_internal (url, method, payload, headers, ca_cert,
                                    client_cert, client_key, NULL, response, 0,
                                    0);
}

/**
 * @brief Sends a synchronous HTTP(S) request and captures the response.
 *
 * This function performs an HTTP request using libcurl, with the specified
 * method, headers, SSL/TLS credentials, and optional payload. It encapsulates
 * the CURL easy handle and configuration into a `gvm_http_t` structure, which
 * is used to execute the request. The server response is stored in a
 * `gvm_http_response_t` structure, which includes the HTTP status code and
 * response data.
 *
 * If `unix_socket_path` is provided, the request will be sent through the
 * specified Unix domain socket instead of a TCP/IP network connection.
 *
 * If no response stream is provided, an internal one will be allocated and
 * automatically cleaned up. If a stream is provided, the caller is responsible
 * for freeing it.
 *
 * @param url               The URL to send the request to.
 * @param method            HTTP method to use (e.g., GET, POST, PUT, DELETE).
 * @param payload           Optional request payload for methods like POST or
 *                          PUT.
 * @param headers           Optional custom headers (`gvm_http_headers_t`).
 * @param ca_cert           Optional CA certificate for server verification.
 * @param client_cert       Optional client certificate for mutual TLS.
 * @param client_key        Optional client private key for mutual TLS.
 * @param unix_socket_path  Path to the Unix domain socket to use.
 * @param response          Optional response stream buffer; if NULL, one will
 *                          be created.
 *
 * @return A pointer to a `gvm_http_response_t` containing the response data and
 *         status. Must be freed with `gvm_http_response_free()`.
 *
 * @see gvm_http_request_unix_with_timeouts() for configurable connection and
 *      total request timeouts.
 */
gvm_http_response_t *
gvm_http_request_unix (const gchar *url, gvm_http_method_t method,
                       const gchar *payload, gvm_http_headers_t *headers,
                       const gchar *ca_cert, const gchar *client_cert,
                       const gchar *client_key, const gchar *unix_socket_path,
                       gvm_http_response_stream_t response)
{
  return gvm_http_request_internal (url, method, payload, headers, ca_cert,
                                    client_cert, client_key, unix_socket_path,
                                    response, 0, 0);
}

/**
 * @brief Sends a synchronous HTTP(S) request through a Unix domain socket
 *        with configurable timeouts.
 *
 * Like gvm_http_request_unix(), with connection and total request timeouts.
 * A NULL or empty socket path uses a normal network connection. The total
 * timeout includes connection setup.
 * A supplied response stream remains caller-owned; otherwise, an internal
 * stream is allocated and cleaned up.
 *
 * @param url                 The URL to send the request to.
 * @param method              HTTP method to use.
 * @param payload             Optional request payload.
 * @param headers             Optional custom headers.
 * @param ca_cert             Optional CA certificate for server verification.
 * @param client_cert         Optional client certificate for mutual TLS.
 * @param client_key          Optional client private key for mutual TLS.
 * @param unix_socket_path    Optional Unix domain socket path.
 * @param response            Optional caller-owned response stream. If NULL,
 *                            an internal stream is allocated and cleaned up.
 * @param connect_timeout_ms  Connection timeout in milliseconds; values <= 0
 *                            retain the default.
 * @param request_timeout_ms  Total request timeout in milliseconds; values <= 0
 *                            mean no total timeout.
 *
 * @return An allocated response with http_status == -1 on failure. A timeout
 *         may return a partial body. Free with gvm_http_response_free().
 */
gvm_http_response_t *
gvm_http_request_unix_with_timeouts (
  const gchar *url, gvm_http_method_t method, const gchar *payload,
  gvm_http_headers_t *headers, const gchar *ca_cert, const gchar *client_cert,
  const gchar *client_key, const gchar *unix_socket_path,
  gvm_http_response_stream_t response, long connect_timeout_ms,
  long request_timeout_ms)
{
  return gvm_http_request_internal (
    url, method, payload, headers, ca_cert, client_cert, client_key,
    unix_socket_path, response, connect_timeout_ms, request_timeout_ms);
}

/**
 * @brief Cleans up a gvm_http_response_t structure and associated resources.
 *
 * @param response Pointer to a `gvm_http_response_t` structure to clean up.
 *                 Can safely be NULL.
 */
void
gvm_http_response_free (gvm_http_response_t *response)
{
  if (!response)
    return;

  gvm_http_free (response->http);
  g_free (response->data);
  g_free (response->content_disposition);
  g_free (response);
}

/**
 * @brief Allocates and initializes a new gvm_http_headers_t structure.
 *
 * @return A pointer to a newly allocated `gvm_http_headers_t` structure.
 */
gvm_http_headers_t *
gvm_http_headers_new (void)
{
  gvm_http_headers_t *headers = g_malloc0 (sizeof (gvm_http_headers_t));
  headers->custom_headers = NULL;
  return headers;
}

/**
 * @brief Adds a custom HTTP header to the headers structure.
 *
 * @param headers A pointer to a `gvm_http_headers_t` structure.
 * @param header The header string to add (e.g., "Content-Type:
 * application/json").
 *
 * @return TRUE if the header was successfully added, FALSE otherwise.
 */
gboolean
gvm_http_add_header (gvm_http_headers_t *headers, const gchar *header)
{
  if (!headers || !header)
    return FALSE;

  struct curl_slist *result =
    curl_slist_append (headers->custom_headers, header);
  if (!result)
    return FALSE;

  headers->custom_headers = result;
  return TRUE;
}

/**
 * @brief Frees memory associated with a gvm_http_headers_t structure.
 *
 * @param headers A pointer to the `gvm_http_headers_t` structure to free.
 *                Can be NULL.
 */
void
gvm_http_headers_free (gvm_http_headers_t *headers)
{
  if (!headers)
    return;

  if (headers->custom_headers)
    curl_slist_free_all (headers->custom_headers);

  g_free (headers);
}

/**
 * @brief Initializes a multi-handle for managing concurrent HTTP(S) requests.
 *
 * @return A pointer to the newly allocated `gvm_http_multi_t` structure,
 *         or NULL if initialization fails.
 */
gvm_http_multi_t *
gvm_http_multi_new ()
{
  gvm_http_multi_t *multi = g_malloc0 (sizeof (gvm_http_multi_t));
  multi->handler = curl_multi_init ();
  if (!multi->handler)
    {
      g_free (multi);
      return NULL;
    }
  multi->headers = gvm_http_headers_new ();

  return multi;
}

/**
 * @brief Adds an HTTP request (easy handle) to a multi-handle session.
 *
 * @param multi The multi-handle session to add the request to.
 * @param http The HTTP request (easy handle wrapper) to add.
 *
 * @return A `gvm_http_multi_result_t` indicating the result of the operation.
 */
gvm_http_multi_result_t
gvm_http_multi_add_handler (gvm_http_multi_t *multi, gvm_http_t *http)
{
  if (!multi || !multi->handler || !http || !http->handler)
    return GVM_HTTP_MULTI_BAD_HANDLE;

  CURLMcode result = curl_multi_add_handle (multi->handler, http->handler);

  switch (result)
    {
    case CURLM_OK:
      return GVM_HTTP_OK;
    case CURLM_BAD_HANDLE:
      return GVM_HTTP_MULTI_BAD_HANDLE;
    case CURLM_INTERNAL_ERROR:
      return GVM_HTTP_MULTI_FAILED;
    default:
      return GVM_HTTP_MULTI_UNKNOWN_ERROR;
    }
}

/**
 * @brief Executes all pending transfers in the given multi-handle session.
 *
 * @param multi Pointer to the multi-handle wrapper structure.
 * @param running_handles Pointer to an integer to store the count of ongoing
 * transfers.
 *
 * @return A `gvm_http_multi_result_t` value indicating the status of the
 * operation.
 *         - GVM_HTTP_OK: Success.
 *         - GVM_HTTP_MULTI_BAD_HANDLE: Invalid or NULL multi-handle.
 *         - GVM_HTTP_MULTI_FAILED: Other failure occurred.
 */
gvm_http_multi_result_t
gvm_http_multi_perform (gvm_http_multi_t *multi, int *running_handles)
{
  if (!multi || !multi->handler)
    return GVM_HTTP_MULTI_BAD_HANDLE;

  CURLMcode result = curl_multi_perform (multi->handler, running_handles);
  switch (result)
    {
    case CURLM_OK:
      return GVM_HTTP_OK;
    case CURLM_BAD_HANDLE:
      return GVM_HTTP_MULTI_BAD_HANDLE;
    default:
      return GVM_HTTP_MULTI_FAILED;
    }
}

/**
 * @brief Polls the multi-handle for activity, waiting up to the specified
 * timeout.
 *
 * @param multi Pointer to the `gvm_http_multi_t` structure containing the
 * multi-handle.
 * @param timeout Maximum time in milliseconds to wait for activity.
 *
 * @return A `gvm_http_multi_result_t` indicating the result of the poll
 * operation:
 *         - GVM_HTTP_OK: Polling succeeded.
 *         - GVM_HTTP_MULTI_BAD_HANDLE: Invalid or NULL multi-handle.
 *         - GVM_HTTP_MULTI_FAILED: Polling failed due to an error.
 */
gvm_http_multi_result_t
gvm_http_multi_poll (gvm_http_multi_t *multi, int timeout)
{
  if (!multi || !multi->handler)
    return GVM_HTTP_MULTI_BAD_HANDLE;

  CURLMcode poll_result =
    curl_multi_poll (multi->handler, NULL, 0, timeout, NULL);
  switch (poll_result)
    {
    case CURLM_OK:
      return GVM_HTTP_OK;
    case CURLM_BAD_HANDLE:
      return GVM_HTTP_MULTI_BAD_HANDLE;
    default:
      return GVM_HTTP_MULTI_FAILED;
    }
}

/**
 * @brief Removes a gvm_http_t handler from a multi-handle and frees its
 * resources.
 *
 * @param multi Pointer to the `gvm_http_multi_t` multi-handle session.
 * @param http Pointer to the `gvm_http_t` object to remove and free.
 */
void
gvm_http_multi_handler_free (gvm_http_multi_t *multi, gvm_http_t *http)
{
  if (!multi || !multi->handler || !http || !http->handler)
    {
      g_warning ("%s: Invalid multi-handle or http handle", __func__);
      return;
    }

  curl_multi_remove_handle (multi->handler, http->handler);

  gvm_http_free (http);
}

/**
 * @brief Cleans up a CURL multi-handle session and its associated resources.
 *
 * @param multi The multi-handle wrapper to clean up. If NULL or uninitialized,
 *        the function returns safely without performing any cleanup.
 */
void
gvm_http_multi_free (gvm_http_multi_t *multi)
{
  if (!multi)
    return;

  if (!multi->handler)
    {
      g_free (multi);
      return;
    }

  int queued = 0;
  CURLMsg *msg;

  /* Remove completed easy handles */
  while ((msg = curl_multi_info_read (multi->handler, &queued)))
    {
      if (msg->msg == CURLMSG_DONE)
        {
          void *easy_handle = msg->easy_handle;
          curl_multi_remove_handle (multi->handler, easy_handle);
          curl_easy_cleanup (easy_handle);
        }
      else
        {
          g_warning ("%s: Not possible to clean up a curl handle", __func__);
        }
    }

  /* Free custom headers */
  if (multi->headers)
    {
      gvm_http_headers_free (multi->headers);
      multi->headers = NULL;
    }

  /* Cleanup multi handle */
  curl_multi_cleanup (multi->handler);
  multi->handler = NULL;

  g_free (multi);
}

/** @brief Reinitialize the string struct to hold the response
 *
 *  @param s The string struct to be reset
 */
void
gvm_http_response_stream_reset (gvm_http_response_stream_t s)
{
  if (s)
    {
      g_free (s->data);
      s->length = 0;
      s->data = g_malloc0 (s->length + 1);
    }
}

/**
 * @brief Validate a base URL as used by GVM HTTP APIs.
 *
 * Expects an absolute HTTP(S) URL with an allowed scheme and a non-empty host,
 * without credentials, query, fragment, internal whitespace or control
 * characters. An explicit port must be a number from 1 to 65535. An optional
 * path is preserved, except for trailing slashes.
 *
 * @param[in,out] value Writable URL string, or NULL. Surrounding whitespace
 *                     and trailing slashes are removed on success. On failure,
 *                     the string is unchanged; ownership remains with the
 *                     caller.
 * @param allowed_schemes Bit mask of allowed schemes (GVM_HTTP_SCHEME_*).
 *
 * @return TRUE for a valid URL normalized in place, FALSE on invalid input
 *         or a libcurl initialization/parsing failure.
 */
gboolean
gvm_http_normalize_base_url (gchar *value, gvm_http_scheme_t allowed_schemes)
{
  CURLU *url = NULL;
  gchar *normalized;
  gchar *part = NULL;
  const gchar *authority, *authority_end;
  gboolean valid = FALSE;

  if (!value || !*value)
    return FALSE;
  normalized = g_strstrip (g_strdup (value));
  /* Reject even empty query and fragment components. */
  if (strpbrk (normalized, "?#") || !strstr (normalized, "://"))
    goto out;
  authority = strstr (normalized, "://") + 3;
  authority_end = strchr (authority, '/');
  if (!authority_end)
    authority_end = normalized + strlen (normalized);
  /* libcurl accepts an explicitly empty port; our contract requires digits. */
  if (authority_end > authority && authority_end[-1] == ':')
    goto out;
  url = curl_url ();
  if (!url)
    goto out;
  /* libcurl rejects whitespace, control characters, missing hosts and userinfo.
   */
  if (curl_url_set (url, CURLUPART_URL, normalized, CURLU_DISALLOW_USER)
        != CURLUE_OK
      || curl_url_get (url, CURLUPART_SCHEME, &part, 0) != CURLUE_OK)
    goto out;
  valid = ((allowed_schemes & GVM_HTTP_SCHEME_HTTP)
           && g_ascii_strcasecmp (part, "http") == 0)
          || ((allowed_schemes & GVM_HTTP_SCHEME_HTTPS)
              && g_ascii_strcasecmp (part, "https") == 0);
  curl_free (part);
  part = NULL;
  if (!valid)
    goto out;
  if (curl_url_get (url, CURLUPART_PORT, &part, 0) == CURLUE_OK
      && g_ascii_strtoull (part, NULL, 10) == 0)
    valid = FALSE;
  if (valid)
    {
      gsize length = strlen (normalized);
      while (length && normalized[length - 1] == '/')
        normalized[--length] = '\0';
      memcpy (value, normalized, length + 1);
    }
out:
  curl_free (part);
  curl_url_cleanup (url);
  g_free (normalized);
  return valid;
}
