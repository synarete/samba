/*
   Unix SMB/CIFS implementation.

   Send messaging requests, using the NDR format on clusters with
   functional level 2.0 and the legacy format otherwise.

   Copyright (C) Shachar Sharon 2026 <ssharon@redhat.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "includes.h"
#include "lib/util/server_id.h"
#include "librpc/gen_ndr/ndr_open_files.h"
#include "librpc/gen_ndr/ndr_file_id.h"
#include "messages_send.h"

/*
 * Send a message to a single destination, or to all processes when
 * the destination pid is zero.
 */
NTSTATUS messaging_send_one_or_all(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   uint32_t msg_type,
				   const uint8_t *buf,
				   size_t len)
{
	if (procid_to_pid(&dst) != 0) {
		return messaging_send_buf(msg_ctx, dst, msg_type, buf, len);
	}

	messaging_send_all(msg_ctx, msg_type, buf, len);
	return NT_STATUS_OK;
}

/* Select the NDR "_V1" messaging formats. */
bool messaging_use_ndr_v1(void)
{
	return CLUSTER_LEVEL_ACTIVE(2, 0);
}

/* MSG_DEBUG */

static NTSTATUS messaging_send_debug_v1(struct messaging_context *msg_ctx,
					struct server_id dst,
					const char *debug_string)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_debug msg = {
		.info.info1.debug_string = debug_string,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_debug_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_DEBUG_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_debug_legacy(struct messaging_context *msg_ctx,
					    struct server_id dst,
					    const char *debug_string)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_DEBUG,
					 (const uint8_t *)debug_string,
					 strlen(debug_string) + 1);
}

NTSTATUS messaging_send_debug(struct messaging_context *msg_ctx,
			      struct server_id dst,
			      const char *debug_string)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_debug_v1(msg_ctx, dst, debug_string);
	}
	return messaging_send_debug_legacy(msg_ctx, dst, debug_string);
}

/* MSG_REQ_DEBUGLEVEL */

NTSTATUS messaging_send_req_debuglevel_v1(struct messaging_context *msg_ctx,
					  struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_debuglevel msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_debuglevel_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_DEBUGLEVEL_V1, blob.data, blob.length);

out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_req_debuglevel_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_DEBUGLEVEL, NULL, 0);
}

NTSTATUS messaging_send_req_debuglevel(struct messaging_context *msg_ctx,
				       struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_debuglevel_v1(msg_ctx, dst);
	}
	return messaging_send_req_debuglevel_legacy(msg_ctx, dst);
}

/* MSG_PROFILE */

static NTSTATUS messaging_send_profile_v1(struct messaging_context *msg_ctx,
					  struct server_id dst,
					  int level)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_profile msg = {
		.info.info1.level = level,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_profile_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PROFILE_V1, blob.data, blob.length);

out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_profile_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	int level)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_PROFILE,
					 (const uint8_t *)&level,
					 sizeof(int));
}

NTSTATUS messaging_send_profile(struct messaging_context *msg_ctx,
				struct server_id dst,
				int level)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_profile_v1(msg_ctx, dst, level);
	}
	return messaging_send_profile_legacy(msg_ctx, dst, level);
}

/* MSG_REQ_PROFILELEVEL */

NTSTATUS messaging_send_req_profilelevel_v1(struct messaging_context *msg_ctx,
					    struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_profilelevel msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_profilelevel_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_PROFILELEVEL_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_req_profilelevel_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_PROFILELEVEL, NULL, 0);
}

NTSTATUS messaging_send_req_profilelevel(struct messaging_context *msg_ctx,
					 struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_profilelevel_v1(msg_ctx, dst);
	}
	return messaging_send_req_profilelevel_legacy(msg_ctx, dst);
}

/* MSG_PROFILELEVEL */

NTSTATUS messaging_send_profilelevel_v1(struct messaging_context *msg_ctx,
					struct server_id dst,
					int level)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_profilelevel msg = {
		.info.info1.level = level,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_profilelevel_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PROFILELEVEL_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_profilelevel_legacy(struct messaging_context *msg_ctx,
					    struct server_id dst,
					    int level)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_PROFILELEVEL,
					 (const uint8_t *)&level,
					 sizeof(int));
}

/* MSG_PING */

NTSTATUS messaging_send_ping_v1(struct messaging_context *msg_ctx,
				struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_ping msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_ping_push(frame, &msg, "", &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PING_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_ping_legacy(struct messaging_context *msg_ctx,
				    struct server_id dst)
{
	return messaging_send_one_or_all(msg_ctx, dst, MSG_PING, NULL, 0);
}

NTSTATUS messaging_send_ping(struct messaging_context *msg_ctx,
			     struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_ping_v1(msg_ctx, dst);
	}
	return messaging_send_ping_legacy(msg_ctx, dst);
}

/* MSG_SHUTDOWN */

static NTSTATUS messaging_send_shutdown_v1(struct messaging_context *msg_ctx,
					   struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_shutdown msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_shutdown_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SHUTDOWN_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_shutdown_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(msg_ctx, dst, MSG_SHUTDOWN, NULL, 0);
}

NTSTATUS messaging_send_shutdown(struct messaging_context *msg_ctx,
				 struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_shutdown_v1(msg_ctx, dst);
	}
	return messaging_send_shutdown_legacy(msg_ctx, dst);
}

/* MSG_REQ_POOL_USAGE */

static NTSTATUS messaging_send_req_pool_usage_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	int fd)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_pool_usage msg = {};
	DATA_BLOB blob = data_blob_null;
	struct iovec iov = {};
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_pool_usage_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	iov = (struct iovec){.iov_base = blob.data, .iov_len = blob.length};
	status = messaging_send_iov(
		msg_ctx, dst, MSG_REQ_POOL_USAGE_V1, &iov, 1, &fd, 1);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_req_pool_usage_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	int fd)
{
	return messaging_send_iov(
		msg_ctx, dst, MSG_REQ_POOL_USAGE, NULL, 0, &fd, 1);
}

NTSTATUS messaging_send_req_pool_usage(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       int fd)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_pool_usage_v1(msg_ctx, dst, fd);
	}
	return messaging_send_req_pool_usage_legacy(msg_ctx, dst, fd);
}

/* MSG_REQ_DMALLOC_MARK */

static NTSTATUS messaging_send_req_dmalloc_mark_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_dmalloc_mark msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_dmalloc_mark_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_DMALLOC_MARK_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_req_dmalloc_mark_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_DMALLOC_MARK, NULL, 0);
}

NTSTATUS messaging_send_req_dmalloc_mark(struct messaging_context *msg_ctx,
					 struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_dmalloc_mark_v1(msg_ctx, dst);
	}
	return messaging_send_req_dmalloc_mark_legacy(msg_ctx, dst);
}

/* MSG_REQ_DMALLOC_LOG_CHANGED */

static NTSTATUS messaging_send_req_dmalloc_log_changed_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_dmalloc_log_changed msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_dmalloc_log_changed_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_REQ_DMALLOC_LOG_CHANGED_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_req_dmalloc_log_changed_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_DMALLOC_LOG_CHANGED, NULL, 0);
}

NTSTATUS messaging_send_req_dmalloc_log_changed(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_dmalloc_log_changed_v1(msg_ctx, dst);
	}
	return messaging_send_req_dmalloc_log_changed_legacy(msg_ctx, dst);
}

/* ID_CACHE_DELETE */

static NTSTATUS messaging_send_id_cache_delete_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *id_string)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_id_cache_delete msg = {
		.info.info1.id_string = id_string,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_id_cache_delete_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, ID_CACHE_DELETE_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_id_cache_delete_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *id_string)
{
	size_t len = (id_string != NULL) ? strlen(id_string) + 1 : 0;

	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 ID_CACHE_DELETE,
					 (const uint8_t *)id_string,
					 len);
}

NTSTATUS messaging_send_id_cache_delete(struct messaging_context *msg_ctx,
					struct server_id dst,
					const char *id_string)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_id_cache_delete_v1(msg_ctx,
							 dst,
							 id_string);
	}
	return messaging_send_id_cache_delete_legacy(msg_ctx, dst, id_string);
}

/* ID_CACHE_KILL */

static NTSTATUS messaging_send_id_cache_kill_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *id_string)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_id_cache_kill msg = {
		.info.info1.id_string = id_string,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_id_cache_kill_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, ID_CACHE_KILL_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_id_cache_kill_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *id_string)
{
	size_t len = (id_string != NULL) ? strlen(id_string) + 1 : 0;

	return messaging_send_one_or_all(
		msg_ctx, dst, ID_CACHE_KILL, (const uint8_t *)id_string, len);
}

NTSTATUS messaging_send_id_cache_kill(struct messaging_context *msg_ctx,
				      struct server_id dst,
				      const char *id_string)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_id_cache_kill_v1(msg_ctx,
						       dst,
						       id_string);
	}
	return messaging_send_id_cache_kill_legacy(msg_ctx, dst, id_string);
}

/* MSG_SMB_CONF_UPDATED */

static NTSTATUS messaging_send_smb_conf_updated_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_conf_updated msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_conf_updated_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_CONF_UPDATED_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_smb_conf_updated_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_CONF_UPDATED, NULL, 0);
}

NTSTATUS messaging_send_smb_conf_updated(struct messaging_context *msg_ctx,
					 struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_smb_conf_updated_v1(msg_ctx, dst);
	}
	return messaging_send_smb_conf_updated_legacy(msg_ctx, dst);
}

static NTSTATUS messaging_send_all_smb_conf_updated_v1(
	struct messaging_context *msg_ctx)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_conf_updated msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status = NT_STATUS_OK;

	ndr_err = messaging_smb_conf_updated_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	messaging_send_all(msg_ctx,
			   MSG_SMB_CONF_UPDATED_V1,
			   blob.data,
			   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_all_smb_conf_updated_legacy(
	struct messaging_context *msg_ctx)
{
	messaging_send_all(msg_ctx, MSG_SMB_CONF_UPDATED, NULL, 0);
	return NT_STATUS_OK;
}

NTSTATUS messaging_send_all_smb_conf_updated(struct messaging_context *msg_ctx)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_all_smb_conf_updated_v1(msg_ctx);
	}
	return messaging_send_all_smb_conf_updated_legacy(msg_ctx);
}

/* MSG_RELOAD_TLS_CERTIFICATES */

static NTSTATUS messaging_send_reload_tls_certificates_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_reload_tls_certificates msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_reload_tls_certificates_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_RELOAD_TLS_CERTIFICATES_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_reload_tls_certificates_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_RELOAD_TLS_CERTIFICATES, NULL, 0);
}

NTSTATUS messaging_send_reload_tls_certificates(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_reload_tls_certificates_v1(msg_ctx, dst);
	}
	return messaging_send_reload_tls_certificates_legacy(msg_ctx, dst);
}

/* MSG_REQ_RINGBUF_LOG */

static NTSTATUS messaging_send_req_ringbuf_log_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_req_ringbuf_log msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_req_ringbuf_log_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_RINGBUF_LOG_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_req_ringbuf_log_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_REQ_RINGBUF_LOG, NULL, 0);
}

NTSTATUS messaging_send_req_ringbuf_log(struct messaging_context *msg_ctx,
					struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_req_ringbuf_log_v1(msg_ctx, dst);
	}
	return messaging_send_req_ringbuf_log_legacy(msg_ctx, dst);
}

/* MSG_FORCE_ELECTION */

static NTSTATUS messaging_send_force_election_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_force_election msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_force_election_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_FORCE_ELECTION_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_force_election_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_FORCE_ELECTION, NULL, 0);
}

NTSTATUS messaging_send_force_election(struct messaging_context *msg_ctx,
				       struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_force_election_v1(msg_ctx, dst);
	}
	return messaging_send_force_election_legacy(msg_ctx, dst);
}

/* MSG_SMB_KILL_CLIENT_IP */

static NTSTATUS messaging_send_kill_client_ip_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *ip_address)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_kill_client_ip msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_kill_client_ip_push(frame,
						&msg,
						ip_address,
						&blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_SMB_KILL_CLIENT_IP_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_kill_client_ip_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *ip_address)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_KILL_CLIENT_IP,
					 (const uint8_t *)ip_address,
					 strlen(ip_address) + 1);
}

NTSTATUS messaging_send_kill_client_ip(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *ip_address)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_kill_client_ip_v1(msg_ctx,
							dst,
							ip_address);
	}
	return messaging_send_kill_client_ip_legacy(msg_ctx, dst, ip_address);
}

/* MSG_SMB_FORCE_TDIS */

static NTSTATUS messaging_send_force_tdis_v1(struct messaging_context *msg_ctx,
					     struct server_id dst,
					     const char *sharename)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_force_tdis msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_force_tdis_push(frame, &msg, sharename, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_FORCE_TDIS_V1, blob.data, blob.length);

out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_force_tdis_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *sharename)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_FORCE_TDIS,
					 (const uint8_t *)sharename,
					 strlen(sharename) + 1);
}

NTSTATUS messaging_send_force_tdis(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   const char *sharename)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_force_tdis_v1(msg_ctx, dst, sharename);
	}
	return messaging_send_force_tdis_legacy(msg_ctx, dst, sharename);
}

NTSTATUS messaging_send_all_force_tdis(struct messaging_context *msg_ctx,
				       const char *sharename)
{
	/* A zero server_id (pid == 0) selects messaging_send_all() */
	return messaging_send_force_tdis(msg_ctx,
					 (struct server_id){.pid = 0},
					 sharename);
}

/* MSG_SMB_FORCE_TDIS_DENIED */

static NTSTATUS messaging_send_force_tdis_denied_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *sharename)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_force_tdis_denied msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_force_tdis_denied_push(frame,
						   &msg,
						   sharename,
						   &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_SMB_FORCE_TDIS_DENIED_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_force_tdis_denied_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *sharename)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_FORCE_TDIS_DENIED,
					 (const uint8_t *)sharename,
					 strlen(sharename) + 1);
}

NTSTATUS messaging_send_force_tdis_denied(struct messaging_context *msg_ctx,
					  struct server_id dst,
					  const char *sharename)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_force_tdis_denied_v1(msg_ctx,
							   dst,
							   sharename);
	}
	return messaging_send_force_tdis_denied_legacy(msg_ctx,
						       dst,
						       sharename);
}

/* MSG_SMB_IP_DROPPED */

static NTSTATUS messaging_send_ip_dropped_v1(struct messaging_context *msg_ctx,
					     struct server_id dst,
					     const char *ip_address)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_ip_dropped msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_ip_dropped_push(frame,
						&msg,
						ip_address,
						&blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_IP_DROPPED_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_ip_dropped_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *ip_address)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_IP_DROPPED,
					 (const uint8_t *)ip_address,
					 strlen(ip_address) + 1);
}

NTSTATUS messaging_send_ip_dropped(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   const char *ip_address)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_ip_dropped_v1(msg_ctx, dst, ip_address);
	}
	return messaging_send_ip_dropped_legacy(msg_ctx, dst, ip_address);
}

/* MSG_SMB_SLEEP */

static NTSTATUS messaging_send_smb_sleep_v1(struct messaging_context *msg_ctx,
					    struct server_id dst,
					    uint32_t seconds)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_sleep msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_sleep_push(frame, &msg, seconds, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_SLEEP_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_smb_sleep_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	uint32_t seconds)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_SLEEP,
					 (const uint8_t *)&seconds,
					 sizeof(uint32_t));
}

NTSTATUS messaging_send_smb_sleep(struct messaging_context *msg_ctx,
				  struct server_id dst,
				  uint32_t seconds)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_smb_sleep_v1(msg_ctx, dst, seconds);
	}
	return messaging_send_smb_sleep_legacy(msg_ctx, dst, seconds);
}

/* MSG_SMB_TELL_NUM_CHILDREN */

static NTSTATUS messaging_send_tell_num_children_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_tell_num_children msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_tell_num_children_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_SMB_TELL_NUM_CHILDREN_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_tell_num_children_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_TELL_NUM_CHILDREN, NULL, 0);
}

NTSTATUS messaging_send_tell_num_children(struct messaging_context *msg_ctx,
					  struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_tell_num_children_v1(msg_ctx, dst);
	}
	return messaging_send_tell_num_children_legacy(msg_ctx, dst);
}

/* MSG_SMB_INJECT_FAULT */

static NTSTATUS messaging_send_inject_fault_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	int32_t sig)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_inject_fault msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_inject_fault_push(frame, &msg, sig, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_INJECT_FAULT_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_inject_fault_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	int32_t sig)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_SMB_INJECT_FAULT,
					 (const uint8_t *)&sig,
					 sizeof(int32_t));
}

NTSTATUS messaging_send_inject_fault(struct messaging_context *msg_ctx,
				     struct server_id dst,
				     int32_t sig)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_inject_fault_v1(msg_ctx, dst, sig);
	}
	return messaging_send_inject_fault_legacy(msg_ctx, dst, sig);
}

/* MSG_SMB_CLOSE_FILE */

static NTSTATUS messaging_send_close_file_v1(struct messaging_context *msg_ctx,
					     struct server_id dst,
					     struct file_id id,
					     uint64_t share_file_id)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_close_file msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_close_file_push(
		frame, &msg, id, share_file_id, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(
		msg_ctx, dst, MSG_SMB_CLOSE_FILE_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_close_file_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id id,
	uint64_t share_file_id)
{
	struct oplock_break_message brk = {
		.id = id,
		.share_file_id = share_file_id,
	};
	uint8_t msgbuf[33];
	DATA_BLOB blob = {.data = msgbuf, .length = sizeof(msgbuf)};
	enum ndr_err_code ndr_err;

	ndr_err = ndr_push_struct_into_fixed_blob(
		&blob,
		&brk,
		(ndr_push_flags_fn_t)ndr_push_oplock_break_message);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		return ndr_map_error2ntstatus(ndr_err);
	}

	return messaging_send_buf(
		msg_ctx, dst, MSG_SMB_CLOSE_FILE, blob.data, blob.length);
}

NTSTATUS messaging_send_close_file(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   struct file_id id,
				   uint64_t share_file_id)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_close_file_v1(msg_ctx,
						    dst,
						    id,
						    share_file_id);
	}
	return messaging_send_close_file_legacy(msg_ctx,
						dst,
						id,
						share_file_id);
}

/* MSG_SMB_FILE_RENAME */

static NTSTATUS messaging_send_file_rename_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id id,
	uint64_t share_file_id,
	const char *servicepath,
	const char *base_name,
	const char *stream_name)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_file_rename msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_file_rename_push(frame,
						 &msg,
						 id,
						 share_file_id,
						 servicepath,
						 base_name,
						 stream_name,
						 &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(
		msg_ctx, dst, MSG_SMB_FILE_RENAME_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_file_rename_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id id,
	uint64_t share_file_id,
	const char *servicepath,
	const char *base_name,
	const char *stream_name)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct file_rename_message frm = {
		.id = id,
		.share_file_id = share_file_id,
		.servicepath = servicepath,
		.base_name = base_name,
		.stream_name = stream_name,
	};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = ndr_push_struct_blob(&blob,
				       frame,
				       &frm,
				       (ndr_push_flags_fn_t)
					       ndr_push_file_rename_message);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(
		msg_ctx, dst, MSG_SMB_FILE_RENAME, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_file_rename(struct messaging_context *msg_ctx,
				    struct server_id dst,
				    struct file_id id,
				    uint64_t share_file_id,
				    const char *servicepath,
				    const char *base_name,
				    const char *stream_name)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_file_rename_v1(msg_ctx,
						     dst,
						     id,
						     share_file_id,
						     servicepath,
						     base_name,
						     stream_name);
	}
	return messaging_send_file_rename_legacy(msg_ctx,
						 dst,
						 id,
						 share_file_id,
						 servicepath,
						 base_name,
						 stream_name);
}

/* MSG_SMB_NOTIFY_CLEANUP */

static NTSTATUS messaging_send_notify_cleanup_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_notify_cleanup msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_notify_cleanup_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_SMB_NOTIFY_CLEANUP_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_notify_cleanup_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_SMB_NOTIFY_CLEANUP, NULL, 0);
}

NTSTATUS messaging_send_notify_cleanup(struct messaging_context *msg_ctx,
				       struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_notify_cleanup_v1(msg_ctx, dst);
	}
	return messaging_send_notify_cleanup_legacy(msg_ctx, dst);
}

/* MSG_SMB_SCAVENGER */

static NTSTATUS messaging_send_scavenger_v1(struct messaging_context *msg_ctx,
					    struct server_id dst,
					    struct file_id file_id,
					    uint64_t open_persistent_id,
					    uint32_t name_hash)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_scavenger msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_scavenger_push(
		frame, &msg, file_id, open_persistent_id, name_hash, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(
		msg_ctx, dst, MSG_SMB_SCAVENGER_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_scavenger_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id file_id,
	uint64_t open_persistent_id,
	uint32_t name_hash)
{
	struct {
		struct file_id file_id;
		uint64_t open_persistent_id;
		uint32_t name_hash;
	} msg = {
		.file_id = file_id,
		.open_persistent_id = open_persistent_id,
		.name_hash = name_hash,
	};

	return messaging_send_buf(msg_ctx,
				  dst,
				  MSG_SMB_SCAVENGER,
				  (const uint8_t *)&msg,
				  sizeof(msg));
}

NTSTATUS messaging_send_scavenger(struct messaging_context *msg_ctx,
				  struct server_id dst,
				  struct file_id file_id,
				  uint64_t open_persistent_id,
				  uint32_t name_hash)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_scavenger_v1(
			msg_ctx, dst, file_id, open_persistent_id, name_hash);
	}
	return messaging_send_scavenger_legacy(
		msg_ctx, dst, file_id, open_persistent_id, name_hash);
}

/* MSG_SMB_NOTIFY_* */

/*
 * Legacy payload layouts (must match smbd/notifyd/notifyd.h).
 * Keep in sync with struct notify_rec_change_msg and
 * struct notify_trigger_msg.
 */
struct _nrc_msg {
	struct {
		struct timespec creation_time;
		uint32_t filter;
		uint32_t subdir_filter;
		void *private_data;
	} instance;
	char path[];
};

struct _nt_msg {
	struct timespec when;
	uint32_t action;
	uint32_t filter;
	char path[];
};

static NTSTATUS messaging_send_notify_rec_change_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec creation_time,
	uint32_t filter,
	uint32_t subdir_filter,
	void *private_data,
	const char *path)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_notify_rec_change msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_notify_rec_change_push(frame,
						       &msg,
						       creation_time,
						       filter,
						       subdir_filter,
						       private_data,
						       path,
						       &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(msg_ctx,
				    dst,
				    MSG_SMB_NOTIFY_REC_CHANGE_V1,
				    blob.data,
				    blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_notify_rec_change_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec creation_time,
	uint32_t filter,
	uint32_t subdir_filter,
	void *private_data,
	const char *path)
{
	struct _nrc_msg hdr = {
		.instance.creation_time = creation_time,
		.instance.filter = filter,
		.instance.subdir_filter = subdir_filter,
		.instance.private_data = private_data,
	};
	struct iovec iov[2];

	iov[0].iov_base = &hdr;
	iov[0].iov_len = offsetof(struct _nrc_msg, path);
	iov[1].iov_base = discard_const_p(char, path);
	iov[1].iov_len = strlen(path) + 1;

	return messaging_send_iov(msg_ctx,
				  dst,
				  MSG_SMB_NOTIFY_REC_CHANGE,
				  iov,
				  ARRAY_SIZE(iov),
				  NULL,
				  0);
}

NTSTATUS messaging_send_notify_rec_change(struct messaging_context *msg_ctx,
					  struct server_id dst,
					  struct timespec creation_time,
					  uint32_t filter,
					  uint32_t subdir_filter,
					  void *private_data,
					  const char *path)
{
	if (CLUSTER_LEVEL_ACTIVE(2, 0)) {
		return messaging_send_notify_rec_change_v1(msg_ctx,
							   dst,
							   creation_time,
							   filter,
							   subdir_filter,
							   private_data,
							   path);
	}
	return messaging_send_notify_rec_change_legacy(msg_ctx,
						       dst,
						       creation_time,
						       filter,
						       subdir_filter,
						       private_data,
						       path);
}

static NTSTATUS messaging_send_notify_trigger_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec when,
	uint32_t action,
	uint32_t filter,
	const char *path)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_notify_trigger msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_notify_trigger_push(
		frame, &msg, when, action, filter, path, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(msg_ctx,
				    dst,
				    MSG_SMB_NOTIFY_TRIGGER_V1,
				    blob.data,
				    blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_notify_trigger_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec when,
	uint32_t action,
	uint32_t filter,
	const char *path)
{
	struct _nt_msg hdr = {
		.when = when,
		.action = action,
		.filter = filter,
	};
	struct iovec iov[2];

	iov[0].iov_base = &hdr;
	iov[0].iov_len = offsetof(struct _nt_msg, path);
	iov[1].iov_base = discard_const_p(char, path);
	iov[1].iov_len = strlen(path) + 1;

	return messaging_send_iov(msg_ctx,
				  dst,
				  MSG_SMB_NOTIFY_TRIGGER,
				  iov,
				  ARRAY_SIZE(iov),
				  NULL,
				  0);
}

NTSTATUS messaging_send_notify_trigger(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       struct timespec when,
				       uint32_t action,
				       uint32_t filter,
				       const char *path)
{
	if (CLUSTER_LEVEL_ACTIVE(2, 0)) {
		return messaging_send_notify_trigger_v1(
			msg_ctx, dst, when, action, filter, path);
	}
	return messaging_send_notify_trigger_legacy(
		msg_ctx, dst, when, action, filter, path);
}

static NTSTATUS messaging_send_notify_cancel_deleted_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id fid)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_notify_cancel_deleted msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_notify_cancel_deleted_push(frame,
							   &msg,
							   fid,
							   &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(msg_ctx,
				    dst,
				    MSG_SMB_NOTIFY_CANCEL_DELETED_V1,
				    blob.data,
				    blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_notify_cancel_deleted_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id fid)
{
	TALLOC_CTX *frame = talloc_stackframe();
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = ndr_push_struct_blob(&blob,
				       frame,
				       &fid,
				       (ndr_push_flags_fn_t)ndr_push_file_id);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		TALLOC_FREE(frame);
		return ndr_map_error2ntstatus(ndr_err);
	}

	status = messaging_send_buf(msg_ctx,
				    dst,
				    MSG_SMB_NOTIFY_CANCEL_DELETED,
				    blob.data,
				    blob.length);
	TALLOC_FREE(frame);
	return status;
}

NTSTATUS messaging_send_notify_cancel_deleted(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id fid)
{
	if (CLUSTER_LEVEL_ACTIVE(2, 0)) {
		return messaging_send_notify_cancel_deleted_v1(msg_ctx,
							       dst,
							       fid);
	}
	return messaging_send_notify_cancel_deleted_legacy(msg_ctx, dst, fid);
}

static NTSTATUS messaging_send_notify_started_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_smb_notify_started msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_smb_notify_started_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(msg_ctx,
				    dst,
				    MSG_SMB_NOTIFY_STARTED_V1,
				    blob.data,
				    blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_notify_started_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_buf(
		msg_ctx, dst, MSG_SMB_NOTIFY_STARTED, NULL, 0);
}

NTSTATUS messaging_send_notify_started(struct messaging_context *msg_ctx,
				       struct server_id dst)
{
	if (CLUSTER_LEVEL_ACTIVE(2, 0)) {
		return messaging_send_notify_started_v1(msg_ctx, dst);
	}
	return messaging_send_notify_started_legacy(msg_ctx, dst);
}

/* MSG_PVFS_NOTIFY */

/*
 * Legacy payload layout (must match struct notify_event_legacy in
 * smbd/notifyd/notifyd_msg.c).
 */
struct _pvfs_notify_msg {
	struct timespec when;
	void *private_data;
	uint32_t action;
	char path[];
};

static NTSTATUS messaging_send_pvfs_notify_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec when,
	void *private_data,
	uint32_t action,
	const char *path)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_pvfs_notify msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_pvfs_notify_push(
		frame, &msg, when, private_data, action, path, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_buf(
		msg_ctx, dst, MSG_PVFS_NOTIFY_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_pvfs_notify_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct timespec when,
	void *private_data,
	uint32_t action,
	const char *path)
{
	struct _pvfs_notify_msg hdr = {
		.when = when,
		.private_data = private_data,
		.action = action,
	};
	struct iovec iov[2];

	iov[0].iov_base = &hdr;
	iov[0].iov_len = offsetof(struct _pvfs_notify_msg, path);
	iov[1].iov_base = discard_const_p(char, path);
	iov[1].iov_len = strlen(path) + 1;

	return messaging_send_iov(
		msg_ctx, dst, MSG_PVFS_NOTIFY, iov, ARRAY_SIZE(iov), NULL, 0);
}

NTSTATUS messaging_send_pvfs_notify(struct messaging_context *msg_ctx,
				    struct server_id dst,
				    struct timespec when,
				    void *private_data,
				    uint32_t action,
				    const char *path)
{
	if (CLUSTER_LEVEL_ACTIVE(2, 0)) {
		return messaging_send_pvfs_notify_v1(
			msg_ctx, dst, when, private_data, action, path);
	}
	return messaging_send_pvfs_notify_legacy(
		msg_ctx, dst, when, private_data, action, path);
}

/* MSG_WINBIND_IP_DROPPED */

static NTSTATUS messaging_send_winbind_ip_dropped_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *ip_address)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_ip_dropped msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_ip_dropped_push(frame,
						    &msg,
						    ip_address,
						    &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_IP_DROPPED_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_ip_dropped_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *ip_address)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_IP_DROPPED,
					 (const uint8_t *)ip_address,
					 strlen(ip_address) + 1);
}

NTSTATUS messaging_send_winbind_ip_dropped(struct messaging_context *msg_ctx,
					   struct server_id dst,
					   const char *ip_address)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_ip_dropped_v1(msg_ctx,
							    dst,
							    ip_address);
	}
	return messaging_send_winbind_ip_dropped_legacy(msg_ctx,
							dst,
							ip_address);
}

/* MSG_WINBIND_DISCONNECT_DC */

static NTSTATUS messaging_send_winbind_disconnect_dc_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_disconnect_dc msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_disconnect_dc_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_DISCONNECT_DC_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_disconnect_dc_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_WINBIND_DISCONNECT_DC, NULL, 0);
}

NTSTATUS messaging_send_winbind_disconnect_dc(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_disconnect_dc_v1(msg_ctx, dst);
	}
	return messaging_send_winbind_disconnect_dc_legacy(msg_ctx, dst);
}

/* MSG_WINBIND_ONLINE */

static NTSTATUS messaging_send_winbind_online_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_online msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_online_push(frame, &msg, domain, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_WINBIND_ONLINE_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_online_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (domain == NULL) {
		return messaging_send_one_or_all(
			msg_ctx, dst, MSG_WINBIND_ONLINE, NULL, 0);
	}
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_ONLINE,
					 (const uint8_t *)domain,
					 strlen(domain) + 1);
}

NTSTATUS messaging_send_winbind_online(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *domain)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_online_v1(msg_ctx, dst, domain);
	}
	return messaging_send_winbind_online_legacy(msg_ctx, dst, domain);
}

/* MSG_WINBIND_OFFLINE */

static NTSTATUS messaging_send_winbind_offline_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_offline msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_offline_push(frame, &msg, domain, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_WINBIND_OFFLINE_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_offline_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (domain == NULL) {
		return messaging_send_one_or_all(
			msg_ctx, dst, MSG_WINBIND_OFFLINE, NULL, 0);
	}
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_OFFLINE,
					 (const uint8_t *)domain,
					 strlen(domain) + 1);
}

NTSTATUS messaging_send_winbind_offline(struct messaging_context *msg_ctx,
					struct server_id dst,
					const char *domain)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_offline_v1(msg_ctx, dst, domain);
	}
	return messaging_send_winbind_offline_legacy(msg_ctx, dst, domain);
}

/* MSG_WINBIND_DOMAIN_ONLINE */

static NTSTATUS messaging_send_winbind_domain_online_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_domain_online msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_domain_online_push(frame,
						       &msg,
						       domain,
						       &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_DOMAIN_ONLINE_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_domain_online_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_DOMAIN_ONLINE,
					 (const uint8_t *)domain,
					 strlen(domain) + 1);
}

NTSTATUS messaging_send_winbind_domain_online(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_domain_online_v1(msg_ctx,
							       dst,
							       domain);
	}
	return messaging_send_winbind_domain_online_legacy(msg_ctx,
							   dst,
							   domain);
}

/* MSG_WINBIND_DOMAIN_OFFLINE */

static NTSTATUS messaging_send_winbind_domain_offline_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_domain_offline msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_domain_offline_push(frame,
							&msg,
							domain,
							&blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_DOMAIN_OFFLINE_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_domain_offline_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_DOMAIN_OFFLINE,
					 (const uint8_t *)domain,
					 strlen(domain) + 1);
}

NTSTATUS messaging_send_winbind_domain_offline(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_domain_offline_v1(msg_ctx,
								dst,
								domain);
	}
	return messaging_send_winbind_domain_offline_legacy(msg_ctx,
							    dst,
							    domain);
}

/* MSG_WINBIND_ONLINESTATUS (request) */

static NTSTATUS messaging_send_winbind_req_onlinestatus_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_req_onlinestatus msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_req_onlinestatus_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_ONLINESTATUS_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_req_onlinestatus_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_WINBIND_ONLINESTATUS, NULL, 0);
}

NTSTATUS messaging_send_winbind_req_onlinestatus(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_req_onlinestatus_v1(msg_ctx,
								  dst);
	}
	return messaging_send_winbind_req_onlinestatus_legacy(msg_ctx, dst);
}

/* MSG_WINBIND_DUMP_DOMAIN_LIST (request) */

static NTSTATUS messaging_send_winbind_req_dump_domain_list_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_req_dump_domain_list msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_req_dump_domain_list_push(frame,
							      &msg,
							      domain,
							      &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_DUMP_DOMAIN_LIST_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_req_dump_domain_list_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (domain == NULL) {
		return messaging_send_one_or_all(
			msg_ctx, dst, MSG_WINBIND_DUMP_DOMAIN_LIST, NULL, 0);
	}
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_DUMP_DOMAIN_LIST,
					 (const uint8_t *)domain,
					 strlen(domain) + 1);
}

NTSTATUS messaging_send_winbind_req_dump_domain_list(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_req_dump_domain_list_v1(msg_ctx,
								      dst,
								      domain);
	}
	return messaging_send_winbind_req_dump_domain_list_legacy(msg_ctx,
								  dst,
								  domain);
}

/* MSG_WINBIND_VALIDATE_CACHE (request) */

static NTSTATUS messaging_send_winbind_req_validate_cache_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_winbind_req_validate_cache msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_winbind_req_validate_cache_push(frame,
							    &msg,
							    &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_WINBIND_VALIDATE_CACHE_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_winbind_req_validate_cache_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	struct server_id myid = messaging_server_id(msg_ctx);

	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_WINBIND_VALIDATE_CACHE,
					 (const uint8_t *)&myid,
					 sizeof(myid));
}

NTSTATUS messaging_send_winbind_req_validate_cache(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_winbind_req_validate_cache_v1(msg_ctx,
								    dst);
	}
	return messaging_send_winbind_req_validate_cache_legacy(msg_ctx, dst);
}

/* MSG_PRINTER_DRVUPGRADE */

static NTSTATUS messaging_send_printer_drvupgrade_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *driver_name)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_printer_drvupgrade msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_printer_drvupgrade_push(frame,
						    &msg,
						    driver_name,
						    &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(msg_ctx,
					   dst,
					   MSG_PRINTER_DRVUPGRADE_V1,
					   blob.data,
					   blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_printer_drvupgrade_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *driver_name)
{
	return messaging_send_one_or_all(msg_ctx,
					 dst,
					 MSG_PRINTER_DRVUPGRADE,
					 (const uint8_t *)driver_name,
					 strlen(driver_name) + 1);
}

NTSTATUS messaging_send_printer_drvupgrade(struct messaging_context *msg_ctx,
					   struct server_id dst,
					   const char *driver_name)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_printer_drvupgrade_v1(msg_ctx,
							    dst,
							    driver_name);
	}
	return messaging_send_printer_drvupgrade_legacy(msg_ctx,
							dst,
							driver_name);
}

/* MSG_PRINTER_PCAP */

static NTSTATUS messaging_send_printer_pcap_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_printer_pcap msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_printer_pcap_push(frame, &msg, &blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PRINTER_PCAP_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_printer_pcap_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst)
{
	return messaging_send_one_or_all(
		msg_ctx, dst, MSG_PRINTER_PCAP, NULL, 0);
}

NTSTATUS messaging_send_printer_pcap(struct messaging_context *msg_ctx,
				     struct server_id dst)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_printer_pcap_v1(msg_ctx, dst);
	}
	return messaging_send_printer_pcap_legacy(msg_ctx, dst);
}

NTSTATUS messaging_send_all_printer_pcap(struct messaging_context *msg_ctx)
{
	/* A zero server_id (pid == 0) selects messaging_send_all() */
	return messaging_send_printer_pcap(msg_ctx,
					   (struct server_id){.pid = 0});
}

/* MSG_PRINTER_UPDATE */

static NTSTATUS messaging_send_printer_update_v1(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *sharename,
	uint32_t printing_type,
	const char *lpq_command,
	const char *lprm_command)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct messaging_printer_update msg = {};
	DATA_BLOB blob = data_blob_null;
	enum ndr_err_code ndr_err;
	NTSTATUS status;

	ndr_err = messaging_printer_update_push(frame,
						&msg,
						sharename,
						printing_type,
						lpq_command,
						lprm_command,
						&blob);
	if (!NDR_ERR_CODE_IS_SUCCESS(ndr_err)) {
		status = ndr_map_error2ntstatus(ndr_err);
		goto out;
	}

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PRINTER_UPDATE_V1, blob.data, blob.length);
out:
	TALLOC_FREE(frame);
	return status;
}

static NTSTATUS messaging_send_printer_update_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *sharename,
	uint32_t printing_type,
	const char *lpq_command,
	const char *lprm_command)
{
	/*
	 * The legacy payload is what tdb_pack(..., "fdPP", ...) produced:
	 * sharename, printing_type (uint32 LE), lpq_command and lprm_command,
	 * each string including its terminating nul.
	 */
	size_t sharename_len = strlen(sharename) + 1;
	size_t lpq_len = strlen(lpq_command) + 1;
	size_t lprm_len = strlen(lprm_command) + 1;
	size_t len = sharename_len + sizeof(uint32_t) + lpq_len + lprm_len;
	uint8_t *buf = NULL;
	uint8_t *p = NULL;
	NTSTATUS status;

	buf = talloc_array(NULL, uint8_t, len);
	if (buf == NULL) {
		return NT_STATUS_NO_MEMORY;
	}

	p = buf;
	memcpy(p, sharename, sharename_len);
	p += sharename_len;
	SIVAL(p, 0, printing_type);
	p += sizeof(uint32_t);
	memcpy(p, lpq_command, lpq_len);
	p += lpq_len;
	memcpy(p, lprm_command, lprm_len);

	status = messaging_send_one_or_all(
		msg_ctx, dst, MSG_PRINTER_UPDATE, buf, len);
	TALLOC_FREE(buf);
	return status;
}

NTSTATUS messaging_send_printer_update(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *sharename,
				       uint32_t printing_type,
				       const char *lpq_command,
				       const char *lprm_command)
{
	if (messaging_use_ndr_v1()) {
		return messaging_send_printer_update_v1(msg_ctx,
							dst,
							sharename,
							printing_type,
							lpq_command,
							lprm_command);
	}
	return messaging_send_printer_update_legacy(msg_ctx,
						    dst,
						    sharename,
						    printing_type,
						    lpq_command,
						    lprm_command);
}
