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

#ifndef __SOURCE3_MESSAGES_SEND_H__
#define __SOURCE3_MESSAGES_SEND_H__

#include "includes.h"
#include "librpc/gen_ndr/messaging.h"
#include "librpc/ndr/ndr_messaging.h"
#include "messages.h"
#include "cluster_support.h"

bool messaging_use_ndr_v1(void);

/*
 * The caller passes the already chosen msg_type and payload, no format
 * is selected here. A dst with pid 0 means "send to all".
 */
NTSTATUS messaging_send_one_or_all(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   uint32_t msg_type,
				   const uint8_t *buf,
				   size_t len);

NTSTATUS messaging_send_debug(struct messaging_context *msg_ctx,
			      struct server_id dst,
			      const char *debug_string);

NTSTATUS messaging_send_req_debuglevel(struct messaging_context *msg_ctx,
				       struct server_id dst);
NTSTATUS messaging_send_req_debuglevel_v1(struct messaging_context *msg_ctx,
					  struct server_id dst);
NTSTATUS messaging_send_req_debuglevel_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_profile(struct messaging_context *msg_ctx,
				struct server_id dst,
				int level);

NTSTATUS messaging_send_req_profilelevel(struct messaging_context *msg_ctx,
					 struct server_id dst);
NTSTATUS messaging_send_req_profilelevel_v1(struct messaging_context *msg_ctx,
					    struct server_id dst);
NTSTATUS messaging_send_req_profilelevel_legacy(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_profilelevel_v1(struct messaging_context *msg_ctx,
					struct server_id dst,
					int level);
NTSTATUS messaging_send_profilelevel_legacy(struct messaging_context *msg_ctx,
					    struct server_id dst,
					    int level);

NTSTATUS messaging_send_ping(struct messaging_context *msg_ctx,
			     struct server_id dst);
NTSTATUS messaging_send_ping_v1(struct messaging_context *msg_ctx,
				struct server_id dst);
NTSTATUS messaging_send_ping_legacy(struct messaging_context *msg_ctx,
				    struct server_id dst);

NTSTATUS messaging_send_shutdown(struct messaging_context *msg_ctx,
				 struct server_id dst);

NTSTATUS messaging_send_req_pool_usage(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       int fd);

NTSTATUS messaging_send_req_dmalloc_mark(struct messaging_context *msg_ctx,
					 struct server_id dst);

NTSTATUS messaging_send_req_dmalloc_log_changed(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_id_cache_delete(struct messaging_context *msg_ctx,
					struct server_id dst,
					const char *id_string);

NTSTATUS messaging_send_id_cache_kill(struct messaging_context *msg_ctx,
				      struct server_id dst,
				      const char *id_string);

NTSTATUS messaging_send_smb_conf_updated(struct messaging_context *msg_ctx,
					 struct server_id dst);

NTSTATUS messaging_send_all_smb_conf_updated(
	struct messaging_context *msg_ctx);

NTSTATUS messaging_send_reload_tls_certificates(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_req_ringbuf_log(struct messaging_context *msg_ctx,
					struct server_id dst);

NTSTATUS messaging_send_force_election(struct messaging_context *msg_ctx,
				       struct server_id dst);

NTSTATUS messaging_send_kill_client_ip(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *ip_address);

NTSTATUS messaging_send_force_tdis(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   const char *sharename);

NTSTATUS messaging_send_all_force_tdis(struct messaging_context *msg_ctx,
				       const char *sharename);

NTSTATUS messaging_send_force_tdis_denied(struct messaging_context *msg_ctx,
					  struct server_id dst,
					  const char *sharename);

NTSTATUS messaging_send_ip_dropped(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   const char *ip_address);

NTSTATUS messaging_send_smb_sleep(struct messaging_context *msg_ctx,
				  struct server_id dst,
				  uint32_t seconds);

NTSTATUS messaging_send_tell_num_children(struct messaging_context *msg_ctx,
					  struct server_id dst);

NTSTATUS messaging_send_inject_fault(struct messaging_context *msg_ctx,
				     struct server_id dst,
				     int32_t sig);

NTSTATUS messaging_send_close_file(struct messaging_context *msg_ctx,
				   struct server_id dst,
				   struct file_id id,
				   uint64_t share_file_id);

NTSTATUS messaging_send_file_rename(struct messaging_context *msg_ctx,
				    struct server_id dst,
				    struct file_id id,
				    uint64_t share_file_id,
				    const char *servicepath,
				    const char *base_name,
				    const char *stream_name);

NTSTATUS messaging_send_notify_cleanup(struct messaging_context *msg_ctx,
				       struct server_id dst);

NTSTATUS messaging_send_scavenger(struct messaging_context *msg_ctx,
				  struct server_id dst,
				  struct file_id file_id,
				  uint64_t open_persistent_id,
				  uint32_t name_hash);

NTSTATUS messaging_send_notify_rec_change(struct messaging_context *msg_ctx,
					  struct server_id dst,
					  struct timespec creation_time,
					  uint32_t filter,
					  uint32_t subdir_filter,
					  void *private_data,
					  const char *path);

NTSTATUS messaging_send_notify_trigger(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       struct timespec when,
				       uint32_t action,
				       uint32_t filter,
				       const char *path);

NTSTATUS messaging_send_notify_cancel_deleted(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	struct file_id fid);

NTSTATUS messaging_send_notify_started(struct messaging_context *msg_ctx,
				       struct server_id dst);

NTSTATUS messaging_send_pvfs_notify(struct messaging_context *msg_ctx,
				    struct server_id dst,
				    struct timespec when,
				    void *private_data,
				    uint32_t action,
				    const char *path);

NTSTATUS messaging_send_winbind_ip_dropped(struct messaging_context *msg_ctx,
					   struct server_id dst,
					   const char *ip_address);

NTSTATUS messaging_send_winbind_disconnect_dc(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_winbind_online(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *domain);

NTSTATUS messaging_send_winbind_offline(struct messaging_context *msg_ctx,
					struct server_id dst,
					const char *domain);

NTSTATUS messaging_send_winbind_domain_online(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain);

NTSTATUS messaging_send_winbind_domain_offline(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain);

NTSTATUS messaging_send_winbind_req_onlinestatus(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_winbind_req_dump_domain_list(
	struct messaging_context *msg_ctx,
	struct server_id dst,
	const char *domain);

NTSTATUS messaging_send_winbind_req_validate_cache(
	struct messaging_context *msg_ctx,
	struct server_id dst);

NTSTATUS messaging_send_printer_drvupgrade(struct messaging_context *msg_ctx,
					   struct server_id dst,
					   const char *driver_name);

NTSTATUS messaging_send_printer_pcap(struct messaging_context *msg_ctx,
				     struct server_id dst);

NTSTATUS messaging_send_all_printer_pcap(struct messaging_context *msg_ctx);

NTSTATUS messaging_send_printer_update(struct messaging_context *msg_ctx,
				       struct server_id dst,
				       const char *sharename,
				       uint32_t printing_type,
				       const char *lpq_command,
				       const char *lprm_command);

#endif /* __SOURCE3_MESSAGES_SEND_H__ */
