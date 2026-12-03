/*
   Unix SMB/CIFS implementation.

   Helper routines for messaging IDL-based messages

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

#ifndef __LIBRPC_NDR_NDR_MESSAGING_H__
#define __LIBRPC_NDR_NDR_MESSAGING_H__

#include "librpc/gen_ndr/messaging.h"
#include "librpc/gen_ndr/file_id.h"
#include "librpc/gen_ndr/misc.h"

enum ndr_err_code messaging_debug_push(TALLOC_CTX *mem_ctx,
				       const struct messaging_debug *msg,
				       DATA_BLOB *blob);

enum ndr_err_code messaging_debug_pull(TALLOC_CTX *mem_ctx,
				       const DATA_BLOB *blob,
				       struct messaging_debug *msg);

enum ndr_err_code messaging_req_debuglevel_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_debuglevel *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_debuglevel_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_debuglevel *msg);

enum ndr_err_code messaging_debuglevel_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_debuglevel *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_debuglevel_pull(TALLOC_CTX *mem_ctx,
					    const DATA_BLOB *blob,
					    struct messaging_debuglevel *msg);

enum ndr_err_code messaging_profile_push(TALLOC_CTX *mem_ctx,
					 const struct messaging_profile *msg,
					 DATA_BLOB *blob);

enum ndr_err_code messaging_profile_pull(TALLOC_CTX *mem_ctx,
					 const DATA_BLOB *blob,
					 struct messaging_profile *msg);

enum ndr_err_code messaging_req_profilelevel_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_profilelevel *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_profilelevel_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_profilelevel *msg);

enum ndr_err_code messaging_profilelevel_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_profilelevel *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_profilelevel_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_profilelevel *msg);

enum ndr_err_code messaging_ping_push(TALLOC_CTX *mem_ctx,
				      struct messaging_ping *msg,
				      const char *payload,
				      DATA_BLOB *blob);

enum ndr_err_code messaging_ping_pull(TALLOC_CTX *mem_ctx,
				      const DATA_BLOB *blob,
				      struct messaging_ping *msg);

enum ndr_err_code messaging_pong_push(TALLOC_CTX *mem_ctx,
				      const struct messaging_pong *msg,
				      DATA_BLOB *blob);

enum ndr_err_code messaging_pong_pull(TALLOC_CTX *mem_ctx,
				      const DATA_BLOB *blob,
				      struct messaging_pong *msg);

enum ndr_err_code messaging_req_pool_usage_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_pool_usage *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_pool_usage_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_pool_usage *msg);

enum ndr_err_code messaging_req_dmalloc_mark_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_dmalloc_mark *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_dmalloc_mark_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_dmalloc_mark *msg);

enum ndr_err_code messaging_req_dmalloc_log_changed_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_dmalloc_log_changed *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_dmalloc_log_changed_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_dmalloc_log_changed *msg);

enum ndr_err_code messaging_id_cache_delete_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_id_cache_delete *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_id_cache_delete_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_id_cache_delete *msg);

enum ndr_err_code messaging_id_cache_kill_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_id_cache_kill *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_id_cache_kill_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_id_cache_kill *msg);

enum ndr_err_code messaging_smb_conf_updated_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_conf_updated *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_conf_updated_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_conf_updated *msg);

enum ndr_err_code messaging_reload_tls_certificates_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_reload_tls_certificates *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_reload_tls_certificates_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_reload_tls_certificates *msg);

enum ndr_err_code messaging_req_ringbuf_log_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_req_ringbuf_log *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_req_ringbuf_log_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_req_ringbuf_log *msg);

enum ndr_err_code messaging_ringbuf_log_push(TALLOC_CTX *mem_ctx,
					     struct messaging_ringbuf_log *msg,
					     const char *log_string,
					     DATA_BLOB *blob);

enum ndr_err_code messaging_ringbuf_log_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_ringbuf_log *msg);

enum ndr_err_code messaging_shutdown_push(TALLOC_CTX *mem_ctx,
					  struct messaging_shutdown *msg,
					  DATA_BLOB *blob);

enum ndr_err_code messaging_shutdown_pull(TALLOC_CTX *mem_ctx,
					  const DATA_BLOB *blob,
					  struct messaging_shutdown *msg);

enum ndr_err_code messaging_force_election_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_force_election *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_force_election_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_force_election *msg);

enum ndr_err_code messaging_force_tdis_push(TALLOC_CTX *mem_ctx,
					    struct messaging_force_tdis *msg,
					    const char *sharename,
					    DATA_BLOB *blob);

enum ndr_err_code messaging_force_tdis_pull(TALLOC_CTX *mem_ctx,
					    const DATA_BLOB *blob,
					    struct messaging_force_tdis *msg);

enum ndr_err_code messaging_force_tdis_denied_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_force_tdis_denied *msg,
	const char *sharename,
	DATA_BLOB *blob);

enum ndr_err_code messaging_force_tdis_denied_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_force_tdis_denied *msg);

enum ndr_err_code messaging_kill_client_ip_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_kill_client_ip *msg,
	const char *ip_address,
	DATA_BLOB *blob);

enum ndr_err_code messaging_kill_client_ip_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_kill_client_ip *msg);

enum ndr_err_code messaging_smb_ip_dropped_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_ip_dropped *msg,
	const char *ip_address,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_ip_dropped_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_ip_dropped *msg);

enum ndr_err_code messaging_smb_sleep_push(TALLOC_CTX *mem_ctx,
					   struct messaging_smb_sleep *msg,
					   uint32_t seconds,
					   DATA_BLOB *blob);

enum ndr_err_code messaging_smb_sleep_pull(TALLOC_CTX *mem_ctx,
					   const DATA_BLOB *blob,
					   struct messaging_smb_sleep *msg);

enum ndr_err_code messaging_smb_tell_num_children_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_smb_tell_num_children *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_tell_num_children_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_tell_num_children *msg);

enum ndr_err_code messaging_smb_num_children_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_num_children *msg,
	uint32_t num_children,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_num_children_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_num_children *msg);

enum ndr_err_code messaging_smb_inject_fault_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_inject_fault *msg,
	int32_t signal,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_inject_fault_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_inject_fault *msg);

enum ndr_err_code messaging_smb_close_file_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_close_file *msg,
	struct file_id id,
	uint64_t share_file_id,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_close_file_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_close_file *msg);

enum ndr_err_code messaging_smb_file_rename_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_file_rename *msg,
	struct file_id id,
	uint64_t share_file_id,
	const char *servicepath,
	const char *base_name,
	const char *stream_name,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_file_rename_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_file_rename *msg);

enum ndr_err_code messaging_smb_scavenger_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_scavenger *msg,
	struct file_id id,
	uint64_t open_persistent_id,
	uint32_t name_hash,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_scavenger_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_scavenger *msg);

enum ndr_err_code messaging_smb_notify_push(TALLOC_CTX *mem_ctx,
					    struct messaging_smb_notify *msg,
					    DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_pull(TALLOC_CTX *mem_ctx,
					    const DATA_BLOB *blob,
					    struct messaging_smb_notify *msg);

enum ndr_err_code messaging_smb_notify_cleanup_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_cleanup *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_cleanup_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_cleanup *msg);

enum ndr_err_code messaging_smb_notify_cancel_deleted_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_cancel_deleted *msg,
	struct file_id fid,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_cancel_deleted_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_cancel_deleted *msg);

enum ndr_err_code messaging_smb_notify_rec_change_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_rec_change *msg,
	struct timespec creation_time,
	uint32_t filter,
	uint32_t subdir_filter,
	void *private_data,
	const char *path,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_rec_change_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_rec_change *msg);

enum ndr_err_code messaging_smb_notify_trigger_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_trigger *msg,
	struct timespec when,
	uint32_t action,
	uint32_t filter,
	const char *path,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_trigger_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_trigger *msg);

enum ndr_err_code messaging_smb_notify_get_db_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_get_db *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_get_db_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_get_db *msg);

enum ndr_err_code messaging_smb_notify_db_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_db *msg,
	uint64_t rec_index,
	DATA_BLOB db,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_db_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_db *msg);

enum ndr_err_code messaging_smb_notify_rec_changes_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_rec_changes *msg,
	struct messaging_reclog *reclog,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_rec_changes_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_rec_changes *msg);

enum ndr_err_code messaging_smb_notify_started_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_smb_notify_started *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_smb_notify_started_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_smb_notify_started *msg);

enum ndr_err_code messaging_pvfs_notify_push(TALLOC_CTX *mem_ctx,
					     struct messaging_pvfs_notify *msg,
					     struct timespec when,
					     void *private_data,
					     uint32_t action,
					     const char *path,
					     DATA_BLOB *blob);

enum ndr_err_code messaging_pvfs_notify_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_pvfs_notify *msg);

enum ndr_err_code messaging_winbind_ip_dropped_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_ip_dropped *msg,
	const char *ip_address,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_ip_dropped_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_ip_dropped *msg);

enum ndr_err_code messaging_winbind_disconnect_dc_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_disconnect_dc *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_disconnect_dc_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_disconnect_dc *msg);

enum ndr_err_code messaging_winbind_online_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_online *msg,
	const char *domain,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_online_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_online *msg);

enum ndr_err_code messaging_winbind_offline_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_offline *msg,
	const char *domain,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_offline_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_offline *msg);

enum ndr_err_code messaging_winbind_domain_online_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_domain_online *msg,
	const char *domain,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_domain_online_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_domain_online *msg);

enum ndr_err_code messaging_winbind_domain_offline_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_domain_offline *msg,
	const char *domain,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_domain_offline_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_domain_offline *msg);

enum ndr_err_code messaging_winbind_req_onlinestatus_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_winbind_req_onlinestatus *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_req_onlinestatus_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_req_onlinestatus *msg);

enum ndr_err_code messaging_winbind_onlinestatus_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_onlinestatus *msg,
	const char *status,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_onlinestatus_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_onlinestatus *msg);

enum ndr_err_code messaging_winbind_req_dump_domain_list_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_req_dump_domain_list *msg,
	const char *domain,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_req_dump_domain_list_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_req_dump_domain_list *msg);

enum ndr_err_code messaging_winbind_dump_domain_list_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_dump_domain_list *msg,
	const char *domain_list,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_dump_domain_list_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_dump_domain_list *msg);

enum ndr_err_code messaging_winbind_req_validate_cache_push(
	TALLOC_CTX *mem_ctx,
	const struct messaging_winbind_req_validate_cache *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_req_validate_cache_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_req_validate_cache *msg);

enum ndr_err_code messaging_winbind_validate_cache_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_winbind_validate_cache *msg,
	uint8_t result,
	DATA_BLOB *blob);

enum ndr_err_code messaging_winbind_validate_cache_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_winbind_validate_cache *msg);

enum ndr_err_code messaging_printer_drvupgrade_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_printer_drvupgrade *msg,
	const char *driver_name,
	DATA_BLOB *blob);

enum ndr_err_code messaging_printer_drvupgrade_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_printer_drvupgrade *msg);

enum ndr_err_code messaging_printer_pcap_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_printer_pcap *msg,
	DATA_BLOB *blob);

enum ndr_err_code messaging_printer_pcap_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_printer_pcap *msg);

enum ndr_err_code messaging_printer_update_push(
	TALLOC_CTX *mem_ctx,
	struct messaging_printer_update *msg,
	const char *sharename,
	uint32_t printing_type,
	const char *lpq_command,
	const char *lprm_command,
	DATA_BLOB *blob);

enum ndr_err_code messaging_printer_update_pull(
	TALLOC_CTX *mem_ctx,
	const DATA_BLOB *blob,
	struct messaging_printer_update *msg);

#endif /* __LIBRPC_NDR_NDR_MESSAGING_H__ */
