/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

#include "client.h"
#include "common/json.h"
#include "file-transfer.h"
#include "fs.h"
#include "id.h"
#include "vnc.h"

#include <guacamole/client.h>
#include <guacamole/mem.h>
#include <guacamole/object.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/stream.h>
#include <guacamole/string.h>
#include <guacamole/timestamp.h>
#include <guacamole/user.h>
#include <rfb/rfbclient.h>
#include <rfb/rfbproto.h>

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* x11vnc translates DOS paths into a MAX_PATH-byte buffer. */
#define VNC_PATH_MAX 260
#define VNC_TEMP_PREFIX "guac-upload-"
#define VNC_REPLY_TIMEOUT 30000
#define VNC_REQUEST_INTERVAL 50
#define VNC_DIRECTORY_LIMIT (16 * 1024 * 1024)

typedef enum guac_vnc_fs_state {
    WAIT_CAPABILITIES, WAIT_ACCESS, WAIT_MKDIR, DISABLED, IDLE,
    LIST_DIRECTORY, WAIT_HEADER, DOWNLOAD, OUTPUT,
    START_UPLOAD, CHECK_DESTINATION, STAGE_UPLOAD, OFFER_UPLOAD,
    WAIT_ACCEPT, UPLOAD, VERIFY_UPLOAD, WAIT_RENAME
} guac_vnc_fs_state;

/**
 * UltraVNC v2 provides one file handle per RFB connection. User callbacks
 * submit work under lock. Only the VNC thread talks to the RFB server.
 * Never wait for a peer's reply while holding a lock.
 */
struct guac_vnc_fs {
    pthread_mutex_t lock;
    guac_vnc_file_packet packet;
    guac_vnc_fs_state state;
    guac_timestamp deadline;
    guac_object* object;

    /* Virtual paths use '/', wire paths use 'C:\'. A get may arrive while
     * an upload is being committed (automatic directory refresh). */
    char root[VNC_PATH_MAX];
    char pending_get[VNC_PATH_MAX];
    char name[VNC_PATH_MAX];
    char path[VNC_PATH_MAX];
    char directory[VNC_PATH_MAX];
    char temporary[VNC_PATH_MAX];
    char rename_paths[VNC_PATH_MAX * 2];
    bool listed;
    bool conflict;
    bool verified;

    /* A private spool bridges variable-length Guacamole streams and RFB's
     * up-front file size and non-acknowledged stream of download blocks. */
    FILE* spool;
    uint32_t size;
    uint32_t transferred;
    guac_stream* stream;
    guac_common_json_state json;
};

/* Reject ambiguous components rather than letting either peer reinterpret
 * separators, drive letters, the rename delimiter or parent references. */
static bool valid_component(const char* name, size_t length) {

    if (!length || (length == 1 && name[0] == '.')
            || (length == 2 && !memcmp(name, "..", 2)))
        return false;

    for (size_t i = 0; i < length; i++) {
        unsigned char c = name[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == ':' || c == '*')
            return false;
    }

    return true;

}

/* root is already translated and has no trailing backslash. */
static bool translate_path(char* dest, const char* root, const char* path) {

    if (*path != '/' || strlen(root) + strlen(path) >= VNC_PATH_MAX)
        return false;

    size_t length = guac_strlcpy(dest, root, VNC_PATH_MAX);
    if (!path[1]) {
        if (length == 2)
            strcpy(dest + length, "\\");
        return true;
    }

    while (*path) {
        const char* component = ++path;
        size_t bytes = strcspn(component, "/");
        if (!valid_component(component, bytes))
            return false;
        dest[length++] = '\\';
        memcpy(dest + length, component, bytes);
        length += bytes;
        path += bytes;
    }

    dest[length] = '\0';
    return true;

}

static void reset_transfer(guac_vnc_fs* fs) {

    if (fs->spool)
        fclose(fs->spool);
    fs->spool = NULL;
    fs->stream = NULL;
    fs->transferred = fs->size = 0;
    fs->deadline = 0;
    fs->state = IDLE;

}

static void acknowledge(guac_user* user, guac_stream* stream,
        guac_protocol_status status, const char* message) {

    guac_protocol_send_ack(user->socket, stream, message, status);
    guac_socket_flush(user->socket);

}

static int upload_blob(guac_user* user, guac_stream* stream,
        void* data, int length) {

    guac_vnc_fs* fs = stream->data;
    pthread_mutex_lock(&fs->lock);

    if (fs->stream != stream || fs->state != STAGE_UPLOAD) {
        if (fs->stream == stream)
            fs->stream = NULL;
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_RESOURCE_CLOSED,
                "Upload not open");
    }
    else if (length < 0 || (uint32_t) length >= UINT32_MAX - fs->size) {
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_CLIENT_OVERRUN,
                "File exceeds UltraVNC size limit");
        reset_transfer(fs);
    }
    else if (fwrite(data, 1, length, fs->spool) != (size_t) length) {
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_SERVER_ERROR,
                "Failed to stage upload");
        reset_transfer(fs);
    }
    else {
        fs->size += length;
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_SUCCESS, "Data received");
    }

    pthread_mutex_unlock(&fs->lock);
    return 0;

}

static int upload_end(guac_user* user, guac_stream* stream) {

    guac_vnc_fs* fs = stream->data;
    pthread_mutex_lock(&fs->lock);

    if (fs->stream == stream) {
        /* The stream index may be reused immediately after end. */
        fs->stream = NULL;
        if (fs->state == STAGE_UPLOAD) {
            if (fseek(fs->spool, 0, SEEK_SET)) {
                acknowledge(user, stream, GUAC_PROTOCOL_STATUS_SERVER_ERROR,
                        "Failed to stage upload");
                reset_transfer(fs);
            }
            else {
                fs->state = OFFER_UPLOAD;
                acknowledge(user, stream, GUAC_PROTOCOL_STATUS_SUCCESS,
                        "Upload queued");
            }
        }
    }

    pthread_mutex_unlock(&fs->lock);
    return 0;

}

static int put_file(guac_user* user, guac_object* object, guac_stream* stream,
        char* mimetype, char* name) {

    guac_vnc_client* vnc = user->client->data;
    guac_vnc_fs* fs = vnc->filesystem;
    if (!user->owner || vnc->settings->read_only || vnc->settings->disable_upload) {
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN,
                "Upload disabled");
        return 0;
    }

    pthread_mutex_lock(&fs->lock);

    if (fs->state != IDLE || fs->pending_get[0])
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_SERVER_BUSY,
                "File transfer unavailable or busy");
    else if (!translate_path(fs->path, fs->root, name) || !strcmp(name, "/")
            || strrchr(name, '/')[1] == '.'
            || !strncmp(strrchr(name, '/') + 1, VNC_TEMP_PREFIX, sizeof(VNC_TEMP_PREFIX) - 1))
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST,
                "Invalid destination");
    else {
        /* x11vnc truncates an offered file before acknowledging it. Only
         * offer a unique sibling, then check the size and rename it. */
        strcpy(fs->directory, fs->path);
        char* basename = strrchr(fs->directory, '\\');
        *basename = '\0';
        char* id = guac_generate_id('-');
        int length = id ? snprintf(fs->temporary, sizeof(fs->temporary),
                "%s\\" VNC_TEMP_PREFIX "%s.part", fs->directory, id + 1) : -1;
        guac_mem_free(id);

        if (strlen(fs->directory) == 2)
            strcpy(fs->directory + 2, "\\");

        if (length < 0 || length >= VNC_PATH_MAX)
            acknowledge(user, stream, GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST,
                    "Cannot create temporary upload path");
        else {
            strcpy(fs->name, name);
            fs->stream = stream;
            stream->data = fs;
            stream->blob_handler = upload_blob;
            stream->end_handler = upload_end;
            fs->state = START_UPLOAD;
        }
    }

    pthread_mutex_unlock(&fs->lock);
    return 0;

}

static int upload_file(guac_user* user, guac_stream* stream,
        char* mimetype, char* filename) {

    char name[VNC_PATH_MAX];
    if (!valid_component(filename, strlen(filename))
            || snprintf(name, sizeof(name), "/%s", filename) >= VNC_PATH_MAX) {
        acknowledge(user, stream, GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST,
                "Invalid filename");
        return 0;
    }

    return put_file(user, NULL, stream, mimetype, name);

}

static int get_file(guac_user* user, guac_object* object, char* name) {

    guac_vnc_fs* fs = object->data;
    char path[VNC_PATH_MAX];

    if (!user->owner || !translate_path(path, fs->root, name))
        return 0;

    pthread_mutex_lock(&fs->lock);
    if (!fs->pending_get[0])
        strcpy(fs->pending_get, name);
    else
        guac_user_log(user, GUAC_LOG_WARNING, "VNC file request already pending.");
    pthread_mutex_unlock(&fs->lock);
    return 0;

}

/* Directory entries are staged as a type byte, an absolute stream name
 * and a newline. Control characters have been excluded by valid_component(). */
static bool send_directory(guac_user* user, guac_vnc_fs* fs) {

    char line[VNC_PATH_MAX + 2];
    while (fgets(line, sizeof(line), fs->spool)) {
        line[strcspn(line, "\n")] = '\0';
        if (guac_common_json_write_property(user, fs->stream, &fs->json,
                    line + 1, line[0] == 'd' ? GUAC_USER_STREAM_INDEX_MIMETYPE
                                             : "application/octet-stream"))
            return false;
    }

    guac_common_json_end_object(user, fs->stream, &fs->json);
    guac_common_json_flush(user, fs->stream, &fs->json);
    return true;

}

/* Release one blob per successful acknowledgement. */
static int output_ack(guac_user* user, guac_stream* stream,
        char* message, guac_protocol_status status) {

    guac_vnc_fs* fs = stream->data;
    pthread_mutex_lock(&fs->lock);

    if (fs->state == OUTPUT && fs->stream == stream) {
        bool done = status != GUAC_PROTOCOL_STATUS_SUCCESS;
        if (!done && fs->listed)
            done = send_directory(user, fs);
        else if (!done) {
            char data[GUAC_PROTOCOL_BLOB_MAX_LENGTH];
            size_t bytes = fread(data, 1, sizeof(data), fs->spool);
            if (bytes)
                guac_protocol_send_blob(user->socket, stream, data, bytes);
            else
                done = true;
        }

        if (done) {
            if (ferror(fs->spool))
                guac_user_log(user, GUAC_LOG_WARNING, "Cannot read staged VNC data.");
            guac_protocol_send_end(user->socket, stream);
            guac_user_free_stream(user, stream);
            reset_transfer(fs);
        }

        guac_socket_flush(user->socket);
    }

    pthread_mutex_unlock(&fs->lock);
    return 0;

}

static void send_body(guac_user* user, guac_vnc_fs* fs) {

    if (fseek(fs->spool, 0, SEEK_SET)
            || !(fs->stream = guac_user_alloc_stream(user))) {
        guac_user_log(user, GUAC_LOG_WARNING, "Cannot open VNC output stream.");
        reset_transfer(fs);
        return;
    }

    fs->state = OUTPUT;
    fs->deadline = 0;
    fs->stream->ack_handler = output_ack;
    fs->stream->data = fs;
    if (fs->listed)
        guac_common_json_begin_object(user, fs->stream, &fs->json);

    guac_protocol_send_body(user->socket, fs->object, fs->stream,
            fs->listed ? GUAC_USER_STREAM_INDEX_MIMETYPE : "application/octet-stream",
            fs->name);
    guac_socket_flush(user->socket);

}

static void expose_filesystem(guac_user* user, guac_vnc_fs* fs) {

    guac_vnc_client* vnc = user->client->data;
    fs->object = guac_user_alloc_object(user);
    if (!fs->object) {
        fs->state = DISABLED;
        return;
    }

    fs->object->data = fs;
    fs->object->get_handler = get_file;
    /* Explicitly acknowledge denied writes, including on an idle desktop. */
    fs->object->put_handler = put_file;
    user->file_handler = upload_file;

    fs->state = IDLE;
    fs->deadline = 0;
    guac_protocol_send_filesystem(user->socket, fs->object,
            vnc->settings->drive_name);
    guac_socket_flush(user->socket);
    guac_user_log(user, GUAC_LOG_DEBUG, "UltraVNC file transfer enabled.");

}

/* All functions below run on the VNC thread. */
static void send_packet(guac_user* user, guac_vnc_fs* fs, uint8_t type,
        uint8_t param, uint32_t size, const void* data, uint32_t length) {

    if (!guac_vnc_file_transfer_send(user->client, type, param, size, data, length))
        fs->packet.error = true;
    fs->deadline = guac_timestamp_current() + VNC_REPLY_TIMEOUT;

}

static void request_directory(guac_user* user, guac_vnc_fs* fs,
        guac_vnc_fs_state state) {

    fs->state = state;
    fs->listed = fs->conflict = fs->verified = false;
    send_packet(user, fs, rfbDirContentRequest, rfbRDirContent, 0,
            fs->directory, strlen(fs->directory));

}

static void discard_upload(guac_user* user, guac_vnc_fs* fs) {

    /* Never delete a destination or a name taken from a server response. */
    send_packet(user, fs, rfbCommand, rfbCFileDelete, 0,
            fs->temporary, strlen(fs->temporary));
    guac_user_log(user, GUAC_LOG_WARNING, "VNC upload failed for \"%s\".", fs->name);
    reset_transfer(fs);

}

static uint32_t read_le32(const unsigned char* data) {

    return (uint32_t) data[0] | (uint32_t) data[1] << 8
        | (uint32_t) data[2] << 16 | (uint32_t) data[3] << 24;

}

static void directory_entry(guac_vnc_fs* fs) {

    /* RFB_FIND_DATA contains a 44-byte, little-endian prefix, followed
     * by the variable-length filename and possibly trailing zeroes. */
    const unsigned char* entry = (const unsigned char*) fs->packet.data;
    uint32_t length = fs->packet.header.length;
    if (length <= 44 || length > 44 + VNC_PATH_MAX + 2) {
        fs->conflict = true;
        return;
    }

    const char* filename = fs->packet.data + 44;
    size_t bytes = strlen(filename);
    bool directory = (entry[0] & 0x10) != 0;
    if (fs->state != LIST_DIRECTORY) {
        /* Check the actual destination both before and after the upload. */
        if (!strcmp(filename, strrchr(fs->path, '\\') + 1))
            fs->conflict = true;
        if (!strcmp(filename, strrchr(fs->temporary, '\\') + 1)) {
            if (fs->state == CHECK_DESTINATION)
                fs->conflict = true;
            else
                fs->verified = !directory && read_le32(entry + 28) == 0
                        && read_le32(entry + 32) == fs->size;
        }
        return;
    }

    if (!valid_component(filename, bytes)
            || !strncmp(filename, VNC_TEMP_PREFIX, sizeof(VNC_TEMP_PREFIX) - 1))
        return;

    const char* slash = !strcmp(fs->name, "/") ? "" : "/";
    if (strlen(fs->path) + strlen(slash) + bytes >= VNC_PATH_MAX)
        return;

    int written = fprintf(fs->spool, "%c%s%s%s\n",
            directory ? 'd' : 'f', fs->name, slash, filename);
    if (written < 0 || (fs->size += written) > VNC_DIRECTORY_LIMIT)
        fs->conflict = true;

}

static void finish_listing(guac_user* user, guac_vnc_fs* fs) {

    guac_vnc_client* vnc = user->client->data;

    if (fs->state == LIST_DIRECTORY) {
        if (fs->listed && !fs->conflict)
            send_body(user, fs);
        /* An empty reply without the initial path means opendir failed.
         * Only request a file if the download policy permits it. */
        else if (!fs->listed && !fs->conflict && strcmp(fs->name, "/")
                && !vnc->settings->disable_download) {
            fs->state = WAIT_HEADER;
            send_packet(user, fs, rfbFileTransferRequest, 0, 0,
                    fs->path, strlen(fs->path));
        }
        else {
            guac_user_log(user, GUAC_LOG_INFO, "Cannot read VNC path \"%s\".", fs->name);
            reset_transfer(fs);
        }
    }

    else if (fs->state == CHECK_DESTINATION) {
        if (!fs->stream)
            reset_transfer(fs);
        else if (!fs->listed || fs->conflict) {
            acknowledge(user, fs->stream, GUAC_PROTOCOL_STATUS_RESOURCE_CONFLICT,
                    "Destination exists or directory unavailable");
            reset_transfer(fs);
        }
        else if (!(fs->spool = tmpfile())) {
            acknowledge(user, fs->stream, GUAC_PROTOCOL_STATUS_SERVER_ERROR,
                    "Cannot stage upload");
            reset_transfer(fs);
        }
        else {
            fs->state = STAGE_UPLOAD;
            fs->deadline = 0;
            acknowledge(user, fs->stream, GUAC_PROTOCOL_STATUS_SUCCESS,
                    "Ready for upload");
        }
    }

    /* x11vnc does not acknowledge EOF. Confirm the actual file size before
     * publishing the new name and wait for the rename result. */
    else if (fs->verified && fs->listed && !fs->conflict) {
        int length = snprintf(fs->rename_paths, sizeof(fs->rename_paths),
                "%s*%s", fs->temporary, fs->path);
        fs->state = WAIT_RENAME;
        send_packet(user, fs, rfbCommand, rfbCFileRename, 0, fs->rename_paths, length);
    }
    else
        discard_upload(user, fs);

}

static void handle_directory(guac_user* user, guac_vnc_fs* fs) {

    guac_vnc_file_packet* packet = &fs->packet;

    if (packet->header.length == 0)
        finish_listing(user, fs);
    else if (!fs->listed) {
        /* The first packet echoes the directory that was opened. */
        fs->listed = true;
        if (packet->header.length != strlen(fs->directory)
                || strcmp(packet->data, fs->directory))
            fs->conflict = true;
    }
    else if (!fs->conflict)
        directory_entry(fs);

}

static void handle_header(guac_user* user, guac_vnc_fs* fs) {

    guac_vnc_file_packet* packet = &fs->packet;
    uint32_t size = packet->header.size;
    size_t length = strlen(fs->path);

    if (size == rfbRErrorCmd) {
        guac_user_log(user, GUAC_LOG_INFO, "VNC download rejected for \"%s\".", fs->name);
        reset_transfer(fs);
        return;
    }

    /* A timestamp may follow the requested name, separated by a comma. */
    if (packet->high || strncmp(packet->data, fs->path, length)
            || (packet->data[length] && packet->data[length] != ',')) {
        send_packet(user, fs, rfbFileHeader, 0, rfbRErrorCmd, NULL, 0);
        reset_transfer(fs);
        return;
    }

    fs->size = size;
    fs->state = DOWNLOAD;
    send_packet(user, fs, rfbFileHeader, 0, size, NULL, 0);

}

static void handle_download(guac_user* user, guac_vnc_fs* fs) {

    rfbFileTransferMsg* header = &fs->packet.header;
    if (header->contentType == rfbEndOfFile) {
        if (!header->length && fs->transferred == fs->size)
            send_body(user, fs);
        else {
            guac_user_log(user, GUAC_LOG_WARNING, "Incomplete VNC download.");
            reset_transfer(fs);
        }
        return;
    }

    /* The request explicitly selected uncompressed blocks. */
    uint32_t length = header->length;
    if (header->size || !length || length > fs->size - fs->transferred
            || fwrite(fs->packet.data, 1, length, fs->spool) != length) {
        send_packet(user, fs, rfbAbortFileTransfer, 3, 0, NULL, 0);
        guac_user_log(user, GUAC_LOG_WARNING, "Invalid or unwritable VNC file block.");
        reset_transfer(fs);
        return;
    }

    fs->transferred += length;

}

static void handle_packet(guac_user* user, guac_vnc_fs* fs) {

    guac_vnc_client* vnc = user->client->data;
    guac_vnc_settings* settings = vnc->settings;
    rfbFileTransferMsg* header = &fs->packet.header;
    uint8_t type = header->contentType;

    /* Cleanup replies are independent of subsequent requests. */
    if (type == rfbCommandReturn && header->contentParam == rfbAFileDelete)
        return;

    if (type == rfbAbortFileTransfer) {
        if (fs->state == WAIT_ACCESS) {
            fs->deadline = 0;
            fs->state = DISABLED;
        }
        else if (fs->state == DOWNLOAD || fs->state == WAIT_HEADER
                || fs->state == WAIT_ACCEPT)
            reset_transfer(fs);
        else if (fs->state == UPLOAD)
            discard_upload(user, fs);
        return;
    }

    if (fs->deadline)
        fs->deadline = guac_timestamp_current() + VNC_REPLY_TIMEOUT;

    switch (fs->state) {
        case WAIT_ACCESS:
            if (type != rfbFileTransferAccess || header->length || header->size != 1) {
                fs->deadline = 0;
                fs->state = DISABLED;
            }
            else if (settings->create_drive_path && !settings->disable_upload
                    && strlen(fs->root) > 2) {
                fs->state = WAIT_MKDIR;
                send_packet(user, fs, rfbCommand, rfbCDirCreate, 0,
                        fs->root, strlen(fs->root));
            }
            else
                expose_filesystem(user, fs);
            break;

        case WAIT_MKDIR:
            /* mkdir also fails if the configured directory already exists. */
            if (type == rfbCommandReturn && header->contentParam == rfbADirCreate)
                expose_filesystem(user, fs);
            break;

        case LIST_DIRECTORY:
        case CHECK_DESTINATION:
        case VERIFY_UPLOAD:
            if (type == rfbDirPacket)
                handle_directory(user, fs);
            break;

        case WAIT_HEADER:
            if (type == rfbFileHeader)
                handle_header(user, fs);
            break;

        case DOWNLOAD:
            if (type == rfbFilePacket || type == rfbEndOfFile)
                handle_download(user, fs);
            break;

        case WAIT_ACCEPT:
            if (type == rfbFileAcceptHeader) {
                if (header->size != 0) {
                    guac_user_log(user, GUAC_LOG_WARNING,
                            "VNC upload rejected for \"%s\".", fs->name);
                    reset_transfer(fs);
                }
                else if (strcmp(fs->packet.data, fs->temporary)) {
                    send_packet(user, fs, rfbAbortFileTransfer, 3, 0, NULL, 0);
                    discard_upload(user, fs);
                }
                else
                    fs->state = UPLOAD;
            }
            break;

        case WAIT_RENAME:
            if (type == rfbCommandReturn && header->contentParam == rfbAFileRename) {
                if (header->size != 0 || header->length != strlen(fs->rename_paths)
                        || memcmp(fs->rename_paths, fs->packet.data, header->length))
                    discard_upload(user, fs);
                else {
                    guac_user_log(user, GUAC_LOG_DEBUG,
                            "VNC upload completed for \"%s\".", fs->name);
                    reset_transfer(fs);
                }
            }
            break;

        default:
            break;
    }

}

/* Bound each batch so desktop messages continue to be handled. */
static void send_upload(guac_user* user, guac_vnc_fs* fs) {

    char data[sz_rfbBlockSize];
    for (int i = 0; i < 8 && !fs->packet.error; i++) {
        uint32_t length = fs->size - fs->transferred;
        if (!length) {
            send_packet(user, fs, rfbEndOfFile, 0, 0, NULL, 0);
            request_directory(user, fs, VERIFY_UPLOAD);
            return;
        }

        if (length > sizeof(data))
            length = sizeof(data);

        if (fread(data, 1, length, fs->spool) != length) {
            send_packet(user, fs, rfbAbortFileTransfer, 3, 0, NULL, 0);
            discard_upload(user, fs);
            return;
        }

        send_packet(user, fs, rfbFilePacket, 0, 0, data, length);
        fs->transferred += length;
    }

}

static void* process_requests(guac_user* user, void* data) {

    guac_vnc_fs* fs = data;
    pthread_mutex_lock(&fs->lock);

    if (user == NULL) {
        reset_transfer(fs);
        fs->state = DISABLED;
        goto done;
    }

    guac_vnc_client* vnc = user->client->data;
    if (fs->packet.received) {
        fs->packet.received = false;
        handle_packet(user, fs);
    }

    if (fs->deadline && guac_timestamp_current() >= fs->deadline) {
        /* Responses carry no request identifier. Never associate a late
         * reply with another operation after a timeout. */
        guac_user_log(user, GUAC_LOG_WARNING, "VNC file transfer timed out.");
        if (fs->stream)
            acknowledge(user, fs->stream, GUAC_PROTOCOL_STATUS_UPSTREAM_TIMEOUT,
                    "File transfer timed out");
        if (fs->object) {
            guac_protocol_send_undefine(user->socket, fs->object);
            guac_socket_flush(user->socket);
        }
        reset_transfer(fs);
        fs->state = DISABLED;
    }

    switch (fs->state) {
        case WAIT_CAPABILITIES:
            if (SupportsClient2Server(vnc->rfb_client, rfbFileTransfer)) {
                /* In v2 a nonzero Abort parameter with no active transfer
                 * requests permission. Wait for explicit FileTransferAccess. */
                fs->state = WAIT_ACCESS;
                send_packet(user, fs, rfbAbortFileTransfer, 3, 0, NULL, 0);
            }
            break;

        case IDLE:
            if (fs->pending_get[0]) {
                strcpy(fs->name, fs->pending_get);
                fs->pending_get[0] = '\0';
                if (translate_path(fs->path, fs->root, fs->name)
                        && (fs->spool = tmpfile())) {
                    strcpy(fs->directory, fs->path);
                    request_directory(user, fs, LIST_DIRECTORY);
                }
                else
                    guac_user_log(user, GUAC_LOG_WARNING, "Cannot stage VNC download.");
            }
            break;

        case START_UPLOAD:
            if (fs->stream)
                request_directory(user, fs, CHECK_DESTINATION);
            else
                reset_transfer(fs);
            break;

        case OFFER_UPLOAD: {
            /* The trailing comma separates an empty timestamp, preserving
             * any commas in the directory name. */
            char offer[VNC_PATH_MAX + 1];
            int length = snprintf(offer, sizeof(offer), "%s,", fs->temporary);
            fs->state = WAIT_ACCEPT;
            send_packet(user, fs, rfbFileTransferOffer, 0, fs->size, offer, length);
            break;
        }

        case UPLOAD:
            send_upload(user, fs);
            break;

        default:
            break;
    }

done:
    pthread_mutex_unlock(&fs->lock);
    return NULL;

}

void guac_vnc_fs_init(guac_client* client) {

    guac_vnc_client* vnc = client->data;
    guac_vnc_settings* settings = vnc->settings;
    rfbClient* rfb = vnc->rfb_client;

    /* x11vnc -ultrafilexfer advertises RFB 3.6. Other LibVNCServer
     * configurations may advertise type 7 but disconnect if it is used. */
    if (!settings->drive_enabled || settings->read_only
            || (settings->disable_upload && settings->disable_download)
            || rfb->major != 3 || rfb->minor != 6)
        return;

    guac_vnc_fs* fs = guac_mem_zalloc(sizeof(guac_vnc_fs));
    if (!fs)
        return;

    if (!translate_path(fs->root, "C:", settings->drive_path)) {
        guac_client_log(client, GUAC_LOG_WARNING,
                "Invalid VNC drive path. File transfer disabled.");
        guac_mem_free(fs);
        return;
    }

    if (!strcmp(fs->root, "C:\\"))
        fs->root[2] = '\0';

    pthread_mutex_init(&fs->lock, NULL);
    fs->state = WAIT_CAPABILITIES;
    vnc->filesystem = fs;
    guac_vnc_file_transfer_init(rfb, &fs->packet);

}

int guac_vnc_fs_process(guac_client* client) {

    guac_vnc_client* vnc = client->data;
    guac_vnc_fs* fs = vnc->filesystem;

    if (!fs)
        return GUAC_VNC_MESSAGE_CHECK_INTERVAL;

    if (!fs->packet.error)
        guac_client_for_owner(client, process_requests, fs);

    if (fs->packet.error) {
        guac_client_abort(client, GUAC_PROTOCOL_STATUS_UPSTREAM_ERROR,
                "Invalid or incomplete VNC file transfer message.");
        return 0;
    }

    pthread_mutex_lock(&fs->lock);
    int timeout = GUAC_VNC_MESSAGE_CHECK_INTERVAL;
    if (fs->state == UPLOAD)
        timeout = 0;
    else if (fs->object && fs->state != DISABLED)
        timeout = VNC_REQUEST_INTERVAL;
    pthread_mutex_unlock(&fs->lock);
    return timeout;

}

void guac_vnc_fs_free(guac_vnc_fs* fs) {

    if (fs) {
        reset_transfer(fs);
        pthread_mutex_destroy(&fs->lock);
        guac_mem_free(fs);
    }

}
