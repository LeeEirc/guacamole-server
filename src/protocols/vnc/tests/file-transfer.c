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

#include "file-transfer.h"
#include "fs.h"
#include "settings.h"
#include "vnc.h"

#include <CUnit/CUnit.h>
#include <guacamole/client.h>
#include <guacamole/mem.h>
#include <guacamole/parser.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
#include <guacamole/string.h>
#include <guacamole/user.h>
#include <rfb/rfbclient.h>

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Exercise both protocol boundaries without a display or network service. */
typedef struct fixture {
    guac_client* client;
    guac_user* owner;
    guac_socket* browser;
    guac_parser* parser;
    guac_vnc_client vnc;
    int peer;
} fixture;

static void setup(fixture* f) {

    int rfb[2], guac[2];
    CU_ASSERT_EQUAL_FATAL(socketpair(AF_UNIX, SOCK_STREAM, 0, rfb), 0);
    CU_ASSERT_EQUAL_FATAL(socketpair(AF_UNIX, SOCK_STREAM, 0, guac), 0);

    f->peer = rfb[0];
    f->vnc.rfb_client = rfbGetClient(8, 3, 4);
    CU_ASSERT_PTR_NOT_NULL_FATAL(f->vnc.rfb_client);
    f->vnc.rfb_client->sock = rfb[1];
    f->vnc.rfb_client->major = 3;
    f->vnc.rfb_client->minor = 6;
    pthread_mutex_init(&f->vnc.message_lock, NULL);

    f->client = guac_client_alloc();
    f->client->data = &f->vnc;
    f->browser = guac_socket_open(guac[0]);
    f->parser = guac_parser_alloc();
    f->owner = guac_user_alloc();
    f->owner->client = f->client;
    f->owner->owner = 1;
    f->owner->socket = guac_socket_open(guac[1]);
    CU_ASSERT_EQUAL_FATAL(guac_client_add_user(f->client, f->owner, 0, NULL), 0);

    const char* args[128] = { 0 };
    int count = 0;
    while (GUAC_VNC_CLIENT_ARGS[count]) {
        CU_ASSERT_TRUE_FATAL(count < 128);
        const char* key = GUAC_VNC_CLIENT_ARGS[count];
        args[count++] = !strcmp(key, "enable-drive") ? "true" : "";
    }
    f->vnc.settings = guac_vnc_parse_args(f->owner, count, args);
    CU_ASSERT_PTR_NOT_NULL_FATAL(f->vnc.settings);
    guac_vnc_fs_register(f->client);

}

static void teardown(fixture* f) {

    guac_client_free(f->client);
    guac_socket_free(f->owner->socket);
    guac_user_free(f->owner);
    guac_parser_free(f->parser);
    guac_socket_free(f->browser);
    guac_vnc_settings_free(f->vnc.settings);
    guac_vnc_fs_free(f->vnc.filesystem);
    rfbClientCleanup(f->vnc.rfb_client);
    close(f->peer);
    pthread_mutex_destroy(&f->vnc.message_lock);

}

static void expect_instruction(fixture* f, const char* opcode) {
    CU_ASSERT_EQUAL_FATAL(guac_parser_read(f->parser, f->browser, 1000000), 0);
    CU_ASSERT_STRING_EQUAL_FATAL(f->parser->opcode, opcode);
}

static void read_request(fixture* f, unsigned char type,
        rfbFileTransferMsg* header, char* data, size_t capacity) {

    CU_ASSERT_EQUAL_FATAL(recv(f->peer, header, sizeof(*header), MSG_DONTWAIT),
            sz_rfbFileTransferMsg);
    CU_ASSERT_EQUAL(header->type, rfbFileTransfer);
    CU_ASSERT_EQUAL(header->contentType, type);
    header->length = ntohl(header->length);
    header->size = ntohl(header->size);
    CU_ASSERT_TRUE_FATAL(header->length < capacity);
    if (header->length)
        CU_ASSERT_EQUAL_FATAL(recv(f->peer, data, header->length, MSG_DONTWAIT),
                header->length);
    data[header->length] = '\0';

}

static void expect_request(fixture* f, unsigned char type, const char* path) {

    rfbFileTransferMsg header;
    char data[512];
    read_request(f, type, &header, data, sizeof(data));
    CU_ASSERT_EQUAL(header.length, strlen(path));
    CU_ASSERT_STRING_EQUAL(data, path);
    if (type == rfbAbortFileTransfer)
        CU_ASSERT_NOT_EQUAL(header.contentParam, 0);
    if (type == rfbDirContentRequest) {
        CU_ASSERT_EQUAL(header.contentParam, rfbRDirContent);
        CU_ASSERT_EQUAL(header.pad, 0);
    }
    if (type == rfbCommand)
        CU_ASSERT_EQUAL(header.contentParam, rfbCFileRename);
    if (type == GUAC_VNC_FILE_SESSION_START || type == GUAC_VNC_FILE_SESSION_END) {
        CU_ASSERT_EQUAL(header.contentParam, 0);
        CU_ASSERT_EQUAL(header.size, 0);
    }

}

static void reply_packet(fixture* f, uint8_t type, uint16_t param,
        uint32_t size, const void* payload, uint32_t length) {

    /* UltraVNC uses a little-endian 16-bit parameter in these two bytes. */
    rfbFileTransferMsg message = {
        .type = rfbFileTransfer, .contentType = type,
        .contentParam = param & 0xFF, .pad = param >> 8,
        .size = htonl(size), .length = htonl(length)
    };
    CU_ASSERT_EQUAL_FATAL(write(f->peer, &message, sizeof(message)), sizeof(message));
    CU_ASSERT_EQUAL_FATAL(write(f->peer, payload, length), length);
    /* WinVNC sends both words even on failure. x11vnc omits the high word. */
    if (type == rfbFileHeader && (size != rfbRErrorCmd
            || f->vnc.rfb_client->minor == 8)) {
        uint32_t high = size == rfbRErrorCmd ? UINT32_MAX : 0;
        CU_ASSERT_EQUAL_FATAL(write(f->peer, &high, sizeof(high)), sizeof(high));
    }

    CU_ASSERT_TRUE_FATAL(HandleRFBServerMessage(f->vnc.rfb_client));
    guac_vnc_fs_process(f->client, guac_timestamp_current());

}

static void reply(fixture* f, uint8_t type, uint32_t size, const char* payload) {
    uint8_t param = type == rfbDirPacket && *payload ? rfbADirectory : 0;
    reply_packet(f, type, param, size, payload, strlen(payload));
}

static void negotiate(fixture* f, uint32_t access) {

    rfbClient* rfb = f->vnc.rfb_client;
    /* The initial capability is inferred by LibVNCClient. */
    rfb->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_init(f->client);
    guac_vnc_fs_process(f->client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f->peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_PTR_NULL(f->owner->file_handler);

    /* An explicit capability still requires the authorization exchange. */
    rfb->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_process(f->client, guac_timestamp_current());
    expect_request(f, rfbAbortFileTransfer, "");
    CU_ASSERT_PTR_NULL(f->owner->file_handler);
    reply(f, rfbFileTransferAccess, access, "");

}

/**
 * Simulate a WinVNC server. A generic RFB 3.8 capability advertisement alone
 * must not trigger a file transfer request.
 *
 * @param f
 *     The test connection.
 * @param version
 *     The file transfer version announced by WinVNC, or zero for ordinary VNC.
 * @param access
 *     The file transfer permission returned by WinVNC.
 */
static void negotiate_windows(fixture* f, uint8_t version, uint32_t access) {

    rfbClient* rfb = f->vnc.rfb_client;
    rfb->minor = 8;
    guac_vnc_fs_init(f->client);
    rfb->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_process(f->client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f->peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_PTR_NULL(f->owner->file_handler);
    if (!version)
        return;

    /* WinVNC 1.6.1.0 announces FT v3 without a block size. 1.8.3.4
     * announces FT v4 with 32 KiB blocks. */
    reply_packet(f, GUAC_VNC_FILE_PROTOCOL_VERSION, version,
            version == 4 ? 32768 : 0, "", 0);
    expect_request(f, rfbAbortFileTransfer, "");
    CU_ASSERT_PTR_NULL(f->owner->file_handler);
    /* A repeated SetEncodings can prompt another announcement, even with
     * an outstanding access request. It must not restart negotiation. */
    reply_packet(f, GUAC_VNC_FILE_PROTOCOL_VERSION, version,
            version == 4 ? 32768 : 0, "", 0);
    CU_ASSERT_EQUAL(recv(f->peer, &byte, 1, MSG_DONTWAIT), -1);
    reply(f, rfbFileTransferAccess, access, "");
    if (access == 1) {
        expect_request(f, GUAC_VNC_FILE_SESSION_START, "");
        CU_ASSERT_PTR_NOT_NULL(f->owner->file_handler);
    }

}

/** Verify that the actual LibVNCClient encoding list requests FT versions. */
void test_vnc__windows_encoding(void) {

    fixture f = { 0 };
    setup(&f);
    rfbClient* rfb = f.vnc.rfb_client;
    rfb->minor = 8;
    rfb->supportedMessages.client2server[0] |=
            (1 << rfbSetPixelFormat) | (1 << rfbSetEncodings);
    CU_ASSERT_TRUE_FATAL(SetFormatAndEncodings(rfb));
    rfbSetPixelFormatMsg format;
    rfbSetEncodingsMsg header;
    CU_ASSERT_EQUAL_FATAL(recv(f.peer, &format, sizeof(format), MSG_DONTWAIT),
            sz_rfbSetPixelFormatMsg);
    CU_ASSERT_EQUAL_FATAL(recv(f.peer, &header, sizeof(header), MSG_DONTWAIT),
            sz_rfbSetEncodingsMsg);
    CU_ASSERT_EQUAL(header.type, rfbSetEncodings);
    int count = 0;
    for (int i = 0; i < ntohs(header.nEncodings); i++) {
        uint32_t encoding;
        CU_ASSERT_EQUAL_FATAL(recv(f.peer, &encoding, sizeof(encoding),
                    MSG_DONTWAIT), sizeof(encoding));
        if (ntohl(encoding) == 0xFFFF8002U)
            count++;
    }
    CU_ASSERT_EQUAL(count, 1);
    teardown(&f);

}

/** Normal RFB 3.8 sessions and denied WinVNC sessions have no drive. */
void test_vnc__windows_access(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate_windows(&f, 0, 0);
    reply_packet(&f, GUAC_VNC_FILE_PROTOCOL_VERSION, 2, 0, "", 0);
    reply_packet(&f, GUAC_VNC_FILE_PROTOCOL_VERSION, 4, 65536, "", 0);
    guac_vnc_fs_close(f.client);
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_EQUAL(f.client->state, GUAC_CLIENT_RUNNING);
    teardown(&f);

    fixture denied = { 0 };
    setup(&denied);
    negotiate_windows(&denied, 3, rfbRErrorCmd);
    CU_ASSERT_PTR_NULL(denied.owner->file_handler);
    CU_ASSERT_EQUAL(recv(denied.peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_EQUAL(denied.client->state, GUAC_CLIENT_RUNNING);
    teardown(&denied);

}

void test_vnc__drive_policy(void) {

    fixture f = { 0 };
    setup(&f);
    guac_vnc_settings* settings = f.vnc.settings;

    /* Without an explicit opt-in, even an RFB 3.6 advertisement must not
     * trigger a file transfer probe. */
    const char* args[128];
    int count = 0;
    while (GUAC_VNC_CLIENT_ARGS[count]) {
        CU_ASSERT_TRUE_FATAL(count < 128);
        args[count++] = "";
    }
    f.vnc.settings = guac_vnc_parse_args(f.owner, count, args);
    CU_ASSERT_PTR_NOT_NULL_FATAL(f.vnc.settings);
    CU_ASSERT_FALSE(f.vnc.settings->enable_sftp);
    CU_ASSERT_FALSE(f.vnc.settings->drive_enabled);
    guac_vnc_fs_init(f.client);
    CU_ASSERT_PTR_NULL(f.vnc.filesystem);
    f.vnc.rfb_client->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    guac_vnc_settings_free(f.vnc.settings);
    f.vnc.settings = settings;

    CU_ASSERT_TRUE(settings->drive_enabled);
    CU_ASSERT_FALSE(settings->enable_sftp);
    CU_ASSERT_FALSE(settings->disable_upload);
    CU_ASSERT_FALSE(settings->disable_download);

    settings->read_only = true;
    f.vnc.rfb_client->minor = 8;
    guac_vnc_fs_init(f.client);
    CU_ASSERT_PTR_NULL(f.vnc.filesystem);
    /* The extension is process-wide. An announcement on a connection
     * with a disabled drive must leave the desktop running. */
    reply_packet(&f, GUAC_VNC_FILE_PROTOCOL_VERSION, 4, 32768, "", 0);
    CU_ASSERT_PTR_NULL(f.owner->file_handler);
    f.vnc.rfb_client->minor = 6;
    settings->read_only = false;
    settings->disable_upload = settings->disable_download = true;
    guac_vnc_fs_init(f.client);
    CU_ASSERT_PTR_NULL(f.vnc.filesystem);

    settings->disable_upload = settings->disable_download = false;
    negotiate(&f, rfbRErrorCmd);
    CU_ASSERT_PTR_NULL(f.owner->file_handler);
    CU_ASSERT_EQUAL(f.client->state, GUAC_CLIENT_RUNNING);
    teardown(&f);

}

void test_vnc__file_transfer_options(void) {

    fixture f = { 0 };
    setup(&f);
    const char* args[128];
    int count = 0;
    while (GUAC_VNC_CLIENT_ARGS[count]) {
        CU_ASSERT_TRUE_FATAL(count < 128);
        const char* key = GUAC_VNC_CLIENT_ARGS[count];
        args[count++] = (!strcmp(key, "enable-drive") || !strcmp(key, "enable-sftp")
                || !strcmp(key, "disable-download")) ? "true" : "";
    }

    guac_vnc_settings* settings = guac_vnc_parse_args(f.owner, count, args);
    CU_ASSERT_PTR_NOT_NULL_FATAL(settings);
    CU_ASSERT_TRUE(settings->disable_download);
    CU_ASSERT_FALSE(settings->disable_upload);
    CU_ASSERT_TRUE(settings->enable_sftp);
    CU_ASSERT_FALSE(settings->drive_enabled);
#ifdef ENABLE_COMMON_SSH
    CU_ASSERT_TRUE(settings->sftp_disable_download);
    CU_ASSERT_FALSE(settings->sftp_disable_upload);
#endif
    guac_vnc_settings_free(settings);
    teardown(&f);

}

/**
 * Check that a browser get request first probes the corresponding Windows
 * directory using a trailing backslash and the FT v4 Unicode flag.
 *
 * @param f
 *     The test connection.
 * @param name
 *     The virtual path requested by the browser.
 * @param path
 *     The expected Windows directory path.
 */
static void windows_get(fixture* f, char* name, const char* path) {

    char* get[] = { "0", name };
    guac_user_handle_instruction(f->owner, "get", 2, get);
    guac_vnc_fs_process(f->client, guac_timestamp_current());
    rfbFileTransferMsg header;
    char data[260];
    read_request(f, rfbDirContentRequest, &header, data, sizeof(data));
    CU_ASSERT_EQUAL(header.contentParam, rfbRDirContent);
    CU_ASSERT_EQUAL(header.pad, 0x80);
    CU_ASSERT_STRING_EQUAL(data, path);

}

/**
 * Finish a directory listing and check the stream index seen by the browser.
 *
 * @param f
 *     The test connection.
 * @param name
 *     The requested directory.
 * @param json
 *     The expected stream index.
 */
static void expect_listing(fixture* f, const char* name, const char* json) {

    reply(f, rfbDirPacket, 0, "");
    expect_instruction(f, "body");
    CU_ASSERT_STRING_EQUAL(f->parser->argv[2], GUAC_USER_STREAM_INDEX_MIMETYPE);
    CU_ASSERT_STRING_EQUAL(f->parser->argv[3], name);
    char* ack[] = { f->parser->argv[1], "OK", "0" };
    guac_user_handle_instruction(f->owner, "ack", 3, ack);
    expect_instruction(f, "blob");
    char* data = f->parser->argv[1];
    int length = guac_protocol_decode_base64(data);
    data[length] = '\0';
    CU_ASSERT_STRING_EQUAL(data, json);
    expect_instruction(f, "end");

}

/** FT v4 echoes UTF-8 paths but returns names as WIN32_FIND_DATAW. */
void test_vnc__windows_directories(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate_windows(&f, 4, 1);
    expect_instruction(&f, "filesystem");

    /* U+6587 in UTF-16LE, following the 44-byte metadata prefix. */
    const unsigned char dir[] = { [0] = 0x10, [44] = 0x87, 0x65, 0, 0 };
    windows_get(&f, "/", "C:\\");
    reply_packet(&f, rfbDirPacket, 0x8001, 0, "C:\\", 3);
    reply_packet(&f, rfbDirPacket, 0x8001, 0, dir, sizeof(dir));
    expect_listing(&f, "/", "{\"/文\":\"" GUAC_USER_STREAM_INDEX_MIMETYPE "\"}");

    /* U+1F30E needs a surrogate pair. */
    const unsigned char file[] = { [44] = 0x3C, 0xD8, 0x0E, 0xDF, '.', 0, 'c', 0, 0, 0 };
    const char* path = "C:\\文\\";
    windows_get(&f, "/文", path);
    reply_packet(&f, rfbDirPacket, 0x8001, 0, path, strlen(path));
    reply_packet(&f, rfbDirPacket, 0x8002, 0, file, sizeof(file));
    expect_listing(&f, "/文", "{\"/文/🌎.c\":\"application/octet-stream\"}");

    guac_vnc_fs_close(f.client);
    expect_request(&f, GUAC_VNC_FILE_SESSION_END, "");
    teardown(&f);

}

/** FT v4 must accept a full 32 KiB block and honor a non-default drive. */
void test_vnc__windows_block_size(void) {

    fixture f = { 0 };
    setup(&f);
    guac_mem_free(f.vnc.settings->drive_path);
    f.vnc.settings->drive_path = guac_strdup("d:\\share\\");
    negotiate_windows(&f, 4, 1);
    expect_instruction(&f, "filesystem");
    windows_get(&f, "/file", "D:\\share\\file\\");
    reply_packet(&f, rfbDirPacket, GUAC_VNC_FILE_DIR_INACCESSIBLE, 0, "", 0);
    expect_request(&f, rfbFileTransferRequest, "D:\\share\\file");

    unsigned char block[32768];
    for (size_t i = 0; i < sizeof(block); i++)
        block[i] = i;
    reply(&f, rfbFileHeader, sizeof(block), "D:\\share\\file");
    expect_request(&f, rfbFileHeader, "");
    int capacity = 2 * sizeof(block);
    CU_ASSERT_EQUAL_FATAL(setsockopt(f.peer, SOL_SOCKET, SO_SNDBUF,
                &capacity, sizeof(capacity)), 0);
    reply_packet(&f, rfbFilePacket, 0, 0, block, sizeof(block));
    reply(&f, rfbEndOfFile, 0, "");
    expect_instruction(&f, "body");
    size_t offset = 0;
    char* ack[] = { "0", "OK", "0" };
    while (offset < sizeof(block)) {
        guac_user_handle_instruction(f.owner, "ack", 3, ack);
        expect_instruction(&f, "blob");
        char* data = f.parser->argv[1];
        int length = guac_protocol_decode_base64(data);
        CU_ASSERT_TRUE_FATAL(length > 0 && length <= sizeof(block) - offset);
        CU_ASSERT_EQUAL(memcmp(data, block + offset, length), 0);
        offset += length;
    }
    guac_user_handle_instruction(f.owner, "ack", 3, ack);
    expect_instruction(&f, "end");
    teardown(&f);

}

/**
 * Verify a download, including recovery from a failed WinVNC file header.
 *
 * @param windows
 *     Whether to emulate WinVNC instead of x11vnc.
 */
static void check_download(bool windows) {

    fixture f = { 0 };
    setup(&f);
    if (windows)
        negotiate_windows(&f, 4, 1);
    else
        negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    if (windows) {
        /* A failed header still includes the high 32 bits. The next
         * directory reply must be read at the correct packet boundary. */
        windows_get(&f, "/missing", "C:\\missing\\");
        reply_packet(&f, rfbDirPacket, GUAC_VNC_FILE_DIR_INACCESSIBLE, 0, "", 0);
        expect_request(&f, rfbFileTransferRequest, "C:\\missing");
        reply(&f, rfbFileHeader, rfbRErrorCmd, "C:\\missing");

        windows_get(&f, "/example", "C:\\example\\");
        reply_packet(&f, rfbDirPacket, GUAC_VNC_FILE_DIR_INACCESSIBLE, 0, "", 0);
    }
    else {
        char* get[] = { "0", "/example" };
        guac_user_handle_instruction(f.owner, "get", 2, get);
        guac_vnc_fs_process(f.client, guac_timestamp_current());
        expect_request(&f, rfbDirContentRequest, "C:\\example");
        reply(&f, rfbDirPacket, 0, "");
    }

    expect_request(&f, rfbFileTransferRequest, "C:\\example");
    reply(&f, rfbFileHeader, 3, "C:\\example,01/01/2026 12:00");
    expect_request(&f, rfbFileHeader, "");
    reply(&f, rfbFilePacket, 0, "abc");
    reply(&f, rfbEndOfFile, 0, "");
    expect_instruction(&f, "body");
    CU_ASSERT_STRING_EQUAL(f.parser->argv[3], "/example");

    char* ack[] = { "0", "OK", "0" };
    guac_user_handle_instruction(f.owner, "ack", 3, ack);
    expect_instruction(&f, "blob");
    CU_ASSERT_STRING_EQUAL(f.parser->argv[1], "YWJj");
    guac_user_handle_instruction(f.owner, "ack", 3, ack);
    expect_instruction(&f, "end");
    teardown(&f);

}

/** Download from an x11vnc server. */
void test_vnc__download(void) {
    check_download(false);
}

/** Download from a WinVNC server after an unsuccessful request. */
void test_vnc__windows_download(void) {
    check_download(true);
}

/**
 * Verify that the final ACK reflects the result of the remote rename.
 *
 * @param name
 *     The stream name used for the initial upload.
 * @param windows
 *     Whether to emulate WinVNC instead of x11vnc.
 * @param fail_rename
 *     Whether the server should reject the final rename.
 */
static void check_root_upload(char* name, bool windows, bool fail_rename) {

    fixture f = { 0 };
    setup(&f);
    if (windows)
        negotiate_windows(&f, 3, 1);
    else
        negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* put[] = { "0", "2", "text/plain; size=3", name };
    guac_user_handle_instruction(f.owner, "put", 4, put);
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    reply(&f, rfbDirPacket, 0, "");
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);

    char base64[] = "YWJj";
    char* blob[] = { "2", base64 };
    guac_user_handle_instruction(f.owner, "blob", 2, blob);
    /* No success ACK until the actual file has been published. */
    CU_ASSERT_EQUAL(guac_socket_select(f.browser, 0), 0);
    guac_vnc_fs_process(f.client, guac_timestamp_current());

    /* The offer includes a 64-bit length split around the temporary name. */
    rfbFileTransferMsg header;
    char offer[260];
    read_request(&f, rfbFileTransferOffer, &header, offer, sizeof(offer));
    CU_ASSERT_EQUAL(header.size, 3);
    CU_ASSERT_TRUE_FATAL(header.length > 4);
    CU_ASSERT_EQUAL(offer[header.length - 1], ',');
    offer[header.length - 1] = '\0';
    CU_ASSERT_EQUAL(strncmp(offer, "C:\\guac-upload-", 15), 0);
    uint32_t high;
    CU_ASSERT_EQUAL_FATAL(recv(f.peer, &high, sizeof(high), MSG_DONTWAIT), sizeof(high));
    CU_ASSERT_EQUAL(high, 0);

    if (windows) {
        /* WinVNC adds its own temporary prefix until the transfer finishes. */
        char accepted[sizeof(offer) + sizeof("!UVNCPFT-")];
        snprintf(accepted, sizeof(accepted), "C:\\!UVNCPFT-%s", offer + 3);
        reply(&f, rfbFileAcceptHeader, 0, accepted);
    }
    else {
        /* Exercise both an exact echo and the trailing NUL returned by
         * x11vnc in place of the timestamp separator. */
        size_t length = name[1] == '/' ? header.length : strlen(offer);
        reply_packet(&f, rfbFileAcceptHeader, 0, 0, offer, length);
    }

    expect_request(&f, rfbFilePacket, "abc");
    expect_request(&f, rfbEndOfFile, "");

    /* Verify the remote file size and publish only after the listing. */
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    /* The v3 WIN32_FIND_DATA structure includes two bytes of padding. */
    size_t overhead = windows ? 46 : 44;
    char entry[46 + sizeof(offer)] = { 0 };
    entry[32] = 3;
    strcpy(entry + 44, offer + 3);
    reply_packet(&f, rfbDirPacket, rfbADirectory, 0, entry,
            overhead + strlen(offer + 3));
    reply(&f, rfbDirPacket, 0, "");
    char paths[512];
    snprintf(paths, sizeof(paths), "%s*C:\\example", offer);
    expect_request(&f, rfbCommand, paths);
    CU_ASSERT_EQUAL(guac_socket_select(f.browser, 0), 0);
    reply_packet(&f, rfbCommandReturn, rfbAFileRename,
            fail_rename ? rfbRErrorCmd : 0, paths, strlen(paths));
    expect_instruction(&f, "ack");
    if (fail_rename) {
        CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_UPSTREAM_ERROR);
        char deleted[260];
        read_request(&f, rfbCommand, &header, deleted, sizeof(deleted));
        CU_ASSERT_EQUAL(header.contentParam, rfbCFileDelete);
        CU_ASSERT_STRING_EQUAL(deleted, offer);
        teardown(&f);
        return;
    }
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    guac_user_handle_instruction(f.owner, "end", 1, blob);

    /* A subsequent upload must leave the existing destination intact. */
    put[3] = "/example";
    guac_user_handle_instruction(f.owner, "put", 4, put);
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    memset(entry + 44, 0, sizeof(entry) - 44);
    strcpy(entry + 44, windows ? "Example" : "example");
    reply_packet(&f, rfbDirPacket, rfbADirectory, 0, entry,
            overhead + strlen("example"));
    reply(&f, rfbDirPacket, 0, "");
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_RESOURCE_CONFLICT);
    teardown(&f);

}

/** Upload using the canonical path of a file in the root directory. */
void test_vnc__upload(void) {
    check_root_upload("/example", false, false);
}

/** The web client appends "/example" to the root stream name "/". */
void test_vnc__web_root_upload(void) {
    check_root_upload("//example", false, false);
}

/** FT v3 accepts a prefixed filename but publishes the original offer. */
void test_vnc__windows_upload(void) {
    check_root_upload("//example", true, false);
}

/** A failed final rename must fail the browser upload and remove the sibling. */
void test_vnc__rename_failure(void) {
    check_root_upload("//example", true, true);
}

/** Return an empty directory for the next upload's destination check. */
static void allow_upload(fixture* f) {

    guac_vnc_fs_process(f->client, guac_timestamp_current());
    expect_request(f, rfbDirContentRequest, "C:\\");
    reply(f, rfbDirPacket, 0, "C:\\");
    reply(f, rfbDirPacket, 0, "");

}

/** An HTTP error can close the stream after only a prefix has arrived. */
void test_vnc__interrupted_upload(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* put[] = { "0", "2", "text/plain; size=4", "//partial" };
    guac_user_handle_instruction(f.owner, "put", 4, put);
    allow_upload(&f);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);

    char base64[] = "YWJj";
    char* blob[] = { "2", base64 };
    guac_user_handle_instruction(f.owner, "blob", 2, blob);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    guac_user_handle_instruction(f.owner, "end", 1, blob);
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_EQUAL(guac_socket_select(f.browser, 0), 0);

    /* Reuse both name and index. Excess data must also abort the upload. */
    put[2] = "application/octet-stream; size=1";
    guac_user_handle_instruction(f.owner, "put", 4, put);
    allow_upload(&f);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    strcpy(base64, "YWJj");
    guac_user_handle_instruction(f.owner, "blob", 2, blob);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_OVERRUN);
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    teardown(&f);

}

/** A stalled browser releases its stream without disabling the drive. */
void test_vnc__stream_timeout(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* file[] = { "1", "text/plain; size=3", "example" };
    guac_user_handle_instruction(f.owner, "file", 3, file);
    allow_upload(&f);
    expect_instruction(&f, "ack");
    char* get[] = { "0", "/" };
    guac_user_handle_instruction(f.owner, "get", 2, get);

    /* Idle upload followed by a queued directory request. */
    guac_vnc_fs_process(f.client, guac_timestamp_current() + 31000);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_TIMEOUT);
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    reply(&f, rfbDirPacket, 0, "");
    expect_instruction(&f, "body");

    /* Simulate a browser that never starts consuming the body. */
    guac_vnc_fs_process(f.client, guac_timestamp_current() + 31000);
    expect_instruction(&f, "end");
    guac_user_handle_instruction(f.owner, "file", 3, file);
    allow_upload(&f);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    teardown(&f);

}

/** Missing, ambiguous or out-of-range lengths cannot initiate an upload. */
void test_vnc__invalid_upload_size(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");
    char* invalid[] = {
        "text/plain", "text/plain; size=", "text/plain; size=-1",
        "text/plain; size=3x", "text/plain; size=2; size=2",
        "text/plain; size=4294967295", "text/plain; size=18446744073709551616",
        NULL
    };
    for (int i = 0; invalid[i]; i++) {
        char* file[] = { "3", invalid[i], "example" };
        guac_user_handle_instruction(f.owner, "file", 3, file);
        expect_instruction(&f, "ack");
        CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST);
    }
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    teardown(&f);

}

/** Queued uploads, cancellation, and directory refreshes share one FIFO. */
void test_vnc__request_queue(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* first[] = { "1", "text/plain; size=0", "empty" };
    char* second[] = { "0", "2", "text/plain; size=1", "/second" };
    char* cancel[] = { "3", "text/plain; size=1", "cancelled" };
    char* get[] = { "0", "/" };
    guac_user_handle_instruction(f.owner, "file", 3, first);
    guac_user_handle_instruction(f.owner, "file", 3, cancel);
    guac_user_handle_instruction(f.owner, "put", 4, second);
    guac_user_handle_instruction(f.owner, "get", 2, get);
    get[1] = "/sub";
    guac_user_handle_instruction(f.owner, "get", 2, get);
    guac_user_handle_instruction(f.owner, "end", 1, cancel);

    /* Empty uploads hold the opening ACK. Propagate remote rejection. */
    allow_upload(&f);
    CU_ASSERT_EQUAL(guac_socket_select(f.browser, 0), 0);
    rfbFileTransferMsg header;
    char offer[260];
    read_request(&f, rfbFileTransferOffer, &header, offer, sizeof(offer));
    CU_ASSERT_EQUAL(header.size, 0);
    uint32_t high;
    CU_ASSERT_EQUAL_FATAL(recv(f.peer, &high, sizeof(high), MSG_DONTWAIT), sizeof(high));
    reply(&f, rfbFileAcceptHeader, rfbRErrorCmd, "");
    expect_instruction(&f, "ack");
    CU_ASSERT_STRING_EQUAL(f.parser->argv[0], "1");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_UPSTREAM_ERROR);
    guac_user_handle_instruction(f.owner, "end", 1, first);

    allow_upload(&f);
    expect_instruction(&f, "ack");
    CU_ASSERT_STRING_EQUAL(f.parser->argv[0], "2");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    guac_user_handle_instruction(f.owner, "end", 1, second + 1);

    guac_vnc_fs_process(f.client, guac_timestamp_current());
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    expect_listing(&f, "/", "{}");
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    expect_request(&f, rfbDirContentRequest, "C:\\sub");
    reply(&f, rfbDirPacket, 0, "C:\\sub");
    expect_listing(&f, "/sub", "{}");
    teardown(&f);

}

/** Reject unrepresentable FT v3 names and honor the download policy. */
void test_vnc__windows_paths(void) {

    fixture f = { 0 };
    setup(&f);
    f.vnc.settings->disable_download = true;
    negotiate_windows(&f, 3, 1);
    expect_instruction(&f, "filesystem");

    char* invalid[] = { "/文", "/D:/file", "/file.", "/file ", "/a?b", NULL };
    for (int i = 0; invalid[i]; i++) {
        char* put[] = { "0", "2", "text/plain; size=3", invalid[i] };
        guac_user_handle_instruction(f.owner, "put", 4, put);
        expect_instruction(&f, "ack");
        CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST);
    }

    char* get[] = { "0", "/file" };
    guac_user_handle_instruction(f.owner, "get", 2, get);
    guac_vnc_fs_process(f.client, guac_timestamp_current());
    expect_request(&f, rfbDirContentRequest, "C:\\file\\");
    reply_packet(&f, rfbDirPacket, rfbADirectory, 0, "", 0);
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    teardown(&f);

}

void test_vnc__upload_permissions(void) {

    fixture f = { 0 };
    setup(&f);
    f.vnc.settings->disable_upload = true;
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* put[] = { "0", "2", "text/plain; size=3", "/example" };
    guac_user_handle_instruction(f.owner, "put", 4, put);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN);
    char* file[] = { "3", "text/plain", "example" };
    guac_user_handle_instruction(f.owner, "file", 3, file);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN);

    f.vnc.settings->disable_upload = false;

    /* Only the web client's extra root separator is accepted. */
    char* invalid_names[] = {
        "/../example", "//", "///example", "//dir/example", "/dir//example",
        "//.hidden", NULL
    };

    for (int i = 0; invalid_names[i]; i++) {
        put[3] = invalid_names[i];
        guac_user_handle_instruction(f.owner, "put", 4, put);
        expect_instruction(&f, "ack");
        CU_ASSERT_EQUAL(atoi(f.parser->argv[2]),
                GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST);
    }

    guac_vnc_fs_process(f.client, guac_timestamp_current());
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    teardown(&f);

}
