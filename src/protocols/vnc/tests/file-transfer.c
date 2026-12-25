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

#include "fs.h"
#include "settings.h"
#include "vnc.h"

#include <CUnit/CUnit.h>
#include <guacamole/client.h>
#include <guacamole/parser.h>
#include <guacamole/protocol.h>
#include <guacamole/socket.h>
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
        args[count++] = "";
    }
    f->vnc.settings = guac_vnc_parse_args(f->owner, count, args);
    CU_ASSERT_PTR_NOT_NULL_FATAL(f->vnc.settings);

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

}

static void reply_packet(fixture* f, uint8_t type, uint8_t param,
        uint32_t size, const void* payload, uint32_t length) {

    rfbFileTransferMsg message = {
        .type = rfbFileTransfer, .contentType = type, .contentParam = param,
        .size = htonl(size), .length = htonl(length)
    };
    CU_ASSERT_EQUAL_FATAL(write(f->peer, &message, sizeof(message)), sizeof(message));
    CU_ASSERT_EQUAL_FATAL(write(f->peer, payload, length), length);
    if (type == rfbFileHeader && size != rfbRErrorCmd) {
        uint32_t high = 0;
        CU_ASSERT_EQUAL_FATAL(write(f->peer, &high, sizeof(high)), sizeof(high));
    }

    CU_ASSERT_TRUE_FATAL(HandleRFBServerMessage(f->vnc.rfb_client));
    guac_vnc_fs_process(f->client);

}

static void reply(fixture* f, uint8_t type, uint32_t size, const char* payload) {
    reply_packet(f, type, 0, size, payload, strlen(payload));
}

static void negotiate(fixture* f, uint32_t access) {

    rfbClient* rfb = f->vnc.rfb_client;
    /* The initial capability is inferred by LibVNCClient. */
    rfb->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_init(f->client);
    guac_vnc_fs_process(f->client);
    char byte;
    CU_ASSERT_EQUAL(recv(f->peer, &byte, 1, MSG_DONTWAIT), -1);
    CU_ASSERT_PTR_NULL(f->owner->file_handler);

    /* An explicit capability still requires the authorization exchange. */
    rfb->supportedMessages.client2server[0] |= 1 << rfbFileTransfer;
    guac_vnc_fs_process(f->client);
    expect_request(f, rfbAbortFileTransfer, "");
    CU_ASSERT_PTR_NULL(f->owner->file_handler);
    reply(f, rfbFileTransferAccess, access, "");

}

void test_vnc__drive_policy(void) {

    fixture f = { 0 };
    setup(&f);
    guac_vnc_settings* settings = f.vnc.settings;
    CU_ASSERT_TRUE(settings->drive_enabled);
    CU_ASSERT_FALSE(settings->disable_upload);
    CU_ASSERT_FALSE(settings->disable_download);

    f.vnc.rfb_client->minor = 8;
    guac_vnc_fs_init(f.client);
    CU_ASSERT_PTR_NULL(f.vnc.filesystem);
    f.vnc.rfb_client->minor = 6;
    settings->read_only = true;
    guac_vnc_fs_init(f.client);
    CU_ASSERT_PTR_NULL(f.vnc.filesystem);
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
#ifdef ENABLE_COMMON_SSH
    CU_ASSERT_TRUE(settings->enable_sftp);
    CU_ASSERT_TRUE(settings->sftp_disable_download);
    CU_ASSERT_FALSE(settings->drive_enabled);
#else
    CU_ASSERT_TRUE(settings->drive_enabled);
#endif
    guac_vnc_settings_free(settings);
    teardown(&f);

}

void test_vnc__download(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* get[] = { "0", "/example" };
    guac_user_handle_instruction(f.owner, "get", 2, get);
    guac_vnc_fs_process(f.client);
    expect_request(&f, rfbDirContentRequest, "C:\\example");
    reply(&f, rfbDirPacket, 0, "");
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

void test_vnc__upload(void) {

    fixture f = { 0 };
    setup(&f);
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* put[] = { "0", "2", "text/plain", "/example" };
    guac_user_handle_instruction(f.owner, "put", 4, put);
    guac_vnc_fs_process(f.client);
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    reply(&f, rfbDirPacket, 0, "");
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);

    char base64[] = "YWJj";
    char* blob[] = { "2", base64 };
    guac_user_handle_instruction(f.owner, "blob", 2, blob);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_SUCCESS);
    guac_user_handle_instruction(f.owner, "end", 1, blob);
    expect_instruction(&f, "ack");
    guac_vnc_fs_process(f.client);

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
    reply(&f, rfbFileAcceptHeader, 0, offer);
    expect_request(&f, rfbFilePacket, "abc");
    expect_request(&f, rfbEndOfFile, "");

    /* Verify the remote file size and publish only after the listing. */
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    char entry[44 + sizeof(offer)] = { 0 };
    entry[32] = 3;
    strcpy(entry + 44, offer + 3);
    reply_packet(&f, rfbDirPacket, 0, 0, entry, 44 + strlen(offer + 3));
    reply(&f, rfbDirPacket, 0, "");
    char paths[512];
    snprintf(paths, sizeof(paths), "%s*C:\\example", offer);
    expect_request(&f, rfbCommand, paths);
    reply_packet(&f, rfbCommandReturn, rfbAFileRename, 0, paths, strlen(paths));

    /* A subsequent upload must leave the existing destination intact. */
    guac_user_handle_instruction(f.owner, "put", 4, put);
    guac_vnc_fs_process(f.client);
    expect_request(&f, rfbDirContentRequest, "C:\\");
    reply(&f, rfbDirPacket, 0, "C:\\");
    strcpy(entry + 44, "example");
    reply_packet(&f, rfbDirPacket, 0, 0, entry, 44 + strlen("example"));
    reply(&f, rfbDirPacket, 0, "");
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_RESOURCE_CONFLICT);
    teardown(&f);

}

void test_vnc__upload_permissions(void) {

    fixture f = { 0 };
    setup(&f);
    f.vnc.settings->disable_upload = true;
    negotiate(&f, 1);
    expect_instruction(&f, "filesystem");

    char* put[] = { "0", "2", "text/plain", "/example" };
    guac_user_handle_instruction(f.owner, "put", 4, put);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN);
    char* file[] = { "3", "text/plain", "example" };
    guac_user_handle_instruction(f.owner, "file", 3, file);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_FORBIDDEN);

    f.vnc.settings->disable_upload = false;
    put[3] = "/../example";
    guac_user_handle_instruction(f.owner, "put", 4, put);
    expect_instruction(&f, "ack");
    CU_ASSERT_EQUAL(atoi(f.parser->argv[2]), GUAC_PROTOCOL_STATUS_CLIENT_BAD_REQUEST);
    guac_vnc_fs_process(f.client);
    char byte;
    CU_ASSERT_EQUAL(recv(f.peer, &byte, 1, MSG_DONTWAIT), -1);
    teardown(&f);

}
