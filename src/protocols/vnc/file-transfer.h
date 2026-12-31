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

#ifndef GUAC_VNC_FILE_TRANSFER_H
#define GUAC_VNC_FILE_TRANSFER_H

#include <guacamole/client.h>
#include <rfb/rfbclient.h>

#include <stdbool.h>
#include <stdint.h>

/* UltraVNC extensions beyond the v2 messages defined by LibVNCClient. */
#define GUAC_VNC_FILE_ENCODING         0xFFFF8002U
#define GUAC_VNC_FILE_SESSION_START    15
#define GUAC_VNC_FILE_SESSION_END      16
#define GUAC_VNC_FILE_PROTOCOL_VERSION 17
#define GUAC_VNC_FILE_DIR_INACCESSIBLE 18
#define GUAC_VNC_FILE_UNICODE          0x8000

/** Largest uncompressed file block supported by UltraVNC FT v4. */
#define GUAC_VNC_FILE_BLOCK_MAX 32768

/**
 * Negotiated transfer settings and the latest UltraVNC file message.
 * LibVNCClient dispatches one message per HandleRFBServerMessage() call.
 * The VNC thread consumes it after releasing the raw display context.
 */
typedef struct guac_vnc_file_packet {
    /** Version announced by Windows UltraVNC, or zero for unversioned peers. */
    uint16_t version;
    uint32_t block_size;

    bool received;
    bool error;
    rfbFileTransferMsg header;
    /** Full little-endian parameter (contentParam and pad in LibVNCClient). */
    uint16_t param;
    uint32_t high;
    char data[GUAC_VNC_FILE_BLOCK_MAX + 1];
} guac_vnc_file_packet;

/** Register the FT version pseudo-encoding before rfbInitClient(). */
void guac_vnc_file_transfer_register(void);

/** Bind the packet buffer after the RFB handshake, before reading updates. */
void guac_vnc_file_transfer_init(rfbClient* rfb, guac_vnc_file_packet* packet);

/** Whether the server explicitly advertised support for file transfer. */
bool guac_vnc_file_transfer_supported(rfbClient* rfb,
        const guac_vnc_file_packet* packet);

/** Send one complete message, including the extra high word for an offer. */
bool guac_vnc_file_transfer_send(guac_client* client, uint8_t type,
        uint16_t param, uint32_t size, const void* data, uint32_t length);

#endif
