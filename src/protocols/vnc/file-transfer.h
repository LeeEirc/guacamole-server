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

/**
 * A single UltraVNC File Transfer v2 message. LibVNCClient dispatches one
 * message per HandleRFBServerMessage() call. The VNC thread consumes this
 * packet after releasing the raw display context.
 */
typedef struct guac_vnc_file_packet {
    bool received;
    bool error;
    rfbFileTransferMsg header;
    uint32_t high;
    char data[sz_rfbBlockSize + 1];
} guac_vnc_file_packet;

/** Install the message handler and wait for genuine server capabilities. */
void guac_vnc_file_transfer_init(rfbClient* rfb, guac_vnc_file_packet* packet);

/** Send one complete message, including the extra high word for an offer. */
bool guac_vnc_file_transfer_send(guac_client* client, uint8_t type,
        uint8_t param, uint32_t size, const void* data, uint32_t length);

#endif
