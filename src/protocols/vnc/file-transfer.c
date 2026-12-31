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
#include "vnc.h"

#include <guacamole/client.h>
#include <rfb/rfbclient.h>
#include <rfb/rfbproto.h>

#include <arpa/inet.h>
#include <pthread.h>
#include <string.h>

static char packet_key;

/* UltraVNC can repeat its version announcement after SetEncodings. It is
 * independent of the current file request, including the access exchange. */
static void guac_vnc_file_transfer_version(rfbClient* rfb,
        guac_vnc_file_packet* packet) {

    if (rfb->major != 3 || rfb->minor != 8 || packet->version
            || packet->header.length || (packet->param != 3 && packet->param != 4))
        return;

    /* Older v3 servers leave the size field zero and use 8 KiB blocks. */
    uint32_t size = packet->header.size;
    if (!size && packet->param == 3)
        size = sz_rfbBlockSize;
    if (size < 4096 || size > GUAC_VNC_FILE_BLOCK_MAX)
        return;

    packet->version = packet->param;
    packet->block_size = size;

}

/* Only the VNC thread reads RFB data. The message type is already consumed. */
static rfbBool guac_vnc_file_transfer_receive(rfbClient* rfb,
        rfbServerToClientMsg* message) {

    if (message->type != rfbFileTransfer)
        return FALSE;

    guac_vnc_file_packet* packet = rfbClientGetClientData(rfb, &packet_key);

    /* Returning FALSE asks LibVNCClient to try other extensions and read
     * additional bytes. Report framing errors to the VNC loop instead. */
    if (packet)
        packet->error = true;

    rfbFileTransferMsg unused;
    rfbFileTransferMsg* header = packet ? &packet->header : &unused;
    header->type = message->type;
    if (!ReadFromRFBServer(rfb, (char*) header + 1, sz_rfbFileTransferMsg - 1))
        return TRUE;

    /* Extension registration is process-wide. A connection without a drive
     * can still receive a version announcement. Consume it without probing. */
    if (!packet)
        return header->contentType == GUAC_VNC_FILE_PROTOCOL_VERSION
                && !header->length;

    /* Unlike size and length, the Windows content parameter is little-endian. */
    packet->param = header->contentParam | ((uint16_t) header->pad << 8);
    header->size = ntohl(header->size);
    header->length = ntohl(header->length);
    if (header->length > packet->block_size)
        return TRUE;

    if (header->length && !ReadFromRFBServer(rfb, packet->data, header->length))
        return TRUE;

    packet->data[header->length] = '\0';
    packet->high = 0;

    if (header->contentType == GUAC_VNC_FILE_PROTOCOL_VERSION) {
        guac_vnc_file_transfer_version(rfb, packet);
        packet->error = false;
        return TRUE;
    }

    /* Windows always appends the high word after the filename, outside the
     * payload length. x11vnc omits this word when the download failed. */
    if (header->contentType == rfbFileHeader
            && (packet->version || header->size != rfbRErrorCmd)) {
        if (!ReadFromRFBServer(rfb, (char*) &packet->high, sizeof(packet->high)))
            return TRUE;
        packet->high = ntohl(packet->high);
    }

    packet->received = true;
    packet->error = false;
    return TRUE;

}

static void guac_vnc_file_transfer_register_once(void) {

    /* LibVNCClient appends extensions to its initial SetEncodings message. */
    static int encodings[] = { (int) GUAC_VNC_FILE_ENCODING, 0 };
    static rfbClientProtocolExtension extension = {
        .encodings = encodings,
        .handleMessage = guac_vnc_file_transfer_receive
    };
    rfbClientRegisterExtension(&extension);

}

void guac_vnc_file_transfer_register(void) {

    /* LibVNCClient maintains one linked list of extensions per process. */
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, guac_vnc_file_transfer_register_once);

}

void guac_vnc_file_transfer_init(rfbClient* rfb, guac_vnc_file_packet* packet) {

    packet->version = 0;
    packet->block_size = sz_rfbBlockSize;
    rfbClientSetClientData(rfb, &packet_key, packet);

    /* LibVNCClient guesses this bit from the 3.6 banner. Only probe once
     * an actual SupportedMessages rectangle sets the bit again. */
    rfb->supportedMessages.client2server[rfbFileTransfer / 8] &=
            ~(1 << (rfbFileTransfer % 8));

}

bool guac_vnc_file_transfer_supported(rfbClient* rfb,
        const guac_vnc_file_packet* packet) {

    /* Some RFB 3.8 servers advertise message 7 without implementing the
     * UltraVNC protocol. Only an explicit FT version identifies that dialect. */
    return rfb->major == 3 && ((rfb->minor == 6
                && SupportsClient2Server(rfb, rfbFileTransfer))
            || (rfb->minor == 8 && packet->version));

}

bool guac_vnc_file_transfer_send(guac_client* client, uint8_t type,
        uint16_t param, uint32_t size, const void* data, uint32_t length) {

    guac_vnc_client* vnc_client = client->data;
    char buffer[sz_rfbFileTransferMsg + GUAC_VNC_FILE_BLOCK_MAX + sizeof(uint32_t)];
    if (length > GUAC_VNC_FILE_BLOCK_MAX)
        return false;

    rfbFileTransferMsg header = {
        .type = rfbFileTransfer,
        .contentType = type,
        .contentParam = param & 0xFF,
        .pad = param >> 8,
        .size = htonl(size),
        .length = htonl(length)
    };

    memcpy(buffer, &header, sz_rfbFileTransferMsg);
    if (length)
        memcpy(buffer + sz_rfbFileTransferMsg, data, length);

    int bytes = sz_rfbFileTransferMsg + length;
    if (type == rfbFileTransferOffer) {
        memset(buffer + bytes, 0, sizeof(uint32_t));
        bytes += sizeof(uint32_t);
    }

    pthread_mutex_lock(&vnc_client->message_lock);
    rfbBool sent = WriteToRFBServer(vnc_client->rfb_client, buffer, bytes);
    pthread_mutex_unlock(&vnc_client->message_lock);

    return sent;

}
