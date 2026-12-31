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

#ifndef GUAC_VNC_FS_H
#define GUAC_VNC_FS_H

#include <guacamole/client.h>
#include <guacamole/timestamp.h>
#include <guacamole/user.h>

/** State of the connection owner's UltraVNC filesystem. */
typedef struct guac_vnc_fs guac_vnc_fs;

/** Advertise the UltraVNC version extension if the drive is enabled. */
void guac_vnc_fs_register(guac_client* client);

/** Initialize negotiation if the connected server is a candidate. */
void guac_vnc_fs_init(guac_client* client);

/**
 * Dispatch the last file message and advance pending requests on the VNC
 * thread at the given timestamp. Returns the maximum time in milliseconds
 * to wait for more input.
 */
int guac_vnc_fs_process(guac_client* client, guac_timestamp now);

/** End any active Windows file transfer session on the VNC thread. */
void guac_vnc_fs_close(guac_client* client);

/** Release all local resources once the VNC thread has terminated. */
void guac_vnc_fs_free(guac_vnc_fs* fs);

#endif
