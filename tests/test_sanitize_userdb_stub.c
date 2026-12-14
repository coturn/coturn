/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Link seam for test_sanitize_userdb: dbdriver.c pulls get_dbdriver()/turn_params.
 */

#include "dbdrivers/dbdriver.h"
#include "mainrelay.h"

turn_params_t turn_params;

const turn_dbdriver_t *get_redis_dbdriver(void) { return NULL; }
