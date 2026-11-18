/*
 * Unix SMB/CIFS implementation.
 *
 * Copyright (C) 2018-2019 Andreas Schneider <asn@samba.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include "lib/replace/replace.h"
#include "lib/util/bytearray.h"

static void torture_pull_le_u8(void **state)
{
	uint8_t data[2] = {0};
	uint8_t result;

	(void)state;

	result = PULL_LE_U8(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x2a;
	result = PULL_LE_U8(data, 0);
	assert_int_equal(result, 42);


	data[0] = 0xf;
	result = PULL_LE_U8(data, 0);
	assert_int_equal(result, 0xf);

	data[0] = 0xff;
	result = PULL_LE_U8(data, 0);
	assert_int_equal(result, 0xff);

	data[1] = 0x2a;
	result = PULL_LE_U8(data, 1);
	assert_int_equal(result, 42);
}

static void torture_pull_le_u16(void **state)
{
	uint8_t data[2] = {0, 0};
	uint16_t result;

	(void)state;

	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x2a;
	data[1] = 0x00;
	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 42);

	data[0] = 0xff;
	data[1] = 0x00;
	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 0x00ff);

	data[0] = 0x00;
	data[1] = 0xff;
	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 0xff00);

	data[0] = 0xff;
	data[1] = 0xff;
	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 0xffff);
}

static void torture_pull_le_u32(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint32_t result;

	(void)state;

	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x2a;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0x00;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 42);

	data[0] = 0xff;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0x00;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0x00ff);

	data[0] = 0x00;
	data[1] = 0xff;
	data[2] = 0x00;
	data[3] = 0x00;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0xff00);

	data[0] = 0x00;
	data[1] = 0x00;
	data[2] = 0xff;
	data[3] = 0x00;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0xff0000);

	data[0] = 0x00;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0xff;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0xff000000);

	data[0] = 0xff;
	data[1] = 0xff;
	data[2] = 0xff;
	data[3] = 0xff;
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0xffffffff);
}

static void torture_push_le_u8(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint8_t data2[4] = {42, 42, 42, 42};

	(void)state;

	PUSH_LE_U8(data, 0, 42);
	PUSH_LE_U8(data, 1, 42);
	PUSH_LE_U8(data, 2, 42);
	PUSH_LE_U8(data, 3, 42);
	assert_memory_equal(data, data2, sizeof(data));
}

static void torture_push_le_u16(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint8_t data2[4] = {0xa6, 0x7f, 0x2a, 0x00};
	uint16_t result;

	(void)state;

	PUSH_LE_U16(data, 0, 32678);
	PUSH_LE_U16(data, 2, 42);
	assert_memory_equal(data, data2, sizeof(data));

	result = PULL_LE_U16(data, 2);
	assert_int_equal(result, 42);

	result = PULL_LE_U16(data, 0);
	assert_int_equal(result, 32678);
}

static void torture_push_le_u32(void **state)
{
	uint8_t data[8] = {0};
	uint8_t data2[8] = {0xa6, 0x7f, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00};
	uint32_t result;

	(void)state;

	PUSH_LE_U32(data, 0, 32678);
	PUSH_LE_U32(data, 4, 42);
	assert_memory_equal(data, data2, sizeof(data));

	result = PULL_LE_U32(data, 4);
	assert_int_equal(result, 42);

	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 32678);

	PUSH_LE_U32(data, 0, 0xfffefffe);
	result = PULL_LE_U32(data, 0);
	assert_int_equal(result, 0xfffefffe);
}

static void torture_push_le_u64(void **state)
{
	uint8_t data[16] = {0};
	uint64_t result;

	(void)state;

	PUSH_LE_U64(data, 0, 32678);

	result = PULL_LE_U64(data, 0);
	assert_int_equal(result, 32678);

	PUSH_LE_U64(data, 0, 0xfffefffefffefffeUL);

	result = PULL_LE_U64(data, 0);
	assert_int_equal(result, 0xfffefffefffefffeUL);
}

/****************** BIG ENDIAN ********************/

static void torture_pull_be_u8(void **state)
{
	uint8_t data[2] = {0};
	uint8_t result;

	(void)state;

	result = PULL_BE_U8(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x2a;
	result = PULL_BE_U8(data, 0);
	assert_int_equal(result, 42);


	data[0] = 0xf;
	result = PULL_BE_U8(data, 0);
	assert_int_equal(result, 0xf);

	data[0] = 0xff;
	result = PULL_BE_U8(data, 0);
	assert_int_equal(result, 0xff);

	data[1] = 0x2a;
	result = PULL_BE_U8(data, 1);
	assert_int_equal(result, 42);
}

static void torture_pull_be_u16(void **state)
{
	uint8_t data[2] = {0, 0};
	uint16_t result;

	(void)state;

	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x00;
	data[1] = 0x2a;
	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 42);

	data[0] = 0x00;
	data[1] = 0xff;
	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 0x00ff);

	data[0] = 0xff;
	data[1] = 0x00;
	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 0xff00);

	data[0] = 0xff;
	data[1] = 0xff;
	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 0xffff);
}

static void torture_pull_be_u32(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint32_t result;

	(void)state;

	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0);

	data[0] = 0x00;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0x2a;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 42);

	data[0] = 0x00;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0xff;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0x00ff);

	data[0] = 0x00;
	data[1] = 0x00;
	data[2] = 0xff;
	data[3] = 0x00;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0xff00);

	data[0] = 0x00;
	data[1] = 0xff;
	data[2] = 0x00;
	data[3] = 0x00;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0xff0000);

	data[0] = 0xff;
	data[1] = 0x00;
	data[2] = 0x00;
	data[3] = 0x00;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0xff000000);

	data[0] = 0xff;
	data[1] = 0xff;
	data[2] = 0xff;
	data[3] = 0xff;
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0xffffffff);
}

static void torture_push_be_u8(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint8_t data2[4] = {42, 42, 42, 42};

	(void)state;

	PUSH_BE_U8(data, 0, 42);
	PUSH_BE_U8(data, 1, 42);
	PUSH_BE_U8(data, 2, 42);
	PUSH_BE_U8(data, 3, 42);
	assert_memory_equal(data, data2, sizeof(data));
}

static void torture_push_be_u16(void **state)
{
	uint8_t data[4] = {0, 0, 0, 0};
	uint8_t data2[4] = {0x7f, 0xa6, 0x00, 0x2a};
	uint16_t result;

	(void)state;

	PUSH_BE_U16(data, 0, 32678);
	PUSH_BE_U16(data, 2, 42);
	assert_memory_equal(data, data2, sizeof(data));

	result = PULL_BE_U16(data, 2);
	assert_int_equal(result, 42);

	result = PULL_BE_U16(data, 0);
	assert_int_equal(result, 32678);
}

static void torture_push_be_u32(void **state)
{
	uint8_t data[8] = {0};
	uint8_t data2[8] = {0x00, 0x00, 0x7f, 0xa6, 0x00, 0x00, 0x00, 0x2a};
	uint32_t result;

	(void)state;

	PUSH_BE_U32(data, 0, 32678);
	PUSH_BE_U32(data, 4, 42);
	assert_memory_equal(data, data2, sizeof(data));

	result = PULL_BE_U32(data, 4);
	assert_int_equal(result, 42);

	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 32678);

	PUSH_BE_U32(data, 0, 0xfffefffe);
	result = PULL_BE_U32(data, 0);
	assert_int_equal(result, 0xfffefffe);
}

static void torture_push_be_u64(void **state)
{
	uint8_t data[16] = {0};
	uint64_t result;

	(void)state;

	PUSH_BE_U64(data, 0, 32678);

	result = PULL_BE_U64(data, 0);
	assert_int_equal(result, 32678);

	PUSH_LE_U64(data, 8, 0xfffefffe);

	result = PULL_LE_U64(data, 8);
	assert_int_equal(result, 0xfffefffe);
}

/*
 * The BSWAP_U*() macros only use constant expressions,
 * so they can also be used in static initializers.
 */
static const uint16_t bswap_u16_static = BSWAP_U16(0x1234);
static const uint32_t bswap_u32_static = BSWAP_U32(0x12345678);
static const uint64_t bswap_u64_static = BSWAP_U64(0x0123456789abcdefULL);

static void torture_bswap_u16(void **state)
{
	uint8_t data[2] = {0x12, 0x34};
	uint16_t result = 0;

	(void)state;

	assert_int_equal(BSWAP_U16(0x1234), 0x3412);
	assert_int_equal(BSWAP_U16(0x00ff), 0xff00);
	assert_int_equal(BSWAP_U16(0xff00), 0x00ff);
	assert_int_equal(BSWAP_U16(0), 0);
	assert_int_equal(BSWAP_U16(0xffff), 0xffff);
	assert_int_equal(bswap_u16_static, 0x3412);

	/* The value is truncated to 16 bits first */
	assert_int_equal(BSWAP_U16(0xabcd1234), 0x3412);

	/* The result is a uint16_t */
	assert_int_equal(sizeof(BSWAP_U16(0x1234)), sizeof(uint16_t));

	/* Applying it twice gives the original value */
	assert_int_equal(BSWAP_U16(BSWAP_U16(0xfedc)), 0xfedc);

	/* It converts between little and big endian */
	result = BSWAP_U16(PULL_LE_U16(data, 0));
	assert_int_equal(result, PULL_BE_U16(data, 0));
}

static void torture_bswap_u32(void **state)
{
	uint8_t data[4] = {0x12, 0x34, 0x56, 0x78};
	uint32_t result = 0;

	(void)state;

	assert_int_equal(BSWAP_U32(0x12345678), 0x78563412);
	assert_int_equal(BSWAP_U32(0x000000ff), 0xff000000);
	assert_int_equal(BSWAP_U32(0xff000000), 0x000000ff);
	assert_int_equal(BSWAP_U32(0x0000ff00), 0x00ff0000);
	assert_int_equal(BSWAP_U32(0), 0);
	assert_int_equal(BSWAP_U32(0xffffffff), 0xffffffff);
	assert_int_equal(bswap_u32_static, 0x78563412);

	/* The value is truncated to 32 bits first */
	assert_int_equal(BSWAP_U32(0xabcdef0012345678ULL), 0x78563412);

	/* The result is a uint32_t */
	assert_int_equal(sizeof(BSWAP_U32(0x12345678)), sizeof(uint32_t));

	/* Applying it twice gives the original value */
	assert_int_equal(BSWAP_U32(BSWAP_U32(0xfedcba98)), 0xfedcba98);

	/* It converts between little and big endian */
	result = BSWAP_U32(PULL_LE_U32(data, 0));
	assert_int_equal(result, PULL_BE_U32(data, 0));
}

static void torture_bswap_u64(void **state)
{
	uint8_t data[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
	uint64_t result = 0;

	(void)state;

	assert_int_equal(BSWAP_U64(0x0123456789abcdefULL),
			 0xefcdab8967452301ULL);
	assert_int_equal(BSWAP_U64(0x00000000000000ffULL),
			 0xff00000000000000ULL);
	assert_int_equal(BSWAP_U64(0xff00000000000000ULL),
			 0x00000000000000ffULL);
	assert_int_equal(BSWAP_U64(0x00000000ffffffffULL),
			 0xffffffff00000000ULL);
	assert_int_equal(BSWAP_U64(0), 0);
	assert_int_equal(BSWAP_U64(0xffffffffffffffffULL),
			 0xffffffffffffffffULL);
	assert_int_equal(bswap_u64_static, 0xefcdab8967452301ULL);

	/* The result is a uint64_t */
	assert_int_equal(sizeof(BSWAP_U64(0x0123456789abcdefULL)),
			 sizeof(uint64_t));

	/* Applying it twice gives the original value */
	assert_int_equal(BSWAP_U64(BSWAP_U64(0xfedcba9876543210ULL)),
			 0xfedcba9876543210ULL);

	/* It converts between little and big endian */
	result = BSWAP_U64(PULL_LE_U64(data, 0));
	assert_int_equal(result, PULL_BE_U64(data, 0));
}

int main(int argc, char *argv[])
{
	int rc;
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(torture_pull_le_u8),
		cmocka_unit_test(torture_pull_le_u16),
		cmocka_unit_test(torture_pull_le_u32),

		cmocka_unit_test(torture_push_le_u8),
		cmocka_unit_test(torture_push_le_u16),
		cmocka_unit_test(torture_push_le_u32),
		cmocka_unit_test(torture_push_le_u64),

		/* BIG ENDIAN */
		cmocka_unit_test(torture_pull_be_u8),
		cmocka_unit_test(torture_pull_be_u16),
		cmocka_unit_test(torture_pull_be_u32),

		cmocka_unit_test(torture_push_be_u8),
		cmocka_unit_test(torture_push_be_u16),
		cmocka_unit_test(torture_push_be_u32),
		cmocka_unit_test(torture_push_be_u64),

		/* BYTE SWAP */
		cmocka_unit_test(torture_bswap_u16),
		cmocka_unit_test(torture_bswap_u32),
		cmocka_unit_test(torture_bswap_u64),
	};

	if (argc == 2) {
		cmocka_set_test_filter(argv[1]);
	}
	cmocka_set_message_output(CM_OUTPUT_SUBUNIT);

	rc = cmocka_run_group_tests(tests, NULL, NULL);

	return rc;
}
