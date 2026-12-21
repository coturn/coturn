/* SPDX-License-Identifier: BSD-3-Clause */
#include "turn_udp_pending.h"
#include <pthread.h>
#include <stdio.h>
#include <unity.h>

void setUp(void) { TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count()); }
void tearDown(void) { TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count()); }

static ioa_addr source(const char *ip, uint16_t port) {
  ioa_addr addr = {0};
  TEST_ASSERT_EQUAL_INT(0, make_ioa_addr((const uint8_t *)ip, port, &addr));
  return addr;
}

static void test_global_limit_rolls_back_source(void) {
  ioa_addr a = source("192.0.2.1", 5000);
  ioa_addr b = source("192.0.2.2", 5000);
  uint32_t first = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, first);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&b, 1, 1));
  turn_udp_pending_release(&first);
  uint32_t second = turn_udp_pending_reserve(&b, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, second);
  turn_udp_pending_release(&first);
  TEST_ASSERT_EQUAL_UINT32(1, turn_udp_pending_count());
  turn_udp_pending_release(&second);
}

static void test_source_limits(void) {
  ioa_addr a = source("192.0.2.1", 5000);
  ioa_addr b = source("192.0.2.1", 5001);
  ioa_addr mapped = source("::ffff:192.0.2.1", 5100);
  ioa_addr c = source("2001:db8::1", 5000);
  ioa_addr d = source("2001:db8::2", 5100);
  uint32_t first = turn_udp_pending_reserve(&a, 3, 1);
  TEST_ASSERT_NOT_EQUAL(0, first);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&b, 3, 1));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&mapped, 3, 1));
  uint32_t second = turn_udp_pending_reserve(&c, 3, 1);
  TEST_ASSERT_NOT_EQUAL(0, second);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&d, 3, 1));
  TEST_ASSERT_EQUAL_UINT32(2, turn_udp_pending_count());
  turn_udp_pending_release(&first);
  turn_udp_pending_release(&second);
}

static void test_zero_limits_and_repeated_release(void) {
  ioa_addr a = source("198.51.100.3", 1000);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&a, 0, 4));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_reserve(&a, 4, 0));
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  uint32_t slot = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, slot);
  turn_udp_pending_release(&slot);
  turn_udp_pending_release(&slot);
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
  slot = turn_udp_pending_reserve(&a, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, slot);
  turn_udp_pending_release(&slot);
}

typedef struct {
  ioa_addr addr;
  uint32_t global_limit;
  uint32_t source_limit;
  uint32_t slot;
} reservation_worker;

static void *reserve_in_thread(void *arg) {
  reservation_worker *worker = arg;
  worker->slot = turn_udp_pending_reserve(&worker->addr, worker->global_limit, worker->source_limit);
  return NULL;
}

static void concurrent_case(unsigned workers, uint32_t global_limit, uint32_t source_limit, bool shared_source) {
  pthread_t threads[256];
  reservation_worker jobs[256] = {0};
  TEST_ASSERT_LESS_OR_EQUAL_UINT32(256, workers);
  for (unsigned i = 0; i < workers; ++i) {
    char ip[64];
    if (shared_source) {
      snprintf(ip, sizeof(ip), "2001:db8:1::%x", i + 1); /* same /64, different hosts */
    } else {
      snprintf(ip, sizeof(ip), "2001:db8:%x::1", i + 1); /* independent /64s */
    }
    jobs[i].addr = source(ip, (uint16_t)(2000 + i));
    jobs[i].global_limit = global_limit;
    jobs[i].source_limit = source_limit;
    TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[i], NULL, reserve_in_thread, &jobs[i]));
  }
  for (unsigned i = 0; i < workers; ++i) {
    TEST_ASSERT_EQUAL_INT(0, pthread_join(threads[i], NULL));
  }
  uint32_t successful = 0;
  for (unsigned i = 0; i < workers; ++i) {
    successful += jobs[i].slot != 0;
  }
  TEST_ASSERT_LESS_OR_EQUAL_UINT32(global_limit, successful);
  if (shared_source) {
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(source_limit, successful);
    uint32_t expected = workers < global_limit ? workers : global_limit;
    if (expected > source_limit) {
      expected = source_limit;
    }
    TEST_ASSERT_EQUAL_UINT32(expected, successful);
  } else if (global_limit <= workers) {
    TEST_ASSERT_EQUAL_UINT32(global_limit, successful);
  }
  TEST_ASSERT_EQUAL_UINT32(successful, turn_udp_pending_count());
  for (unsigned i = 0; i < workers; ++i) {
    turn_udp_pending_release(&jobs[i].slot);
  }
  TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
}

static void test_concurrent_capacity_and_recovery(void) {
  const unsigned counts[] = {1, 2, 4, 8, 16, 32, 64, 128, 256};
  for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
    concurrent_case(counts[i], 1, 1, true);
    concurrent_case(counts[i], 8, 4, true);
    concurrent_case(counts[i], 64, 64, false);
    concurrent_case(counts[i], 2048, 1, false);
  }
}

typedef struct {
  pthread_mutex_t mutex;
  pthread_cond_t condition;
  unsigned ready;
  unsigned total;
  bool start;
} worker_gate;

typedef struct {
  worker_gate *gate;
  ioa_addr addr;
  uint32_t *slot;
  uint32_t global_limit;
  uint32_t source_limit;
  bool release;
  bool exceeded_limit;
} release_worker;

static void *release_or_reserve(void *arg) {
  release_worker *worker = arg;
  pthread_mutex_lock(&worker->gate->mutex);
  ++worker->gate->ready;
  if (worker->gate->ready == worker->gate->total) {
    pthread_cond_broadcast(&worker->gate->condition);
  }
  while (!worker->gate->start) {
    pthread_cond_wait(&worker->gate->condition, &worker->gate->mutex);
  }
  pthread_mutex_unlock(&worker->gate->mutex);

  if (worker->release) {
    turn_udp_pending_release(worker->slot);
    turn_udp_pending_release(worker->slot); /* Repeated close cannot underflow. */
  } else {
    *worker->slot = turn_udp_pending_reserve(&worker->addr, worker->global_limit, worker->source_limit);
  }
  worker->exceeded_limit = turn_udp_pending_count() > worker->global_limit;
  return NULL;
}

static void concurrent_release_case(unsigned capacity, uint32_t global_limit, uint32_t source_limit,
                                    bool shared_source) {
  for (unsigned round = 0; round < 12; ++round) {
    pthread_t threads[16];
    release_worker workers[16] = {0};
    uint32_t old_slots[8] = {0};
    uint32_t new_slots[8] = {0};
    worker_gate gate = {.total = capacity * 2};
    TEST_ASSERT_EQUAL_INT(0, pthread_mutex_init(&gate.mutex, NULL));
    TEST_ASSERT_EQUAL_INT(0, pthread_cond_init(&gate.condition, NULL));

    for (unsigned i = 0; i < capacity; ++i) {
      char ip[64];
      snprintf(ip, sizeof(ip), shared_source ? "2001:db8:5::%x" : "192.0.2.%u", i + 1);
      ioa_addr old_addr = source(ip, (uint16_t)(2000 + i));
      old_slots[i] = turn_udp_pending_reserve(&old_addr, global_limit, source_limit);
      TEST_ASSERT_NOT_EQUAL(0, old_slots[i]);

      snprintf(ip, sizeof(ip), shared_source ? "2001:db8:5::%x" : "198.51.100.%u", i + 1);
      workers[i].gate = &gate;
      workers[i].slot = &old_slots[i];
      workers[i].global_limit = global_limit;
      workers[i].source_limit = source_limit;
      workers[i].release = true;
      workers[capacity + i].gate = &gate;
      workers[capacity + i].addr = source(ip, (uint16_t)(3000 + i));
      workers[capacity + i].slot = &new_slots[i];
      workers[capacity + i].global_limit = global_limit;
      workers[capacity + i].source_limit = source_limit;
    }
    TEST_ASSERT_EQUAL_UINT32(capacity, turn_udp_pending_count());
    for (unsigned i = 0; i < capacity * 2; ++i) {
      TEST_ASSERT_EQUAL_INT(0, pthread_create(&threads[i], NULL, release_or_reserve, &workers[i]));
    }
    pthread_mutex_lock(&gate.mutex);
    while (gate.ready != gate.total) {
      pthread_cond_wait(&gate.condition, &gate.mutex);
    }
    gate.start = true;
    pthread_cond_broadcast(&gate.condition);
    pthread_mutex_unlock(&gate.mutex);

    unsigned acquired = 0;
    for (unsigned i = 0; i < capacity * 2; ++i) {
      TEST_ASSERT_EQUAL_INT(0, pthread_join(threads[i], NULL));
      TEST_ASSERT_FALSE(workers[i].exceeded_limit);
    }
    for (unsigned i = 0; i < capacity; ++i) {
      TEST_ASSERT_EQUAL_UINT32(0, old_slots[i]);
      acquired += new_slots[i] != 0;
    }
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(capacity, acquired);
    TEST_ASSERT_EQUAL_UINT32(acquired, turn_udp_pending_count());
    for (unsigned i = 0; i < capacity; ++i) {
      turn_udp_pending_release(&new_slots[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
    uint32_t recovered_slots[8] = {0};
    for (unsigned i = 0; i < capacity; ++i) {
      char ip[64];
      snprintf(ip, sizeof(ip), shared_source ? "2001:db8:5::%x" : "192.0.2.%u", i + 1);
      ioa_addr addr = source(ip, (uint16_t)(4000 + i));
      recovered_slots[i] = turn_udp_pending_reserve(&addr, global_limit, source_limit);
      TEST_ASSERT_NOT_EQUAL(0, recovered_slots[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(capacity, turn_udp_pending_count());
    for (unsigned i = 0; i < capacity; ++i) {
      turn_udp_pending_release(&recovered_slots[i]);
    }
    TEST_ASSERT_EQUAL_UINT32(0, turn_udp_pending_count());
    TEST_ASSERT_EQUAL_INT(0, pthread_cond_destroy(&gate.condition));
    TEST_ASSERT_EQUAL_INT(0, pthread_mutex_destroy(&gate.mutex));
  }
}

static void test_concurrent_release_and_reacquire(void) {
  concurrent_release_case(8, 8, 1, false); /* Global limit with independent IPv4 sources. */
  concurrent_release_case(4, 16, 4, true); /* One IPv6 /64 source bucket. */
  ioa_addr recovered = source("2001:db8:5::1", 5000);
  uint32_t slot = turn_udp_pending_reserve(&recovered, 1, 1);
  TEST_ASSERT_NOT_EQUAL(0, slot);
  turn_udp_pending_release(&slot);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_global_limit_rolls_back_source);
  RUN_TEST(test_source_limits);
  RUN_TEST(test_zero_limits_and_repeated_release);
  RUN_TEST(test_concurrent_capacity_and_recovery);
  RUN_TEST(test_concurrent_release_and_reacquire);
  return UNITY_END();
}
